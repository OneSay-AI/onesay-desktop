//! Thread-safe (`Send + Sync`) OneSay Control API clients (`OneSayControlClient` and `OneSayServerClient`).
//!
//! Security boundaries enforced at every invocation:
//! - `OneSayControlClient` strictly rejects server-only `osp_*` API keys at construction AND on every `TokenProvider` call.
//! - `OneSayServerClient` explicitly allows trusted backend `osp_*` API keys.
//! - `OneSay-Registry-Digest` is sent ONLY when `admits_registry_digest && !is_device_principal` and only for served protocols
//!   (explicitly supplying an unserved protocol such as v7 is rejected).
//! - Anonymous `/v1/agent-calls/{join,visitor-consent/grant,visitor-consent/withdraw}` NEVER send `Authorization`.
//! - Mutating operations validate or auto-generate `Idempotency-Key`; HTTP 204 returns cleanly with empty body.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::control::errors::{
    decode_api_error, has_ascii_control, parse_retry_after_ms, validate_client_bearer_token,
    validate_server_credential, OneSayError,
};
use crate::control::generated::generated_models::{
    AgentCallJoinRequest, AgentCallJoinResource, AgentCallJoinResponse, DeviceAccessTokenResource,
    DeviceAccessTokenResponse, DeviceAgentCallListResponse, DeviceAgentCallResource,
    DeviceAgentCallResponse, DeviceAgentCallStartRequest, DeviceAgentCallState,
    DevicePairingClaimResource, DevicePairingConfirmRequest, DevicePairingConfirmResponse,
    DevicePairingLookupResource, DevicePairingLookupResponse, DevicePairingPollRequest,
    DevicePairingPollResource, DevicePairingPollResponse, DevicePairingSessionResource,
    DevicePairingStartRequest, DevicePairingStartResponse, JsonValue, MyDeviceListResponse,
    MyDeviceSummary, RTCConnectionAdmissionResource, RTCConnectionCreateRequest,
    RTCConnectionCreateResponse, RTCConnectionResource, RTCConnectionResponse,
    RTCMediaKeysResource, RTCMediaKeysResponse, RTCRoomPreparationAcceptedResource,
    RTCRoomPreparationAcceptedResponse, VisitorConsentRequest, VisitorConsentResponse,
    VisitorConsentWithdrawRequest, VisitorContentConsentResource,
};
use crate::control::generated::generated_spec::{
    lookup_contract_protocol, lookup_contract_protocol_by_digest, OneSayAuthMode, OneSayEnvironment,
    OneSayErrorCode, OneSayIdempotencyMode, OneSayOperationId, OperationSpec, DELEGATION_ID_HEADER,
    IDEMPOTENCY_KEY_HEADER, REGISTRY_DIGEST_HEADER, REQUEST_ID_HEADER, SDK_CONTRACT_PROTOCOL,
};
use crate::control::idempotency::{generate_idempotency_key, validate_idempotency_key};
use crate::control::pairing::{
    assert_no_forbidden_pairing_secrets, normalize_pairing_user_code,
};
use crate::control::transport::{
    HttpRequest, HttpTransport, StdHttpTransport, CONTROL_MAX_RESPONSE_BYTES, DEFAULT_HTTP_TIMEOUT,
    MAX_HTTP_TIMEOUT, RTC_AND_GUEST_MAX_RESPONSE_BYTES,
};
use crate::crypto::current_unix_secs;

/// Dynamic credential callback invoked on demand for authenticated operations.
pub type TokenProvider = Arc<dyn Fn() -> Result<String, OneSayError> + Send + Sync>;

/// Custom `Idempotency-Key` generator callback.
pub type IdempotencyGenerator = Arc<dyn Fn() -> String + Send + Sync>;

/// Validated raw HTTP response returned by `execute_raw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    pub request_id: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub retry_after_ms: Option<u64>,
}

impl RawResponse {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Typed response envelope pairing decoded payload with HTTP status, correlation request ID, and headers.
#[derive(Debug, Clone, PartialEq)]
pub struct TypedResponse<T> {
    pub data: T,
    pub status: u16,
    pub request_id: Option<String>,
    pub headers: Vec<(String, String)>,
}

/// Outcome of `POST /v1/rtc/connections`: immediate `200`/`201` admission or `202` room preparation.
#[derive(Debug, Clone, PartialEq)]
pub enum RtcConnectionCreateResult {
    Admitted(Box<RTCConnectionAdmissionResource>),
    Preparing(RTCRoomPreparationAcceptedResource),
}

/// Outcome of `POST /v1/devices/{device_id}/agent-calls`: immediate `200`/`201` call or `202` room preparation.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceAgentCallStartResult {
    Started(Box<DeviceAgentCallResource>),
    Preparing(RTCRoomPreparationAcceptedResource),
}

/// Shared configuration for constructing `OneSayControlClient` or `OneSayServerClient`.
#[derive(Clone)]
pub struct OneSayClientConfig {
    pub environment: OneSayEnvironment,
    pub transport: Arc<dyn HttpTransport>,
    pub contract_protocol: Option<u32>,
    pub registry_digest: Option<String>,
    pub default_timeout: Duration,
    pub default_max_response_bytes: usize,
    pub idempotency_generator: IdempotencyGenerator,
}

impl Default for OneSayClientConfig {
    fn default() -> Self {
        Self {
            environment: OneSayEnvironment::production(),
            transport: Arc::new(StdHttpTransport::new()),
            contract_protocol: None,
            registry_digest: None,
            default_timeout: DEFAULT_HTTP_TIMEOUT,
            default_max_response_bytes: CONTROL_MAX_RESPONSE_BYTES,
            idempotency_generator: Arc::new(|| generate_idempotency_key(None)),
        }
    }
}

impl OneSayClientConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_environment(mut self, environment: OneSayEnvironment) -> Self {
        self.environment = environment;
        self
    }

    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_contract_protocol(mut self, version: u32) -> Self {
        self.contract_protocol = Some(version);
        self
    }

    pub fn with_registry_digest(mut self, digest: impl Into<String>) -> Self {
        self.registry_digest = Some(digest.into());
        self
    }

    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    pub fn with_default_max_response_bytes(mut self, limit: usize) -> Self {
        self.default_max_response_bytes = limit;
        self
    }

    pub fn with_idempotency_generator(mut self, generator: IdempotencyGenerator) -> Self {
        self.idempotency_generator = generator;
        self
    }
}

/// Per-call customization options for Control API invocations.
#[derive(Debug, Clone, Default)]
pub struct CallOptions {
    pub path_params: BTreeMap<String, String>,
    pub query_params: BTreeMap<String, String>,
    pub idempotency_key: Option<String>,
    pub delegation_id: Option<String>,
    pub registry_digest: Option<String>,
    pub max_response_bytes: Option<usize>,
    pub timeout: Option<Duration>,
    pub(crate) accepted_status_codes: Option<Vec<u16>>,
}

impl CallOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.path_params.insert(key.into(), value.into());
        self
    }

    pub fn with_query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query_params.insert(key.into(), value.into());
        self
    }

    pub fn with_idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    pub fn with_delegation_id(mut self, delegation_id: impl Into<String>) -> Self {
        self.delegation_id = Some(delegation_id.into());
        self
    }

    pub fn with_registry_digest(mut self, digest: impl Into<String>) -> Self {
        self.registry_digest = Some(digest.into());
        self
    }

    pub fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = Some(limit);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub(crate) fn with_accepted_status_codes(mut self, codes: Vec<u16>) -> Self {
        self.accepted_status_codes = Some(codes);
        self
    }
}

#[derive(Clone)]
enum AuthStrategy {
    Anonymous,
    Static(String),
    Provider(TokenProvider),
}

#[derive(Clone)]
struct BaseClient {
    environment: OneSayEnvironment,
    transport: Arc<dyn HttpTransport>,
    allow_server_api_key: bool,
    auth: AuthStrategy,
    registry_digest: Option<String>,
    default_timeout: Duration,
    default_max_response_bytes: usize,
    idempotency_generator: IdempotencyGenerator,
}

impl BaseClient {
    fn new(
        config: OneSayClientConfig,
        auth: AuthStrategy,
        allow_server_api_key: bool,
    ) -> Result<Self, OneSayError> {
        let validated_env = OneSayEnvironment::custom(config.environment.base_url())
            .map_err(|e| OneSayError::invalid_input(e.message()))?;
        if config.default_timeout.is_zero() || config.default_timeout > MAX_HTTP_TIMEOUT {
            return Err(OneSayError::invalid_input(format!(
                "default_timeout must be > 0 and <= {}s",
                MAX_HTTP_TIMEOUT.as_secs()
            )));
        }
        if config.default_max_response_bytes == 0 {
            return Err(OneSayError::invalid_input(
                "default_max_response_bytes must be >= 1",
            ));
        }

        let validated_auth = match auth {
            AuthStrategy::Anonymous => AuthStrategy::Anonymous,
            AuthStrategy::Static(raw) => {
                let valid = if allow_server_api_key {
                    validate_server_credential(&raw)?
                } else {
                    validate_client_bearer_token(&raw)?
                };
                AuthStrategy::Static(valid)
            }
            AuthStrategy::Provider(provider) => AuthStrategy::Provider(provider),
        };

        let resolved_digest = resolve_configured_protocol_digest(
            config.contract_protocol,
            config.registry_digest.as_deref(),
        )?;

        Ok(Self {
            environment: validated_env,
            transport: config.transport,
            allow_server_api_key,
            auth: validated_auth,
            registry_digest: resolved_digest,
            default_timeout: config.default_timeout,
            default_max_response_bytes: config.default_max_response_bytes,
            idempotency_generator: config.idempotency_generator,
        })
    }

    fn execute_raw(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<RawResponse, OneSayError> {
        let spec = op.spec();
        let max_bytes = options
            .max_response_bytes
            .unwrap_or(self.default_max_response_bytes);
        if max_bytes == 0 {
            return Err(OneSayError::invalid_input(
                "max_response_bytes must be >= 1",
            ));
        }
        let timeout = options.timeout.unwrap_or(self.default_timeout);
        if timeout.is_zero() || timeout > MAX_HTTP_TIMEOUT {
            return Err(OneSayError::invalid_input(format!(
                "timeout must be > 0 and <= {}s",
                MAX_HTTP_TIMEOUT.as_secs()
            )));
        }

        let target_url = self.build_url(spec, &options.path_params, &options.query_params)?;

        let mut headers = Vec::with_capacity(8);
        headers.push(("Accept".to_string(), "application/json".to_string()));

        // Authorization: NEVER sent on Anonymous or ProvisioningCode operations.
        match spec.auth {
            OneSayAuthMode::Anonymous | OneSayAuthMode::ProvisioningCode => {}
            OneSayAuthMode::Bearer | OneSayAuthMode::DeviceSecret => {
                let token = self.resolve_credential()?;
                headers.push(("Authorization".to_string(), format!("Bearer {token}")));
            }
        }

        // Canonical Idempotency-Key header.
        match spec.idempotency {
            OneSayIdempotencyMode::Required => {
                let raw_key = match &options.idempotency_key {
                    Some(k) if !k.is_empty() => k.clone(),
                    _ => (self.idempotency_generator)(),
                };
                let valid = validate_idempotency_key(&raw_key)?;
                headers.push((IDEMPOTENCY_KEY_HEADER.to_string(), valid));
            }
            OneSayIdempotencyMode::Optional | OneSayIdempotencyMode::None => {
                if let Some(k) = &options.idempotency_key {
                    if !k.is_empty() {
                        let valid = validate_idempotency_key(k)?;
                        headers.push((IDEMPOTENCY_KEY_HEADER.to_string(), valid));
                    }
                }
            }
        }

        // Canonical OneSay-Delegation-Id header.
        if let Some(delegation) = &options.delegation_id {
            let trimmed = delegation.trim();
            if trimmed.is_empty() {
                return Err(OneSayError::invalid_input(format!(
                    "{DELEGATION_ID_HEADER} must not be empty"
                )));
            }
            if has_ascii_control(trimmed) {
                return Err(OneSayError::invalid_input(format!(
                    "{DELEGATION_ID_HEADER} contains control characters"
                )));
            }
            headers.push((DELEGATION_ID_HEADER.to_string(), trimmed.to_string()));
        }

        // Canonical OneSay-Registry-Digest header rules:
        // 1. NEVER sent on device-principal operations.
        // 2. Sent ONLY when spec.admits_registry_digest is true.
        // 3. Rejects explicitly supplied unserved protocols (such as v7).
        // 4. Never auto-attaches unserved protocols or client default digest on anonymous endpoints.
        let is_device_principal = spec.is_device_principal
            || matches!(
                spec.auth,
                OneSayAuthMode::DeviceSecret | OneSayAuthMode::ProvisioningCode
            );
        if is_device_principal {
            if options.registry_digest.is_some() {
                return Err(OneSayError::invalid_input(format!(
                    "device-principal operation '{}' must not send {REGISTRY_DIGEST_HEADER}",
                    spec.wire_id
                )));
            }
        } else if let Some(explicit) = options.registry_digest.as_deref() {
            if !spec.admits_registry_digest {
                return Err(OneSayError::invalid_input(format!(
                    "operation '{}' does not admit {REGISTRY_DIGEST_HEADER}",
                    spec.wire_id
                )));
            }
            let valid_digest = validate_registry_digest(explicit)?;
            if let Some(proto) = lookup_contract_protocol_by_digest(&valid_digest) {
                if !proto.served {
                    return Err(OneSayError::invalid_input(format!(
                        "contract protocol v{} registry digest is not currently served",
                        proto.version
                    )));
                }
            }
            headers.push((REGISTRY_DIGEST_HEADER.to_string(), valid_digest));
        } else if spec.admits_registry_digest {
            let min_proto = lookup_contract_protocol(spec.minimum_protocol);
            let op_proto_served = spec.minimum_protocol <= SDK_CONTRACT_PROTOCOL
                || min_proto.is_some_and(|p| p.served);
            if op_proto_served {
                if spec.auth == OneSayAuthMode::Anonymous {
                    if let Some(p) = min_proto {
                        if spec.minimum_protocol > SDK_CONTRACT_PROTOCOL && p.served {
                            headers.push((
                                REGISTRY_DIGEST_HEADER.to_string(),
                                p.digest.to_string(),
                            ));
                        }
                    }
                } else if let Some(client_digest) = &self.registry_digest {
                    headers.push((
                        REGISTRY_DIGEST_HEADER.to_string(),
                        client_digest.clone(),
                    ));
                } else if let Some(p) = min_proto {
                    if spec.minimum_protocol > SDK_CONTRACT_PROTOCOL && p.served {
                        headers.push((REGISTRY_DIGEST_HEADER.to_string(), p.digest.to_string()));
                    }
                }
            }
        }

        let encoded_body = body.map(|val| {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            val.to_json_string().into_bytes()
        });

        let req = HttpRequest {
            method: spec.method.as_str().to_string(),
            url: target_url,
            headers,
            body: encoded_body,
            timeout,
            max_response_bytes: max_bytes,
        };

        let resp = self.transport.send(&req)?;
        let request_id = resp
            .header(REQUEST_ID_HEADER)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let retry_after_ms = resp
            .header("Retry-After")
            .and_then(|v| parse_retry_after_ms(v, current_unix_secs()));

        // Enforce response byte ceiling even for custom injected transports.
        if resp.body.len() > max_bytes {
            return Err(OneSayError::response_too_large(
                max_bytes,
                Some(resp.status),
                request_id.as_deref(),
            ));
        }

        // Unconditionally refuse 3xx redirects even for custom injected transports.
        if (300..400).contains(&resp.status) {
            return Err(OneSayError::redirect_refused(
                resp.status,
                request_id.as_deref(),
            ));
        }

        let accepted = match &options.accepted_status_codes {
            Some(codes) => codes.contains(&resp.status),
            None => (200..=299).contains(&resp.status),
        };
        if !accepted {
            return Err(decode_api_error(
                &resp.body,
                resp.status,
                request_id.as_deref(),
                retry_after_ms,
            ));
        }

        Ok(RawResponse {
            status: resp.status,
            request_id,
            headers: resp.headers,
            body: resp.body,
            retry_after_ms,
        })
    }

    fn execute_json(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<TypedResponse<Option<JsonValue>>, OneSayError> {
        let raw = self.execute_raw(op, body, options)?;
        if raw.status == 204 && raw.body.is_empty() {
            return Ok(TypedResponse {
                data: None,
                status: raw.status,
                request_id: raw.request_id,
                headers: raw.headers,
            });
        }
        let text = std::str::from_utf8(&raw.body).map_err(|_| {
            OneSayError::response_invalid(
                "OneSay API response is not valid UTF-8",
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        let parsed = JsonValue::parse(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("OneSay API response failed JSON parsing: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: Some(parsed),
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn resolve_credential(&self) -> Result<String, OneSayError> {
        match &self.auth {
            AuthStrategy::Anonymous => Err(OneSayError {
                code: Some(OneSayErrorCode::AuthenticationRequired),
                raw_code: OneSayErrorCode::AuthenticationRequired
                    .wire_code()
                    .to_string(),
                status: None,
                error_type: "sdk.auth_required".to_string(),
                message: "this operation requires a credential; client was initialized in anonymous mode"
                    .to_string(),
                request_id: None,
                retry_after_ms: None,
                details: None,
                retryable: false,
            }),
            AuthStrategy::Static(token) => {
                if self.allow_server_api_key {
                    validate_server_credential(token)
                } else {
                    validate_client_bearer_token(token)
                }
            }
            AuthStrategy::Provider(provider) => {
                let raw = provider()?;
                if self.allow_server_api_key {
                    validate_server_credential(&raw)
                } else {
                    validate_client_bearer_token(&raw)
                }
            }
        }
    }

    fn build_url(
        &self,
        spec: &OperationSpec,
        path_params: &BTreeMap<String, String>,
        query_params: &BTreeMap<String, String>,
    ) -> Result<String, OneSayError> {
        let mut resolved_path = spec.path.to_string();
        for &param in spec.path_params {
            let val = path_params.get(param).map(String::as_str).unwrap_or("");
            if val.is_empty() {
                return Err(OneSayError::invalid_input(format!(
                    "missing required path parameter '{param}' for {}",
                    spec.wire_id
                )));
            }
            if val == "."
                || val == ".."
                || val.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(OneSayError::invalid_input(format!(
                    "invalid path parameter '{param}' for {}",
                    spec.wire_id
                )));
            }
            let encoded = percent_encode_component(val);
            resolved_path = resolved_path.replace(&format!("{{{param}}}"), &encoded);
        }
        if resolved_path.contains('{') || resolved_path.contains('}') {
            return Err(OneSayError::invalid_input(format!(
                "unresolved path template parameter in '{resolved_path}'"
            )));
        }

        let mut full_url = self.environment.resolve_url(&resolved_path);
        if !query_params.is_empty() {
            full_url.push('?');
            for (idx, (k, v)) in query_params.iter().enumerate() {
                if idx > 0 {
                    full_url.push('&');
                }
                full_url.push_str(&percent_encode_component(k));
                full_url.push('=');
                full_url.push_str(&percent_encode_component(v));
            }
        }
        Ok(full_url)
    }

    fn create_rtc_connection(
        &self,
        request: &RTCConnectionCreateRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RtcConnectionCreateResult>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts = opts.with_accepted_status_codes(vec![200, 201, 202]);

        let body = request.to_json_value();
        let raw = self.execute_raw(OneSayOperationId::CreateRtcConnection, Some(&body), &opts)?;
        let text = decode_utf8(&raw)?;
        if raw.status == 202 {
            let prep = RTCRoomPreparationAcceptedResponse::from_json_str(text).map_err(|e| {
                OneSayError::response_invalid(
                    format!("failed decoding 202 room preparation response: {e}"),
                    Some(raw.status),
                    raw.request_id.as_deref(),
                )
            })?;
            return Ok(TypedResponse {
                data: RtcConnectionCreateResult::Preparing(prep.data),
                status: raw.status,
                request_id: raw.request_id,
                headers: raw.headers,
            });
        }
        let admitted = RTCConnectionCreateResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding RTC admission response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: RtcConnectionCreateResult::Admitted(Box::new(admitted.data)),
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn get_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts.path_params
            .insert("connection_id".to_string(), connection_id.to_string());

        let raw = self.execute_raw(OneSayOperationId::GetRtcConnection, None, &opts)?;
        let text = decode_utf8(&raw)?;
        let env = RTCConnectionResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding RTC connection response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        if env.data.connection_id != connection_id {
            return Err(OneSayError::response_invalid_with_type(
                "RTC connection response targeted a different connection identifier",
                Some(raw.status),
                raw.request_id.as_deref(),
                "sdk.rtc_connection_mismatch",
            ));
        }
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn revoke_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts.path_params
            .insert("connection_id".to_string(), connection_id.to_string());

        let empty_obj = JsonValue::Object(BTreeMap::new());
        let raw =
            self.execute_raw(OneSayOperationId::RevokeRtcConnection, Some(&empty_obj), &opts)?;
        let text = decode_utf8(&raw)?;
        let env = RTCConnectionResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding RTC revoke response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        if env.data.connection_id != connection_id {
            return Err(OneSayError::response_invalid_with_type(
                "RTC revoke response targeted a different connection identifier",
                Some(raw.status),
                raw.request_id.as_deref(),
                "sdk.rtc_connection_mismatch",
            ));
        }
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn get_rtc_media_keys(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCMediaKeysResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts.path_params
            .insert("connection_id".to_string(), connection_id.to_string());

        let raw = self.execute_raw(OneSayOperationId::GetRtcMediaKeys, None, &opts)?;
        let text = decode_utf8(&raw)?;
        let env = RTCMediaKeysResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding RTC media keys response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn start_device_agent_call(
        &self,
        device_id: &str,
        request: &DeviceAgentCallStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAgentCallStartResult>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts.path_params
            .insert("device_id".to_string(), device_id.to_string());
        opts = opts.with_accepted_status_codes(vec![200, 201, 202]);

        let body = request.to_json_value();
        let raw =
            self.execute_raw(OneSayOperationId::StartDeviceAgentCall, Some(&body), &opts)?;
        let text = decode_utf8(&raw)?;
        if raw.status == 202 {
            let prep = RTCRoomPreparationAcceptedResponse::from_json_str(text).map_err(|e| {
                OneSayError::response_invalid(
                    format!("failed decoding 202 device room preparation response: {e}"),
                    Some(raw.status),
                    raw.request_id.as_deref(),
                )
            })?;
            return Ok(TypedResponse {
                data: DeviceAgentCallStartResult::Preparing(prep.data),
                status: raw.status,
                request_id: raw.request_id,
                headers: raw.headers,
            });
        }
        let started = DeviceAgentCallResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding device agent call response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: DeviceAgentCallStartResult::Started(Box::new(started.data)),
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn get_device_agent_call(
        &self,
        device_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<DeviceAgentCallState>>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        opts.path_params
            .insert("device_id".to_string(), device_id.to_string());

        let raw = self.execute_raw(OneSayOperationId::GetDeviceAgentCall, None, &opts)?;
        let text = decode_utf8(&raw)?;
        let env = DeviceAgentCallListResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding device agent call list response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn join_agent_call(
        &self,
        request: &AgentCallJoinRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<AgentCallJoinResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        if request.visitor_content_consent.is_some() {
            let digest = resolve_visitor_consent_digest(opts.registry_digest.as_deref())?;
            opts.registry_digest = Some(digest);
        }
        let body = request.to_json_value();
        let raw = self.execute_raw(OneSayOperationId::JoinAgentCall, Some(&body), &opts)?;
        let text = decode_utf8(&raw)?;
        let env = AgentCallJoinResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding guest join response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn grant_visitor_content_consent(
        &self,
        request: &VisitorConsentRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        let digest = resolve_visitor_consent_digest(opts.registry_digest.as_deref())?;
        opts.registry_digest = Some(digest);

        let body = request.to_json_value();
        let raw = self.execute_raw(
            OneSayOperationId::GrantVisitorContentConsent,
            Some(&body),
            &opts,
        )?;
        let text = decode_utf8(&raw)?;
        let env = VisitorConsentResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding visitor consent grant response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn withdraw_visitor_content_consent(
        &self,
        request: &VisitorConsentWithdrawRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if opts.max_response_bytes.is_none() {
            opts.max_response_bytes = Some(RTC_AND_GUEST_MAX_RESPONSE_BYTES);
        }
        let digest = resolve_visitor_consent_digest(opts.registry_digest.as_deref())?;
        opts.registry_digest = Some(digest);

        let body = request.to_json_value();
        let raw = self.execute_raw(
            OneSayOperationId::WithdrawVisitorContentConsent,
            Some(&body),
            &opts,
        )?;
        let text = decode_utf8(&raw)?;
        let env = VisitorConsentResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding visitor consent withdraw response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn create_device_pairing(
        &self,
        request: &DevicePairingStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingSessionResource>, OneSayError> {
        let opts = options.cloned().unwrap_or_default();
        let body = request.to_json_value();
        let raw = self.execute_raw(
            OneSayOperationId::CreateDevicePairingSession,
            Some(&body),
            &opts,
        )?;
        let text = decode_utf8(&raw)?;
        let env = DevicePairingStartResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding pairing start response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn poll_device_pairing(
        &self,
        request: &DevicePairingPollRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingPollResource>, OneSayError> {
        if request.device_code.trim().is_empty() {
            return Err(OneSayError::invalid_input(
                "device_code must not be empty",
            ));
        }
        let opts = options.cloned().unwrap_or_default();
        let body = request.to_json_value();
        let raw = self.execute_raw(
            OneSayOperationId::PollDevicePairingSession,
            Some(&body),
            &opts,
        )?;
        let text = decode_utf8(&raw)?;
        let env = DevicePairingPollResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding pairing poll response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn exchange_device_access_token(
        &self,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAccessTokenResource>, OneSayError> {
        let opts = options.cloned().unwrap_or_default();
        let body = JsonValue::Object(BTreeMap::new());
        let raw = self.execute_raw(
            OneSayOperationId::ExchangeDeviceAccessToken,
            Some(&body),
            &opts,
        )?;
        let text = decode_utf8(&raw)?;
        let env = DeviceAccessTokenResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding device access token response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn lookup_device_pairing(
        &self,
        user_code: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingLookupResource>, OneSayError> {
        let normalized = normalize_pairing_user_code(user_code)?;
        let mut opts = options.cloned().unwrap_or_default();
        opts.query_params
            .insert("user_code".to_string(), normalized);

        let raw =
            self.execute_raw(OneSayOperationId::LookupDevicePairingSession, None, &opts)?;
        assert_no_forbidden_pairing_secrets(&raw.body)?;
        let text = decode_utf8(&raw)?;
        let env = DevicePairingLookupResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding pairing lookup response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn claim_device_pairing(
        &self,
        request: &DevicePairingConfirmRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingClaimResource>, OneSayError> {
        let normalized = normalize_pairing_user_code(&request.user_code)?;
        let mut normalized_req = request.clone();
        normalized_req.user_code = normalized;
        let opts = options.cloned().unwrap_or_default();

        let body = normalized_req.to_json_value();
        let raw = self.execute_raw(
            OneSayOperationId::ClaimDevicePairingSession,
            Some(&body),
            &opts,
        )?;
        assert_no_forbidden_pairing_secrets(&raw.body)?;
        let text = decode_utf8(&raw)?;
        let env = DevicePairingConfirmResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding pairing claim response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }

    fn list_my_devices(
        &self,
        include_revoked: bool,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<MyDeviceSummary>>, OneSayError> {
        let mut opts = options.cloned().unwrap_or_default();
        if include_revoked {
            opts.query_params
                .insert("include_revoked".to_string(), "true".to_string());
        }

        let raw = self.execute_raw(OneSayOperationId::ListMyDevices, None, &opts)?;
        assert_no_forbidden_pairing_secrets(&raw.body)?;
        let text = decode_utf8(&raw)?;
        let env = MyDeviceListResponse::from_json_str(text).map_err(|e| {
            OneSayError::response_invalid(
                format!("failed decoding my-devices response: {e}"),
                Some(raw.status),
                raw.request_id.as_deref(),
            )
        })?;
        Ok(TypedResponse {
            data: env.data,
            status: raw.status,
            request_id: raw.request_id,
            headers: raw.headers,
        })
    }
}

/// Minimal pre-join and diagnostics Control API contract implemented by both
/// `OneSayControlClient` and `OneSayServerClient`.
pub trait ControlApi: Send + Sync {
    fn create_rtc_connection(
        &self,
        request: &RTCConnectionCreateRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RtcConnectionCreateResult>, OneSayError>;

    fn get_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError>;

    fn get_rtc_media_keys(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCMediaKeysResource>, OneSayError>;

    fn start_device_agent_call(
        &self,
        device_id: &str,
        request: &DeviceAgentCallStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAgentCallStartResult>, OneSayError>;

    fn get_device_agent_call(
        &self,
        device_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<DeviceAgentCallState>>, OneSayError>;

    fn join_agent_call(
        &self,
        request: &AgentCallJoinRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<AgentCallJoinResource>, OneSayError>;

    fn grant_visitor_content_consent(
        &self,
        request: &VisitorConsentRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError>;

    fn withdraw_visitor_content_consent(
        &self,
        request: &VisitorConsentWithdrawRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError>;
}

/// Concurrency-safe (`Send + Sync`) Control API client for public, companion, CLI, and device applications.
///
/// Strictly rejects server-only `osp_*` API keys at construction time AND on every `TokenProvider` call.
#[derive(Clone)]
pub struct OneSayControlClient {
    base: BaseClient,
}

impl OneSayControlClient {
    /// Constructs an anonymous `OneSayControlClient` (suitable for `/v1/agent-calls/*` endpoints).
    pub fn anonymous(config: OneSayClientConfig) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Anonymous, false)?,
        })
    }

    /// Constructs a `OneSayControlClient` with a static short-lived bearer token.
    /// Rejects `osp_*` server API keys immediately at construction time.
    pub fn with_bearer_token(
        token: impl Into<String>,
        config: OneSayClientConfig,
    ) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Static(token.into()), false)?,
        })
    }

    /// Constructs a `OneSayControlClient` with a dynamic short-lived bearer token provider.
    /// Rejects `osp_*` server API keys on every invocation before any HTTP request is sent.
    pub fn with_token_provider(
        provider: TokenProvider,
        config: OneSayClientConfig,
    ) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Provider(provider), false)?,
        })
    }

    pub fn environment(&self) -> &OneSayEnvironment {
        &self.base.environment
    }

    pub fn execute_raw(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<RawResponse, OneSayError> {
        self.base.execute_raw(op, body, options)
    }

    pub fn execute_json(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<TypedResponse<Option<JsonValue>>, OneSayError> {
        self.base.execute_json(op, body, options)
    }

    pub fn revoke_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        self.base.revoke_rtc_connection(connection_id, options)
    }

    pub fn create_device_pairing(
        &self,
        request: &DevicePairingStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingSessionResource>, OneSayError> {
        self.base.create_device_pairing(request, options)
    }

    pub fn poll_device_pairing(
        &self,
        request: &DevicePairingPollRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingPollResource>, OneSayError> {
        self.base.poll_device_pairing(request, options)
    }

    pub fn exchange_device_access_token(
        &self,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAccessTokenResource>, OneSayError> {
        self.base.exchange_device_access_token(options)
    }

    pub fn lookup_device_pairing(
        &self,
        user_code: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingLookupResource>, OneSayError> {
        self.base.lookup_device_pairing(user_code, options)
    }

    pub fn claim_device_pairing(
        &self,
        request: &DevicePairingConfirmRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingClaimResource>, OneSayError> {
        self.base.claim_device_pairing(request, options)
    }

    pub fn list_my_devices(
        &self,
        include_revoked: bool,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<MyDeviceSummary>>, OneSayError> {
        self.base.list_my_devices(include_revoked, options)
    }
}

impl ControlApi for OneSayControlClient {
    fn create_rtc_connection(
        &self,
        request: &RTCConnectionCreateRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RtcConnectionCreateResult>, OneSayError> {
        self.base.create_rtc_connection(request, options)
    }

    fn get_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        self.base.get_rtc_connection(connection_id, options)
    }

    fn get_rtc_media_keys(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCMediaKeysResource>, OneSayError> {
        self.base.get_rtc_media_keys(connection_id, options)
    }

    fn start_device_agent_call(
        &self,
        device_id: &str,
        request: &DeviceAgentCallStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAgentCallStartResult>, OneSayError> {
        self.base
            .start_device_agent_call(device_id, request, options)
    }

    fn get_device_agent_call(
        &self,
        device_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<DeviceAgentCallState>>, OneSayError> {
        self.base.get_device_agent_call(device_id, options)
    }

    fn join_agent_call(
        &self,
        request: &AgentCallJoinRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<AgentCallJoinResource>, OneSayError> {
        self.base.join_agent_call(request, options)
    }

    fn grant_visitor_content_consent(
        &self,
        request: &VisitorConsentRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        self.base.grant_visitor_content_consent(request, options)
    }

    fn withdraw_visitor_content_consent(
        &self,
        request: &VisitorConsentWithdrawRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        self.base
            .withdraw_visitor_content_consent(request, options)
    }
}

/// Concurrency-safe (`Send + Sync`) Control API client for trusted backend and robotics services.
///
/// Explicitly permits `osp_*` server API keys in addition to bearer credentials.
#[derive(Clone)]
pub struct OneSayServerClient {
    base: BaseClient,
}

impl OneSayServerClient {
    /// Constructs an anonymous `OneSayServerClient`.
    pub fn anonymous(config: OneSayClientConfig) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Anonymous, true)?,
        })
    }

    /// Constructs a `OneSayServerClient` with a static `osp_*` server API key or bearer credential.
    pub fn with_api_key(
        api_key: impl Into<String>,
        config: OneSayClientConfig,
    ) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Static(api_key.into()), true)?,
        })
    }

    /// Constructs a `OneSayServerClient` with a dynamic backend credential provider.
    pub fn with_credential_provider(
        provider: TokenProvider,
        config: OneSayClientConfig,
    ) -> Result<Self, OneSayError> {
        Ok(Self {
            base: BaseClient::new(config, AuthStrategy::Provider(provider), true)?,
        })
    }

    pub fn environment(&self) -> &OneSayEnvironment {
        &self.base.environment
    }

    pub fn execute_raw(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<RawResponse, OneSayError> {
        self.base.execute_raw(op, body, options)
    }

    pub fn execute_json(
        &self,
        op: OneSayOperationId,
        body: Option<&JsonValue>,
        options: &CallOptions,
    ) -> Result<TypedResponse<Option<JsonValue>>, OneSayError> {
        self.base.execute_json(op, body, options)
    }

    pub fn revoke_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        self.base.revoke_rtc_connection(connection_id, options)
    }

    pub fn create_device_pairing(
        &self,
        request: &DevicePairingStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingSessionResource>, OneSayError> {
        self.base.create_device_pairing(request, options)
    }

    pub fn poll_device_pairing(
        &self,
        request: &DevicePairingPollRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingPollResource>, OneSayError> {
        self.base.poll_device_pairing(request, options)
    }

    pub fn exchange_device_access_token(
        &self,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAccessTokenResource>, OneSayError> {
        self.base.exchange_device_access_token(options)
    }

    pub fn lookup_device_pairing(
        &self,
        user_code: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingLookupResource>, OneSayError> {
        self.base.lookup_device_pairing(user_code, options)
    }

    pub fn claim_device_pairing(
        &self,
        request: &DevicePairingConfirmRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DevicePairingClaimResource>, OneSayError> {
        self.base.claim_device_pairing(request, options)
    }

    pub fn list_my_devices(
        &self,
        include_revoked: bool,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<MyDeviceSummary>>, OneSayError> {
        self.base.list_my_devices(include_revoked, options)
    }
}

impl ControlApi for OneSayServerClient {
    fn create_rtc_connection(
        &self,
        request: &RTCConnectionCreateRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RtcConnectionCreateResult>, OneSayError> {
        self.base.create_rtc_connection(request, options)
    }

    fn get_rtc_connection(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        self.base.get_rtc_connection(connection_id, options)
    }

    fn get_rtc_media_keys(
        &self,
        connection_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCMediaKeysResource>, OneSayError> {
        self.base.get_rtc_media_keys(connection_id, options)
    }

    fn start_device_agent_call(
        &self,
        device_id: &str,
        request: &DeviceAgentCallStartRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAgentCallStartResult>, OneSayError> {
        self.base
            .start_device_agent_call(device_id, request, options)
    }

    fn get_device_agent_call(
        &self,
        device_id: &str,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<DeviceAgentCallState>>, OneSayError> {
        self.base.get_device_agent_call(device_id, options)
    }

    fn join_agent_call(
        &self,
        request: &AgentCallJoinRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<AgentCallJoinResource>, OneSayError> {
        self.base.join_agent_call(request, options)
    }

    fn grant_visitor_content_consent(
        &self,
        request: &VisitorConsentRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        self.base.grant_visitor_content_consent(request, options)
    }

    fn withdraw_visitor_content_consent(
        &self,
        request: &VisitorConsentWithdrawRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        self.base
            .withdraw_visitor_content_consent(request, options)
    }
}

fn decode_utf8(raw: &RawResponse) -> Result<&str, OneSayError> {
    std::str::from_utf8(&raw.body).map_err(|_| {
        OneSayError::response_invalid(
            "OneSay API response is not valid UTF-8",
            Some(raw.status),
            raw.request_id.as_deref(),
        )
    })
}

fn validate_registry_digest(raw: &str) -> Result<String, OneSayError> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(OneSayError::invalid_input(
            "OneSay-Registry-Digest must be a 64-character lowercase hex SHA-256 digest",
        ));
    }
    Ok(raw.to_string())
}

fn resolve_configured_protocol_digest(
    protocol_version: Option<u32>,
    explicit_digest: Option<&str>,
) -> Result<Option<String>, OneSayError> {
    let mut version_digest: Option<&'static str> = None;
    if let Some(version) = protocol_version {
        let proto = lookup_contract_protocol(version).ok_or_else(|| {
            OneSayError::invalid_input(format!("unknown contract protocol version v{version}"))
        })?;
        if !proto.served {
            return Err(OneSayError::invalid_input(format!(
                "contract protocol v{} is not currently served; choose a served protocol",
                proto.version
            )));
        }
        version_digest = Some(proto.digest);
    }

    if let Some(raw_digest) = explicit_digest {
        let valid = validate_registry_digest(raw_digest)?;
        if let Some(matched) = lookup_contract_protocol_by_digest(&valid) {
            if !matched.served {
                return Err(OneSayError::invalid_input(format!(
                    "contract protocol v{} registry digest is not currently served",
                    matched.version
                )));
            }
        }
        if let Some(expected) = version_digest {
            if expected != valid {
                return Err(OneSayError::invalid_input(
                    "configured contract_protocol and registry_digest refer to different contract protocols",
                ));
            }
        }
        return Ok(Some(valid));
    }

    Ok(version_digest.map(str::to_string))
}

fn resolve_visitor_consent_digest(explicit_digest: Option<&str>) -> Result<String, OneSayError> {
    if let Some(raw_digest) = explicit_digest {
        let valid = validate_registry_digest(raw_digest)?;
        if let Some(matched) = lookup_contract_protocol_by_digest(&valid) {
            if matched.version <= 5 {
                return Err(OneSayError::invalid_input(
                    "visitor content consent requires contract protocol 6 or newer",
                ));
            }
            if !matched.served {
                return Err(OneSayError::invalid_input(format!(
                    "contract protocol v{} is not currently served",
                    matched.version
                )));
            }
        }
        return Ok(valid);
    }
    let proto6 = lookup_contract_protocol(6)
        .ok_or_else(|| OneSayError::invalid_input("contract protocol v6 metadata is unavailable"))?;
    if !proto6.served {
        return Err(OneSayError::invalid_input(
            "contract protocol v6 is not currently served",
        ));
    }
    Ok(proto6.digest.to_string())
}

fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}
