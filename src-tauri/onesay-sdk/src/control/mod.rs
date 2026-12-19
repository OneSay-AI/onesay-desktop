//! OneSay Control API contracts, bounded HTTP transport, canonical Consent digests,
//! RFC 8628 hardware pairing, and Standard Webhooks HMAC-SHA256 verification.

pub mod canonical;
pub mod client;
pub mod errors;
pub mod generated;
pub mod idempotency;
pub mod pairing;
pub mod transport;
pub mod webhooks;

pub use canonical::{
    canonical_json, canonical_json_from_str, compare_authority_revisions, consent_digest,
    consent_digest_from_canonical, consent_digest_from_str, is_valid_authority_revision,
    parse_authority_revision, AuthorityRevision, CanonicalOptions, CONSENT_DOMAIN_PREFIX,
    MAX_SAFE_CONSENT_INT,
};
pub use client::{
    CallOptions, ControlApi, DeviceAgentCallStartResult, IdempotencyGenerator, OneSayClientConfig,
    OneSayControlClient, OneSayServerClient, RawResponse, RtcConnectionCreateResult, TokenProvider,
    TypedResponse,
};
pub use errors::{
    decode_api_error, is_forbidden_server_api_key, parse_retry_after_ms,
    validate_client_bearer_token, validate_server_credential, OneSayError,
};
pub use generated::generated_models;
pub use generated::generated_spec;
pub use idempotency::{
    derive_room_preparation_key, generate_idempotency_key, is_valid_idempotency_key,
    validate_idempotency_key, IDEMPOTENCY_KEY_MAX_LENGTH, IDEMPOTENCY_KEY_MIN_LENGTH,
};
pub use pairing::{
    assert_no_forbidden_pairing_secrets, format_pairing_user_code, normalize_pairing_user_code,
    parse_pairing_qr_url, ParsedPairingQrCode, PAIRING_CODE_LENGTH,
};
pub use transport::{
    HttpRequest, HttpResponse, HttpTransport, StdHttpTransport, CONTROL_MAX_RESPONSE_BYTES,
    DEFAULT_HTTP_TIMEOUT, MAX_HTTP_TIMEOUT, RTC_AND_GUEST_MAX_RESPONSE_BYTES,
};
pub use webhooks::{
    parse_webhook_event, sign_webhook_payload, verify_webhook_headers, verify_webhook_signature,
    verify_webhook_signature_multi, WebhookEvent, WebhookVerifyOptions,
    DEFAULT_WEBHOOK_TOLERANCE_SECS, WEBHOOK_ID_HEADER, WEBHOOK_SECRET_PREFIX,
    WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
};
