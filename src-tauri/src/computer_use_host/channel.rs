//! Control desktop device channel client (`GET /v1/desktop-devices:connect`).
//!
//! Connects this desktop install to its region's validated Control API authority host over a single
//! WebSocket authenticated with a Device access token (`Authorization: Bearer <token>`, no `Origin`
//! header, checked at upgrade only with zero in-connection renewal or client-clock expiry).
//!
//! All Computer Use frames (`cu.request`, `cu.stop` inbound; `cu.response`, `cu.approval`,
//! `cu.status`, `cu.consent` outbound) delegate directly to [`RelayHandler`] (backed by
//! [`super::helper::ComputerUseHost`] in the desktop shell) without duplicating the relay or helper
//! session state machine. Up to `64 MiB + 64 KiB` frames are supported for observation responses.
//!
//! Region/Production readiness: endpoint URLs are derived strictly from the active region profile's
//! `control_api_url` validated through [`crate::endpoint_guard::EndpointGuardPolicy`] (`ControlApi`);
//! zero hardcoded hosts, regions, or credentials.

use std::time::Duration;

use serde_json::{Map, Value};
use url::Url;

use crate::endpoint_guard::{EndpointGuardError, EndpointGuardPolicy, EndpointKind};

use super::frames::{
    OutboundFrame, CLOSE_GENERATION_MISMATCH, CLOSE_GOING_AWAY, CLOSE_OWNER_LOST, CLOSE_REPLACED,
    CLOSE_REVOKED, DESKTOP_DEVICE_CONNECT_PATH,
};

#[cfg(feature = "tauri-shell")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

#[cfg(feature = "tauri-shell")]
use futures_util::{SinkExt, StreamExt};
#[cfg(feature = "tauri-shell")]
use tokio::sync::{mpsc, watch};
#[cfg(feature = "tauri-shell")]
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::{header::AUTHORIZATION, HeaderValue},
    protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig},
    Message,
};

#[cfg(feature = "tauri-shell")]
use super::errors::{HostErrorCode, OutwardError};
#[cfg(feature = "tauri-shell")]
use super::frames::{
    parse_inbound_text, serialize_outbound_text, InboundFrame, MAX_WS_FRAME_BYTES,
};

/// Initial and ceiling delays for exponential reconnect backoff after transient disconnects or
/// `4002 owner_lost` / `4003 generation_mismatch`.
pub const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(500);
pub const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);
/// Upper bound on TCP/TLS + WebSocket upgrade dial before timing out into supervisor backoff.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound on writing the initial `cu.status` frame right after WebSocket upgrade.
pub const INITIAL_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on sending a Close frame or flushing socket shutdown so teardown never stalls exit.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Minimum duration a session must remain `Connected` before resetting reconnect backoff to attempt 0
/// (prevents tight 500 ms retry storms on repeated immediate `4003` or `401` rejections).
pub const HEALTHY_SESSION_RESET_AFTER: Duration = Duration::from_secs(10);
/// Maximum pre-upgrade HTTP error response body inspected for Control's `{"error":{"code":"..."}}`.
#[cfg(feature = "tauri-shell")]
const MAX_HTTP_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Platform tag reported in `cu.status`, matching the channel schema (`^[a-z][a-z0-9_]{0,31}$`).
pub fn current_platform_tag() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "linux"
    }
}

/// Validates a region's `control_api_url` through `EndpointGuardPolicy` (`EndpointKind::ControlApi`)
/// and derives the corresponding `wss://` (or dev-loopback `ws://`) desktop device channel URL.
pub fn build_device_channel_connect_url(
    guard: &EndpointGuardPolicy,
    control_api_url: &str,
) -> Result<String, EndpointGuardError> {
    let validated = guard.validate_url(EndpointKind::ControlApi, control_api_url)?;
    let mut url =
        Url::parse(&validated.normalized_url).map_err(|err| EndpointGuardError::InvalidUrl {
            raw: control_api_url.to_string(),
            reason: err.to_string(),
        })?;
    let ws_scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        other => {
            return Err(EndpointGuardError::InsecureScheme {
                kind: EndpointKind::ControlApi,
                expected: "https",
                actual: other.to_string(),
            });
        }
    };
    url.set_scheme(ws_scheme)
        .map_err(|_| EndpointGuardError::InvalidUrl {
            raw: control_api_url.to_string(),
            reason: "failed to switch control_api_url to WebSocket scheme".to_string(),
        })?;
    url.set_query(None);
    url.set_fragment(None);
    let base_path = url.path().trim_end_matches('/');
    let base_path = if base_path == "/v1" {
        ""
    } else if let Some(stripped) = base_path.strip_suffix("/v1") {
        stripped.trim_end_matches('/')
    } else {
        base_path
    };
    let full_path = if base_path.ends_with(DESKTOP_DEVICE_CONNECT_PATH) {
        base_path.to_string()
    } else if base_path.is_empty() {
        DESKTOP_DEVICE_CONNECT_PATH.to_string()
    } else {
        format!("{base_path}{DESKTOP_DEVICE_CONNECT_PATH}")
    };
    url.set_path(&full_path);
    Ok(url.to_string())
}

/// Outcome of inspecting a WebSocket close code from Control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDisposition {
    /// `4000 replaced`: a newer connection for this device replaced ours; stop reconnecting.
    StopReplaced,
    /// `4001 revoked`: device or owner authority ended; clear credential and stop reconnecting.
    StopRevoked,
    /// `4003 generation_mismatch`: invalidate cached access token, fetch a fresh one, and reconnect.
    RefreshTokenAndReconnect,
    /// `4002 owner_lost`, `1001 going_away`, or any transient disconnect: reconnect with backoff.
    ReconnectBackoff,
}

/// Classifies a server WebSocket close code per the channel wire contract.
pub fn classify_close_code(code: Option<u16>) -> CloseDisposition {
    match code {
        Some(CLOSE_REPLACED) => CloseDisposition::StopReplaced,
        Some(CLOSE_REVOKED) => CloseDisposition::StopRevoked,
        Some(CLOSE_GENERATION_MISMATCH) => CloseDisposition::RefreshTokenAndReconnect,
        Some(CLOSE_OWNER_LOST) | Some(CLOSE_GOING_AWAY) | None | Some(_) => {
            CloseDisposition::ReconnectBackoff
        }
    }
}

/// Deterministic bounded exponential backoff (`500 ms * 2^attempt`, capped at `30 s`).
pub fn reconnect_backoff_delay(attempt: u32) -> Duration {
    let shift = attempt.min(10);
    let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
    INITIAL_RECONNECT_BACKOFF
        .saturating_mul(factor)
        .min(MAX_RECONNECT_BACKOFF)
}

/// Computes the reconnect delay and next attempt counter after a session ends.
///
/// Resets the backoff counter to `0` ONLY when the session genuinely reached `Connected` and
/// remained healthy for at least `healthy_threshold`; otherwise escalates exponentially so
/// consecutive `401` / immediate `4003` / transport failures never spin in a 500 ms storm.
pub fn next_backoff_attempt(
    current_attempt: u32,
    connected_for: Option<Duration>,
    healthy_threshold: Duration,
) -> (Duration, u32) {
    let base_attempt = if connected_for.is_some_and(|elapsed| elapsed >= healthy_threshold) {
        0
    } else {
        current_attempt
    };
    let delay = reconnect_backoff_delay(base_attempt);
    (delay, base_attempt.saturating_add(1))
}

/// Lifecycle state reported by the device channel supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceChannelState {
    Stopped,
    Connecting,
    Connected,
    Replaced,
    Revoked,
}

impl DeviceChannelState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Replaced => "replaced",
            Self::Revoked => "revoked",
        }
    }
}

/// Errors produced while obtaining a Device access token for a region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceTokenError {
    /// This region is not paired yet; do not reconnect until the user pairs.
    Unpaired,
    /// The device credential was revoked; stop reconnecting fail-closed.
    Revoked,
    /// Transient network or server failure; retry with backoff.
    Transient(String),
}

/// Credential provider seam for the desktop device channel (backed by the OS keychain + SDK token
/// exchange when pairing is wired, or an in-memory stub in tests).
pub trait DeviceTokenSource: Send + Sync {
    fn fetch_access_token(&self, region_id: &str) -> Result<String, DeviceTokenError>;
    fn invalidate_access_token(&self, region_id: &str);
    fn on_revoked(&self, region_id: &str);
}

/// Relay boundary between the WebSocket transport and the local Computer Use host.
pub trait RelayHandler: Send + Sync {
    fn status_frame(&self) -> OutboundFrame;
    fn handle_request(
        &self,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        notify: &mut dyn FnMut(OutboundFrame),
    ) -> OutboundFrame;
    fn stop_request(&self, cloud_id: Option<&str>) -> bool;
    fn on_disconnect(&self);
}

/// Validates a Bearer token before placing it in the WebSocket upgrade header.
pub fn validate_bearer_token(token: &str) -> Result<&str, &'static str> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("device access token is empty");
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("device access token contains forbidden header characters");
    }
    Ok(trimmed)
}

/// Outcome of one WebSocket connection attempt/session.
#[cfg(feature = "tauri-shell")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutcome {
    ShutdownRequested,
    Closed(CloseDisposition),
    ProtocolViolation(&'static str),
    TransportError(String),
}

/// Builds the WebSocket upgrade request: `Authorization: Bearer <token>` and strictly NO `Origin`
/// header (Control refuses any `Origin` header with `message_invalid`).
#[cfg(feature = "tauri-shell")]
pub fn build_connect_request(
    ws_url: &str,
    device_access_token: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, String> {
    let token = validate_bearer_token(device_access_token).map_err(str::to_string)?;
    let mut request = ws_url
        .into_client_request()
        .map_err(|err| format!("invalid websocket request url: {err}"))?;
    let header_value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| "invalid authorization header value".to_string())?;
    request.headers_mut().insert(AUTHORIZATION, header_value);
    request.headers_mut().remove("origin");
    Ok(request)
}

/// WebSocket configuration enforcing the `64 MiB + 64 KiB` desktop device channel ceiling.
#[cfg(feature = "tauri-shell")]
pub fn device_channel_ws_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_WS_FRAME_BYTES);
    config.max_frame_size = Some(MAX_WS_FRAME_BYTES);
    config
}

#[cfg(feature = "tauri-shell")]
struct InFlightReset {
    flag: Arc<AtomicBool>,
}

#[cfg(feature = "tauri-shell")]
impl Drop for InFlightReset {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Classifies a pre-upgrade HTTP refusal returned by Control's `GET /v1/desktop-devices:connect`
/// (`specs/devices/desktop-channel.yaml`):
/// - HTTP `403` with JSON `error.code == "device_revoked"` -> terminal [`CloseDisposition::StopRevoked`];
/// - HTTP `401` (`token_invalid`, `credential_revoked`, `authentication_required`, or empty body) ->
///   [`CloseDisposition::RefreshTokenAndReconnect`] so the cached Device JWT is invalidated and refreshed;
/// - Any other HTTP status (e.g., temporary `403 computer_use_disabled` or `503`) -> retryable transport error.
#[cfg(feature = "tauri-shell")]
pub fn classify_upgrade_http_error(status: u16, body: Option<&[u8]>) -> SessionOutcome {
    let error_code = body.and_then(|bytes| {
        let slice = &bytes[..bytes.len().min(MAX_HTTP_ERROR_BODY_BYTES)];
        let parsed: Value = serde_json::from_slice(slice).ok()?;
        parsed
            .get("error")
            .and_then(|err| err.get("code"))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    match (status, error_code.as_deref()) {
        (403, Some("device_revoked")) => SessionOutcome::Closed(CloseDisposition::StopRevoked),
        (401, _) => SessionOutcome::Closed(CloseDisposition::RefreshTokenAndReconnect),
        (_, Some(code)) => {
            SessionOutcome::TransportError(format!("upgrade refused: http {status} ({code})"))
        }
        (_, None) => SessionOutcome::TransportError(format!("upgrade refused: http {status}")),
    }
}

#[cfg(feature = "tauri-shell")]
async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Runs one authenticated desktop device channel WebSocket session until close, error, protocol
/// violation, or `shutdown_rx` becoming `true`.
///
/// Borrows `status_rx` directly so live `cu.status` pushes survive across reconnects, and drains
/// any stale offline-queued status frames immediately before sending the fresh initial `cu.status`.
#[cfg(feature = "tauri-shell")]
pub async fn run_channel_session(
    ws_url: &str,
    device_access_token: &str,
    handler: Arc<dyn RelayHandler>,
    status_rx: &mut mpsc::Receiver<OutboundFrame>,
    shutdown_rx: watch::Receiver<bool>,
) -> SessionOutcome {
    run_channel_session_inner(
        ws_url,
        device_access_token,
        handler,
        status_rx,
        shutdown_rx,
        None,
    )
    .await
    .0
}

#[cfg(feature = "tauri-shell")]
async fn run_channel_session_inner(
    ws_url: &str,
    device_access_token: &str,
    handler: Arc<dyn RelayHandler>,
    status_rx: &mut mpsc::Receiver<OutboundFrame>,
    mut shutdown_rx: watch::Receiver<bool>,
    state_tx: Option<&watch::Sender<DeviceChannelState>>,
) -> (SessionOutcome, Option<std::time::Instant>) {
    if *shutdown_rx.borrow() {
        return (SessionOutcome::ShutdownRequested, None);
    }
    let request = match build_connect_request(ws_url, device_access_token) {
        Ok(req) => req,
        Err(err) => return (SessionOutcome::TransportError(err), None),
    };
    let ws_config = device_channel_ws_config();
    let ws_stream = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            return (SessionOutcome::ShutdownRequested, None);
        }
        dial_res = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async_with_config(request, Some(ws_config), false),
        ) => match dial_res {
            Ok(Ok((stream, _))) => stream,
            Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => {
                return (
                    classify_upgrade_http_error(
                        resp.status().as_u16(),
                        resp.body().as_deref(),
                    ),
                    None,
                );
            }
            Ok(Err(err)) => {
                return (SessionOutcome::TransportError(format!("connect failed: {err}")), None);
            }
            Err(_) => {
                return (SessionOutcome::TransportError("connect timed out".to_string()), None);
            }
        }
    };

    let (mut ws_sink, mut ws_source) = ws_stream.split();

    // Drain any stale status frames queued while offline so the authoritative fresh `initial_status`
    // cannot be raced by an older pre-disconnect toggle.
    while status_rx.try_recv().is_ok() {}

    // Send initial `cu.status` immediately on connect (channel contract).
    let initial_status = handler.status_frame();
    let Ok(initial_text) = serialize_outbound_text(&initial_status) else {
        handler.on_disconnect();
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws_sink.close()).await;
        return (
            SessionOutcome::ProtocolViolation("failed to serialize initial cu.status"),
            None,
        );
    };
    let initial_send = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            let _ = tokio::time::timeout(
                CLOSE_TIMEOUT,
                ws_sink.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Away,
                    reason: "going_away".into(),
                }))),
            ).await;
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws_sink.close()).await;
            return (SessionOutcome::ShutdownRequested, None);
        }
        res = tokio::time::timeout(
            INITIAL_STATUS_TIMEOUT,
            ws_sink.send(Message::Text(initial_text.into())),
        ) => res,
    };
    match initial_send {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            handler.on_disconnect();
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws_sink.close()).await;
            return (
                SessionOutcome::TransportError(format!("failed to send initial cu.status: {err}")),
                None,
            );
        }
        Err(_) => {
            handler.on_disconnect();
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws_sink.close()).await;
            return (
                SessionOutcome::TransportError("initial cu.status write timed out".to_string()),
                None,
            );
        }
    }

    // Only transition to `Connected` after both the WebSocket handshake and initial `cu.status` succeed.
    let connected_at = std::time::Instant::now();
    if let Some(tx) = state_tx {
        let _ = tx.send(DeviceChannelState::Connected);
    }

    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(64);
    let in_flight = Arc::new(AtomicBool::new(false));
    let mut active_worker: Option<tokio::task::JoinHandle<()>> = None;
    let mut status_closed = false;

    let outcome = loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = tokio::time::timeout(
                    CLOSE_TIMEOUT,
                    ws_sink.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Away,
                        reason: "going_away".into(),
                    }))),
                ).await;
                break SessionOutcome::ShutdownRequested;
            }
            maybe_status = status_rx.recv(), if !status_closed => {
                match maybe_status {
                    Some(status_frame) => {
                        if let Ok(text) = serialize_outbound_text(&status_frame) {
                            if let Err(err) = ws_sink.send(Message::Text(text.into())).await {
                                break SessionOutcome::TransportError(format!("status write failed: {err}"));
                            }
                        }
                    }
                    None => {
                        status_closed = true;
                    }
                }
            }
            Some(frame) = out_rx.recv() => {
                let text = match serialize_outbound_text(&frame) {
                    Ok(text) => text,
                    Err(err) => match &frame {
                        OutboundFrame::Response { cloud_id, .. } => {
                            let fallback = OutboundFrame::error(cloud_id, err);
                            match serialize_outbound_text(&fallback) {
                                Ok(t) => t,
                                Err(_) => break SessionOutcome::ProtocolViolation("outbound serialization failed"),
                            }
                        }
                        _ => break SessionOutcome::ProtocolViolation("outbound frame exceeded size limit"),
                    },
                };
                if let Err(err) = ws_sink.send(Message::Text(text.into())).await {
                    break SessionOutcome::TransportError(format!("outbound write failed: {err}"));
                }
            }
            incoming = ws_source.next() => {
                let Some(message_res) = incoming else {
                    break SessionOutcome::Closed(CloseDisposition::ReconnectBackoff);
                };
                let message = match message_res {
                    Ok(msg) => msg,
                    Err(err) => break SessionOutcome::TransportError(format!("websocket read failed: {err}")),
                };
                match message {
                    Message::Text(text) => {
                        let parsed = match parse_inbound_text(text.as_str()) {
                            Ok(frame) => frame,
                            Err(reason) => {
                                let _ = tokio::time::timeout(
                                    CLOSE_TIMEOUT,
                                    ws_sink.send(Message::Close(Some(CloseFrame {
                                        code: CloseCode::Policy,
                                        reason: "invalid_frame".into(),
                                    }))),
                                ).await;
                                break SessionOutcome::ProtocolViolation(reason);
                            }
                        };
                        match parsed {
                            InboundFrame::Stop { cloud_id } => {
                                handler.stop_request(cloud_id.as_deref());
                            }
                            InboundFrame::Request { cloud_id, method, params } => {
                                if in_flight.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
                                    let busy = OutboundFrame::error(
                                        &cloud_id,
                                        OutwardError::host(HostErrorCode::DesktopBusy),
                                    );
                                    if let Ok(busy_text) = serialize_outbound_text(&busy) {
                                        if let Err(err) = ws_sink.send(Message::Text(busy_text.into())).await {
                                            break SessionOutcome::TransportError(format!("busy write failed: {err}"));
                                        }
                                    }
                                    continue;
                                }
                                let worker_handler = Arc::clone(&handler);
                                let worker_tx = out_tx.clone();
                                let worker_flag = Arc::clone(&in_flight);
                                active_worker = Some(tokio::task::spawn_blocking(move || {
                                    let _reset = InFlightReset { flag: worker_flag };
                                    let mut notify = |frame: OutboundFrame| {
                                        let _ = worker_tx.blocking_send(frame);
                                    };
                                    let response = worker_handler.handle_request(
                                        &cloud_id,
                                        &method,
                                        &params,
                                        &mut notify,
                                    );
                                    let _ = worker_tx.blocking_send(response);
                                }));
                            }
                        }
                    }
                    Message::Binary(_) => {
                        let _ = tokio::time::timeout(
                            CLOSE_TIMEOUT,
                            ws_sink.send(Message::Close(Some(CloseFrame {
                                code: CloseCode::Unsupported,
                                reason: "binary_not_allowed".into(),
                            }))),
                        ).await;
                        break SessionOutcome::ProtocolViolation("binary websocket messages are forbidden");
                    }
                    Message::Ping(payload) => {
                        if let Err(err) = ws_sink.send(Message::Pong(payload)).await {
                            break SessionOutcome::TransportError(format!("pong write failed: {err}"));
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(frame) => {
                        let code = frame.as_ref().map(|f| u16::from(f.code));
                        break SessionOutcome::Closed(classify_close_code(code));
                    }
                    Message::Frame(_) => {}
                }
            }
        }
    };

    // Fail-closed teardown: drop outbound receiver first so any blocked notify returns promptly,
    // deny open cards and kill any mid-action helper, then await worker exit & socket close briefly.
    drop(out_rx);
    handler.on_disconnect();
    if let Some(worker) = active_worker {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, worker).await;
    }
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, ws_sink.close()).await;
    (outcome, Some(connected_at))
}

/// Runs the reconnect supervisor loop for one region until shutdown, `4000 replaced`, `4001 revoked`,
/// HTTP `403 device_revoked`, or `DeviceTokenError::{Unpaired, Revoked}`.
#[cfg(feature = "tauri-shell")]
pub async fn run_channel_supervisor(
    region_id: String,
    ws_url: String,
    tokens: Arc<dyn DeviceTokenSource>,
    handler: Arc<dyn RelayHandler>,
    mut status_rx: mpsc::Receiver<OutboundFrame>,
    mut shutdown_rx: watch::Receiver<bool>,
    state_tx: Option<watch::Sender<DeviceChannelState>>,
) -> DeviceChannelState {
    let set_state = |s: DeviceChannelState| {
        if let Some(tx) = &state_tx {
            let _ = tx.send(s);
        }
    };
    let mut attempt: u32 = 0;

    loop {
        if *shutdown_rx.borrow() {
            set_state(DeviceChannelState::Stopped);
            return DeviceChannelState::Stopped;
        }
        set_state(DeviceChannelState::Connecting);

        let tokens_for_fetch = Arc::clone(&tokens);
        let region_for_fetch = region_id.clone();
        let fetch_result = tokio::task::spawn_blocking(move || {
            tokens_for_fetch.fetch_access_token(&region_for_fetch)
        })
        .await
        .unwrap_or_else(|_| {
            Err(DeviceTokenError::Transient(
                "device access token fetch interrupted".to_string(),
            ))
        });

        let token = match fetch_result {
            Ok(tok) => tok,
            Err(DeviceTokenError::Unpaired) => {
                set_state(DeviceChannelState::Stopped);
                return DeviceChannelState::Stopped;
            }
            Err(DeviceTokenError::Revoked) => {
                let tokens_for_revoke = Arc::clone(&tokens);
                let region_for_revoke = region_id.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tokens_for_revoke.on_revoked(&region_for_revoke);
                })
                .await;
                set_state(DeviceChannelState::Revoked);
                return DeviceChannelState::Revoked;
            }
            Err(DeviceTokenError::Transient(_)) => {
                let (delay, next) =
                    next_backoff_attempt(attempt, None, HEALTHY_SESSION_RESET_AFTER);
                attempt = next;
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        set_state(DeviceChannelState::Stopped);
                        return DeviceChannelState::Stopped;
                    }
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        };

        let (outcome, connected_at) = run_channel_session_inner(
            &ws_url,
            &token,
            Arc::clone(&handler),
            &mut status_rx,
            shutdown_rx.clone(),
            state_tx.as_ref(),
        )
        .await;
        let connected_for = connected_at.map(|t| t.elapsed());

        match outcome {
            SessionOutcome::ShutdownRequested => {
                set_state(DeviceChannelState::Stopped);
                return DeviceChannelState::Stopped;
            }
            SessionOutcome::Closed(CloseDisposition::StopReplaced) => {
                set_state(DeviceChannelState::Replaced);
                return DeviceChannelState::Replaced;
            }
            SessionOutcome::Closed(CloseDisposition::StopRevoked) => {
                let tokens_for_revoke = Arc::clone(&tokens);
                let region_for_revoke = region_id.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tokens_for_revoke.on_revoked(&region_for_revoke);
                })
                .await;
                set_state(DeviceChannelState::Revoked);
                return DeviceChannelState::Revoked;
            }
            SessionOutcome::Closed(CloseDisposition::RefreshTokenAndReconnect) => {
                tokens.invalidate_access_token(&region_id);
                let (delay, next) =
                    next_backoff_attempt(attempt, connected_for, HEALTHY_SESSION_RESET_AFTER);
                attempt = next;
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        set_state(DeviceChannelState::Stopped);
                        return DeviceChannelState::Stopped;
                    }
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
            SessionOutcome::Closed(CloseDisposition::ReconnectBackoff)
            | SessionOutcome::ProtocolViolation(_)
            | SessionOutcome::TransportError(_) => {
                let (delay, next) =
                    next_backoff_attempt(attempt, connected_for, HEALTHY_SESSION_RESET_AFTER);
                attempt = next;
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        set_state(DeviceChannelState::Stopped);
                        return DeviceChannelState::Stopped;
                    }
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        }
    }
}

/// Production [`RelayHandler`] bridging [`run_channel_session`] directly into the desktop shell's
/// managed [`super::helper::ComputerUseHost`] and [`super::approval::GatePrompt`] (on Windows; on
/// platforms without a Computer Use helper it reports disabled/unavailable fail-closed).
#[cfg(feature = "tauri-shell")]
pub struct TauriHostRelayHandler<R: tauri::Runtime = tauri::Wry> {
    #[cfg_attr(not(windows), allow(dead_code))]
    app: tauri::AppHandle<R>,
}

#[cfg(feature = "tauri-shell")]
impl<R: tauri::Runtime> TauriHostRelayHandler<R> {
    pub fn new(app: tauri::AppHandle<R>) -> Self {
        Self { app }
    }
}

#[cfg(all(feature = "tauri-shell", windows))]
impl RelayHandler for TauriHostRelayHandler<tauri::Wry> {
    fn status_frame(&self) -> OutboundFrame {
        use tauri::Manager;
        let enabled = self
            .app
            .try_state::<super::helper::ComputerUseHost>()
            .is_some_and(|host| host.is_enabled())
            && crate::computer_use_server::COMPUTER_USE_OPEN;
        let helper_state = if enabled { "ready" } else { "disabled" };
        OutboundFrame::status(enabled, current_platform_tag(), helper_state)
    }

    fn handle_request(
        &self,
        cloud_id: &str,
        method: &str,
        params: &Map<String, Value>,
        notify: &mut dyn FnMut(OutboundFrame),
    ) -> OutboundFrame {
        use tauri::Manager;
        if !crate::computer_use_server::COMPUTER_USE_OPEN {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::ComputerUseDisabled),
            );
        }
        let Some(host) = self.app.try_state::<super::helper::ComputerUseHost>() else {
            return OutboundFrame::error(
                cloud_id,
                OutwardError::host(HostErrorCode::HelperUnavailable),
            );
        };
        let mut prompt = super::approval::GatePrompt::new(&self.app);
        host.request(&self.app, cloud_id, method, params, &mut prompt, notify)
    }

    fn stop_request(&self, cloud_id: Option<&str>) -> bool {
        use tauri::Manager;
        self.app
            .try_state::<super::helper::ComputerUseHost>()
            .is_some_and(|host| host.stop_request(&self.app, cloud_id))
    }

    fn on_disconnect(&self) {
        use tauri::Manager;
        if let Some(host) = self.app.try_state::<super::helper::ComputerUseHost>() {
            host.stop_request(&self.app, None);
        }
    }
}

#[cfg(all(feature = "tauri-shell", not(windows)))]
impl RelayHandler for TauriHostRelayHandler<tauri::Wry> {
    fn status_frame(&self) -> OutboundFrame {
        OutboundFrame::status(false, current_platform_tag(), "unavailable")
    }

    fn handle_request(
        &self,
        cloud_id: &str,
        _method: &str,
        _params: &Map<String, Value>,
        _notify: &mut dyn FnMut(OutboundFrame),
    ) -> OutboundFrame {
        OutboundFrame::error(
            cloud_id,
            OutwardError::host(HostErrorCode::HelperUnavailable),
        )
    }

    fn stop_request(&self, _cloud_id: Option<&str>) -> bool {
        false
    }

    fn on_disconnect(&self) {}
}

/// Managed Tauri state owning the active desktop device channel supervisor (dormant while
/// `COMPUTER_USE_OPEN == false` or unpaired; shut down cleanly on region switch, disable, and exit).
#[cfg(feature = "tauri-shell")]
#[derive(Default)]
pub struct DeviceChannelController {
    inner: Mutex<Option<ActiveChannel>>,
}

#[cfg(feature = "tauri-shell")]
struct ActiveChannel {
    region_id: String,
    device_id: String,
    ws_url: String,
    shutdown_tx: watch::Sender<bool>,
    status_tx: mpsc::Sender<OutboundFrame>,
    state_rx: watch::Receiver<DeviceChannelState>,
}

#[cfg(feature = "tauri-shell")]
impl DeviceChannelController {
    /// Starts a channel supervisor for `region_id` against `control_api_url` (validated by `guard`).
    /// Refuses fail-closed while `!crate::computer_use_server::COMPUTER_USE_OPEN`.
    pub fn start(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: impl Into<String>,
        control_api_url: &str,
        tokens: Arc<dyn DeviceTokenSource>,
        handler: Arc<dyn RelayHandler>,
    ) -> Result<(), String> {
        self.start_with_identity(guard, region_id, "", control_api_url, tokens, handler, None)
    }

    /// Starts a channel supervisor tied to `(region_id, device_id, control_api_url)` with an
    /// optional state-change observer callback. Refuses fail-closed while
    /// `!crate::computer_use_server::COMPUTER_USE_OPEN`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_identity(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: impl Into<String>,
        device_id: impl Into<String>,
        control_api_url: &str,
        tokens: Arc<dyn DeviceTokenSource>,
        handler: Arc<dyn RelayHandler>,
        on_state_change: Option<Arc<dyn Fn(DeviceChannelState) + Send + Sync>>,
    ) -> Result<(), String> {
        if !crate::computer_use_server::COMPUTER_USE_OPEN {
            return Err("Computer Use device channel is not open yet".to_string());
        }
        self.start_inner(
            guard,
            region_id.into(),
            device_id.into(),
            control_api_url,
            tokens,
            handler,
            on_state_change,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: String,
        device_id: String,
        control_api_url: &str,
        tokens: Arc<dyn DeviceTokenSource>,
        handler: Arc<dyn RelayHandler>,
        on_state_change: Option<Arc<dyn Fn(DeviceChannelState) + Send + Sync>>,
    ) -> Result<(), String> {
        let ws_url = build_device_channel_connect_url(guard, control_api_url)
            .map_err(|err| err.to_string())?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (status_tx, status_rx) = mpsc::channel(16);
        let (state_tx, state_rx) = watch::channel(DeviceChannelState::Connecting);
        let observer_rx = state_rx.clone();
        let previous = {
            let mut guard_slot = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard_slot.replace(ActiveChannel {
                region_id: region_id.clone(),
                device_id,
                ws_url: ws_url.clone(),
                shutdown_tx,
                status_tx,
                state_rx,
            })
        };
        if let Some(prev) = previous {
            let _ = prev.shutdown_tx.send(true);
        }
        if let Some(observer) = on_state_change {
            let mut rx = observer_rx;
            tauri::async_runtime::spawn(async move {
                let mut last = *rx.borrow();
                observer(last);
                while rx.changed().await.is_ok() {
                    let current = *rx.borrow();
                    if current != last {
                        last = current;
                        observer(current);
                    }
                }
            });
        }
        tauri::async_runtime::spawn(async move {
            let _ = run_channel_supervisor(
                region_id,
                ws_url,
                tokens,
                handler,
                status_rx,
                shutdown_rx,
                Some(state_tx),
            )
            .await;
        });
        Ok(())
    }

    /// Returns `true` when an active supervisor is already running (`Connecting` or `Connected`)
    /// for the exact `(region_id, device_id, control_api_url)` tuple.
    pub fn is_active_for(
        &self,
        guard: &EndpointGuardPolicy,
        region_id: &str,
        device_id: &str,
        control_api_url: &str,
    ) -> bool {
        let Ok(ws_url) = build_device_channel_connect_url(guard, control_api_url) else {
            return false;
        };
        let guard_slot = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(active) = guard_slot.as_ref() else {
            return false;
        };
        let state = *active.state_rx.borrow();
        matches!(
            state,
            DeviceChannelState::Connecting | DeviceChannelState::Connected
        ) && active.region_id == region_id
            && active.device_id == device_id
            && active.ws_url == ws_url
    }

    /// Pushes an updated `cu.status` frame when a session is active.
    pub fn notify_status(&self, enabled: bool) {
        let guard_slot = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = guard_slot.as_ref() {
            let effective = enabled && crate::computer_use_server::COMPUTER_USE_OPEN;
            let helper_state = if effective { "ready" } else { "disabled" };
            let _ = active.status_tx.try_send(OutboundFrame::status(
                effective,
                current_platform_tag(),
                helper_state,
            ));
        }
    }

    /// Current channel lifecycle state (`Stopped` when dormant).
    pub fn state(&self) -> DeviceChannelState {
        let guard_slot = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard_slot
            .as_ref()
            .map(|active| *active.state_rx.borrow())
            .unwrap_or(DeviceChannelState::Stopped)
    }

    /// Stops any active channel supervisor cleanly (region switch, disable, logout, exit).
    pub fn shutdown(&self) {
        let mut guard_slot = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = guard_slot.take() {
            let _ = active.shutdown_tx.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_url_enforces_control_api_guard_and_switches_scheme() {
        let guard = EndpointGuardPolicy::from_allowed_suffixes(["example.test"]).unwrap();
        assert_eq!(
            build_device_channel_connect_url(&guard, "https://api.example.test").unwrap(),
            "wss://api.example.test/v1/desktop-devices:connect"
        );
        assert_eq!(
            build_device_channel_connect_url(&guard, "https://api.example.test/regional/").unwrap(),
            "wss://api.example.test/regional/v1/desktop-devices:connect"
        );
        // Non-allowlisted host, plain HTTP in production mode, and IP literals fail closed.
        assert!(build_device_channel_connect_url(&guard, "http://api.example.test").is_err());
        let loopback = std::net::Ipv4Addr::LOCALHOST;
        assert!(build_device_channel_connect_url(&guard, "https://evil.other.test").is_err());
        assert!(
            build_device_channel_connect_url(&guard, &format!("http://{loopback}:8080")).is_err()
        );

        // Dev-loopback opt-in allows loopback ws:// for local integration tests.
        let dev_guard = guard.with_dev_loopback(true);
        assert_eq!(
            build_device_channel_connect_url(&dev_guard, &format!("http://{loopback}:18080"))
                .unwrap(),
            format!("ws://{loopback}:18080/v1/desktop-devices:connect")
        );
    }

    #[test]
    fn close_code_classification_and_backoff_bounds() {
        assert_eq!(
            classify_close_code(Some(CLOSE_REPLACED)),
            CloseDisposition::StopReplaced
        );
        assert_eq!(
            classify_close_code(Some(CLOSE_REVOKED)),
            CloseDisposition::StopRevoked
        );
        assert_eq!(
            classify_close_code(Some(CLOSE_OWNER_LOST)),
            CloseDisposition::ReconnectBackoff
        );
        assert_eq!(
            classify_close_code(Some(CLOSE_GENERATION_MISMATCH)),
            CloseDisposition::RefreshTokenAndReconnect
        );
        assert_eq!(
            classify_close_code(Some(CLOSE_GOING_AWAY)),
            CloseDisposition::ReconnectBackoff
        );
        assert_eq!(
            classify_close_code(None),
            CloseDisposition::ReconnectBackoff
        );

        assert_eq!(reconnect_backoff_delay(0), Duration::from_millis(500));
        assert_eq!(reconnect_backoff_delay(1), Duration::from_secs(1));
        assert_eq!(reconnect_backoff_delay(2), Duration::from_secs(2));
        assert_eq!(reconnect_backoff_delay(100), MAX_RECONNECT_BACKOFF);

        // Escalates when never connected or disconnected before HEALTHY_SESSION_RESET_AFTER.
        assert_eq!(
            next_backoff_attempt(0, None, HEALTHY_SESSION_RESET_AFTER),
            (Duration::from_millis(500), 1)
        );
        assert_eq!(
            next_backoff_attempt(
                1,
                Some(Duration::from_millis(50)),
                HEALTHY_SESSION_RESET_AFTER
            ),
            (Duration::from_secs(1), 2)
        );
        assert_eq!(
            next_backoff_attempt(2, Some(Duration::from_secs(9)), HEALTHY_SESSION_RESET_AFTER),
            (Duration::from_secs(2), 3)
        );
        // Resets to attempt 0 only after a healthy session (>= HEALTHY_SESSION_RESET_AFTER).
        assert_eq!(
            next_backoff_attempt(
                5,
                Some(HEALTHY_SESSION_RESET_AFTER),
                HEALTHY_SESSION_RESET_AFTER
            ),
            (Duration::from_millis(500), 1)
        );
    }

    #[test]
    fn bearer_token_validation_rejects_empty_and_control_chars() {
        assert_eq!(validate_bearer_token("tok_abc.123").unwrap(), "tok_abc.123");
        assert!(validate_bearer_token("").is_err());
        assert!(validate_bearer_token("   ").is_err());
        assert!(validate_bearer_token("tok\r\nX-Injected: 1").is_err());
        assert!(validate_bearer_token("tok with space").is_err());
    }
}

#[cfg(all(test, feature = "tauri-shell"))]
mod async_tests {
    use super::*;
    use crate::computer_use_host::frames::ApprovalNotice;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async_with_config;
    use tokio_tungstenite::tungstenite::handshake::server::{
        ErrorResponse, Request as ServerRequest, Response as ServerResponse,
    };

    struct TestHandler {
        disconnects: AtomicUsize,
        stops: Mutex<Vec<Option<String>>>,
        block_release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        emit_approval: AtomicBool,
        large_payload_bytes: AtomicUsize,
    }

    impl Default for TestHandler {
        fn default() -> Self {
            Self {
                disconnects: AtomicUsize::new(0),
                stops: Mutex::new(Vec::new()),
                block_release: Mutex::new(None),
                emit_approval: AtomicBool::new(false),
                large_payload_bytes: AtomicUsize::new(0),
            }
        }
    }

    impl RelayHandler for TestHandler {
        fn status_frame(&self) -> OutboundFrame {
            OutboundFrame::status(true, current_platform_tag(), "ready")
        }

        fn handle_request(
            &self,
            cloud_id: &str,
            method: &str,
            _params: &Map<String, Value>,
            notify: &mut dyn FnMut(OutboundFrame),
        ) -> OutboundFrame {
            if self.emit_approval.load(Ordering::Acquire) {
                notify(OutboundFrame::Approval {
                    cloud_id: cloud_id.to_string(),
                    state: ApprovalNotice::Pending,
                });
                notify(OutboundFrame::Consent {
                    card_id: "card-1".to_string(),
                    decision: "approve".to_string(),
                    digest: "a".repeat(64),
                    kind: "computer_use_input".to_string(),
                });
                notify(OutboundFrame::Approval {
                    cloud_id: cloud_id.to_string(),
                    state: ApprovalNotice::Resolved,
                });
            }
            if let Some(rx) = self.block_release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(3));
            }
            let large = self.large_payload_bytes.load(Ordering::Acquire);
            if large > 0 {
                return OutboundFrame::Response {
                    cloud_id: cloud_id.to_string(),
                    ok: true,
                    result: Some(json!({"blob": "x".repeat(large)})),
                    error: None,
                };
            }
            OutboundFrame::Response {
                cloud_id: cloud_id.to_string(),
                ok: true,
                result: Some(json!({"echo_method": method})),
                error: None,
            }
        }

        fn stop_request(&self, cloud_id: Option<&str>) -> bool {
            self.stops
                .lock()
                .unwrap()
                .push(cloud_id.map(str::to_string));
            true
        }

        fn on_disconnect(&self) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct TestTokens {
        calls: AtomicUsize,
        invalidations: AtomicUsize,
        revocations: AtomicUsize,
        token: Mutex<String>,
    }

    impl TestTokens {
        fn new(token: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                invalidations: AtomicUsize::new(0),
                revocations: AtomicUsize::new(0),
                token: Mutex::new(token.to_string()),
            }
        }
    }

    impl DeviceTokenSource for TestTokens {
        fn fetch_access_token(&self, _region_id: &str) -> Result<String, DeviceTokenError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.token.lock().unwrap().clone())
        }

        fn invalidate_access_token(&self, _region_id: &str) {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
            *self.token.lock().unwrap() = "refreshed-device-token".to_string();
        }

        fn on_revoked(&self, _region_id: &str) {
            self.revocations.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn channel_roundtrip_auth_headers_approval_large_payload_stop_and_close_codes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Live loopback WebSocket verifying Bearer auth, zero Origin header, initial cu.status,
            //    cu.request -> cu.approval(pending) -> cu.consent -> cu.approval(resolved) -> cu.response,
            //    multi-MiB payload (> 1 MiB) streaming, out-of-band cu.stop + desktop_busy, and close 4000.
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let ws_url = format!("ws://{addr}{DESKTOP_DEVICE_CONNECT_PATH}");

            let saw_auth = Arc::new(Mutex::new(None::<String>));
            let saw_origin = Arc::new(AtomicBool::new(false));
            let saw_auth_srv = Arc::clone(&saw_auth);
            let saw_origin_srv = Arc::clone(&saw_origin);

            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let handler = Arc::new(TestHandler::default());
            handler.emit_approval.store(true, Ordering::Release);

            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = accept_hdr_async_with_config(
                    stream,
                    |req: &ServerRequest, resp: ServerResponse| -> Result<ServerResponse, ErrorResponse> {
                        *saw_auth_srv.lock().unwrap() = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        if req.headers().contains_key("origin") {
                            saw_origin_srv.store(true, Ordering::SeqCst);
                        }
                        Ok(resp)
                    },
                    Some(device_channel_ws_config()),
                )
                .await
                .unwrap();

                // Expect initial cu.status frame on connect.
                let first = ws.next().await.unwrap().unwrap();
                let first_json: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
                assert_eq!(first_json["type"], "cu.status");
                assert_eq!(first_json["enabled"], true);
                assert_eq!(first_json["helper_state"], "ready");

                // Send cu.request and expect pending -> consent -> resolved -> response.
                ws.send(Message::Text(
                    json!({"type": "cu.request", "cloud_id": "c-1", "method": "click", "params": {}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let mut seq = Vec::new();
                for _ in 0..4 {
                    let msg = ws.next().await.unwrap().unwrap();
                    seq.push(serde_json::from_str::<Value>(msg.to_text().unwrap()).unwrap());
                }
                assert_eq!(seq[0]["type"], "cu.approval");
                assert_eq!(seq[0]["state"], "pending");
                assert_eq!(seq[1]["type"], "cu.consent");
                assert_eq!(seq[1]["decision"], "approve");
                assert_eq!(seq[2]["type"], "cu.approval");
                assert_eq!(seq[2]["state"], "resolved");
                assert_eq!(seq[3]["type"], "cu.response");
                assert_eq!(seq[3]["cloud_id"], "c-1");
                assert_eq!(seq[3]["ok"], true);

                // Verify WebSocket ping/pong works.
                ws.send(Message::Ping(b"keepalive".to_vec().into()))
                    .await
                    .unwrap();
                let pong = ws.next().await.unwrap().unwrap();
                assert_eq!(pong, Message::Pong(b"keepalive".to_vec().into()));

                // Send a multi-MiB response (> 2 MiB, proves ceiling above legacy 1 MiB).
                ws.send(Message::Text(
                    json!({"type": "cu.request", "cloud_id": "c-big", "method": "observe_window", "params": {}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let big_msg = ws.next().await.unwrap().unwrap();
                let big_json: Value = serde_json::from_str(big_msg.to_text().unwrap()).unwrap();
                assert_eq!(big_json["type"], "cu.response");
                assert_eq!(big_json["ok"], true);
                assert!(big_json["result"]["blob"].as_str().unwrap().len() >= 2 * 1024 * 1024);

                // Blocking request + concurrent second request -> immediate desktop_busy + out-of-band cu.stop.
                ws.send(Message::Text(
                    json!({"type": "cu.request", "cloud_id": "c-hold", "method": "list_windows", "params": {}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                ws.send(Message::Text(
                    json!({"type": "cu.request", "cloud_id": "c-busy", "method": "list_windows", "params": {}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let busy_msg = ws.next().await.unwrap().unwrap();
                let busy_json: Value = serde_json::from_str(busy_msg.to_text().unwrap()).unwrap();
                assert_eq!(busy_json["cloud_id"], "c-busy");
                assert_eq!(busy_json["error"]["code"], "desktop_busy");

                ws.send(Message::Text(
                    json!({"type": "cu.stop", "cloud_id": "c-hold"})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = release_tx.send(());
                let held_msg = ws.next().await.unwrap().unwrap();
                let held_json: Value = serde_json::from_str(held_msg.to_text().unwrap()).unwrap();
                assert_eq!(held_json["cloud_id"], "c-hold");

                // Close with 4000 replaced.
                ws.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(CLOSE_REPLACED),
                    reason: "replaced".into(),
                })))
                .await
                .unwrap();
            });

            let (_status_tx, mut status_rx) = mpsc::channel(8);
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);

            // Use a dedicated sequential TestHandler for deterministic step transitions.
            struct ScriptedHandler {
                step: AtomicUsize,
                inner: Arc<TestHandler>,
                release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
            }
            impl RelayHandler for ScriptedHandler {
                fn status_frame(&self) -> OutboundFrame {
                    self.inner.status_frame()
                }
                fn handle_request(
                    &self,
                    cloud_id: &str,
                    method: &str,
                    params: &Map<String, Value>,
                    notify: &mut dyn FnMut(OutboundFrame),
                ) -> OutboundFrame {
                    let s = self.step.fetch_add(1, Ordering::SeqCst);
                    match s {
                        0 => {
                            self.inner.emit_approval.store(true, Ordering::Release);
                            self.inner.large_payload_bytes.store(0, Ordering::Release);
                        }
                        1 => {
                            self.inner.emit_approval.store(false, Ordering::Release);
                            self.inner
                                .large_payload_bytes
                                .store(2 * 1024 * 1024, Ordering::Release);
                        }
                        _ => {
                            self.inner.emit_approval.store(false, Ordering::Release);
                            self.inner.large_payload_bytes.store(0, Ordering::Release);
                            *self.inner.block_release.lock().unwrap() =
                                self.release_rx.lock().unwrap().take();
                        }
                    }
                    self.inner.handle_request(cloud_id, method, params, notify)
                }
                fn stop_request(&self, cloud_id: Option<&str>) -> bool {
                    self.inner.stop_request(cloud_id)
                }
                fn on_disconnect(&self) {
                    self.inner.on_disconnect();
                }
            }

            let scripted = Arc::new(ScriptedHandler {
                step: AtomicUsize::new(0),
                inner: Arc::clone(&handler),
                release_rx: Mutex::new(Some(release_rx)),
            });

            let outcome = run_channel_session(
                &ws_url,
                "dev_test_jwt_token",
                scripted,
                &mut status_rx,
                shutdown_rx,
            )
            .await;
            server.await.unwrap();

            assert_eq!(outcome, SessionOutcome::Closed(CloseDisposition::StopReplaced));
            assert_eq!(
                saw_auth.lock().unwrap().as_deref(),
                Some("Bearer dev_test_jwt_token")
            );
            assert!(!saw_origin.load(Ordering::SeqCst), "must never send Origin header");
            assert_eq!(
                handler.stops.lock().unwrap().as_slice(),
                &[Some("c-hold".to_string())]
            );
            assert!(handler.disconnects.load(Ordering::SeqCst) >= 1);

            // 2. Supervisor handles 4003 generation_mismatch (invalidates & refreshes token),
            //    preserves live `status_tx` delivery AFTER reconnect (draining stale offline frames),
            //    and terminates on 4001 revoked (calls on_revoked).
            let listener2 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr2 = listener2.local_addr().unwrap();
            let ws_url2 = format!("ws://{addr2}{DESKTOP_DEVICE_CONNECT_PATH}");
            let seen_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen_tokens_srv = Arc::clone(&seen_tokens);
            let reconnect_statuses = Arc::new(Mutex::new(Vec::<Value>::new()));
            let reconnect_statuses_srv = Arc::clone(&reconnect_statuses);
            let (conn2_ready_tx, conn2_ready_rx) = tokio::sync::oneshot::channel::<()>();

            let srv2 = tokio::spawn(async move {
                // Connection 1: receive initial cu.status, close with 4003 generation_mismatch.
                let (stream1, _) = listener2.accept().await.unwrap();
                let mut ws1 = accept_hdr_async_with_config(
                    stream1,
                    |req: &ServerRequest, resp: ServerResponse| -> Result<ServerResponse, ErrorResponse> {
                        if let Some(auth) = req.headers().get("authorization").and_then(|v| v.to_str().ok()) {
                            seen_tokens_srv.lock().unwrap().push(auth.to_string());
                        }
                        Ok(resp)
                    },
                    Some(device_channel_ws_config()),
                )
                .await
                .unwrap();
                let _initial1 = ws1.next().await.unwrap().unwrap();
                ws1.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(CLOSE_GENERATION_MISMATCH),
                    reason: "generation_mismatch".into(),
                })))
                .await
                .unwrap();

                // Connection 2: receive fresh initial cu.status, signal caller to push live status(enabled=false),
                // verify live status arrives on the reconnected WebSocket, then close with 4001 revoked.
                let (stream2, _) = listener2.accept().await.unwrap();
                let mut ws2 = accept_hdr_async_with_config(
                    stream2,
                    |req: &ServerRequest, resp: ServerResponse| -> Result<ServerResponse, ErrorResponse> {
                        if let Some(auth) = req.headers().get("authorization").and_then(|v| v.to_str().ok()) {
                            seen_tokens_srv.lock().unwrap().push(auth.to_string());
                        }
                        Ok(resp)
                    },
                    Some(device_channel_ws_config()),
                )
                .await
                .unwrap();
                let initial2 = ws2.next().await.unwrap().unwrap();
                reconnect_statuses_srv
                    .lock()
                    .unwrap()
                    .push(serde_json::from_str(initial2.to_text().unwrap()).unwrap());
                let _ = conn2_ready_tx.send(());
                let live_toggle = ws2.next().await.unwrap().unwrap();
                reconnect_statuses_srv
                    .lock()
                    .unwrap()
                    .push(serde_json::from_str(live_toggle.to_text().unwrap()).unwrap());
                ws2.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(CLOSE_REVOKED),
                    reason: "revoked".into(),
                })))
                .await
                .unwrap();
            });

            let tokens = Arc::new(TestTokens::new("initial-device-token"));
            let handler2 = Arc::new(TestHandler::default());
            let (s2_tx, s2_rx) = mpsc::channel(4);
            // Queue a stale frame before connect; reconnect must drain stale frames and NOT send them out of order.
            s2_tx
                .try_send(OutboundFrame::status(true, current_platform_tag(), "stale"))
                .unwrap();
            let (_sh2_tx, sh2_rx) = watch::channel(false);
            let live_push = tokio::spawn(async move {
                conn2_ready_rx.await.unwrap();
                s2_tx
                    .send(OutboundFrame::status(
                        false,
                        current_platform_tag(),
                        "disabled",
                    ))
                    .await
                    .expect("status_tx must remain open after reconnect");
            });
            let final_state = run_channel_supervisor(
                "primary".to_string(),
                ws_url2,
                tokens.clone(),
                handler2,
                s2_rx,
                sh2_rx,
                None,
            )
            .await;
            srv2.await.unwrap();
            live_push.await.unwrap();

            assert_eq!(final_state, DeviceChannelState::Revoked);
            assert_eq!(tokens.invalidations.load(Ordering::SeqCst), 1);
            assert_eq!(tokens.revocations.load(Ordering::SeqCst), 1);
            assert_eq!(
                seen_tokens.lock().unwrap().as_slice(),
                &[
                    "Bearer initial-device-token".to_string(),
                    "Bearer refreshed-device-token".to_string()
                ]
            );
            let statuses2 = reconnect_statuses.lock().unwrap().clone();
            assert_eq!(statuses2.len(), 2);
            assert_eq!(statuses2[0]["type"], "cu.status");
            assert_eq!(statuses2[0]["helper_state"], "ready");
            assert_eq!(statuses2[1]["type"], "cu.status");
            assert_eq!(statuses2[1]["enabled"], false);
            assert_eq!(statuses2[1]["helper_state"], "disabled");

            // 3. Protocol violation (binary frame or forged cu.approval inbound) fails closed immediately.
            let listener3 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr3 = listener3.local_addr().unwrap();
            let ws_url3 = format!("ws://{addr3}{DESKTOP_DEVICE_CONNECT_PATH}");
            let srv3 = tokio::spawn(async move {
                let (stream, _) = listener3.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let _status = ws.next().await.unwrap().unwrap();
                ws.send(Message::Text(
                    json!({"type": "cu.approval", "cloud_id": "c-forged", "decision": "allow"})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let _ = ws.next().await;
            });
            let handler3 = Arc::new(TestHandler::default());
            let (_s3_tx, mut s3_rx) = mpsc::channel(4);
            let (_sh3_tx, sh3_rx) = watch::channel(false);
            let outcome3 =
                run_channel_session(&ws_url3, "tok", handler3.clone(), &mut s3_rx, sh3_rx).await;
            srv3.await.unwrap();
            assert!(matches!(outcome3, SessionOutcome::ProtocolViolation(_)));
            assert!(handler3.disconnects.load(Ordering::SeqCst) >= 1);

            // 4. Pre-upgrade HTTP 401 token_invalid invalidates & refreshes token, then HTTP 403
            //    device_revoked stops cleanly in Revoked and calls on_revoked().
            {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                assert_eq!(
                    classify_upgrade_http_error(
                        401,
                        Some(br#"{"error":{"code":"token_invalid","message":"expired"}}"#)
                    ),
                    SessionOutcome::Closed(CloseDisposition::RefreshTokenAndReconnect)
                );
                assert_eq!(
                    classify_upgrade_http_error(
                        401,
                        Some(br#"{"error":{"code":"credential_revoked"}}"#)
                    ),
                    SessionOutcome::Closed(CloseDisposition::RefreshTokenAndReconnect)
                );
                assert_eq!(
                    classify_upgrade_http_error(
                        403,
                        Some(br#"{"error":{"code":"device_revoked","message":"revoked"}}"#)
                    ),
                    SessionOutcome::Closed(CloseDisposition::StopRevoked)
                );
                assert!(matches!(
                    classify_upgrade_http_error(
                        403,
                        Some(br#"{"error":{"code":"computer_use_disabled"}}"#)
                    ),
                    SessionOutcome::TransportError(_)
                ));

                let listener4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .await
                    .unwrap();
                let addr4 = listener4.local_addr().unwrap();
                let ws_url4 = format!("ws://{addr4}{DESKTOP_DEVICE_CONNECT_PATH}");
                let seen_http_auth = Arc::new(Mutex::new(Vec::<String>::new()));
                let seen_http_auth_srv = Arc::clone(&seen_http_auth);
                let srv4 = tokio::spawn(async move {
                    let responses = [
                        (
                            "401 Unauthorized",
                            r#"{"error":{"code":"token_invalid","message":"expired"}}"#,
                        ),
                        (
                            "403 Forbidden",
                            r#"{"error":{"code":"device_revoked","message":"revoked"}}"#,
                        ),
                    ];
                    for (status_line, body) in responses {
                        let (mut sock, _) = listener4.accept().await.unwrap();
                        let mut buf = vec![0_u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap();
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        for line in req_text.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("authorization") {
                                    seen_http_auth_srv.lock().unwrap().push(v.trim().to_string());
                                }
                            }
                        }
                        let raw = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(raw.as_bytes()).await.unwrap();
                        let _ = sock.shutdown().await;
                    }
                });
                let tokens4 = Arc::new(TestTokens::new("expired-device-token"));
                let handler4 = Arc::new(TestHandler::default());
                let (_s4_tx, s4_rx) = mpsc::channel(4);
                let (_sh4_tx, sh4_rx) = watch::channel(false);
                let (st4_tx, st4_rx) = watch::channel(DeviceChannelState::Stopped);
                let final4 = run_channel_supervisor(
                    "primary".to_string(),
                    ws_url4,
                    tokens4.clone(),
                    handler4,
                    s4_rx,
                    sh4_rx,
                    Some(st4_tx),
                )
                .await;
                srv4.await.unwrap();
                assert_eq!(final4, DeviceChannelState::Revoked);
                assert_eq!(*st4_rx.borrow(), DeviceChannelState::Revoked);
                assert_eq!(tokens4.invalidations.load(Ordering::SeqCst), 1);
                assert_eq!(tokens4.revocations.load(Ordering::SeqCst), 1);
                assert_eq!(
                    seen_http_auth.lock().unwrap().as_slice(),
                    &[
                        "Bearer expired-device-token".to_string(),
                        "Bearer refreshed-device-token".to_string(),
                    ]
                );
            }

            // 5. Stalled dial never reports Connected and aborts promptly on shutdown_tx.
            {
                let listener5 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .await
                    .unwrap();
                let addr5 = listener5.local_addr().unwrap();
                let ws_url5 = format!("ws://{addr5}{DESKTOP_DEVICE_CONNECT_PATH}");
                let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
                let srv5 = tokio::spawn(async move {
                    let (_hold_open, _) = listener5.accept().await.unwrap();
                    let _ = accepted_tx.send(());
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
                let tokens5 = Arc::new(TestTokens::new("stall-token"));
                let handler5 = Arc::new(TestHandler::default());
                let (_s5_tx, s5_rx) = mpsc::channel(4);
                let (sh5_tx, sh5_rx) = watch::channel(false);
                let (st5_tx, st5_rx) = watch::channel(DeviceChannelState::Stopped);
                let sup5 = tokio::spawn(run_channel_supervisor(
                    "primary".to_string(),
                    ws_url5,
                    tokens5,
                    handler5,
                    s5_rx,
                    sh5_rx,
                    Some(st5_tx),
                ));
                accepted_rx.await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(
                    *st5_rx.borrow(),
                    DeviceChannelState::Connecting,
                    "stalled dial must never prematurely report Connected"
                );
                let start = std::time::Instant::now();
                sh5_tx.send(true).unwrap();
                let final5 = tokio::time::timeout(Duration::from_secs(2), sup5)
                    .await
                    .expect("shutdown must abort stalled dial promptly")
                    .unwrap();
                assert_eq!(final5, DeviceChannelState::Stopped);
                assert!(start.elapsed() < Duration::from_secs(2));
                srv5.abort();
            }

            // 6. DeviceChannelController refuses start while COMPUTER_USE_OPEN is false.
            let controller = DeviceChannelController::default();
            let guard = EndpointGuardPolicy::from_allowed_suffixes(["example.test"]).unwrap();
            let err = controller
                .start(
                    &guard,
                    "primary",
                    "https://api.example.test",
                    tokens,
                    handler3,
                )
                .unwrap_err();
            assert!(err.contains("not open"));
            assert_eq!(controller.state(), DeviceChannelState::Stopped);
        });
    }
}
