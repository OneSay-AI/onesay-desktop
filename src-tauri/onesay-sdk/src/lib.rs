//! OneSay Rust SDK (`onesay-sdk`).
//!
//! `#![forbid(unsafe_code)]` with minimal audited transport (`ureq`, `rustls` HTTPS enabled by default):
//! - [`control`]: Deterministic OpenAPI-generated Control API spec & models, thread-safe
//!   `OneSayControlClient` & `OneSayServerClient`, bounded `ureq`-backed HTTP/HTTPS transport
//!   (`StdHttpTransport`) plus pluggable `HttpTransport`, canonical JSON & Consent SHA-256 digests,
//!   RFC 8628 hardware companion QR pairing, and constant-time Standard Webhooks HMAC-SHA256 verification.
//! - [`rtc`]: LiveKit-native pre-join `OneSayTokenSource` (Guest, Authenticated, Device),
//!   monotonic `(state, epoch)` `OneSayConsentStateMachine` & `OneSayConsentObserver`, the E2EE
//!   `OneSayMediaKeyController` (keys read at join, refreshed only on server rotation notices,
//!   reconnect and self-healing), post-disconnect `fetch_call_end_reason`,
//!   and transparent `connect_with_token_source` composition with unmodified upstream
//!   [`livekit/rust-sdks`](https://github.com/livekit/rust-sdks) `livekit::Room::connect`.
//! - [`crypto`]: Audited RFC 6234 SHA-256 (`sha2`), RFC 2104 HMAC-SHA256 (`hmac`),
//!   RFC 5869 HKDF-SHA256, constant-time byte comparison (`subtle`), DSE-proof memory zeroization
//!   (`zeroize`), RFC 4648 Base64 (`base64`), OS CSPRNG UUIDv4 (`getrandom`), and RFC 3339 / RFC 9110
//!   UTC timestamp parsing (`time`).

#![forbid(unsafe_code)]

pub mod control;
pub mod crypto;
pub mod rtc;

pub use control::{
    OneSayClientConfig, OneSayControlClient, OneSayError, OneSayServerClient,
};
pub use control::generated_spec::OneSayEnvironment;
pub use rtc::{
    connect_with_token_source, connect_with_token_source_async, fetch_call_end_reason,
    OneSayConsentObserver, OneSayConsentStateMachine, OneSayMediaKeyController, OneSayTokenSource,
};
