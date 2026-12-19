//! Pluggable `HttpTransport` trait and bounded `ureq`-backed HTTP/HTTPS transport (`StdHttpTransport`).
//!
//! Security & boundedness invariants:
//! - Strictly enforces `http`/`https` schemes and rejects embedded credentials, fragments, or control characters.
//! - Permits plain `http://` only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
//! - Serves production `https://` endpoints out of the box when the default `rustls` feature is enabled
//!   (`ureq` + `rustls` + `ring` + `webpki-roots`), and fails closed with `sdk.tls_transport_required`
//!   when compiled with `--no-default-features`.
//! - Refuses all HTTP `3xx` redirects (`sdk.redirect_refused`) without following `Location`.
//! - Disables ambient environment proxy auto-discovery (`.proxy(None)`) on the default transport so
//!   loopback and Control API requests cannot be silently redirected via `HTTP_PROXY`/`HTTPS_PROXY`.
//! - Enforces streaming byte caps (`1 MiB` Control default / `64 KiB` RTC & Guest) on `Content-Length`,
//!   `Transfer-Encoding: chunked`, and close-delimited responses before buffering unbounded memory.
//! - Applies bounded response header limits (`64 KiB` / `256` headers) and per-request total timeouts.

use std::io::Read;
use std::net::Ipv6Addr;
use std::sync::OnceLock;
use std::time::Duration;

use crate::control::errors::{has_ascii_control, OneSayError};
use crate::control::generated::generated_spec::REQUEST_ID_HEADER;

/// Default maximum response body size for standard Control API calls (1 MiB).
pub const CONTROL_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Strict maximum response body size for RTC admission and anonymous Guest endpoints (64 KiB).
pub const RTC_AND_GUEST_MAX_RESPONSE_BYTES: usize = 65_536;

/// Default per-request HTTP timeout for Control API calls.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on per-request Control API HTTP timeouts.
pub const MAX_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_RESPONSE_HEADER_BYTES: usize = 65_536;
const MAX_RESPONSE_HEADER_COUNT: usize = 256;

/// Outbound HTTP request passed to `HttpTransport::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl HttpRequest {
    /// Looks up the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Inbound bounded HTTP response returned by `HttpTransport::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Looks up the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Concurrency-safe pluggable HTTP transport abstraction for OneSay Control clients.
///
/// Implementations MUST enforce `request.max_response_bytes`, apply `request.timeout`,
/// and refuse `3xx` redirects without following `Location`.
pub trait HttpTransport: Send + Sync {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError>;
}

/// Standard synchronous HTTP/1.1 + HTTPS transport backed by `ureq`.
///
/// Serves both production `https://` endpoints (when the default `rustls` feature is enabled)
/// and loopback HTTP (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) with streaming
/// response byte limits, `Content-Length` + `Transfer-Encoding: chunked` support, `3xx` redirect
/// refusal, explicit `proxy(None)` isolation, and per-request total timeouts.
///
/// Callers with custom TLS roots, proxies, or async clients can inject any custom `HttpTransport`
/// implementation via `OneSayClientConfig::with_transport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdHttpTransport;

impl StdHttpTransport {
    pub const fn new() -> Self {
        Self
    }
}

fn default_ureq_config() -> ureq::config::Config {
    let builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .user_agent(ureq::config::AutoHeaderValue::None)
        .accept(ureq::config::AutoHeaderValue::None)
        .accept_encoding(ureq::config::AutoHeaderValue::None)
        .max_response_header_size(MAX_RESPONSE_HEADER_BYTES);
    builder.build()
}

fn default_ureq_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| default_ureq_config().into())
}

impl HttpTransport for StdHttpTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        if request.max_response_bytes == 0 {
            return Err(OneSayError::invalid_input(
                "max_response_bytes must be >= 1",
            ));
        }
        if request.timeout.is_zero() || request.timeout > MAX_HTTP_TIMEOUT {
            return Err(OneSayError::invalid_input(format!(
                "HTTP request timeout must be > 0 and <= {}s",
                MAX_HTTP_TIMEOUT.as_secs()
            )));
        }
        if request.method.is_empty()
            || !request
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(OneSayError::invalid_input("invalid HTTP method"));
        }

        let validated = validate_transport_url(&request.url)?;
        if validated.scheme == "https" {
            #[cfg(not(feature = "rustls"))]
            return Err(OneSayError::tls_transport_required(&request.url));
        } else if !validated.is_loopback {
            return Err(OneSayError::invalid_input(
                "plain HTTP transport is permitted only for loopback hosts (localhost, 127.0.0.1, [::1])",
            ));
        }

        validate_outbound_headers(&request.headers)?;

        let method = ureq::http::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| OneSayError::invalid_input("invalid HTTP method"))?;
        let uri: ureq::http::Uri = validated
            .normalized_url
            .parse()
            .map_err(|_| OneSayError::invalid_input("HTTP request URL is invalid"))?;

        let mut builder = ureq::http::Request::builder().method(method).uri(uri);
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }

        let agent = default_ureq_agent();
        let response = match &request.body {
            Some(bytes) => run_ureq_request(agent, builder, bytes.as_slice(), request.timeout),
            None if request.method.eq_ignore_ascii_case("POST")
                || request.method.eq_ignore_ascii_case("PUT") =>
            {
                let empty: &[u8] = &[];
                run_ureq_request(agent, builder, empty, request.timeout)
            }
            None => run_ureq_request(agent, builder, (), request.timeout),
        }
        .map_err(|err| match err {
            RunRequestError::Build(e) => {
                OneSayError::invalid_input(format!("failed constructing HTTP request: {e}"))
            }
            RunRequestError::Ureq(e) => map_ureq_request_error(e, &request.url),
        })?;

        let status = response.status().as_u16();
        if !(100..=599).contains(&status) {
            return Err(OneSayError::response_invalid(
                format!("HTTP status code {status} is out of valid 100..=599 range"),
                Some(status),
                None,
            ));
        }
        let raw_headers = response.headers();
        if raw_headers.len() > MAX_RESPONSE_HEADER_COUNT {
            return Err(OneSayError::response_invalid(
                "HTTP response contained too many headers",
                Some(status),
                None,
            ));
        }

        let mut headers = Vec::with_capacity(raw_headers.len());
        for (name, value) in raw_headers.iter() {
            let val_str = std::str::from_utf8(value.as_bytes()).map_err(|_| {
                OneSayError::response_invalid(
                    "HTTP response header value is not valid UTF-8",
                    Some(status),
                    None,
                )
            })?;
            headers.push((name.as_str().to_string(), val_str.trim().to_string()));
        }

        let request_id = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(REQUEST_ID_HEADER))
            .map(|(_, v)| v.as_str());

        if (300..400).contains(&status) {
            return Err(OneSayError::redirect_refused(status, request_id));
        }

        let no_body = request.method == "HEAD"
            || status == 204
            || status == 304
            || (100..200).contains(&status);
        if no_body {
            return Ok(HttpResponse {
                status,
                headers,
                body: Vec::new(),
            });
        }

        if let Some(content_length) = response.body().content_length() {
            if content_length > request.max_response_bytes as u64 {
                return Err(OneSayError::response_too_large(
                    request.max_response_bytes,
                    Some(status),
                    request_id,
                ));
            }
        }

        let body = read_bounded_body(
            response.into_body().into_reader(),
            request.max_response_bytes,
            status,
            request_id,
        )?;

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

enum RunRequestError {
    Build(ureq::http::Error),
    Ureq(ureq::Error),
}

fn run_ureq_request<B: ureq::AsSendBody>(
    agent: &ureq::Agent,
    builder: ureq::http::request::Builder,
    body: B,
    timeout: Duration,
) -> Result<ureq::http::Response<ureq::Body>, RunRequestError> {
    let http_req = builder.body(body).map_err(RunRequestError::Build)?;
    let req_cfg = agent
        .configure_request(http_req)
        .timeout_global(Some(timeout));
    let configured_req = req_cfg.build();
    agent.run(configured_req).map_err(RunRequestError::Ureq)
}

fn read_bounded_body<R: Read>(
    mut reader: R,
    max_bytes: usize,
    status: u16,
    request_id: Option<&str>,
) -> Result<Vec<u8>, OneSayError> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        let n = match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_body_io_error(e, max_bytes, status, request_id)),
        };
        if out.len().saturating_add(n) > max_bytes {
            return Err(OneSayError::response_too_large(
                max_bytes,
                Some(status),
                request_id,
            ));
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

fn map_ureq_request_error(err: ureq::Error, url: &str) -> OneSayError {
    match err {
        ureq::Error::Timeout(_) => {
            OneSayError::network("OneSay Control API HTTP request timed out", true)
        }
        ureq::Error::Protocol(p) => {
            OneSayError::response_invalid(format!("malformed HTTP response: {p}"), None, None)
        }
        ureq::Error::LargeResponseHeader(_, _) => OneSayError::response_invalid(
            "HTTP response headers exceeded maximum byte size",
            None,
            None,
        ),
        ureq::Error::Http(e) => OneSayError::invalid_input(format!("invalid HTTP request: {e}")),
        ureq::Error::BadUri(u) => {
            OneSayError::invalid_input(format!("HTTP request URL is invalid: {u}"))
        }
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => {
            OneSayError::redirect_refused(302, None)
        }
        ureq::Error::TlsRequired => OneSayError::tls_transport_required(url),
        #[cfg(feature = "rustls")]
        ureq::Error::Rustls(e) => {
            OneSayError::network(format!("TLS handshake or verification failed: {e}"), false)
        }
        ureq::Error::Tls(msg) => OneSayError::network(format!("TLS error: {msg}"), false),
        ureq::Error::Io(e) => match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                OneSayError::network("OneSay Control API HTTP request timed out", true)
            }
            std::io::ErrorKind::InvalidData => OneSayError::network(
                format!("TLS handshake or transport data validation failed: {e}"),
                false,
            ),
            _ => OneSayError::network(format!("OneSay Control API HTTP request failed: {e}"), true),
        },
        other => OneSayError::network(
            format!("OneSay Control API HTTP request failed: {other}"),
            true,
        ),
    }
}

fn map_body_io_error(
    err: std::io::Error,
    max_bytes: usize,
    status: u16,
    request_id: Option<&str>,
) -> OneSayError {
    match ureq::Error::from(err) {
        ureq::Error::Timeout(_) => {
            OneSayError::network("OneSay Control API HTTP request timed out", true)
        }
        ureq::Error::BodyExceedsLimit(_) => {
            OneSayError::response_too_large(max_bytes, Some(status), request_id)
        }
        ureq::Error::Protocol(p) => OneSayError::response_invalid(
            format!("malformed HTTP response body: {p}"),
            Some(status),
            request_id,
        ),
        #[cfg(feature = "rustls")]
        ureq::Error::Rustls(e) => {
            OneSayError::network(format!("TLS read failed: {e}"), false)
        }
        ureq::Error::Tls(msg) => OneSayError::network(format!("TLS read error: {msg}"), false),
        ureq::Error::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                OneSayError::network("OneSay Control API HTTP request timed out", true)
            }
            std::io::ErrorKind::InvalidData => {
                OneSayError::network(format!("TLS read validation failed: {io_err}"), false)
            }
            std::io::ErrorKind::UnexpectedEof => OneSayError::response_invalid(
                "truncated HTTP response body",
                Some(status),
                request_id,
            ),
            _ => OneSayError::network(format!("HTTP body read failed: {io_err}"), true),
        },
        other => OneSayError::network(format!("HTTP body read failed: {other}"), true),
    }
}

#[derive(Debug)]
struct ValidatedTransportUrl {
    scheme: String,
    normalized_url: String,
    is_loopback: bool,
}

fn validate_transport_url(raw: &str) -> Result<ValidatedTransportUrl, OneSayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(OneSayError::invalid_input("HTTP request URL is invalid"));
    }
    if trimmed.contains('#') {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must not contain fragments",
        ));
    }
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| OneSayError::invalid_input("HTTP request URL must include a scheme"))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(OneSayError::invalid_input(format!(
            "unsupported URL scheme '{scheme_raw}'; only http and https are permitted"
        )));
    }

    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    if authority.is_empty() {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must include a host",
        ));
    }
    if authority.contains('@') {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must not contain embedded credentials",
        ));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (normalized_authority, is_loopback) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| OneSayError::invalid_input("malformed IPv6 host in URL"))?;
        let inner = &authority[1..close];
        let addr = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| OneSayError::invalid_input("invalid IPv6 address in URL"))?;
        let trailing = &authority[close + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else if let Some(p_str) = trailing.strip_prefix(':') {
            parse_port(p_str)?
        } else {
            return Err(OneSayError::invalid_input("invalid authority suffix in URL"));
        };
        let canon = addr.to_string();
        let auth = if port == default_port {
            format!("[{canon}]")
        } else {
            format!("[{canon}]:{port}")
        };
        (auth, addr == Ipv6Addr::LOCALHOST)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(OneSayError::invalid_input("invalid brackets in URL host"));
        }
        let (host_part, port) = match authority.split_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (authority, default_port),
        };
        if host_part.is_empty()
            || host_part.contains("..")
            || host_part.starts_with('.')
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(OneSayError::invalid_input("invalid hostname in URL"));
        }
        let lower = host_part.to_ascii_lowercase();
        let trimmed_dot = lower.trim_end_matches('.');
        let is_lb = trimmed_dot == "localhost" || trimmed_dot == "127.0.0.1";
        let auth = if port == default_port {
            lower
        } else {
            format!("{lower}:{port}")
        };
        (auth, is_lb)
    };

    let request_target = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    Ok(ValidatedTransportUrl {
        normalized_url: format!("{scheme}://{normalized_authority}{request_target}"),
        scheme,
        is_loopback,
    })
}

fn parse_port(raw: &str) -> Result<u16, OneSayError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::invalid_input("invalid port in URL"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| OneSayError::invalid_input("port out of range in URL"))?;
    if port == 0 {
        return Err(OneSayError::invalid_input("port must be non-zero"));
    }
    Ok(port)
}

fn validate_outbound_headers(headers: &[(String, String)]) -> Result<(), OneSayError> {
    for (name, value) in headers {
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
        {
            return Err(OneSayError::invalid_input(format!(
                "invalid HTTP header name '{name}'"
            )));
        }
        if has_ascii_control(value) {
            return Err(OneSayError::invalid_input(format!(
                "HTTP header '{name}' contains control characters"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct InterruptedReader<'a> {
        data: &'a [u8],
        pos: usize,
        toggle: bool,
    }

    impl<'a> InterruptedReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                toggle: true,
            }
        }
    }

    impl Read for InterruptedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.toggle = !self.toggle;
            if !self.toggle {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
            }
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            let n = 1.min(buf.len()).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn default_ureq_config_locks_security_and_boundedness_defaults() {
        let cfg = default_ureq_config();
        assert!(!cfg.http_status_as_error());
        assert_eq!(cfg.max_redirects(), 0);
        assert!(cfg.proxy().is_none());
        assert_eq!(cfg.max_response_header_size(), MAX_RESPONSE_HEADER_BYTES);
    }

    #[test]
    fn bounded_body_reader_retries_eintr_and_enforces_exact_byte_cap() {
        let exact = read_bounded_body(InterruptedReader::new(b"hello"), 5, 200, Some("req_1"))
            .expect("exact limit must succeed");
        assert_eq!(exact, b"hello");

        let err = read_bounded_body(InterruptedReader::new(b"hello!"), 5, 200, Some("req_2"))
            .expect_err("limit + 1 must fail closed");
        assert_eq!(err.error_type, "sdk.response_too_large");
        assert_eq!(err.status, Some(200));
        assert_eq!(err.request_id.as_deref(), Some("req_2"));
    }
}
