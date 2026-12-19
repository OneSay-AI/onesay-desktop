//! macOS Computer Use status leaf.
//!
//! Full macOS Computer Use observation and input execution will move onto the vendored upstream
//! macOS helper binary under macOS follow-up work. Until then, Computer Use stays unavailable on
//! macOS and this leaf supplies only the read-only desktop lock probe for Settings status.

pub(super) fn desktop_locked() -> bool {
    false
}
