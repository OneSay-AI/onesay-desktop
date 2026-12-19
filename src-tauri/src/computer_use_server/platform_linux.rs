//! Linux Computer Use status leaf (fail-closed unsupported platform boundary).
//!
//! Computer Use is unavailable on Linux (`COMPUTER_USE_AVAILABLE == false`); this leaf supplies
//! only the read-only desktop lock probe for Settings status.

pub(super) fn desktop_locked() -> bool {
    false
}
