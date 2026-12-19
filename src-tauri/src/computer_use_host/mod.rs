//! OneSay's Computer Use host.
//!
//! The upstream helper process and its router do the desktop work, unchanged (see `THIRD_PARTY_NOTICES`). This module is OneSay's
//! seam around them: the relay that turns the cloud's requests into the helper's pipe protocol with at most one request in flight
//! (`relay`), the frames on both sides (`frames`), and the typed errors that are all that leaves the host (`errors`). The helper's
//! pipe protocol (a 4-byte little-endian length, then one JSON message) is defined by the vendored `computer_use_server` framing,
//! approval and dispatch modules; on a single-user desktop upstream's own client of it is a local transport, which a multi-tenant
//! cloud cannot reach, so the host takes that role at the device. No LiveKit involvement.

pub mod approval;
pub mod channel;
pub mod errors;
pub mod frames;
pub mod helper;
pub mod relay;
pub mod session;
pub mod windows;

/// Protocol version spoken with the bundled Computer Use helper (sourced from vendored `computer_use_protocol.rs`).
pub const HELPER_PROTOCOL_VERSION: u64 = crate::computer_use_protocol::VERSION;

#[cfg(test)]
mod tests {
    /// The relay speaks the vendored protocol version (a spec-level parity: the helper refuses any other).
    #[test]
    fn the_host_uses_the_vendored_protocol_version() {
        let relay_version = crate::computer_use_protocol::VERSION;
        let mut relay = super::relay::Relay::new(relay_version);
        let message = relay
            .begin("c-1", "list_windows", &serde_json::Map::new(), "h-1".into())
            .unwrap();
        assert_eq!(message["protocol_version"], relay_version);
    }
}
