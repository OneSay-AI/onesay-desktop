# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@onesay.com** rather than opening a public GitHub issue.

Include:

- Affected OneSay Desktop version (from release tag or `package.json`)
- Target OS and architecture (`windows-x86_64`, `darwin-aarch64`, `darwin-x86_64`, or `linux-x86_64`)
- Minimal reproduction steps and expected security impact

We will acknowledge receipt and coordinate remediation before public disclosure.

## Security Model

- **Zero Embedded Secrets:** This repository never contains private signing keys, certificates, API tokens, or hardcoded deployment credentials.
- **Endpoint Isolation (`EndpointGuard`):** All workspace, API, updater, and real-time signaling connections enforce `https://` / `wss://` against explicitly configured domain allowlists.
- **Explicit Single-Use Approval (`ApprovalCard`):** High-risk local actions (file deletion, shell commands, authenticated browser form submission, and local channel bridge outbound messages) require single-use, nonce-bound, SHA-256-pinned user approval with host-clock enforcement.
- **Verified Updates:** Automatic updates are verified with Tauri v2 `minisign` signatures against the release public key.
