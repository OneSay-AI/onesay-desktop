# OneSay Desktop

Lightweight (<25 MB) cross-platform Tauri v2 + Rust desktop companion for OneSay.

Current release: `v0.1.0-preview.5` (bundle version `0.1.0`)

## Public Preview Downloads & SHA-256 Verification

Official installers, updater archives, minisign signatures (`.sig`), flat `latest.json`, `release-assets.json`, and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/OneSay-AI/onesay-desktop/releases).

| Platform | Target | Canonical Release Assets |
| --- | --- | --- |
| Windows (x86_64) | `windows-x86_64` | `OneSay.Desktop_0.1.0_x64-setup.exe`, `OneSay.Desktop_0.1.0_x64-setup.exe.sig`, `OneSay.Desktop_0.1.0_x64_en-US.msi` |
| macOS (Apple Silicon) | `darwin-aarch64` | `OneSay.Desktop_0.1.0_aarch64.dmg`, `OneSay.Desktop_0.1.0_darwin-aarch64.app.tar.gz`, `OneSay.Desktop_0.1.0_darwin-aarch64.app.tar.gz.sig` |
| macOS (Intel x86_64) | `darwin-x86_64` | `OneSay.Desktop_0.1.0_x64.dmg`, `OneSay.Desktop_0.1.0_darwin-x64.app.tar.gz`, `OneSay.Desktop_0.1.0_darwin-x64.app.tar.gz.sig` |
| Linux (x86_64) | `linux-x86_64` | `OneSay.Desktop_0.1.0_amd64.AppImage`, `OneSay.Desktop_0.1.0_amd64.AppImage.sig`, `OneSay.Desktop_0.1.0_amd64.deb` |

### Verify Checksums (`SHA256SUMS.txt`)

Download your platform installer together with `SHA256SUMS.txt` from the same release tag, then verify integrity before opening the file:

- **macOS:**
  ```bash
  shasum -a 256 --ignore-missing -c SHA256SUMS.txt
  ```
- **Linux:**
  ```bash
  sha256sum --ignore-missing -c SHA256SUMS.txt
  ```
- **Windows (PowerShell):**
  ```powershell
  Get-FileHash -Algorithm SHA256 .\OneSay.Desktop_0.1.0_x64-setup.exe
  # Compare the lowercase hash against the matching line in SHA256SUMS.txt
  ```

## Public Preview Unsigned Installer Notes

Public Preview builds (`v*-preview.*`) are distributed prior to OS store / Developer ID / Authenticode notarization while signing all automatic updates with the OneSay minisign updater key.

- **macOS (Apple Silicon & Intel):**
  1. Open `OneSay.Desktop_0.1.0_aarch64.dmg` (Apple Silicon) or `OneSay.Desktop_0.1.0_x64.dmg` (Intel) and drag **OneSay Desktop** into `/Applications`.
  2. On first launch, if macOS Gatekeeper warns about an unidentified developer, open **System Settings -> Privacy & Security** and click **Open Anyway**, or right-click **OneSay Desktop** in Applications and choose **Open**.
  3. Alternatively, after verifying `SHA256SUMS.txt`, remove the quarantine attribute in Terminal:
     ```bash
     xattr -dr com.apple.quarantine "/Applications/OneSay Desktop.app"
     ```
- **Windows:**
  1. Verify `OneSay.Desktop_0.1.0_x64-setup.exe` (or `OneSay.Desktop_0.1.0_x64_en-US.msi`) against `SHA256SUMS.txt`.
  2. If Microsoft Defender SmartScreen shows "Windows protected your PC" on an unsigned preview installer, click **More info** -> **Run anyway**.

## Automatic Updater Public Key Verification

OneSay Desktop uses the stock Tauri v2 updater plugin (`tauri-plugin-updater`) with Ed25519 **minisign** signature verification:

1. Each GitHub Release publishes a flat static updater manifest at `https://github.com/OneSay-AI/onesay-desktop/releases/latest/download/latest.json` with `version: "0.1.0"`, full release tag notes, and detached `.sig` signatures for `windows-x86_64`, `darwin-aarch64`, `darwin-x86_64`, and `linux-x86_64`.
2. Release builds embed only the public minisign verification key via `ONESAY_UPDATER_MINISIGN_PUBKEY` at build time; private signing keys are never stored in this repository.
3. The desktop client refuses any update archive whose cryptographic signature does not verify against the embedded minisign public key or whose endpoint fails `EndpointGuard` HTTPS allowlist validation.
4. The client runs the updater with `requireSignedVersion`: each signature's trusted comment records the version it was signed for (Tauri CLI 2.12.0 or later), and an update whose signed version differs from the `version` in `latest.json` is refused, so a modified manifest cannot downgrade to an older signed release. `scripts/build-release-manifest.mjs` refuses to publish a signature that is not signed for the release's bundle version.

## Building from Source

### Prerequisites

- Node.js 22+
- Rust 1.90+ (with `cargo` and `rustup`)
- Tauri v2 CLI 2.13.1 (`cargo install tauri-cli --version "=2.13.1" --locked`; updater signatures need 2.12.0 or later, which records the app version in each signature)
- Platform WebView / GUI prerequisites:
  - **Windows:** WebView2 Runtime & MSVC Build Tools
  - **macOS:** Xcode Command Line Tools
  - **Linux (Ubuntu 22.04+):** `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf`

### Build Steps

1. Run the headless Rust security core tests:
   ```bash
   cargo test --manifest-path src-tauri/Cargo.toml --lib
   ```
2. Build static frontend shell assets into `ui/dist/`:
   ```bash
   node scripts/build-ui.mjs
   ```
3. Run the packaging preflight check and generate a relative overlay configuration:
   ```bash
   node scripts/package-preflight.mjs --unsigned-dev --target auto --require-dist --emit-overlay tauri-dev.overlay.json
   ```
4. On Windows, build the Computer Use helper and stage it for the bundle (`src-tauri/tauri.windows.conf.json` bundles it; other platforms skip this step):
   ```bash
   node scripts/stage-computer-use-helper.mjs
   ```
5. Build the Tauri v2 desktop bundle:
   ```bash
   cargo tauri build --features tauri-shell --config tauri-dev.overlay.json
   ```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
