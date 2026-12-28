# Installation & Auto-Updates

BloodMITM is distributed without paid Apple Developer ID or Windows EV code-signing certificates. Below is how to install it cleanly on each OS and how built-in auto-updates work.

---

## macOS (Apple Silicon)

### Recommended: Terminal one-liner (no Gatekeeper quarantine)

Files downloaded via `curl` in the terminal do **not** receive `com.apple.quarantine`, so `BloodMITM.app` launches immediately without warnings:

```sh
curl -fsSL https://raw.githubusercontent.com/doroved/bloodmitm/main/scripts/install.sh | sh
```

This installs `BloodMITM.app` into `/Applications/BloodMITM.app` and verifies `SHA256SUMS.txt` when available.

### Manual download (via browser)

If you downloaded `BloodMITM-macos-arm64.tar.gz` from GitHub Releases in a browser, macOS attaches a quarantine flag. Remove it once after moving `BloodMITM.app` to `/Applications`:

```sh
xattr -dr com.apple.quarantine /Applications/BloodMITM.app
open /Applications/BloodMITM.app
```

### Limitations of Unsigned (Ad-Hoc Signed) macOS Apps

Without a paid Apple Developer ID certificate and Apple notarization, macOS enforces several restrictions on ad-hoc signed (`codesign --sign -`) apps:

- **Gatekeeper & Quarantine:** Any archive downloaded through a browser gets `com.apple.quarantine` and is blocked by macOS ("damaged" or "unidentified developer") until the attribute is cleared with `xattr -dr com.apple.quarantine` (or installed via `curl ... | sh`, which skips quarantine).
- **Ad-hoc signing required on Apple Silicon:** Completely unsigned ARM64 binaries are immediately terminated by the kernel (`Code Signature Invalid`). BloodMITM CI applies ad-hoc signing (`codesign --force --deep --sign -`) so it runs locally on Apple Silicon.
- **Privacy (TCC) permissions may reset after updates:** macOS binds permissions (Local Network, Accessibility, Full Disk Access, etc.) to a stable signing identity (Team ID + Bundle ID). With ad-hoc signing, the code directory hash (CDHash) changes on every new build, so macOS can ask to re-grant permissions after an update.
- **Keychain prompts after updates:** Keychain items and trust dialogs may prompt again after an update because macOS treats the new ad-hoc CDHash as a different binary.
- **Restricted Apple entitlements are unavailable:** Capabilities requiring a provisioning profile or Developer ID — such as **Network Extensions (`NEPacketTunnelProvider`)**, **System Extensions**, **iCloud**, **Push Notifications**, and **Team-scoped Keychain Access Groups** — cannot be enabled without a paid Apple Developer account.
- **App Translocation:** Launching a quarantined `.app` directly from `~/Downloads` runs it from a temporary read-only `/AppTranslocation/` path; BloodMITM intentionally disables self-update there until moved to `/Applications`.

---

## Linux (x86_64)

### Terminal one-liner

```sh
curl -fsSL https://raw.githubusercontent.com/doroved/bloodmitm/main/scripts/install.sh | sh
```

Installs the binary to `~/.local/bin/BloodMITM`.

### Manual download

```sh
tar -xzf BloodMITM-linux-x86_64.tar.gz
chmod +x BloodMITM
./BloodMITM
```

---

## Windows (x86_64)

### Direct download

1. Download `BloodMITM-windows-x86_64.zip` from GitHub Releases and extract it into a folder (keep `BloodMITM.exe` together with any bundled OpenSSL `.dll` files).
2. Double-click `BloodMITM.exe`.
3. Because the binary is unsigned, Windows Defender SmartScreen may show *"Windows protected your PC"* on the first launch — click **More info** → **Run anyway** (only needed once).

### Optional: PowerShell one-liner

Downloads the latest release without browser *Mark of the Web*, installs to `%LOCALAPPDATA%\Programs\BloodMITM\`, and creates a Start Menu shortcut:

```powershell
irm https://raw.githubusercontent.com/doroved/bloodmitm/main/scripts/install.ps1 | iex
```

---

## How Auto-Updates Work

BloodMITM includes a pure-Blood auto-updater ([`updater.blood`](../updater.blood)) with zero C code (inspired by [`anomalyco/hex` `vendor/release`](https://github.com/anomalyco/hex/tree/blood/vendor/release)):

1. **Check (`Settings → Updates → Check`)** — spawns a background worker (`--internal-update-check`) that queries GitHub Releases API via system `curl`, compares SemVer, and picks the matching platform asset (`macos`, `linux`, or `windows`).
2. **Verify** — downloads the release archive into a staging folder beside the running app, checks **SHA-256** against `SHA256SUMS.txt` (`std.crypto.sha256`), and optionally verifies an **Ed25519** signature (`std.crypto.ed25519_verify_bytes`).
3. **Swap & Relaunch:**
   - **macOS:** atomically exchanges `BloodMITM.app` using `renamex_np(..., RENAME_SWAP)` and relaunches via `open -n`. Because the app downloads the archive itself, macOS does **not** attach `com.apple.quarantine` — subsequent updates require zero user prompts.
   - **Linux:** atomically replaces the running ELF binary with `mv -f` and relaunches detached.
   - **Windows:** renames the running `BloodMITM.exe` to `BloodMITM.exe.old` via `MoveFileExA`, moves the new `BloodMITM.exe` into place, and relaunches detached.
