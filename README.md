<p align="center"><img src="packaging/icon/icon.svg" width="112" alt="The Open Secret Manager icon: a shield with a keyhole, and three devices joined around it"></p>

# Open Secret Manager

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tksuns12/open-secret-manager/badge)](https://scorecard.dev/viewer/?uri=github.com/tksuns12/open-secret-manager)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17545/badge)](https://www.bestpractices.dev/projects/17545)
[![CodeQL](https://github.com/tksuns12/open-secret-manager/actions/workflows/codeql.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/codeql.yml)
[![Security audits & fuzzing](https://github.com/tksuns12/open-secret-manager/actions/workflows/fuzz.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/fuzz.yml)

[![CI (Linux & macOS)](https://github.com/tksuns12/open-secret-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/ci.yml)
[![Windows CI](https://github.com/tksuns12/open-secret-manager/actions/workflows/windows.yml/badge.svg)](https://github.com/tksuns12/open-secret-manager/actions/workflows/windows.yml)
[![License: GPL-3.0](https://img.shields.io/github/license/tksuns12/open-secret-manager?color=blue)](LICENSE)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/gilkang)

[![Desktop release](https://img.shields.io/github/v/release/tksuns12/open-secret-manager?label=Desktop&logo=github)](https://github.com/tksuns12/open-secret-manager/releases/latest)
[![Android release](https://img.shields.io/github/v/tag/tksuns12/open-secret-manager?filter=android-v*&label=Android&sort=semver&logo=android)](https://github.com/tksuns12/open-secret-manager/releases)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/pnjdoenkfffomcidikbkcegcpgipdjog?label=Chrome%20Web%20Store&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/pnjdoenkfffomcidikbkcegcpgipdjog)
[![Firefox Add-ons](https://img.shields.io/amo/v/open-secret-manager?label=Firefox%20Add-ons&logo=firefoxbrowser&logoColor=white)](https://addons.mozilla.org/addon/open-secret-manager/)

Open Secret Manager is an owner-controlled, peer-to-peer password manager for
computers, phones, and browsers. Every device keeps its own encrypted vault.
There is no account, hosted synchronisation service, or telemetry. Devices sync
end to end over pinned TLS 1.3 with hybrid post-quantum key exchange
(`X25519MLKEM768`, RFC 10024) and hybrid post-quantum epoch-key envelopes
(`OSK2`: `X25519 + ML-KEM-768`), directly on a local network, over your own
VPN, or through a relay you run yourself (`osm-relay`), which passes the
encrypted connections along and can read nothing of them
([reaching devices](docs/reaching-devices.md), [Docker Compose / Fly.io self-hosting kit](packaging/relay/README.md)).

**Status.** A young project. Its maintainer uses it on their own computer
and phone, but nobody outside the project has reviewed its design or code
yet ([the review packet](docs/review-packet.md) is the request): keep a copy
of your passwords elsewhere too. To report a weakness, see
[SECURITY.md](SECURITY.md).

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/desktop-vault-light.png">
    <img src="docs/images/desktop-vault.png" alt="The desktop app: multi-vault workspaces, tags, SSH key metadata, and encrypted file attachments" width="610">
  </picture>
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/4.png" alt="The Android app: a login with live one-time code, custom fields, and tags" width="175">
</p>

The desktop window on its sample data (Warm Paper light &amp; Warm Obsidian dark
themes), and the Android app. A page's [login](docs/images/desktop-login.png),
[card](docs/images/desktop-card.png), or [passkey](docs/images/desktop-passkey.png)
request waits in the window until you choose;
[the Devices view](docs/images/desktop-devices.png) lists your devices, invites
new ones, and shows post-quantum hybrid key epoch status. What the apps keep
and send: [PRIVACY.md](PRIVACY.md).

## Highlights

- **Encrypted local vaults, multi-vault workspaces &amp; portable formats:**
  logins, passkeys (WebAuthn), RFC 6238 TOTP codes (SHA-1/256/512 + QR scan),
  payment cards, structured identities, secure notes, write-only custom fields,
  tags, **bounded encrypted file attachments** (`<= 10 MiB`/file, `<= 512 MiB`/vault,
  streaming Backup v5, pull-only peer sync; [ADR 0004](docs/adr/0004-encrypted-file-attachments.md)),
  **cryptographically isolated multi-vault workspaces** (up to 8 vaults with
  simultaneous unlock, unified cross-vault autofill badges, and zero-plaintext
  Move/Copy; [ADR 0005](docs/adr/0005-multi-vault-workspaces.md)), on-device
  password health + **opt-in HIBP k-Anonymity breach check** (default OFF,
  manual confirmation, padded 5-char SHA-1 prefixes), password/passphrase
  generation, and **existing `.osmbackup` (v4/v5) integrity verification**
  (active vault or offline paper recovery key). Imports from **Bitwarden JSON,
  Proton Pass JSON/CSV, FIDO CXF 1.0 JSON, 1Password CSV, KeePassXC CSV, Chrome
  CSV, and Firefox CSV**, with portable **FIDO CXF 1.0 JSON export** across
  Desktop, Android, and iOS.
- **Opt-in Native SSH Agent ([ADR 0006](docs/adr/0006-native-ssh-agent.md)):**
  store or generate `ssh-ed25519` and `ecdsa-sha2-nistp256` keys inside your
  encrypted vault (zero new dependencies, zero plaintext private keys on disk
  or in WebView/mobile UI). Turn on the local SSH Agent in Desktop Settings
  (`0600` Unix socket with peer-UID check or Windows owner-only SID DACL named
  pipe) to sign SSH logins and Git commits (`SSHSIG`) across all unlocked
  vaults with an explicit per-request approval modal (Approve once by default,
  or optional 10-minute per-key RAM grace cleared immediately on lock/sleep).
- **Hybrid post-quantum cryptography:** pure-Rust formally verified Cryspen
  `libcrux-ml-kem` (`X25519MLKEM768` TLS 1.3 + `OSK2` `X25519 + ML-KEM-768`
  epoch-key envelopes with anti-downgrade) and `libcrux-ml-dsa` (**Ed25519 +
  FIPS 204 ML-DSA-65** offline release-manifest signatures).
- **2-of-2 verified updates without silent self-patching ([ADR 0003](docs/adr/0003-verified-update-delivery.md), [architecture write-up](docs/articles/2-of-2-pq-verified-updates.md)):**
  explicit **Check for updates** in Settings (plus an opt-in 24-hour check,
  default OFF) verifies both the offline hybrid `Ed25519 + ML-DSA-65` manifest
  signature and GitHub Actions Sigstore SLSA v1/Rekor build provenance before
  locking the vault and handing off to the OS installer or F-Droid/Obtainium.
- **Three browser extension modes ([ADR 0002](docs/adr/0002-browser-extension-without-desktop.md)):**
  1. *Desktop app (recommended default)* — no vault or keys in the browser;
     explicit approval in the desktop app over a local Unix socket or Windows
     named pipe.
  2. *Phone-backed remote fill (no desktop app)* — pairs the extension directly
     with your Android or iOS phone over `osm-relay --ws-listen` + WASM
     `X25519MLKEM768` pinned mTLS 1.3; approvals stay on your phone.
  3. *Opt-in hardened standalone WASM vault (Tier 2)* — strictly local encrypted
     vault in `chrome.storage.local` with Zero Standing Key popup autofill,
     optional WebAuthn PRF unlock, and unlocked-only non-voting Raft learner
     sync over `osm-relay --ws-listen` (with explicit browser-boundary
     disclosure).
- **Accessible cross-platform UI &amp; keyboard workflow:** unified Warm Paper
  (light) &amp; Warm Obsidian (dark) themes with WCAG 2.1 AA contrast, Desktop
  `⌘K`/`Ctrl+K` zero-plaintext Quick Command Palette and shortcuts, and full
  English / Korean localization across Desktop, Browser Extension, Android,
  and iOS.

## Where it sits relative to other tools

- **Bitwarden / Vaultwarden:** Mature, audited client-server tools (Vaultwarden
  can be self-hosted privately on a LAN or VPN too, and Bitwarden's free desktop
  app includes an SSH agent). Open Secret Manager removes the sync server role
  entirely (peers sync encrypted revisions directly or over an optional stateless
  `osm-relay`), uses hybrid post-quantum transport and key envelopes
  (`X25519MLKEM768` + `OSK2`), and manages device revocation and epoch key
  rotation through OpenRaft membership.
- **KeePassXC / KeePassDX / Strongbox + Syncthing:** KeePass is mature, audited,
  and keeps sync out of the `.kdbx` format by design (KeePassXC supports manual
  database merge; Strongbox supports auto-merge). Because `.kdbx` is a single
  encrypted file without per-device identities or a membership control plane,
  file-sync tools sync whole database files rather than signed per-record
  revisions and cannot revoke a lost device or rotate the sync epoch key
  automatically. Open Secret Manager builds per-record revision sync, device
  revocation with key rotation, passkeys, and native SSH agent approval into one
  workspace.
- **Bramble (`bramble-sh/bramble`):** Another local-first Rust P2P password
  manager, built around Nostr relays for signaling, WebRTC + Noise, and an
  optional encrypted mailbox. Open Secret Manager uses pinned TLS 1.3
  (`X25519MLKEM768`) over LAN/VPN/IPv6 or a self-hosted stateless `osm-relay`,
  an OpenRaft control plane for device revocation and PQ key rotation, a native
  SSH agent, and 2-of-2 post-quantum + Sigstore update verification.

If you need an independently audited manager for primary daily credentials
today, Bitwarden/Vaultwarden or KeePassXC remain the safer choice until this
project completes an external security review.

## Getting it

A vault is made on a computer (or locally in the opt-in standalone browser
extension); phones join a computer's vault from there.
New here? [Getting started](docs/getting-started.md) goes from nothing to a
computer, a browser, and a phone sharing one vault.

| Where | How |
| --- | --- |
| macOS 14 or later, Apple Silicon | `brew install --cask tksuns12/tap/open-secret-manager` (update with `brew upgrade --cask open-secret-manager`), or the disk image from [Releases](https://github.com/tksuns12/open-secret-manager/releases). It is not notarized, so macOS refuses to open it the first time; choose **Open Anyway** in System Settings › Privacy & Security. [Verify checksums, Sigstore provenance, and 2-of-2 manifest](docs/release.md#how-to-verify-a-download) first. |
| Windows 10 or later, x86_64 | The `-windows-x64-setup.exe` NSIS user installer from [Releases](https://github.com/tksuns12/open-secret-manager/releases) (WinGet manifests in `packaging/winget/`): needs no administrator and is not signed, so Windows SmartScreen warns the first time; choose **More info**, then **Run anyway**. [Verify the download](docs/release.md#how-to-verify-a-download) first. Tried by the project's owner on one Windows computer, [as far as docs/release.md says](docs/release.md#supported-configurations). |
| Linux, x86_64 | The `.deb` or portable `.AppImage` from [Releases](https://github.com/tksuns12/open-secret-manager/releases) (each with its own Sigstore SLSA v1 bundle and 2-of-2 signed manifest; run `chmod +x` on the `.AppImage` after [verifying](docs/release.md#how-to-verify-a-download)). Built on Ubuntu 22.04, not yet tried on a Linux desktop. |
| Android 9 or later, 64-bit ARM | The signed APK from [Releases](https://github.com/tksuns12/open-secret-manager/releases) (verified byte-for-byte reproducible against CI's `apk-contents.sha256.sigstore.json`), or [F-Droid](https://f-droid.org/packages/org.opensecretmanager.app/) once `fdroiddata!57672` reopens after `2026-12-30`. Both ship the exact same APK signed with [the project's certificate](docs/release.md#supported-configurations). Passkeys &amp; Credential Manager passwords require Android 14+. |
| iOS 17 or later | No binary release: build it with Xcode and sign it with an Apple developer team of your own ([how](docs/phone-trial.md#getting-the-app-onto-the-phone)). |
| Browsers: Chromium-based, Firefox 128 or later | [Chrome Web Store](https://chromewebstore.google.com/detail/pnjdoenkfffomcidikbkcegcpgipdjog) or [Firefox Add-ons](https://addons.mozilla.org/addon/open-secret-manager/), or build from source ([its README](apps/browser-extension/README.md#building-and-loading)). Works with the desktop app (default), paired remotely with your phone, or in opt-in standalone WASM mode. |

The project does not join app stores' or platform vendors' paid programs,
so nothing it publishes depends on one: no Apple notarization, no Windows
Authenticode certificate, no App Store, no Google Play.

## How it is built

The repository is deliberately split at the security boundary:

- `crates/vault-core` owns the encrypted local vault (`vault.sqlite3` and
  zero-SQLite `StandaloneVault`), unlock state, signed revisions, passkeys,
  structured cards &amp; identities, custom fields, tags, on-device password
  health, imports (Bitwarden JSON, Proton Pass JSON/CSV, FIDO CXF 1.0 JSON,
  1Password/KeePassXC/Chrome/Firefox CSV), portable FIDO CXF 1.0 export,
  backups, recovery, password/passphrase generation, and RFC 6238 TOTP.
- `crates/vault-sync` owns authenticated ciphertext transport primitives,
  one-use invitation tokens, locked receipt, and epoch key envelopes (`OSK1`
  classical HPKE and `OSK2` hybrid `X25519 + ML-KEM-768` HPKE PSK mode). It
  never receives a plaintext record.
- `crates/vault-peer` owns Pairing Wire v3 (binding each device's ML-KEM-768
  key and six-digit SAS), Sync v2, and the members' channel over pinned TLS 1.3
  with `X25519MLKEM768` hybrid post-quantum key exchange, couples each vault to
  the control plane, and includes `osm-peer` (development CLI) and `osm-relay`
  (owner-run TCP + optional `--ws-listen` WebSocket relay for remote browser
  modes, holding no vault or device key).
- `crates/vault-membership` is the membership control plane on OpenRaft 0.9:
  signed enrollment, `RegisterPqKey`, membership-preserving `RotateKey`, and
  removal requests decided by a Raft majority with SQLite-backed log/state and
  mandatory `OSK2` anti-downgrade enforcement.
- `crates/peer-tls`, `crates/wasm-bridge`, and `crates/wasm-vault` implement
  pure-Rust `#![forbid(unsafe_code)]` sans-IO `X25519MLKEM768` pinned mTLS 1.3
  for browsers, the Track 1 phone-backed remote fill WASM transport (4 MiB
  fixed linear memory), and the Track 2 opt-in standalone WASM vault +
  non-voting Raft learner (80 MiB fixed linear memory, zero SQLite).
- `crates/update-verify` is the pure-Rust `#![forbid(unsafe_code)]` sans-IO
  2-of-2 update verifier pinning the Sigstore Public Good root (Fulcio + Rekor
  v1/v2) and the project's offline hybrid `Ed25519 + FIPS 204 ML-DSA-65`
  release keys, plus the offline `osm-release-sign` signing CLI.
- `crates/origin` enforces the one rule for login autofill: HTTPS, exact host,
  and exact port (passkeys follow the public-suffix rule in `vault-core`).
- `crates/browser-link`, `apps/native-host`, and `crates/vault-browser` carry
  browser fill, sign-up/change-password (`signup_request` v2), non-intrusive
  login capture (`save_request` v3), card, identity, and passkey requests over
  a user-owned Unix socket or authenticated Windows named pipe
  ([ADR 0001](docs/adr/0001-windows-browser-link.md))—and remotely from a
  phone (`serve_remote`).
- `apps/desktop` is a Tauri 2 / React desktop app (macOS, Windows, Linux). Its
  native commands own the vault, devices/sync, imports/exports, backups, opt-in
  biometric unlock (Touch ID / Windows Hello), browser approval prompts, and
  2-of-2 verified update checks with lock-before-handoff. Its `session` crate
  isolates OS-specific sleep/screen-lock locking, concealed clipboard handling,
  and biometric prompts across macOS, Linux (logind/Wayland), and Windows.
- `apps/browser-extension` is a single TypeScript + WebAssembly WebExtension
  source tree for Chromium and Firefox supporting Desktop mode (default),
  Phone-backed remote mode, and opt-in Tier 2 standalone WASM mode, tested in
  headless Chromium and Firefox.
- `crates/mobile` and `apps/mobile` provide the UniFFI Rust interface and
  native Android (Kotlin/Compose) and iOS (SwiftUI) apps: non-voting vault
  membership, hardware-keystore fast biometric unlock, AutoFill &amp;
  Credential Manager / Passkeys, standalone generator, FIDO CXF import/export,
  Remote browser approval, and (on Android) opt-in 2-of-2 verified update
  checks. `scripts/test-mobile.sh` runs their tests on an Android emulator and
  in iOS simulators; see [apps/mobile/README.md](apps/mobile/README.md).

The prototype is intentionally offline-first. Local vault use does not depend
on a peer or a network. Devices pair by invitation and a six-digit code the
owner compares on both screens; the vault's devices then agree, by majority,
to enroll the new one, and any device can later be removed, which moves the
others to a new key. The desktop app does this from its Devices panel and
syncs with every member automatically wherever it reaches them: on the local
network, over the owner's VPN, or through the owner's relay; a locked device
still takes part and stores what it receives until the next unlock. There is
no discovery beyond the addresses in the invitation and those the devices
learn from each other. Each device is invited
either to vote or not: the devices that vote decide together, and a change
needs most of them reachable, so with two voters both must be. A device that
does not vote, such as a phone, holds the keys and syncs like the others and
never holds a change up; a vault of one voting computer can remove a lost
phone alone. When too many voting devices are lost to remove them, one device
can start over as a new vault with new keys from what it holds; the others
join it again. Three or more voting devices tolerate one being lost.

A backup is one encrypted file the app saves where you choose and reads back
at once; it opens with the vault's recovery key. If every device is lost, a
new computer restores it as a new vault, and the recovery key also replaces a
forgotten password. [Disaster recovery](docs/disaster-recovery.md) says what
to keep and what to do in each case.

## Development

The Rust workspace is the source of truth for security-sensitive behaviour.
GitHub Actions runs Linux, macOS, Windows, and CodeQL checks on every push and
pull request (`.github/workflows/ci.yml`, `windows.yml`, `codeql.yml`), and
`scripts/check.sh` runs the full local suite before a commit:

```text
scripts/check.sh              # formatting, lints, all tests, both interfaces, licenses,
                              # and the desktop window in headless WebKit
scripts/check.sh --network    # also the advisory audits of every dependency
scripts/check.sh --browsers   # also the extension in headless Chromium and Firefox
scripts/check.sh --mobile     # also both phone apps, in a simulator and on an emulator
scripts/check.sh --linux      # also the desktop's Linux code and the real app end to end,
                              # in a Linux container
```

The window's tests need Playwright's WebKit once: `npx playwright install webkit`
in `apps/desktop`.

Every dependency has to come from the official registry under a license a
GPL-3.0 program may include (`dependency-policy.json`, checked by
`scripts/dependencies.mjs`). Advisories the audit reports and the project
accepts are listed with their reasons in `.cargo/audit.toml`; any other one,
a yanked crate included, fails the check.

The storage and wire formats are frozen: each crate's `fixtures/` folder holds
files written by the code, which the tests read with every build. Read
[the format contract](docs/formats.md#frozen-formats-phase-6-stop-1) before
changing what is stored or sent; a frozen file is never edited or made again.

The desktop shell is developed separately because Tauri bundles platform
toolchains and native WebView dependencies:

```text
cd apps/desktop
npm install
npm run tauri:dev
```

`npm run tauri:build` packages the app. It builds the native messaging host
from the Rust workspace and puts it inside the package, beside the app's own
program, which is where the app looks for it when you connect a browser in
its Browser panel. A development run finds the host where the workspace
builds it (`cargo build -p osm-native-host`).

The browser package uses the same TypeScript source for Chromium and Firefox:

```text
cd apps/browser-extension
npm install
npm run typecheck
npm run build
npm test
npm run test:e2e
npm run test:e2e:firefox
```

The last two run the built extension in headless Chromium and in headless
Firefox with the real native messaging host; see
`apps/browser-extension/README.md` for what they need.

Before a release, read [the threat model](docs/threat-model.md), [the format
contract](docs/formats.md), and [the implementation status](docs/implementation-status.md).
[Release](docs/release.md) states the supported configurations and the
remaining risks, and how a package is built, reproduced, and checked
([2-of-2 PQ + Sigstore update verification write-up](docs/articles/2-of-2-pq-verified-updates.md));
[the review packet](docs/review-packet.md) is the starting point for an
outside reviewer.
They distinguish implemented primitives from the integration and platform
review gates that remain for a public stable release.

## Security boundary

Open Secret Manager protects vault records at rest (Argon2id +
XChaCha20-Poly1305) and in transit (pinned TLS 1.3 with `X25519MLKEM768` +
`OSK2` hybrid post-quantum epoch-key envelopes). It does **not** protect a
device while its vault is unlocked, a compromised owner device or browser
process, a malicious enrolled consensus participant, or secrets that were
already displayed or copied. Raft-style membership control tolerates crashes
and partitions; it is not Byzantine fault tolerance. Opt-in Tier 2 standalone
browser storage trades native OS isolation for browser-extension storage
boundaries ([ADR 0002](docs/adr/0002-browser-extension-without-desktop.md)).
A public stable release requires an independent third-party security review.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for coding standards, DCO sign-off,
testing requirements, and pull requests, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
for community standards, [GOVERNANCE.md](GOVERNANCE.md) for project roles and
decision-making, [ROADMAP.md](ROADMAP.md) for planned work and non-goals, and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities privately.

## Supporting

Open Secret Manager is independent, free, and GPL-3.0 licensed, with no
accounts, subscriptions, or paid store tiers. If you find it useful and want
to support ongoing development, you can
[buy me a coffee](https://buymeacoffee.com/gilkang).

## License

GNU General Public License, version 3 only (`GPL-3.0-only`); the text is in
[LICENSE](LICENSE).
