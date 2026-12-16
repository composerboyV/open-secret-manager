# Privacy

Open Secret Manager collects nothing about you. There is no account, no
server of the project's, no analytics, no crash reporting, and nothing the
apps or the browser extension send on their own to the project or to anyone
else.

## What stays where

- **Your vault** is a file on each of your devices, encrypted with a key
  only your password (or your recovery key) unlocks. The project never sees
  it.
- **Sync** goes directly between your own devices, over TLS with each
  device's certificate pinned, on your network, over your own VPN, or
  through a relay you run yourself. A relay passes the encrypted connection
  along and can read nothing of it.
- **Opt-in verified update checks.** Neither the desktop app nor the Android
  or iOS apps check for updates on their own by default. Pressing **Check for
  updates** in Settings—or explicitly turning on the optional (default OFF)
  24-hour check in Settings—contacts GitHub's releases API over HTTPS with no
  account or telemetry identifiers to compare the latest release tag
  (`desktop-vX.Y.Z` or `android-vX.Y.Z`) and verify its 2-of-2 proofs
  (`release-manifest.json` offline hybrid Ed25519 + ML-DSA-65 signature and
  Sigstore SLSA v1/Rekor bundle). Nothing is ever downloaded or installed
  automatically; on desktop, verified downloads happen only on explicit click
  and the vault locks before opening the installer. On Android and iOS,
  turning on periodic checks operates independently of F-Droid and never
  downloads or installs packages inside the app.
- **Opt-in breached password checks (HIBP k-Anonymity).** No app ever checks
  passwords against external breach databases on its own or in the background.
  Only when you explicitly click **Check for breached passwords** and confirm
  the privacy notice does the app compute each login password's SHA-1 digest in
  memory, shuffle and deduplicate the first 5 hex characters (k-Anonymity), and
  query `https://api.pwnedpasswords.com/range/{prefix}` over HTTPS with
  `Add-Padding: true` and redirects disabled. Plaintext passwords, full hashes,
  usernames, and websites never leave your device, and check results are kept
  only in memory until the vault locks.
- **Nothing is logged** to a file, and nothing is sent anywhere for
  diagnosis.

## The browser extension

The extension (for Chromium-based browsers and Firefox) supports three
explicitly chosen modes ([ADR 0002](docs/adr/0002-browser-extension-without-desktop.md)):

- **Desktop app mode (recommended default):** the extension only passes
  requests between the page you are on and the Open Secret Manager desktop
  app on the same computer through the browser's native messaging. It makes
  no network requests, keeps no vault data of its own, and never receives a
  list of what your vault holds.
- **Phone-backed remote fill (opt-in, Track 1):** when paired with your
  Android or iOS phone, the extension connects only to the owner-run
  `osm-relay` WebSocket URL you configure (`wss://…`) using pinned hybrid
  post-quantum mTLS 1.3 (`X25519MLKEM768`). It stores only its pairing
  identity and relay address in `chrome.storage.local`; approvals and your
  vault remain on your phone.
- **Standalone WASM vault (opt-in, Track 2):** if you explicitly enable
  standalone mode after acknowledging its browser-storage disclosure, the
  extension stores an encrypted vault in `chrome.storage.local` (unlocked on
  demand with zero standing key in memory) and syncs only while unlocked
  through the owner-run `osm-relay` WebSocket URL you configure.

Across all modes:

- When you press its button (or its keyboard shortcut), it reads the
  address of that tab and its login, card, or identity fields, asks your
  chosen vault host (desktop app, paired phone, or unlocked standalone
  popup), and fills only what you choose there, into that page.
- If you turn on the option for passkeys and payment frames, the browser
  asks you to let it read and change https pages; it then puts a small
  script into each page, so that a site's request for a passkey goes to the
  desktop app, which asks you before anything is signed. With the option
  off, it reaches only the page you press its button on.

## The phone apps

The Android and iOS apps hold their own encrypted copy of your vault and
sync with your other devices as above. They fill logins into other apps and
pages only after you unlock and choose one. The camera is used only to scan
an invitation's QR code, and no picture is kept.

## Questions

Open an issue at <https://github.com/tksuns12/open-secret-manager/issues>.
To report a weakness privately, see [SECURITY.md](SECURITY.md).
