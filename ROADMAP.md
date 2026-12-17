# Roadmap

This document states what Open Secret Manager intends to build—and explicitly
intends **not** to build—over the next 12+ months. Dates and priorities may
shift based on security review findings and contributor availability. For what
is already implemented and verified today, see
[`docs/implementation-status.md`](docs/implementation-status.md).

## Explicit non-goals

Open Secret Manager is designed around strict owner control and minimal attack
surface. The project explicitly does **not** intend to:

- Run a hosted cloud sync service, user accounts, telemetry, or analytics.
- Introduce an in-app silent automatic updater (updates remain explicit via
  Homebrew, WinGet, F-Droid, or the opt-in 2-of-2 verified update check in
  [`docs/adr/0003-verified-update-delivery.md`](docs/adr/0003-verified-update-delivery.md)
  where the user initiates any download and install).
- Depend on paid platform vendor programs or closed app stores (no paid Apple
  App Store, Google Play, or paid OS notarization lock-in).
- Expose stored secrets (passwords, TOTP seeds, card numbers/CVVs, identity
  government IDs, custom field values, or plaintext exports) to WebView
  JavaScript or mobile UI state.
- Claim Byzantine fault tolerance for the membership control plane (it handles
  crashes and partitions, not malicious enrolled voters).

## Near term (0–6 months)

1. **Independent external security audit:** Complete a third-party review of
   the cryptographic design, hybrid post-quantum key exchange (`X25519MLKEM768`
   transport and `OSK2` epoch-key envelopes via Cryspen `libcrux-ml-kem`),
   vault/backup/wire formats, membership control plane, browser
   native-messaging link, WASM post-quantum mTLS remote/standalone extension
   modes ([`docs/adr/0002-browser-extension-without-desktop.md`](docs/adr/0002-browser-extension-without-desktop.md)),
   2-of-2 hybrid `Ed25519 + ML-DSA-65` + Sigstore update verification
   ([`docs/adr/0003-verified-update-delivery.md`](docs/adr/0003-verified-update-delivery.md)),
   and mobile autofill/passkey boundaries
   ([`docs/review-packet.md`](docs/review-packet.md); actively seeking
   independent reviewers and audit support after initial grant inquiries).
2. **Self-hosted `osm-relay` deployment kit & WAN verification:** Ship
   turnkey container and reverse-proxy deployment templates (Docker,
   Compose + Caddy automatic WSS, and Fly.io) for `osm-relay` with WebSocket
   relaying (`--features relay-ws`) so users can stand up a personal relay for
   phones and remote browsers in minutes, expand systemd & reverse-proxy FAQ
   guides (#51), and run real-network WAN testing for version 2 relay
   invitations scanned by physical phone cameras (#61).
3. **OpenSSF Best Practices Silver & Gold supply-chain hardening:** Keep
   OpenSSF Best Practices `#17545` current (**100% Passing, 98% Silver** — with
   `access_continuity` the sole remaining solo-maintainer Silver `MUST` — and
   **70% Gold**; PR DCO enforcement, CI-enforced per-file
   `SPDX-FileCopyrightText` and `SPDX-License-Identifier: GPL-3.0-only` headers
   across 433 source files, SSH-signed git release tags `version_tags_signed`
   since `desktop-v0.6.0` / `android-v0.7.0`, 2-of-2 hybrid PQ + Sigstore
   SLSA v1 release signing, byte-for-byte reproducible Android CI attestation,
   and 15-target `libFuzzer` with PR/push 3-shard ASan corpus regression replay
   and twice-weekly 120s/target sharded fuzzing in `.github/workflows/fuzz.yml`
   are all live), keep dependencies current (`cargo audit --deny warnings`,
   Dependabot, workspace-wide RustCrypto/`rusqlite` upgrades shipped in #62,
   and PR template & dependency-policy tests shipped in #65/#66),
   and expand remaining script tests (#50).
4. **Physical-device verification & iOS parity (#61):** Verify live interactive
   Windows Hello, session sleep/lock, and Named Pipe SSH Agent on a physical
   Windows desktop, live Touch ID on a packaged macOS `.app`, physical Linux
   desktop session locking/clipboard hints (Wayland + X11), external RFC 10024
   `X25519MLKEM768` TLS interop, and live Safari/app WebAuthn passkeys on a
   physical iPhone (iOS codebase is at `0.7.0` feature parity with Android
   `0.7.0`, including multi-vault workspaces, encrypted attachments, opt-in
   HIBP k-Anonymity check, SSH public key display, and opt-in 2-of-2 verified
   update checks).
5. **Package distribution completion & package-manager-aware updates:**
   Complete `microsoft/winget-pkgs` initial publication (`#493509`, all 10
   validation checks + CLA passed, awaiting moderator merge) and submit the
   `0.6.0` update manifests
   (`packaging/winget/manifests/t/tksuns12/OpenSecretManager/0.6.0/`); reopen
   F-Droid inclusion (`fdroid/fdroiddata!57672`, build/APK checks passed,
   paused for F-Droid's 3-month active development rule) after `2026-12-30`
   with `0.7.0+`; expand Linux packaging alongside the shipped `.deb`,
   `.AppImage`, and minimal-permission Flatpak manifest/AppStream package (#54)
   with community AUR & NixOS templates (#60); and make Desktop's opt-in
   2-of-2 verified update handoff package-manager-aware across Homebrew Cask,
   Flatpak, `.deb`/`.AppImage`, and WinGet so in-app updates do not drift out
   of sync with Homebrew Caskroom or OS package managers (#87). Homebrew
   Cask (`0.6.0`) and Browser Extension (`0.3.1` on Chrome Web Store and
   Firefox Add-ons) are already live.
6. **UI/UX design system overhaul & layout verification (#80, #86):** Rework
   visual hierarchy, typography, spacing, iconography, and sidebar layout
   across Desktop, Mobile (Android & iOS), and Browser Extension (#80) to move
   beyond generic card-heavy styling while strictly preserving the
   zero-plaintext UI boundary, backed by expanded Playwright WebKit overflow
   and multi-vault/theme/locale regression checks (#86).

## Medium to long term (6–12+ months)

1. **Encrypted FIDO CXP protocol transfer:** Build on the shipped FIDO CXF 1.0
   portable JSON import/export across Desktop, Android, and iOS to support
   encrypted Credential Exchange Protocol (CXP) migration with compatible
   password managers when OS platform APIs stabilize across targets.
2. **Internationalization (i18n) and accessibility:** Expand zero-dependency
   localization beyond the initial English (`en`) and Korean (`ko`) catalogs
   shipped across Desktop, Browser Extension, Android, and iOS to additional
   languages (`ja`, `zh-CN`, `es`, `fr`, `ar` + RTL; #53), and complement the
   shipped WAI-ARIA, keyboard focus-trap, mobile heading/live-region semantics,
   and automated WCAG 2.1 AA contrast checks with live manual screen-reader
   sessions (VoiceOver, TalkBack, NVDA, Orca; #64).
3. **Additional maintainers and OpenSSF Gold readiness:** Onboard at least one
   independent co-maintainer/reviewer via open contributor issues (`#50`–`#87`)
   and GitHub Discussions so pull requests have two-person review
   (`bus_factor >= 2`, `two_person_review >= 50%`); per-file
   `SPDX-FileCopyrightText` and `SPDX-License-Identifier: GPL-3.0-only` headers
   are enforced in CI (`scripts/check-spdx.mjs`), and automated LLVM coverage
   (`scripts/coverage.sh`, **94.34% total line coverage / 93.84% pure
   production lines, 91.27% regions, 93.00% functions** across the 7 core
   security crates) meets the OpenSSF Gold >90% statement coverage threshold.
4. **Additional vault capabilities within the strict security boundary:**
   Bounded encrypted file attachments ([ADR-0004](docs/adr/0004-encrypted-file-attachments.md)),
   cryptographically isolated multi-vault workspaces with simultaneous unlock
   ([ADR-0005](docs/adr/0005-multi-vault-workspaces.md)), opt-in HIBP
   k-Anonymity breached password checks, opt-in Native SSH Agent
   ([ADR-0006](docs/adr/0006-native-ssh-agent.md), including Desktop SSH keys
   filter #49 and passphrase-protected OpenSSH `bcrypt-pbkdf` key import #55),
   direct encrypted KeePass `.kdbx` import (#57), `.osmbackup` (v4/v5) export
   and offline integrity verification across Desktop, Android, and iOS (#58),
   and bounded batched ingress processing with opt-in 512 MiB backup/ingress
   stress tests (#63) are implemented while preserving zero-plaintext UI,
   write-only secrets, vault-agnostic browser messaging, and Raft membership
   invariants in [`docs/threat-model.md`](docs/threat-model.md). Scoped next
   tracks live in GitHub Issues: multiple URLs / origins per login item (#81),
   optional local keyfile 2FA for vault unlock (#82), encrypted KeePass
   `.kdbx` v4 export (#83), P2P / `osm-relay` connection diagnostics and
   field-level conflict diff UI (#84), opt-in Desktop system tray mode and
   global quick-access shortcut (#85), Unicode/RTL/BOM import-export edge
   tests (#52), and read-only `osm-cli` (#59).
