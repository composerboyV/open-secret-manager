# For an outside reviewer

Open Secret Manager is a password manager in which each device keeps its own
encrypted vault and the devices sync with each other directly on a local
network, with no server. This packet says what to look at and in what order,
where the evidence is, and what we would most like a reviewer to answer. It
has not been reviewed by anyone outside the project; this is the request.

## Read first

1. [Threat model](threat-model.md): the attackers, the boundaries, and what
   is out of scope.
2. [Formats](formats.md): every stored and wire format, frozen since Phase
   6a, with the rules for changing one.
3. [Implementation status](implementation-status.md): the evidence for each
   part, labelled by how it was checked, and what each part still lacks.
4. [Release](release.md): the supported configurations, the remaining risks
   we publish, and how a package is built and checked.
5. [Disaster recovery](disaster-recovery.md): what the owner keeps and does
   when devices are lost.

## The code

About 164,900 lines of Rust, TypeScript, Kotlin, and Swift, tests included. Each part below counts the lines of the source files `git ls-files` lists in its folders (`.rs`, `.ts`, `.tsx`, `.mjs`, `.kt`, `.swift`), tests included, frozen fixtures and generated bindings left out, rounded to the hundred (recounted on 2026-12-14); `apps/desktop/src-tauri` is counted without its `session` folder, which has its own row.

| Part | Lines | What it does | Look at |
| --- | --- | --- | --- |
| `crates/vault-core` | 30,400 | The encrypted vault (`vault.sqlite3` and zero-SQLite `StandaloneVault` `OSM-SV1`): keys, wrapping-key biometric helpers (`unlock_returning_wrapping_key`, `unlock_with_wrapping_key`, `derive_wrapping_key`, `check_wrapping_key`), WebAuthn PRF wrapping, revisions, signatures, item history, trash dismissal (`dismiss_deleted`, `empty_trash` via signed purge tombstones), held revisions, backups, recovery, structured cards & identities (`card.rs`, `identity.rs`), imports (Bitwarden JSON, Proton Pass unencrypted JSON & CSV, FIDO CXF JSON, Chrome/Firefox/KeePassXC/1Password CSV), portable FIDO CXF 1.0 JSON export (`export.rs`), tags (`normalize_tags`), on-device password health, RFC 6238 SHA-1/256/512 TOTP with TTL (`TotpCode`), and passkeys | `src/crypto.rs` (every primitive and each AAD); `src/storage.rs`: `verify_revision`, `validate_shape`, `is_active_author`, `apply_encrypted_revision`, `unlock_returning_wrapping_key`, `unlock_with_wrapping_key`, `dismiss_deleted`, `empty_trash`, `verify_password`, `export_fido_cxf`, `restore_backup`, `fork`, `reset_password`; `src/standalone.rs` (`OSM-SV1` snapshot, WebAuthn PRF HKDF wrapping, `encrypted_network_state`); `src/import.rs` (bounded zeroized deserialization including Proton Pass & FIDO CXF); `src/export.rs` (zeroized two-pass FIDO CXF export, `0600` `create_new` write); `src/card.rs`, `src/identity.rs`, `src/health.rs`, `src/passkey.rs` (`rp_id_allowed`, `Registering`, `Signing`, `Passkey::assert`, `keep_all`) |
| `crates/vault-membership` | 8,900 | Which devices belong to a vault, decided by a Raft majority (OpenRaft 0.9) over signed requests, including ML-KEM-768 `pq_recipient_key` registration (`RegisterPqKey`), membership-preserving key rotation (`RotateKey`), `OSK2` anti-downgrade enforcement, `epoch_has_only_hybrid_envelopes`, and persist-before-publish SQLite durability | `src/state.rs`: `is_enrolled`, `complete`, `register_pq_key`, `rotate_key`, `check_envelope` (mandatory `OSK2` once `pq_recipient_key` is set), `authority_digest` (`osm-pairing-authority-pq-v1`), and how keys and authority follow signed enrollment rather than Raft membership; `src/store.rs`: `StateMachineStore::apply` |
| `crates/vault-peer` | 22,100 | Pairing wire v3 with a six-digit code the owner compares on both screens (binding `joiner_pq_key` and v2 relay invitations), Sync v2, the members' channel over TLS 1.3 with pinned certificates and RFC 10024 `X25519MLKEM768` hybrid post-quantum key exchange (`libcrux-ml-kem` + `ring`), Track 1 remote-browser pairing/demux (`browsers.sqlite3`, `b'B'`/`b'B'\|\|b'P'`), and `osm-relay` (TCP + opt-in `--ws-listen` WebSocket relay behind `relay-ws` feature) | `src/pq.rs`: `X25519_MLKEM768`, `tls_crypto_provider`, RFC 10024 byte order (`ML-KEM \|\| X25519`), FIPS 203 `validate_public_key`, `ZeroizingMlKem768PrivateKey`, and `hybrid_component` 1-RTT fallback; `src/pairing.rs` (`pre_transcript_v3`, `transcript_v3`, `short_code_v3`, `open_hybrid`); `src/transport.rs`, `src/session/inventory.rs`, `src/control.rs` (`Traced`, `grant_requests` chunking), `src/members.rs`, `src/browser.rs` (`browsers.sqlite3` isolation), `src/relay.rs` (ticket matching, CSWSH `Origin` allowlist, binary-only 64 KiB WS framing) |
| `crates/vault-sync` | 3,600 | Key envelopes (`OSK1` classical HPKE and `OSK2` hybrid X25519 + Cryspen `libcrux-ml-kem` ML-KEM-768 HPKE PSK mode) and one-use invitation tokens; SQLite gated behind default `sqlite` feature so WASM reuses the exact envelope code | `src/hpke_keys.rs`: deterministic ML-KEM-768 `(d, z)` derivation from `recipient_secret`, FIPS 203 `validate_public_key`, `Drop` zeroization of `PqRecipientPrivateKey`, `OSK2` `psk_id`/AAD binding (`seal_epoch_key_hybrid`, `open_epoch_key_hybrid`), and frozen fixtures (`vectors.txt`, `vectors-osk2.txt`) |
| `crates/peer-tls` | 2,200 | Pure-Rust `#![forbid(unsafe_code)]` sans-IO TLS 1.3 implementing RFC 10024 `X25519MLKEM768` + pinned Ed25519 mTLS and `OSM-BROWSER1-` remote browser link codes/SAS for browser WASM transports | `src/lib.rs`, `src/handshake.rs`, `src/browser.rs` (certificate pinning, `X25519MLKEM768` key schedule, `OSM-BROWSER1-` 300s TTL / 768-char cap, 6-digit `osm-browser-pair-v1` SAS) |
| `crates/wasm-bridge` | 790 | Track 1 browser extension WebAssembly bridge (`wasm32-unknown-unknown`, 4 MiB fixed pre-allocated linear memory, zero `memory.grow()`) driving `osm-peer-tls` over `osm-relay --ws-listen` | `src/lib.rs` (fixed linear memory bounds, pinned peer key handling, bounded frame reassembly) |
| `crates/wasm-vault` | 6,400 | Track 2 opt-in hardened standalone WASM vault + OpenRaft 0.9.25 wire-compatible non-voting `RaftLearner` (`wasm32-unknown-unknown`, 80 MiB fixed pre-allocated linear memory, zero SQLite) | `src/session.rs` (Zero Standing Key lifecycle & memory zeroing), `src/learner.rs` (`voting == false`, `Vote`/`InstallSnapshot`/`Submit` refusal, `MAX_LOG_ENTRIES = 65_536`, `Traced` verification, mandatory `OSK2`), `src/pairing_wire.rs`, `src/sync_wire.rs` (raw `LearnerNetworkState` kept inside WASM) |
| `crates/update-verify` | 3,400 | Pure-Rust `#![forbid(unsafe_code)]` sans-IO 2-of-2 verified update library + offline `osm-release-sign` CLI (ADR-0003): verifies both offline maintainer hybrid **Ed25519 + FIPS 204 ML-DSA-65** (`libcrux-ml-dsa`) manifest signatures and Sigstore Public Good Fulcio/Rekor SLSA v1 provenance bundles | `src/trust_root.rs` (pinned `PRODUCTION_MANIFEST_PUBKEYS` Primary `f237ce5adafd7d75` & Cold Backup `176042f7acde6541`, Fulcio root/intermediate, Rekor v1/v2 keys), `src/manifest.rs` (strict AND Ed25519 + ML-DSA-65 verification, duplicate-key JSON rejection), `src/sigstore.rs` (RFC 6962 Merkle proofs, Rekor SETs, zero-dep DER OID extraction, DSSE PAE + SLSA v1), `src/bin/osm-release-sign.rs` |
| `crates/origin` | 290 | The rule for which page a login may be filled into: the exact origin (a passkey's sites follow another rule, in `vault-core`'s `src/passkey.rs`) | all of it |
| `crates/browser-link`, `apps/native-host`, `crates/vault-browser` | 10,800 | The browser path for logins, sign-up/change-password forms (`signup_request` / `signup_reply` v2), non-intrusive login capture (`save_request` v3), cards, non-secret contact/address identities (`identity_request` / `identity_reply` v2), and passkeys: messages and frames, the native messaging host, Unix socket / Windows named-pipe transport ([ADR 0001](adr/0001-windows-browser-link.md)), and desktop/remote approval brokers (`desk.rs`, `serve_remote`) | `crates/browser-link/src/message.rs` (`SignupRequest::check`, `SaveRequest::check`, `IdentityRequest::check`, strict duplicate-key rejection); `crates/vault-browser/src/desk.rs` (`approve`, `approve_new_login`, `approve_update_password`, `approve_save`, `approve_card`, `approve_identity`, `approve_passkey_*`); `crates/vault-browser/src/broker.rs` (`serve_remote`); `apps/native-host/src/host.rs` |
| `apps/desktop/src-tauri` | 17,900 | The desktop app's native side: commands, devices/sync (including `rotate_vault_key` and non-blocking `submit_grants_in_background`), structured cards & identities, write-only custom fields, trash dismissal, opt-in biometric vault unlock (`src/biometric.rs`), live TOTP + TTL, tags, password health, opt-in 24-hour 2-of-2 verified update check + bounded SHA-256 download + TOCTOU lock-before-handoff (`src/update.rs`), browser socket/pipe, archives, backups, imports (including Proton Pass & FIDO CXF), portable FIDO CXF export (`src/export.rs`), settings, and rollback detection (`src/rows_seen.rs`) | `src/lib.rs`, `src/update.rs` (GitHub-only HTTPS redirect allowlist, 2-of-2 verification, `.part` cleanup, disk re-hash + `lock_everything` before OS installer handoff), `src/biometric.rs`, `src/import.rs`, `src/export.rs`, `src/browser.rs`, `src/network.rs` (`rotate_vault_key`, `submit_grants_in_background`), `src/settings.rs` |
| `apps/desktop/src-tauri/session` | 2,700 | `unsafe` code, with `crates/unix-peer-cred` and `crates/win-pipe-acl`: registering for macOS, Linux (logind), and Windows session notifications to lock on sleep/screen lock, concealing copied secrets from clipboard history/cloud sync, and invoking Touch ID / Windows Hello | `src/macos.rs`, `src/linux.rs`, `src/windows.rs`, `crates/unix-peer-cred/src/lib.rs`, `crates/win-pipe-acl/src/lib.rs` |
| `apps/desktop/src`, `apps/browser-extension/src` | 18,400 | Desktop React UI (Warm Paper/Obsidian themes, dedicated workspace views, inline `EntryEditor`, PQ status & key rotation, 2-of-2 verified update UI, `save_request` v3 approval) and Browser Extension `0.3.0` (Desktop mode, Track 1 phone-backed remote relay mode, Track 2 Zero Standing Key popup + `vault.html` standalone WASM workspace) | `apps/desktop/src/{App.tsx,ModalDialog.tsx,theme.tsx}`; `apps/browser-extension/src/background.ts` (zero `osm-wasm-vault` imports in Tier 1, reply validation, `servePasskey`), `relay-transport.ts`, `standalone-storage.ts`, `standalone-sync.ts`, `webauthn-prf.ts`, `content.ts`, `passkey-bridge.ts`, `passkey-page.ts` |
| `crates/mobile` | 10,500 | The phone apps' one interface to the shared code (UniFFI bindings for Kotlin and Swift): non-voting membership, biometric wrapping-key unlock (`unlock_for_biometric`, `unlock_with_key`), non-blocking background Raft grant submission, CRUD (logins, notes, cards, identities, write-only custom fields, tags), trash dismissal, FIDO CXF import/export, TOTP, password health, autofill/passkeys, Track 1 remote browser pairing/approval/revocation, and Android 2-of-2 release verification (`parse_android_release_list`, `verify_android_release_update`) | `src/fill.rs`, `src/lib.rs` (`unlock_for_biometric`, `unlock_with_key`, remote browser commands, `verify_android_release_update`), `src/runtime.rs` (`Control::submit_grants_in_background`, relay-join persistence after enrollment, `pending_import` cleared on lock) |
| `apps/mobile/android` | 17,700 | The Android app (Warm Paper/Obsidian themes, grouped `CardRows` detail cards, standalone Password Generator, structured cards & identities, custom fields, SAF FIDO CXF import/export, Remote browsers, Keystore `wrapping-key-v1` fast biometric unlock, opt-in `UpdateChecker.kt` 2-of-2 update verification with zero `REQUEST_INSTALL_PACKAGES`), autofill service, and Android 14+ Credential Manager provider | `BiometricUnlock.kt` (`wrapping-key-v1` + `LegacyPassword` migration + `ByteArray` zeroing), `UpdateChecker.kt` (`HttpsURLConnection`, 16 KiB sig cap, F-Droid/Obtainium/GitHub handoff), `VaultSession.kt` (deferred `passwordHealth()`, remote browser approval), `MainActivity.kt`, `autofill/*`, `passkey/*` |
| `apps/mobile/ios` | 8,600 | The iOS app (Warm Paper/Obsidian themes, grouped detail cards, standalone Password Generator, structured cards & identities, custom fields, document-picker FIDO CXF import/export, Remote browsers) and its AutoFill extension (passwords, inline sign-up password generation, iOS 17+ Passkeys, iOS 18+ text insertion, iOS 26.2+ save) | `App/Screens.swift`, `App/VaultModel.swift`, `Shared/BiometricUnlock.swift`, `Shared/Describe.swift`, `Shared/FillRequester.swift`, `AutoFill/CredentialProviderViewController.swift`, `AutoFill/FillModel.swift`, `AutoFill/FillView.swift` |

Everything else in the Rust workspaces forbids `unsafe`; those three crates
allow it only in their platform calls, and `crates/mobile` denies it in its
own code but holds the foreign function interface UniFFI generates, which
is made of it. Nothing writes a log, but for one line the generated iOS
bindings print (see the threat model).

## Trust boundaries in one paragraph each

**Disk.** A vault file holds ciphertext, signed revision headers, and
wrapped keys (256-bit symmetric Argon2id + XChaCha20-Poly1305). The password (Argon2id) or the recovery key unwraps a
per-device root key, which unwraps the rest. Since format 8 (Phase 10) a
seal under the root key covers which rows the file holds; rows a file
writer takes out or changes are reported at the next unlock. A file
writer can still roll the file back, whole or the sealed rows together with
their seal, without detection; that is a published risk. Beside the vault,
`control.sqlite3` stores the unencrypted Raft control log; since 2026-12-09
its epoch-key envelopes use hybrid post-quantum `OSK2` (X25519 + Cryspen
`libcrux-ml-kem` ML-KEM-768 via RFC 9180 HPKE PSK mode) with anti-downgrade
enforcement once a device registers its ML-KEM-768 key, eliminating the
sole classical asymmetric disk-side HNDL surface for newly sealed epochs. Opt-in desktop
biometric vault unlock (macOS Touch ID / Windows Hello, since 2026-12-02)
seals this device's password into `biometric-unlock.json` with
XChaCha20-Poly1305 under a random wrapping key kept in the OS keystore
(`org.opensecretmanager.biometric-unlock`, binding macOS
`evaluatedPolicyDomainState` in AAD); unlike phone hardware-gated keys, the
biometric check is enforced by the app process while the keystore protects
the wrapping key at rest. On Android (since `0.5.1`), biometric unlock seals
the 32-byte Argon2id-derived vault wrapping key (`wrapping-key-v1`, with
transparent `LegacyPassword` migration) inside hardware-backed Android
Keystore (`AUTH_BIOMETRIC_STRONG`), skipping Argon2id on biometric tap while
preserving offline Argon2id protection and automatically invalidating on
password changes. In the opt-in Tier 2 standalone browser extension
([ADR 0002](adr/0002-browser-extension-without-desktop.md)), the encrypted
`OSM-SV1` vault snapshot lives in `chrome.storage.local` (never
`chrome.storage.sync`) with optional WebAuthn PRF wrapping, explicitly trading
native OS filesystem isolation for browser-extension storage boundaries.

**Devices.** Every revision is signed by its device and verified against
the vault's authorized authors before it joins the history; anything else
is held for the owner. Which devices are authors—and each member's
post-quantum ML-KEM-768 recipient key, including the founder's—follows
signed enrollment, `RegisterPqKey`, `RotateKey`, and removal requests
committed by a majority of the voting devices. Raft itself is not
trusted for authority: its membership entries carry no signature.

**Network.** Members talk over TLS 1.3 with both certificates pinned in
committed membership, preferring RFC 10024 hybrid post-quantum key exchange
(`X25519MLKEM768`, Cryspen `libcrux-ml-kem` + `ring` X25519, since 2026-12-08)
with 1-RTT fallback to classical key exchange for earlier builds. Before authentication, frames are limited to 64 KiB
and to a time limit. Pairing binds both sides to a transcript whose short
code the owner compares. Since Phase 16 a device keeps several addresses
for each other (its VPN's, IPv6), and may reach them through a relay the
owner runs (`osm-relay`), which joins two connections by one-use tickets
and passes the devices' pinned TLS along: it sees which pins talk, when,
and how much, and can drop connections, but not read or pass for a
device. Its code, with a token that only admits to it, is kept in the
vault and in each device's peer store, sealed by the system's keystore
where there is one (since 2026-11-25) and otherwise unsealed. Since Phase
21, a version 2 invitation can carry that relay code so a new device can
join away from the inviter's networks; the joiner holds the relay in
memory while pairing and writes it to the peer store only once enrollment
completes. When `--ws-listen` is enabled (`relay-ws` feature), `osm-relay`
also bridges browser WebSocket binary frames (`<= 64 KiB`, CSWSH `Origin`
allowlist, rejecting Text frames with `1003`) to native TCP peers carrying
inner `X25519MLKEM768` pinned mTLS 1.3 (`osm-peer-tls`). The only other
outbound network feature is **Check for updates** (manual click, or an
opt-in 24-hour check, default OFF, on Desktop `0.4.1` and Android `0.5.1`,
[ADR 0003](adr/0003-verified-update-delivery.md)): it queries GitHub's
releases API over HTTPS, verifies both the offline hybrid
**Ed25519 + FIPS 204 ML-DSA-65** `release-manifest.json.sig` and the
GitHub Actions Sigstore SLSA v1/Rekor `.sigstore.json` provenance bundle in
`osm-update-verify`, and never downloads or installs silently (on Desktop,
user-triggered download verifies the streaming SHA-256 and re-hashes on disk
before locking the vault and handing off to the OS installer; on Android, it
hands off to F-Droid, Obtainium, or GitHub Releases with zero
`REQUEST_INSTALL_PACKAGES` permission).

**Browser.** The extension asks only when the owner presses its button; the
host relays and checks; the desktop app releases a login only when the
owner picks it in the app, for the page's exact origin (or another login
only after an explicit mismatch warning and confirmation), and only under
the unlock the choice was made in. On a sign-up or change-password page
(since 2026-12-03), the extension sends a `signup_request` (version 2,
falling back transparently to `fill_request` v1 on older apps) with any
`maxlength` cap; the desktop app generates a strong password (refusing
fields under 8 characters), saves a new login or updates an existing
exact-origin login's password first, and fills all visible new-password and
confirmation fields (`signup_reply`) without submitting the form. A card
goes to any `https` page the owner chooses it for, and to a frame of
another site only once the owner gave the extension access to all sites, a
switch off by default. On a top-level `https` contact or address form
(since 2026-12-03), the extension sends an `identity_request` (version 2)
naming only visible non-secret contact/address fields; the desktop app
releases only those requested non-secret fields (`identity_reply`) after
explicit choice and cooldown, and government ID numbers (SSN, passport,
license) are excluded by type and never autofilled. With access to all
sites on, a page can also start a request, for a
passkey, by calling WebAuthn while the owner is using it: the extension
takes it only from the page itself, with the origin the browser reports,
and the app signs only for a site the page is under, after the owner
chooses, verified by Touch ID, Windows Hello, or a password when the site
asks. Since `0.3.0` (`save_request` v3), non-intrusive login capture on form
submission or sign-up sends only the origin, username, and password to the
desktop app for explicit owner approval without interrupting page navigation.
The extension also supports two no-desktop modes
([ADR 0002](adr/0002-browser-extension-without-desktop.md)): Track 1 pairs
the browser directly with an Android or iOS phone over `osm-relay --ws-listen`
and WASM `X25519MLKEM768` pinned mTLS (`osm-wasm-bridge`, 4 MiB fixed linear
memory; `browsers.sqlite3` isolated from vault membership), and opt-in Track 2
loads `osm-wasm-vault` (80 MiB fixed memory, lazily confined to `popup.html`
and `vault.html` with zero bytes in `background.js`) for Zero Standing Key
autofill and unlocked-only non-voting Raft learner sync over `osm-relay --ws-listen`.

**Phones.** A phone runs the same shared code as a member without a vote,
locks when its app leaves the screen, and can keep its password behind the
phone's biometrics, which it asks for by itself when it shows the vault
locked, as the app comes back or a fill, save, or passkey screen opens,
though not after the owner's own Lock (Phase 19); on Android the owner can have it stay unlocked for 1,
5, or 15 minutes, an hour, or 4 hours after the app is left or the screen
turns off (a minute unless changed), though on a phone without a lock
screen the screen turning off locks it at once (2026-11-17). Its autofill fills only after the
owner unlocks and chooses on the app's own screen; on Android, while the
vault stays unlocked, the system's list under a field, or the keyboard's
strip, names the logins offered there, and choosing one fills it. That list is read without waiting for
the app's other calls (`VaultSession.offer`), so that going online or a sync cannot make it late: it
names nothing while the vault is locked, once a lock is asked for though not yet run, or once the time
it stays unlocked for has run out. On Android a page's domain is believed
only from a browser on Google's published list, checked by its signing
certificate, and Android does not say the page's port; any other app is
offered only logins the owner chose for it, and suggested those of a site
whose links Android verified for it. On iOS the system says who
asks; an app it names by nothing gets a choice the owner makes after a
warning. A save of what another app's form sent can change only the
password of a login that form could be filled with; anything else is a new
login, and nothing is written before the owner unlocks and chooses. On both
Android (Phase 19) and iOS AutoFill (since 2026-12-03), a sign-up or change
of password offers a strong password made with the owner's generator
settings: once the owner unlocks and chooses, it is written to the vault
before filling under the same `Requester` rules (a new login, or updating
the password of a login that form could be filled with, keeping the old one
in history). On Android 14 and later the app answers both passkey and
password (`TYPE_PASSWORD_CREDENTIAL`, since 2026-12-02) requests through
Android's Credential Manager with locked-vault zero-leakage: it signs a
browser's passkey client data only for a browser on Google's list, and for
any other app makes the client data for that app's own origin
(`android:apk-key-hash:`), after warning the owner the first time it asks
for a site's passkeys. On iOS 17 and later (since 2026-12-02), the AutoFill
extension likewise answers passkey registration and sign-in requests
(`ProvidesPasskeys`) with zero `ASCredentialIdentityStore` pre-registration
and strict fresh-unlock / biometrics-only / fail-closed vault-password user
verification.

## The evidence

- `scripts/check.sh --network --browsers` runs every check: formatting,
  lints with warnings as errors, Rust unit/integration/property tests
  across the vault, membership, pairing and sync (in process, between
  processes, and in desktop shells), browser link/host/broker, and desktop
  biometric sealing; the extension's headless Chromium and Firefox E2E
  tests (including sign-up/change-password generation and v1 fallback;
  Firefox skips one test of its own passkeys); and the dependency policy
  and advisory audits. Automated CI runs across all three desktop OSes on
  every push and pull request: `.github/workflows/ci.yml` (`ubuntu-22.04`
  and `macos-15`, including 90 Playwright WebKit desktop window tests) and
  `.github/workflows/windows.yml` (`windows-latest` MSVC build and tests,
  including the Windows named-pipe browser link), plus continuous fuzzing and
  advisory audits across all fifteen targets in
  `.github/workflows/fuzz.yml` (`ubuntu-22.04`: 3-shard AddressSanitizer corpus
  regression replay on every push/PR touching core crates or fuzz targets,
  twice-weekly scheduled 120s/target sharded coverage-guided fuzzing + Rust/npm
  advisory audits, and on-demand `workflow_dispatch`), multi-platform release
  builds with Sigstore SLSA v1
  provenance (`.github/workflows/release-desktop.yml`), and reproducible
  Android `apk-contents.sha256` CI attestation
  (`.github/workflows/attest-android.yml`). Headless Chromium and Firefox E2E
  suites cover Desktop native-host fill, Track 1 no-native-host remote fill
  (`e2e/remote-fill.mjs`), Track 2 standalone fill (`e2e/standalone-fill.mjs`),
  and Track 2 non-voting Raft learner sync (`e2e/standalone-sync.mjs`). With
  `--mobile` `scripts/check.sh` also runs the phone tests: the bindings in an
  iOS simulator and on an Android emulator, and the two apps' UI, AutoFill,
  and Credential Manager tests through the real shared code. With `--linux`
  it runs the desktop's Linux code in a container, and drives the real app
  there end to end. The fuzz targets are linted and audited every run; with
  `--fuzz` they also run, five minutes each by default.
- Frozen formats: files every build reads, in each crate's `fixtures/`.
- Property tests on every parser that takes outside input, and crash tests
  that kill a process writing to a vault (Phase 6a stop 2); coverage-guided
  fuzzing of fifteen targets over those parsers, `scripts/fuzz.sh` (including
  `import` across 9 formats including Proton Pass JSON/CSV and FIDO CXF +
  SHA-256/512 TOTP, `passkey_options` across browser JSON and iOS `from_parts`,
  `browser_messages` covering `signup_request` / `identity_request` v2 and
  `save_request` v3, `update_verify` covering hybrid PQ manifest +
  Sigstore/DER/SLSA verification, `attachments`, `vault_registry`, and
  `ssh_agent`), with minimized corpora kept in `fuzz/corpus/` and replayed
  under AddressSanitizer on every core/fuzz push and PR.
- The release scripts and the reproducibility check: see
  [release.md](release.md).

## What we would most like answered

1. Is any secret disclosed to a party the threat model excludes: to a device
   that was removed, to a page other than the login's exact origin, or to
   the window of the desktop app?
2. Can a device that was never enrolled, or was removed, get its revisions
   accepted or be given a key, by any sequence of Raft entries, requests,
   or sync messages? (A property test found one such path in Phase 6a and
   it was fixed; see `is_enrolled`.)
3. Are the AAD and signature domains in `crypto.rs` and `biometric.rs`
   enough to keep values from one place being accepted in another?
4. Is the pairing transcript and its six-digit code a sound way to bind the
   two devices, given that the owner compares it by eye?
5. Is anything in the frozen formats a mistake that will be costly to keep?
6. On the phones, is it sound to believe a page's domain from the browsers
   on Google's list, and to let the owner pick a login for an app that
   cannot be checked against its address?
7. Is the relay sound as a party that sees only TLS between devices: its
   tickets travel in the clear, its token lives in the vault and in each
   peer store, and a removed device keeps the token until the owner makes
   a new one?
8. Are passkeys sound as kept here: their keys in the vault, synced and
   backed up as passwords are; user verification claimed only when the
   owner was verified in that request; a site's passkeys given only to
   pages under it, by the public suffix list; a counter of 0; on Android, a
   browser's client data signed only for a browser on Google's list; and on
   iOS, `ProvidesPasskeys` with zero `ASCredentialIdentityStore`
   pre-registration and 60-second fresh-unlock / biometrics-only /
   fail-closed vault-password UV?
9. With the extension's access to all sites turned on, can a page, a frame
   in it, or another site get a passkey signed, or a card's fields, that
   the owner did not choose for it?
10. On Android, desktop browsers, and iOS AutoFill, can a sign-up or
    change-password form, by how it names or hides its fields, get a
    generated password filled where the owner would not see it, or update
    a login's password that the owner did not mean to change?
11. For opt-in desktop biometric vault unlock (`biometric-unlock.json` + OS
    keystore wrapping key + macOS `evaluatedPolicyDomainState` AAD), is the
    threat-model boundary and automatic invalidation sound given ad-hoc
    macOS signing and unpackaged Windows binaries?
12. For the hybrid post-quantum layer built on Cryspen's pure-Rust
    `libcrux-ml-kem` (`X25519MLKEM768` RFC 10024 TLS 1.3 in `vault-peer/src/pq.rs`,
    `OSK2` X25519 + ML-KEM-768 RFC 9180 HPKE PSK mode in `vault-sync/src/hpke_keys.rs`,
    `RegisterPqKey`/`RotateKey` and `OSK2` anti-downgrade in `vault-membership/src/state.rs`,
    and pairing wire v3 in `vault-peer/src/pairing.rs`), are the domain
    separations, deterministic `(d, z)` key derivation from `recipient_secret`,
    `psk_id`/AAD bindings, FIPS 203 public-key modulus checks, and `Traced`
    verification free from downgrade, confusion, or key-substitution flaws?
13. For the no-desktop browser extension modes ([ADR 0002](adr/0002-browser-extension-without-desktop.md)):
    is `osm-peer-tls` sans-IO `X25519MLKEM768` mTLS sound; does `browsers.sqlite3`
    keep Track 1 paired browsers strictly isolated from vault membership and
    control-plane authority; does `osm-relay --ws-listen` prevent CSWSH and
    frame-smuggling; and in opt-in Track 2 (`osm-wasm-vault`), does the
    non-voting `RaftLearner` enforce `voting == false`, `Traced` verification,
    and mandatory `OSK2` without exposing raw `LearnerNetworkState` to JS or
    breaking Tier 1's zero-`osm-wasm-vault` `background.js` isolation?
14. For 2-of-2 verified update delivery ([ADR 0003](adr/0003-verified-update-delivery.md),
    `crates/update-verify`): are the hybrid **Ed25519 + FIPS 204 ML-DSA-65**
    signature verification (`libcrux-ml-dsa`), strict duplicate-key JSON
    rejection, zero-dep ASN.1 DER Fulcio SAN/OID extraction, RFC 6962 Rekor
    inclusion & checkpoint checks, GitHub-only redirect allowlist, and Desktop
    TOCTOU re-hash + lock-before-handoff free from bypass or downgrade flaws?

## What is known to be missing

The full list is the right-hand column of the delivery matrix in
[implementation-status.md](implementation-status.md). In short: no outside
review until this one; macOS and Windows packages are not signed with a
paid vendor identity (no Apple notarization, no Windows Authenticode);
coverage-guided fuzzing runs via 3-shard ASan corpus regression replay on every
core/fuzz push and PR plus a twice-weekly CI schedule
(`.github/workflows/fuzz.yml`, 120s/target across all fifteen targets with
minimized corpora in `fuzz/corpus/` and corpus-update artifacts) and on request,
rather than continuously 24/7 (OSS-Fuzz); the native lifecycle locks were tried
for real on macOS for a screen lock and a sleep (Phase 14), and after a screen
saver and a user switch the app was found locked without saying by what
(Phase 15), on Linux only in a container, and on Windows session locking,
clipboard history/cloud exclusion, Credential Manager rollback counts, and
Windows Hello prompts are implemented and built/tested in CI
(`.github/workflows/windows.yml`) but not yet manually tried on a physical
Windows desktop; live interactive Touch ID prompts on a packaged macOS
`.app` (for vault unlock and passkeys) were not driven by an automated
test; the backup screens and the system's file dialogs were driven in the
real app only on Linux; the desktop app (`desktop-v0.6.0`,
macOS/Linux `.deb` & `.AppImage`/Windows, 2-of-2 hybrid PQ signed release), browser
extension (`0.3.1` live on both Chrome Web Store and Firefox Add-ons),
and signed Android APK (`android-v0.7.0`, GitHub Releases with byte-for-byte
CI `attest-android.yml` parity across 542 entries and 2-of-2 hybrid PQ signed
manifest; offered to F-Droid via `fdroiddata!57672`, reopening after
`2026-12-30` for F-Droid's 3-month rule; `0.5.1` instant biometric unlock
verified on the owner's physical phone) are released, while the iOS app has no
release and has run only in a simulator (live Safari/app WebAuthn passkeys and
physical-camera QR scans on iPhone and Android remain untested on real
phones); portable FIDO CXF 1.0 JSON export and import are implemented across
`vault-core`, Desktop, Android (SAF), and iOS (document picker), while
encrypted FIDO CXP protocol transfer is not yet implemented; live hardware
WebAuthn PRF (Touch ID / Windows Hello / YubiKey) in Track 2 and hosted
public-internet `osm-relay --ws-listen` trials remain unrun; and live in-app
**Check for updates** 2-of-2 verify, lock, and `.dmg` handoff passed end to end
on macOS Apple Silicon (`0.4.1 -> 0.6.0`, key `f237ce5adafd7d75`, Rekor
`#4410734515`), while live Windows, Linux, and Android handoffs remain unrun.
