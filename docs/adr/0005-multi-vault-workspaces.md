# Cryptographically isolated multi-vault workspaces with simultaneous unlock

Status: accepted (implemented M1–M4), 2026-12-14.

## Context

Open Secret Manager currently assumes a single vault per device stored directly in the application data folder (`<data_dir>/vault.sqlite3`, `peers.sqlite3`, `control.sqlite3`, `invitations.sqlite3`, `backups.json`, and `biometric-unlock.json`). All enrolled devices in that vault share one `vault_id`, one Raft membership control plane, one recovery key (`OSM-RK1-…`), and read/write access to every item.

That single-vault model works well for one owner's personal devices, but breaks down for two common real-world trust boundaries:

1. **Personal vs. work separation.** An owner wants a work laptop to access *only* work credentials (never personal banking, passkeys, or IDs), while their personal phone or home computer accesses both personal and work vaults seamlessly.
2. **Personal vs. shared family vault.** Two mutually trusted family members want a shared household vault (utilities, streaming, travel documents) synced across both of their phones and computers while keeping each person's personal vault strictly private.

Logical tags or collections inside one vault cannot enforce either boundary because every enrolled device receives the vault's epoch keys and full encrypted revision log.

## Options

- **Logical collections / workspaces inside a single vault.** Simple UI switcher and zero extra Raft nodes or passwords, but every enrolled device holds the decryption keys to every collection—impossible to isolate a work laptop or share a family vault without exposing personal secrets.
- **Independent vaults with lock-on-switch (at most one vault unlocked in RAM).** Strictly limits decrypted key material to one vault at a time, but forces owners who use personal and work sites side-by-side to switch vaults and re-authenticate repeatedly throughout the day.
- **Independent vaults with per-member RBAC inside each vault.** Adds read-only/admin roles inside shared vaults, but substantially widens the Raft control-plane, revision-signature, and threat-model complexity beyond OSM's owner-trusted membership model.
- **Cryptographically isolated independent vaults (max 8 per device) with simultaneous per-vault unlock, unified autofill across unlocked vaults, zero cross-vault network linkage, and zero-plaintext cross-vault move/copy.** The one chosen.

## Decision

Support multiple independent vaults on Desktop, Android, and iOS while preserving zero-migration compatibility for existing single-vault installations and zero cross-vault cryptographic or network linkage:

1. **Cryptographic and network isolation (shared-nothing per vault).**
   - Each vault is a completely independent `vault_id` with its own local device password, `OSM-RK1-…` recovery key, encrypted backup files, Raft membership control plane (`control.sqlite3`), enrolled device set (`peers.sqlite3`), optional `osm-relay` code, and attachment store (`ADR 0004`).
   - Each vault maintains its own independent TLS transport identity (`org.opensecretmanager.transport-key` already keys entries per transport key name), independent `DeviceId`, independent `rows-seen` checkpoint (`org.opensecretmanager.rows-seen` already keys entries by hex `device_id`), and independent biometric wrapping key (`org.opensecretmanager.biometric-unlock` on Desktop already binds `(version, vault_id, device_id, random_account)`; Android Keystore aliases and iOS Keychain `account` tags become slot-scoped while preserving existing default-vault aliases).
   - **Zero cross-vault network linkage:** Each vault runs its own `MemberEndpoint` and optional relay client connection. A work peer or work `osm-relay` never observes a shared TLS certificate, device ID, or metadata linking it to the owner's personal or family vault.
   - **Hard per-device cap:** At most **8 vaults per device**, bounding open SQLite handles, listening sockets, background Raft heartbeats, and mobile battery consumption.
   - **Existing Raft trust model unchanged:** Inside each vault, all enrolled devices remain mutually trusted peers under OSM's existing Raft membership model (no intra-vault RBAC; non-voting devices such as phones or family phones participate without disrupting quorum).

2. **Zero-migration on-disk layout (`vaults.json`).**
   - Existing single-vault files at `<data_dir>/vault.sqlite3` (and its sibling files) stay **in place untouched** as the built-in primary slot (`slot_id = "default"`), avoiding any risky file migration on upgrade.
   - Each additional vault lives in an isolated `0700` directory `<data_dir>/vaults/<slot_id>/` (random 16-hex-digit `slot_id`) containing its own `vault.sqlite3`, `peers.sqlite3`, `control.sqlite3`, `invitations.sqlite3`, `attachments/`, `backups.json`, and `biometric-unlock.json`.
   - A small non-secret registry `<data_dir>/vaults.json` (written atomically via random `.tmp` + `sync_all` + `rename`, `0600`) stores per-slot display metadata only (`slot_id`, user-chosen `name` ≤ 64 chars, `badge_color`, `created_at`, `order`). If `vaults.json` is absent, the app treats `<data_dir>/vault.sqlite3` as a single `"Personal"` default slot, preserving 100% backward compatibility.

3. **Independent per-vault unlock, simultaneous open sessions, and lock-all invariants.**
   - Multiple vaults may be unlocked simultaneously in memory so owners can move between personal and work vaults without repeatedly re-entering passwords.
   - **Per-vault independent unlock:** Unlocking always targets one explicit vault chosen by the owner (entering that vault's device password or authenticating that vault's Touch ID / Face ID / Fingerprint / Windows Hello key). There is no "master password across vaults" and no automatic bulk unlock on startup—so an owner sharing their screen during work can unlock *only* their Work vault while Personal stays sealed.
   - **Unified lock-all safety:** Auto-lock idle timeout, OS sleep/screen-lock/away events, and the topbar **Lock all** button lock and zeroize **every** unlocked vault simultaneously (and clear any copied secret from the clipboard). An individual vault can also be locked explicitly from the vault switcher (`Lock this vault`).

4. **Unified autofill, explicit save target, and zero-plaintext cross-vault move/copy.**
   - **Unified autofill (Desktop browser link, Track 1 remote phone fill, Android Autofill/CredentialManager, iOS AutoFill):** Fill and passkey queries search **all currently unlocked vaults** and present matching candidates tagged with a clear **`[Vault name]`** badge (e.g., `GitHub · Personal` vs. `GitHub · Work`). If one or more configured vaults on the device are locked, the approval UI shows a quiet hint (*"1 locked vault not searched"*) without leaking vault contents.
   - **Browser extension stays vault-agnostic:** Neither the native-messaging protocol (`crates/browser-link`) nor Track 1 remote browser messages ever expose vault names, counts, or slot IDs to the browser extension or web pages.
   - **Explicit target vault on save (`save_request` v3, sign-up, and passkey creation):** Desktop and mobile approval dialogs display a clear **Vault selector** (defaulting to the currently selected unlocked vault) so the owner confirms *which* vault receives the new login or passkey before writing.
   - **Zero-plaintext cross-vault Move / Copy:** Between any two unlocked vaults on the same device, the owner can copy or move an item (logins, TOTP, cards, identities, notes, passkeys, and ADR-0004 attachments). Rust decrypts from the source vault and re-authors a fresh signed item (and fresh `K_att` attachment blobs) directly into the destination vault without ever sending secrets across the WebView/UI bridge; **Move** additionally soft-deletes the source item into the source vault's Recently deleted list.

5. **Device lifecycle and Track 2 boundary.**
   - **Desktop:** Can create new independent vaults, join an existing vault via `OSM-PAIR1-…`, restore a backup into a new vault slot, rename/recolor a slot, or remove a local vault slot (with explicit confirmation and optional archive preservation).
   - **Mobile (Android and iOS):** Can join up to 8 independent vaults via QR/text invitations from a computer and manage/switch/remove them locally, keeping the existing rule that vaults are created on a computer.
   - **Track 2 standalone browser extension (`osm-wasm-vault`):** Remains single-vault per [ADR 0002](0002-browser-extension-without-desktop.md) to keep the browser-only fallback tier minimal.

## What it does not give

- **Intra-vault role-based access control (RBAC).** Every enrolled device inside a given vault can still read and write all items in that vault; isolation is strictly *between* vaults, not between folders inside one vault.
- **Automatic multi-vault backup in one file.** Because each vault has an independent `vault_id` and `OSM-RK1-…` recovery key, each vault continues to produce its own independently encrypted backup file and backup-age reminder.
- **Cross-vault unified revision history.** Moving an item from Vault A to Vault B creates a newly authored item in Vault B rather than transferring Vault A's signed DAG history or author identities.
- **Multi-vault support in Track 2 standalone browser mode.** Browser-only WASM mode remains a single-vault fallback; Desktop-linked and Track 1 phone-backed browser modes gain full multi-vault autofill automatically.

## Milestones and verification

- **M1 — `VaultRegistry` & multi-slot core/mobile runtime (`crates/vault-core`, `apps/desktop/src-tauri`, `crates/mobile`):** **Implemented and verified.** Added `VaultRegistry` (`vaults.json`, max 8 slots, zero-migration `"default"` slot, `0700` per-slot `<data_dir>/vaults/<slot_id>/` directories, symlink refusal, atomic `0600` writes), refactored Desktop `AppState` (`workspaces.rs`) and `osm-mobile` to manage independent per-slot runtimes (`Vault`, `Network`/Raft control node, `BiometricUnlock`, `RowsSeen`, `BackupStore`, `AttachmentStore`), and enforced unified lock-all on idle/sleep/away/exit alongside per-vault lock (`lock_vault_slot`).
- **M2 — Unified multi-vault autofill, save target & zero-plaintext Move/Copy (`crates/vault-core`, `apps/desktop/src-tauri`, `crates/mobile`):** **Implemented and verified.** Aggregated login/card/identity/passkey matches across all simultaneously unlocked slots with `(slot_id, vault_name, vault_color)` attribution and quiet `locked_vault_count` hint, added explicit destination slot selection on `save_request` / sign-up / passkey creation, implemented Rust-direct zero-plaintext `Vault::copy_item_to` / `Vault::move_item_to` (re-encrypting ADR-0004 attachments under the destination `vault_id` and fresh `K_att`, dead-lock-safe canonical lock ordering in `osm-mobile`), and preserved zero changes to `crates/browser-link` and `crates/vault-browser` so the browser wire protocol leaks zero vault metadata.
- **M3 — Desktop UI & Playwright E2E (`apps/desktop`):** **Implemented and verified.** Added sidebar vault switcher (`VaultSlotSummary` chips with per-vault lock/unlock indicators, Create / Rename / Recolor / Lock-one / Remove slot flows, `Lock all` topbar action when multiple slots are unlocked), `[Vault name]` badges + quiet locked-vault hint + `"Save to vault"` selector in fill/save/passkey modals, cross-vault Move/Copy dialog, full `en`/`ko` localization, and 4 Playwright WebKit E2E tests (`apps/desktop/window/multi-vault.test.mjs`; 85/85 desktop window tests passing).
- **M4 — Android & iOS multi-vault UI & Autofill (`apps/mobile/{android,ios}`):** **Implemented and verified (compile + unit tests; physical-device UI walkthrough pending).** Scoped mobile biometric Keystore/Keychain keys by `slot_id` (preserving legacy `"default"` aliases for zero-migration upgrade), added vault switcher strips, Settings `Vault workspaces` management, multi-vault QR/text join, cross-vault Move/Copy dialogs, unified lock-all, `[Vault name]` badges + quiet locked-vault hints + explicit `"Save to vault"` selectors across Android Autofill / CredentialManager / Track 1 Remote Browser and iOS AutoFill, full `en`/`ko` localization (`scripts/check-i18n.test.mjs` 4/4), Android Gradle debug/test Kotlin compilation, and iOS Simulator 5-target `build-for-testing` + `UnitTests` (12/12 passed).
