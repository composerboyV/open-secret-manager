# Native SSH Agent without plaintext key export

Status: accepted (implementing), 2026-12-15.

## Context

Developers who store SSH private keys on disk (`~/.ssh/id_ed25519`) face two competing hazards: unencrypted keys are readable by any local process under the same user account, while passphrase-protected keys require repeated re-typing or a long-lived `ssh-agent` holding decrypted keys silently in RAM until logout. Meanwhile, Open Secret Manager already maintains an encrypted, peer-synced, multi-vault store with explicit user approval for browser autofill and passkey ceremonies (`docs/threat-model.md`).

Supporting SSH keys and a native SSH Agent directly inside Open Secret Manager Desktop lets owners keep SSH keys encrypted in their vault, sync them across their own devices (including multi-vault separation between personal and work SSH keys per [ADR 0005](0005-multi-vault-workspaces.md)), and sign SSH logins and Git commits (`SSHSIG`) directly inside the Rust vault process without ever writing private key files to disk or exposing private keys to WebView JavaScript or mobile UI state.

## Options

- **Store raw PEM keys in Secure Notes and copy/paste to `~/.ssh/`.** Zero new code, but forces plaintext private keys onto the filesystem and defeats the zero-plaintext boundary.
- **Add a new `ItemKind::SshKey` variant and support Ed25519, ECDSA, and RSA.** Clean enum semantics, but breaks backward deserialization on earlier deployed builds (`Desktop 0.5.0`, `Android 0.6.0`, `iOS 0.6.0`, `Extension 0.3.1` have no catch-all `ItemKind` variant) and requires adding a new external RSA dependency with a wider timing-attack surface.
- **Auto-sign silently whenever a vault is unlocked (1Password/macOS `ssh-agent` default).** Maximum convenience, but violates OSM's zero-silent-release principle: any process under the same user account could silently sign SSH logins or Git commits while the vault is unlocked.
- **Backward-compatible `Item::ssh_key: Option<SshKey>` (`Ed25519` + `ECDSA-P256` reusing existing crates, zero new dependencies) + opt-in Desktop SSH Agent with explicit approval modal and optional bounded grace grant.** The one chosen.

## Decision

1. **Zero-dependency cryptographic scope and backward-compatible vault model (`crates/vault-core/src/ssh.rs`).**
   - Support **`ssh-ed25519`** (`ed25519-dalek`, already pinned) and **`ecdsa-sha2-nistp256`** (`p256`, already pinned) with **zero new external dependencies** and `#![forbid(unsafe_code)]`.
   - Store the key in an optional field `ssh_key: Option<SshKey>` on `Item` (`#[serde(default, skip_serializing_if = "Option::is_none")]`, typically on `ItemKind::SecureNote` or `ItemKind::Login`). Items without an SSH key serialize byte-identically to earlier builds, and earlier builds (`0.5.0`/`0.6.0`) preserve `ssh_key` intact inside `Item::unknown_fields` on sync and edit.
   - `SshKey` stores algorithm, raw private key bytes (zeroized on `Drop`, redacted in `Debug`, never sent to WebView JS or mobile UI), canonical SSH wire public key blob, `SHA256:...` fingerprint, comment, and creation timestamp.
   - Support **generating** fresh Ed25519 / ECDSA-P256 keys inside Rust and **importing** unencrypted `openssh-key-v1` PEM files or PKCS#8 P-256/Ed25519 keys. Passphrase-protected OpenSSH keys fail closed with an actionable message directing the owner to strip the passphrase locally first (`ssh-keygen -p`) or generate a fresh key inside OSM (avoiding hand-rolled Blowfish/bcrypt or new dependencies).

2. **Opt-in Desktop SSH Agent server and local IPC security (`apps/desktop/src-tauri/src/ssh_agent.rs`).**
   - **Default OFF:** Disabled by default in Settings (`ssh_agent_enabled: false` in `settings.json`, omitted when `false` to preserve frozen `settings.json` fixtures). No extra socket or named pipe exists unless the owner turns it on.
   - **OS-authenticated local transport:**
     - **macOS & Linux:** Unix domain socket in an owner-only `0700` directory (`<data_dir>/agent.sock`, mode `0600`), verifying peer UID equals current process UID via `osm-unix-peer-cred` on every connection.
     - **Windows:** Named pipe `\\.\pipe\osm-ssh-agent` secured with a current-user SID DACL via `osm-win-pipe-acl` (compatible with Windows OpenSSH `IdentityAgent //./pipe/osm-ssh-agent`).
   - **Protocol subset (`draft-miller-ssh-agent`):** Implement strictly read/sign operations:
     - `SSH_AGENTC_REQUEST_IDENTITIES` (`11`) → returns public keys across **all currently unlocked vault slots** (`ADR 0005`). Locked vault slots return zero keys and leak no metadata.
     - `SSH_AGENTC_SIGN_REQUEST` (`13`) → verifies signature flags (for `ecdsa-sha2-nistp256` and `ssh-ed25519`, flags must be `0`), locates the matching key across unlocked slots, enforces approval policy, signs inside Rust, and returns `SSH_AGENT_SIGN_RESPONSE` (`14`).
     - All mutation/forwarding/extension opcodes (`ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`, `UNLOCK`, `EXTENSION`) return `SSH_AGENT_FAILURE` (`5`). Maximum wire frame size capped at **256 KiB** and per-request timeout bounded at **60 seconds**.

3. **Explicit approval UX with optional bounded grace grant.**
   - Every `SSH_AGENTC_SIGN_REQUEST` inspects the sign payload to present human-readable context in the Desktop approval modal:
     - Standard SSH publickey authentication (`session_id || byte(50) || username || "ssh-connection" || "publickey" || ...`) → displays **`SSH login as <username>`**.
     - OpenSSH `SSHSIG` (`"SSHSIG" || namespace || ...`, e.g. `git`) → displays **`Git / SSH signature (<namespace>)`**.
     - Any other payload → displays **`SSH signature request`** with a warning that the request format was not recognized.
   - The Desktop modal identifies the **vault badge**, **item title**, **key algorithm & `SHA256:` fingerprint**, and **parsed operation**, and offers:
     - **Approve once** (default primary action)
     - **Approve & allow this key for 10 minutes** (optional in-RAM grant bound to `(slot_id, item_id, unlock_session, fingerprint)`)
     - **Deny** (returns `SSH_AGENT_FAILURE` immediately)
   - All in-RAM grace grants and pending requests are **immediately cleared and denied** whenever the vault locks, the computer sleeps/locks/switches users, or the owner turns off SSH Agent.

4. **Mobile (Android & iOS) and Track 2 Browser Extension boundary.**
   - Phones and browser extensions do not expose an `SSH_AUTH_SOCK` listener.
   - Android, iOS, and Track 2 standalone extension display non-secret SSH key metadata (algorithm, `SHA256:` fingerprint, comment, and full `authorized_keys` public key line) with one-click **Copy public key**, while keeping private key bytes strictly sealed inside Rust and preserved across edits.

## What it does not give

- **RSA (`ssh-rsa`, `rsa-sha2-256/512`) or SK hardware-token keys (`sk-ssh-ed25519`).** Deliberately omitted to avoid new external crypto dependencies and legacy RSA surfaces.
- **Importing passphrase-encrypted OpenSSH private keys directly.** ~~Avoids implementing or depending on `bcrypt-pbkdf` / Blowfish.~~ *(Amended 2026-12-16, Issue #55: added pure-Rust `#![forbid(unsafe_code)]` OpenBSD `bcrypt_pbkdf` in `crates/vault-core/src/ssh_kdf.rs` with zero new external Cargo dependencies, reusing already-pinned `aes`, `ctr`, `aes-gcm`, `chacha20`, `poly1305`, and `sha2` to decrypt `aes256-ctr`, `aes256-gcm@openssh.com`, and `chacha20-poly1305@openssh.com` OpenSSH private keys with bounded rounds `<= 4096` and write-only Desktop passphrase prompts.)*
- **Agent forwarding isolation (`session-bind@openssh.com`).** Forwarding the local OSM agent socket to an untrusted remote host is discouraged; OSM's per-request approval modal warns on every remote signing attempt, but does not parse OpenSSH hostbound `session-bind` extensions in v1.
- **Protection against compromised processes during an active 10-minute grace window.** Choosing "Approve once" (the default) avoids any silent signing window; choosing the optional 10-minute grace window trades per-sign prompts for convenience for that single key until expiry or lock.

## Milestones and verification

- **M1 — Core SSH key model, crypto, OpenSSH import, and fuzz target (`crates/vault-core/src/ssh.rs`, `fuzz/fuzz_targets/ssh_agent.rs`):** `SshKey` + `SshKeyAlgorithm` (`Ed25519`, `EcdsaP256`), key generation, unencrypted `openssh-key-v1` + PKCS#8 import, `authorized_keys` formatting, `SHA256:` fingerprint, SSH wire signing + verification, payload classification (`userauth` / `SSHSIG` / raw), `unknown_fields` backward compatibility, and zeroize/redaction tests.
- **M2 — Desktop SSH Agent server, IPC, Settings, and approval UX (`apps/desktop`):** opt-in Settings toggle + one-click `IdentityAgent` / `SSH_AUTH_SOCK` copy, Unix socket (`0600` + `osm-unix-peer-cred`) & Windows named pipe (`osm-win-pipe-acl`), multi-vault key lookup, Desktop approval modal + optional 10-minute per-key RAM grant cleared on lock/away, item editor Generate/Import/Remove SSH key UX, `en`/`ko` localization, live `ssh-add -L` / wire round-trip test, and Playwright WebKit tests.
- **M3 — Mobile & Track 2 Extension public-key display (`crates/mobile`, `apps/mobile/{android,ios}`, `crates/wasm-vault`, `apps/browser-extension`):** expose `SshKeySummary` (never private keys) across UniFFI & WASM, render SSH key section with Copy Public Key on Android, iOS, and Track 2 extension, and preserve SSH keys intact across edits.
