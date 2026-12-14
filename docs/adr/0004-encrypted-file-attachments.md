# Bounded encrypted file attachments without exposing plaintext to UI state

Status: proposed (design agreed, implementation pending M1–M4), 2026-12-14.

## Context

Open Secret Manager currently stores structured text records (`login`, `secure_note`, `card`, and `identity`), TOTP secrets, custom fields, and P-256 passkeys inside signed, version-2 item revisions in `vault.sqlite3` (`docs/formats.md`). Owners increasingly also need to store small binary or file-shaped secrets alongside those records—such as SSH private keys, TLS/PGP certificates, software licenses, recovery-code PDFs, and government ID or passport scans—without falling back to cloud drives or unencrypted local folders.

Adding file attachments directly to Open Secret Manager raises four tensions against the existing architecture:

1. **Append-only revision history and Format 8 row seal.** Every row in `revisions` is immutable and covered by `vault_meta.row_seal`. Embedding raw file bytes inside `Item` JSON would duplicate multi-megabyte payloads on every title, note, or password edit and permanently inflate `vault.sqlite3`, `PRAGMA integrity_check`, Sync v2 exchanges, and backups.
2. **Strict zero-plaintext UI boundary.** `docs/threat-model.md` and `ROADMAP.md` prohibit stored secrets from crossing into WebView JavaScript or mobile UI state. Rendering arbitrary PDFs or images inside WebView would also introduce browser/parser attack surface on sensitive files.
3. **Peer-to-peer availability without a central cloud.** Devices sync directly over LAN, VPN, or an owner-run `osm-relay` (with `BRIDGE_MAX_BYTES = 1 GiB` and `BRIDGE_IDLE_TIMEOUT = 300s`). When a computer is asleep or powered off, a phone still needs offline access to important attached documents (e.g., passport scans or recovery PDFs).
4. **Bounded memory and DoS defense.** Sync v2 frames default to 4 MiB (`MAX_CIPHERTEXT_BYTES = 16 MiB`), `osm-wasm-vault` (Track 2 standalone browser extension) runs inside a fixed 80 MiB WebAssembly linear memory heap, and `OSM-BACKUP` v4 parses a single JSON payload in memory.

## Options

- **Inline Base64 inside `Item` JSON (small files only, e.g. ≤ 512 KiB).** Zero wire or backup schema changes, but +33% Base64 overhead, permanent duplication on every item edit in append-only `revisions`, and inability to store typical ID scans or PDFs.
- **Immutable chunked blob items inside `revisions`.** Reuses Sync v2, Format 8 `row_seal`, and Backup v4 without a separate blob store, avoiding duplication on item edits—but deleted attachments can never reclaim local disk space or quota, and every learner (including 80 MiB Track 2 WASM) must absorb all blob traffic.
- **Model A — Content-addressed separate encrypted blob store with lightweight descriptors inside `Item`, streaming backup v5, pull-only unlocked blob sync, and zero-plaintext save/copy consumption.** The one chosen.

## Decision

Store encrypted attachment bytes outside `revisions` in a bounded, streaming, content-addressed blob store while keeping cryptographic authority (per-attachment key, integrity digest, filename, and size) inside the signed `Item` revision:

1. **Data model and backward compatibility (`AttachmentDescriptor` in `Item`).**
   - Add an optional `attachments` array to `Item` (omitted when empty so items without attachments serialize identically to existing frozen fixtures). Older builds from Phase 8 onward preserve unknown `Item` fields on edit without losing attachment references.
   - Each `AttachmentDescriptor` contains:
     - `id`: random 16-byte `attachment_id` encoded as 32 lowercase hex characters.
     - `filename`: sanitized single-segment UTF-8 basename, 1 to 255 bytes (rejecting `/`, `\`, NUL, ASCII control characters, `.` and `..`).
     - `mime_type`: optional bounded ASCII media type (≤ 128 bytes, e.g. `application/pdf`, `image/jpeg`, `text/plain`).
     - `plaintext_size`: exact unencrypted byte length (`u64`, `0..=10_485_760`).
     - `chunk_size`: fixed `262_144` (256 KiB).
     - `chunk_count`: exact number of encrypted chunks (`u64`, at least 1 so empty 0-byte files still have one authenticated final chunk).
     - `ciphertext_sha256`: 32-byte hex SHA-256 digest over the complete encrypted blob stream.
     - `key`: fresh random 32-byte per-attachment data key `K_att` (base64url unpadded). Because `K_att` lives inside the encrypted `Item` revision under `epoch_key`, a device removed before an attachment is added cannot unwrap `K_att` even if it obtains raw blob ciphertext.
     - `created_at`: Unix timestamp (seconds) from the authoring device.
   - Because `Item` only holds descriptors (~250 bytes each), editing an item's password, username, notes, or tags never duplicates attachment bytes in append-only `revisions`, and Format 8 `row_seal` remains unchanged.

2. **Hard resource bounds (fail closed).**
   - Maximum plaintext size per attachment: **10 MiB** (`10_485_760` bytes).
   - Maximum attachments per item: **16**.
   - Maximum total encrypted blob storage per vault (live heads + Recently deleted heads): **512 MiB**.
   - Fixed streaming chunk plaintext size: **256 KiB** (`262_144` bytes), keeping encryption, decryption, sync, and backup RAM usage O(1) (~1 MiB working set).

3. **Cryptographic construction (zero new dependencies).**
   - Reuses existing pinned primitives (`chacha20poly1305::XChaCha20Poly1305`, `hmac`, `sha2`, `getrandom`, `zeroize`).
   - Per-attachment chunk key and deterministic 24-byte chunk nonces are derived with explicit domain separation:
     - `chunk_key = HMAC-SHA256(K_att, "osm-attachment-chunk-key-v1\0" || vault_id || attachment_id)`
     - `chunk_nonce(i) = HMAC-SHA256(K_att, "osm-attachment-chunk-nonce-v1\0" || vault_id || attachment_id || be64(i))[..24]`
     - Fresh 256-bit `K_att` per attachment + strictly unique `chunk_index` guarantees zero nonce reuse without storing per-chunk nonces on disk.
   - Each chunk `i` is sealed with XChaCha20-Poly1305 using AAD:
     - `"osm-attachment-chunk-v1\0" || vault_id (32B) || attachment_id (16B) || be64(chunk_index) || be64(chunk_count) || is_final (1B)`
     - This blocks chunk reordering, truncation, extension, cross-attachment splicing, and cross-vault replay.
   - Overall integrity digest stored in the descriptor:
     - `ciphertext_sha256 = SHA-256("osm-attachment-blob-v1\0" || be64(chunk_count) || ct_0 || ... || ct_{n-1})`
     - Every chunk is verified against both its AEAD tag and `ciphertext_sha256` before committing to local storage or streaming plaintext output.

4. **On-disk storage and garbage collection.**
   - `vault.sqlite3` holds no file bytes, keeping unlock `PRAGMA integrity_check` and `row_seal` verification fast.
   - Encrypted blobs live in a sibling `0700` directory `attachments/` as `<attachment_id>.osmblob` (`0600`, written atomically via `attachments/.part/<id>.<rand>.tmp` + `sync_all` + `rename`; stale `.part/` files are swept on startup/lock).
   - **Retention and GC:** Blobs referenced by any **live head** or **Recently deleted (Trash) head** are retained and replicated. Once an attachment is removed from all live/trash heads (or an item is dismissed from Trash / `empty_trash`), local GC reclaims the `.osmblob` file and frees quota. Historical `revisions` remain append-only; restoring a past version whose blob was pruned succeeds and marks that attachment cleanly as *pruned from local storage*.
   - **Conflict resolution:** When concurrent revisions modify an item's attachment list, the conflict resolver displays added/removed attachment names and sizes per version so the owner never drops a file unknowingly.

5. **Device replication and locked-vault sync boundary (`osm-blob-sync-v1\0`).**
   - **Desktop and Mobile (Android/iOS):** Full automatic replication of all live + Recently deleted blobs within the 512 MiB vault budget so every enrolled computer and phone guarantees 100% offline availability even when other devices are powered off.
   - **Track 2 Standalone Browser (`osm-wasm-vault`):** Metadata-only. Displays attached filenames and sizes and directs the owner to Desktop or Mobile to save or copy, keeping WASM within its fixed 80 MiB linear memory and keeping binary files out of `chrome.storage.local`.
   - **Pull-only unlocked reception + read-only locked serving:**
     - **While unlocked:** After syncing revisions and decrypting heads, a device computes its exact missing set `(attachment_id, expected_ciphertext_sha256, expected_chunk_count)` and pulls chunks over a dedicated bounded peer stream (`osm-blob-sync-v1\0`, `<= 256 KiB + tag` per frame). Each chunk is verified with `K_att` and accumulated into `ciphertext_sha256` before atomic placement into `attachments/`.
     - **While locked:** A device **never accepts pushed blobs** (preventing an untrusted or compromised peer from exhausting the 512 MiB disk budget with unverified blobs before unlock). It **only serves** already-verified opaque ciphertext chunks read-only by `(attachment_id, chunk_index)` to authenticated enrolled members under strict per-peer rate limits.

6. **Zero-plaintext UI consumption boundary.**
   - **No plaintext attachment bytes ever cross into WebView JavaScript or mobile UI state.** The UI receives only non-secret `AttachmentSummary` (`id`, `filename`, `mime_type`, `plaintext_size`, `available_locally`, `pruned`, `copyable_text`).
   - **Explicit "Save a copy…":** Clicking save opens the native OS file picker (Desktop `tauri-plugin-dialog`, Android SAF `ACTION_CREATE_DOCUMENT`, iOS `UIDocumentPickerViewController`), streams decrypted 256 KiB chunks directly from Rust to the user-chosen path (`0600` on POSIX), and displays a reminder that the exported copy is unencrypted and should be deleted when finished.
   - **Optional 30-second concealed clipboard copy for small UTF-8 text secrets (`≤ 64 KiB`):** For small valid UTF-8 text attachments (such as SSH private keys, PEM certificates, `.env` snippets, or recovery codes), Rust decrypts directly into a `Zeroizing<String>` buffer and passes it to the existing OS concealed/auto-clearing clipboard path (`copy_for_a_while` / Android `EXTRA_IS_SENSITIVE` / iOS `localOnly` + expiration) without ever exposing plaintext to WebView or UI state.
   - **No in-app PDF or image preview in WebView:** Avoids exposing stored secrets to WebKit/Chromium media parsers or JS heap snapshots.

7. **Streaming encrypted backup and disaster recovery (`OSM-BACKUP` v5).**
   - `OSM-BACKUP` **v4** remains readable indefinitely for backward compatibility.
   - Add **Backup v5** (`OSM-BACKUP5\0`), a single-file binary length-framed streaming container encrypted under the device's root key (with the same `OSM-RK1-…` recovery wrapper and vault-ID-bound AAD):
     - Frame 1: authenticated v4 vault payload (revisions, epoch keys, authorized/revoked devices, quarantine).
     - Frames 2..N: streamed verified encrypted attachment chunks for every live + Recently deleted blob (re-authenticated into the backup's trailing AEAD/SHA-256 manifest footer so truncation or blob swapping fails closed).
   - Both backup export and restore stream in O(1) RAM, keeping disaster recovery a **single portable file** opened by the existing `OSM-RK1-…` recovery key. Vaults with zero live/trash attachments may continue exporting v4 or v5 cleanly.

## What it does not give

- **General-purpose cloud drive or large media storage.** Files above 10 MiB or vaults exceeding 512 MiB of attachments are rejected by design; Open Secret Manager remains a bounded secret vault, not a photo or video sync tool.
- **In-app image or PDF viewing.** Viewing an attached passport scan or PDF requires explicitly saving an unencrypted copy to a location chosen by the owner (who must remove it afterward), trading one extra click for preserving the zero-plaintext WebView/UI boundary.
- **Locked-vault prefetching of new attachments.** A phone that stays locked receives new encrypted revisions into `ingress`, but waits until unlock to pull the associated attachment blobs (once it can verify their `K_att` and `ciphertext_sha256` against the decrypted descriptor).
- **Attachment download inside Track 2 standalone browser extensions.** Browser-only standalone vaults show attachment metadata only.
- **Forward secrecy for blobs already replicated before device removal.** As with item revisions, a device removed from the vault retains any blobs it synced prior to removal; attachments added in later epochs remain unreadable to it.

## Milestones and verification

- **M1 — Core blob store, chunk AEAD, `AttachmentDescriptor`, GC & fuzzing (`crates/vault-core`, `fuzz/`):** Implement streaming chunk encryption/decryption, `AttachmentDescriptor` validation and unknown-field preservation, `0700`/`0600` atomic `BlobStore` + 512 MiB quota + live/trash GC, conflict diffing, frozen format fixtures, and a dedicated `libFuzzer` target for descriptor and chunk-frame parsing.
- **M2 — Streaming `OSM-BACKUP` v5 (`crates/vault-core`):** Implement O(1)-RAM v5 backup export/restore including live/trash attachments, tamper/truncation failure tests, and full v4 backward-compatibility tests.
- **M3 — `osm-blob-sync-v1\0` peer protocol & mobile UniFFI (`crates/vault-peer`, `crates/mobile`):** Implement pull-only unlocked sync + locked read-only chunk serving over pinned `X25519MLKEM768` mTLS (including via `osm-relay`), resumable chunk transfers, rate limits, and streaming UniFFI attach/save/copy-text APIs.
- **M4 — Cross-platform UI, i18n & E2E (`apps/desktop`, `apps/mobile/{android,ios}`, `apps/browser-extension`):** Wire native save dialogs, `≤ 64 KiB` UTF-8 concealed clipboard copy, attachment progress/missing badges, Track 2 metadata-only display, `en`/`ko` localization, and zero-plaintext bridge + E2E tests.
