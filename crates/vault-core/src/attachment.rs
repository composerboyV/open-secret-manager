// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, streaming, content-addressed encrypted file attachments (ADR-0004).
//!
//! File bytes never live inside `vault.sqlite3` or append-only `revisions`.
//! Instead, each [`Item`] carries lightweight [`AttachmentDescriptor`] values
//! (containing the per-attachment 256-bit key `K_att`, integrity digest,
//! filename, and size) inside its signed, epoch-encrypted revision, while the
//! encrypted 256 KiB chunks live in a sibling `0700` directory (`attachments/`
//! beside `vault.sqlite3`, or `<stem>.attachments/` for custom vault filenames)
//! as `<attachment_id>.osmblob` files (`0600`).
//!
//! Cryptographic construction (zero new dependencies):
//! - `chunk_key = HMAC-SHA256(K_att, "osm-attachment-chunk-key-v1\0" || vault_id || attachment_id)`
//! - `chunk_nonce(i) = HMAC-SHA256(K_att, "osm-attachment-chunk-nonce-v1\0" || vault_id || attachment_id || be64(i))[..24]`
//! - `chunk_aad(i) = "osm-attachment-chunk-v1\0" || vault_id || attachment_id || be64(i) || be64(chunk_count) || is_final`
//! - `ciphertext_sha256 = SHA-256("osm-attachment-blob-v1\0" || be64(chunk_count) || ct_0 || ... || ct_{n-1})`

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Read, Write},
};
#[cfg(feature = "sqlite")]
use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom},
    path::{Path, PathBuf},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "sqlite")]
use crate::crypto::{hex_encode, random_array};
use crate::{
    crypto::{decrypt, encrypt, SecretKey, KEY_LEN, NONCE_LEN},
    model::{other_fields, zeroize_value},
    Error, Item, Result,
};

/// Fixed plaintext chunk size (256 KiB) keeping RAM usage O(1).
pub const ATTACHMENT_CHUNK_SIZE: usize = 256 * 1024;
/// XChaCha20-Poly1305 authentication tag length.
pub const ATTACHMENT_TAG_LEN: usize = 16;
/// Maximum encrypted chunk size (`256 KiB + 16 B`).
pub const MAX_ENCRYPTED_CHUNK_BYTES: usize = ATTACHMENT_CHUNK_SIZE + ATTACHMENT_TAG_LEN;
/// Maximum plaintext size per attachment (10 MiB).
pub const MAX_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum number of chunks in a 10 MiB attachment (`10 MiB / 256 KiB = 40`).
pub const MAX_ATTACHMENT_CHUNKS: u64 = MAX_ATTACHMENT_BYTES / ATTACHMENT_CHUNK_SIZE as u64;
/// Maximum attachments allowed on a single item.
pub const MAX_ATTACHMENTS_PER_ITEM: usize = 16;
/// Maximum total encrypted blob storage per vault (512 MiB).
pub const MAX_VAULT_ATTACHMENT_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum plaintext size eligible for 30-second concealed clipboard copy (64 KiB).
pub const MAX_TEXT_CLIPBOARD_ATTACHMENT_BYTES: u64 = 64 * 1024;
/// Maximum UTF-8 byte length of a sanitized attachment filename.
pub const MAX_ATTACHMENT_FILENAME_BYTES: usize = 255;
/// Maximum ASCII byte length of an attachment MIME type.
pub const MAX_ATTACHMENT_MIME_BYTES: usize = 128;
/// Raw byte length of an attachment ID (encoded as 32 lowercase hex characters).
pub const ATTACHMENT_ID_LEN: usize = 16;

/// On-disk `.osmblob` header magic and fixed byte length (`24` bytes).
pub const BLOB_FILE_MAGIC: &[u8; 8] = b"OSMBLOB1";
pub const BLOB_HEADER_LEN: usize = 24;

const CHUNK_KEY_DOMAIN: &[u8] = b"osm-attachment-chunk-key-v1\0";
const CHUNK_NONCE_DOMAIN: &[u8] = b"osm-attachment-chunk-nonce-v1\0";
const CHUNK_AAD_DOMAIN: &[u8] = b"osm-attachment-chunk-v1\0";
const BLOB_DIGEST_DOMAIN: &[u8] = b"osm-attachment-blob-v1\0";

/// Known fields on [`AttachmentDescriptor`] that may not appear in `unknown_fields`.
const ATTACHMENT_FIELDS: [&str; 9] = [
    "id",
    "filename",
    "mime_type",
    "plaintext_size",
    "chunk_size",
    "chunk_count",
    "ciphertext_sha256",
    "key",
    "created_at",
];

/// An encrypted file attachment's cryptographic descriptor stored inside an
/// [`Item`]'s signed, epoch-encrypted revision.
///
/// Reading preserves fields written by a later build in `unknown_fields`;
/// newly written descriptors are strictly validated by [`AttachmentDescriptor::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentDescriptor {
    /// Random 16-byte ID encoded as 32 lowercase hex characters.
    pub id: String,
    /// Sanitized single-segment UTF-8 basename (1..=255 bytes).
    pub filename: String,
    /// Optional bounded ASCII media type (<= 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Exact unencrypted byte length (`0..=10_485_760`).
    pub plaintext_size: u64,
    /// Fixed plaintext chunk size (`262_144`).
    pub chunk_size: u32,
    /// Exact number of encrypted chunks (at least 1 even for 0-byte files).
    pub chunk_count: u64,
    /// Lowercase hex SHA-256 digest over `"osm-attachment-blob-v1\0" || be64(chunk_count) || ct_0..ct_{n-1}`.
    pub ciphertext_sha256: String,
    /// Random 32-byte per-attachment data key `K_att`, base64url unpadded.
    pub key: String,
    /// Authoring device Unix timestamp (seconds).
    pub created_at: u64,
    /// Fields of a later build, preserved across edits just like [`Item`].
    #[serde(flatten, deserialize_with = "other_fields")]
    pub unknown_fields: BTreeMap<String, Value>,
}

impl Drop for AttachmentDescriptor {
    fn drop(&mut self) {
        self.id.zeroize();
        self.filename.zeroize();
        self.mime_type.zeroize();
        self.ciphertext_sha256.zeroize();
        self.key.zeroize();
        for (mut name, mut value) in std::mem::take(&mut self.unknown_fields) {
            name.zeroize();
            zeroize_value(&mut value);
        }
    }
}

impl fmt::Debug for AttachmentDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachmentDescriptor([REDACTED])")
    }
}

/// Non-secret metadata exposed across the UI bridge (never `key`, never file bytes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentSummary {
    pub id: String,
    pub filename: String,
    pub mime_type: Option<String>,
    pub plaintext_size: u64,
    pub created_at: u64,
    pub available_locally: bool,
    pub pruned: bool,
    pub copyable_text: bool,
}

impl fmt::Debug for AttachmentSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachmentSummary([REDACTED])")
    }
}

/// Non-secret attachment identity and size for conflict resolution display.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentRef {
    pub id: String,
    pub filename: String,
    pub plaintext_size: u64,
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachmentRef([REDACTED])")
    }
}

/// Added and removed attachments between two revisions of an item.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDiff {
    pub added: Vec<AttachmentRef>,
    pub removed: Vec<AttachmentRef>,
}

impl AttachmentDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

impl fmt::Debug for AttachmentDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentDiff")
            .field("added", &self.added.len())
            .field("removed", &self.removed.len())
            .finish()
    }
}

/// An attachment referenced by a live or Recently deleted head that is not yet
/// stored locally (used by M3 pull-only unlocked blob sync).
#[derive(Clone, PartialEq, Eq)]
pub struct MissingAttachment {
    pub descriptor: AttachmentDescriptor,
}

impl fmt::Debug for MissingAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MissingAttachment([REDACTED])")
    }
}

/// Summary of local attachment garbage collection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub removed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub retained_bytes: u64,
}

/// Parsed 24-byte header of an `.osmblob` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobHeader {
    pub chunk_size: u32,
    pub chunk_count: u64,
}

impl BlobHeader {
    pub fn encode(&self) -> [u8; BLOB_HEADER_LEN] {
        let mut out = [0_u8; BLOB_HEADER_LEN];
        out[..8].copy_from_slice(BLOB_FILE_MAGIC);
        out[8..12].copy_from_slice(&self.chunk_size.to_be_bytes());
        out[12..20].copy_from_slice(&self.chunk_count.to_be_bytes());
        // bytes 20..24 reserved flags = 0
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != BLOB_HEADER_LEN {
            return Err(Error::InvalidItem("invalid attachment blob header".into()));
        }
        if &bytes[..8] != BLOB_FILE_MAGIC {
            return Err(Error::InvalidItem("invalid attachment blob magic".into()));
        }
        let chunk_size = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let chunk_count = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let flags = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        if flags != 0
            || chunk_size != ATTACHMENT_CHUNK_SIZE as u32
            || chunk_count == 0
            || chunk_count > MAX_ATTACHMENT_CHUNKS
        {
            return Err(Error::InvalidItem(
                "unsupported attachment blob header parameters".into(),
            ));
        }
        Ok(Self {
            chunk_size,
            chunk_count,
        })
    }
}

/// One opaque encrypted chunk read from an `.osmblob` file (safe to serve while locked).
#[derive(Clone, PartialEq, Eq)]
pub struct BlobChunk {
    pub chunk_index: u64,
    pub chunk_count: u64,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for BlobChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobChunk")
            .field("chunk_index", &self.chunk_index)
            .field("chunk_count", &self.chunk_count)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Computes the exact chunk count for `plaintext_size` (at least 1 even for 0 bytes).
pub fn expected_chunk_count(plaintext_size: u64) -> u64 {
    if plaintext_size == 0 {
        1
    } else {
        plaintext_size.div_ceil(ATTACHMENT_CHUNK_SIZE as u64)
    }
}

/// Computes the exact encrypted payload byte length (excluding the 24-byte `.osmblob` header).
pub fn expected_ciphertext_payload_len(plaintext_size: u64) -> Result<u64> {
    if plaintext_size > MAX_ATTACHMENT_BYTES {
        return Err(Error::InvalidItem("attachment exceeds 10 MiB limit".into()));
    }
    let chunks = expected_chunk_count(plaintext_size);
    plaintext_size
        .checked_add(chunks * ATTACHMENT_TAG_LEN as u64)
        .ok_or_else(|| Error::InvalidItem("attachment size overflow".into()))
}

/// Computes the exact `.osmblob` file byte length on disk.
pub fn expected_blob_file_len(plaintext_size: u64) -> Result<u64> {
    expected_ciphertext_payload_len(plaintext_size)?
        .checked_add(BLOB_HEADER_LEN as u64)
        .ok_or_else(|| Error::InvalidItem("attachment file size overflow".into()))
}

/// Validates a 32-character lowercase hex attachment ID and parses its 16 bytes.
pub fn parse_attachment_id(id: &str) -> Result<[u8; ATTACHMENT_ID_LEN]> {
    parse_lowercase_hex::<ATTACHMENT_ID_LEN>(id)
        .ok_or_else(|| Error::InvalidItem("invalid attachment id".into()))
}

/// Validates a 64-character lowercase hex SHA-256 digest and parses its 32 bytes.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32]> {
    parse_lowercase_hex::<32>(hex)
        .ok_or_else(|| Error::InvalidItem("invalid attachment digest".into()))
}

fn parse_lowercase_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Rejects ASCII controls, Unicode controls, path separators, NUL, `.` / `..`,
/// and Unicode bidirectional override characters that can spoof file extensions.
fn is_disallowed_filename_char(ch: char) -> bool {
    ch == '/'
        || ch == '\\'
        || ch == '\0'
        || ch.is_control()
        || matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
        )
}

/// Validates an attachment filename stored in a descriptor (fail-closed).
pub fn validate_filename(filename: &str) -> Result<()> {
    if filename.is_empty() || filename.len() > MAX_ATTACHMENT_FILENAME_BYTES {
        return Err(Error::InvalidItem(
            "attachment filename must be 1 to 255 bytes".into(),
        ));
    }
    if filename == "." || filename == ".." || filename.trim().is_empty() {
        return Err(Error::InvalidItem("invalid attachment filename".into()));
    }
    if filename.chars().any(is_disallowed_filename_char) {
        return Err(Error::InvalidItem(
            "attachment filename contains disallowed characters".into(),
        ));
    }
    Ok(())
}

/// Sanitizes an incoming user-supplied path or filename into a valid single-segment
/// UTF-8 basename (1..=255 bytes), stripping directory components and disallowed
/// characters.
pub fn sanitize_filename(raw: &str) -> Result<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|&ch| !is_disallowed_filename_char(ch))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(Error::InvalidItem("invalid attachment filename".into()));
    }
    // Truncate cleanly on a UTF-8 char boundary if over 255 bytes while preserving extension when possible.
    let truncated = if trimmed.len() <= MAX_ATTACHMENT_FILENAME_BYTES {
        trimmed.to_owned()
    } else {
        truncate_utf8_filename(trimmed, MAX_ATTACHMENT_FILENAME_BYTES)
    };
    validate_filename(&truncated)?;
    Ok(truncated)
}

fn truncate_utf8_filename(name: &str, max_bytes: usize) -> String {
    if let Some((stem, ext)) = name.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() && ext.len() + 1 < max_bytes {
            let suffix_len = ext.len() + 1;
            let budget = max_bytes - suffix_len;
            let mut end = 0;
            for (idx, ch) in stem.char_indices() {
                if idx + ch.len_utf8() <= budget {
                    end = idx + ch.len_utf8();
                } else {
                    break;
                }
            }
            if end > 0 {
                return format!("{}.{ext}", &stem[..end]);
            }
        }
    }
    let mut end = 0;
    for (idx, ch) in name.char_indices() {
        if idx + ch.len_utf8() <= max_bytes {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    name[..end].to_owned()
}

/// Validates an optional ASCII media type (`type/subtype`, <= 128 bytes).
pub fn validate_mime_type(mime: &str) -> Result<()> {
    if mime.is_empty() || mime.len() > MAX_ATTACHMENT_MIME_BYTES || !mime.is_ascii() {
        return Err(Error::InvalidItem("invalid attachment MIME type".into()));
    }
    let Some((top, sub)) = mime.split_once('/') else {
        return Err(Error::InvalidItem("invalid attachment MIME type".into()));
    };
    let valid_token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    if !valid_token(top) || !valid_token(sub) || sub.contains('/') {
        return Err(Error::InvalidItem("invalid attachment MIME type".into()));
    }
    Ok(())
}

/// Normalizes an optional caller-supplied MIME type (`trim` + ASCII lowercase),
/// returning `None` if empty or invalid when inferring, or validating strictly.
pub fn normalize_mime_type(mime: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = mime.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = raw.to_ascii_lowercase();
    validate_mime_type(&lower)?;
    Ok(Some(lower))
}

/// Best-effort non-security heuristic for whether an attachment is likely UTF-8
/// text eligible for the 30-second concealed clipboard copy button.
///
/// The actual copy operation ALWAYS decrypts and strictly verifies valid UTF-8
/// and `<= 64 KiB` with no NUL bytes before returning text.
pub fn is_likely_copyable_text(
    filename: &str,
    mime_type: Option<&str>,
    plaintext_size: u64,
) -> bool {
    if plaintext_size == 0 || plaintext_size > MAX_TEXT_CLIPBOARD_ATTACHMENT_BYTES {
        return false;
    }
    if let Some(mime) = mime_type {
        let lower = mime.to_ascii_lowercase();
        if lower.starts_with("text/")
            || matches!(
                lower.as_str(),
                "application/json"
                    | "application/xml"
                    | "application/yaml"
                    | "application/x-yaml"
                    | "application/toml"
                    | "application/x-pem-file"
                    | "application/pkcs8"
                    | "application/pgp-keys"
                    | "application/pgp-signature"
                    | "application/x-sh"
                    | "application/x-shellscript"
            )
        {
            return true;
        }
        if lower.starts_with("image/")
            || lower.starts_with("audio/")
            || lower.starts_with("video/")
            || matches!(
                lower.as_str(),
                "application/pdf"
                    | "application/zip"
                    | "application/gzip"
                    | "application/x-tar"
                    | "application/x-7z-compressed"
                    | "application/vnd.rar"
                    | "application/pkcs12"
                    | "application/x-pkcs12"
            )
        {
            return false;
        }
    }
    let lower_name = filename.to_ascii_lowercase();
    if matches!(
        lower_name.as_str(),
        "id_ed25519"
            | "id_rsa"
            | "id_ecdsa"
            | "id_dsa"
            | "known_hosts"
            | "authorized_keys"
            | "config"
            | ".env"
            | "license"
    ) {
        return true;
    }
    if let Some((_, ext)) = lower_name.rsplit_once('.') {
        return matches!(
            ext,
            "txt"
                | "md"
                | "pem"
                | "key"
                | "pub"
                | "crt"
                | "cer"
                | "csr"
                | "asc"
                | "gpg"
                | "env"
                | "json"
                | "yaml"
                | "yml"
                | "toml"
                | "ini"
                | "cfg"
                | "conf"
                | "csv"
                | "xml"
                | "sh"
                | "ppk"
                | "ovpn"
                | "wg"
                | "lic"
        );
    }
    false
}

impl AttachmentDescriptor {
    /// Strict validation enforced on every attachment written or decrypted by this build.
    pub fn validate(&self) -> Result<()> {
        parse_attachment_id(&self.id)?;
        validate_filename(&self.filename)?;
        if let Some(mime) = self.mime_type.as_deref() {
            validate_mime_type(mime)?;
        }
        if self.plaintext_size > MAX_ATTACHMENT_BYTES {
            return Err(Error::InvalidItem("attachment exceeds 10 MiB limit".into()));
        }
        if self.chunk_size != ATTACHMENT_CHUNK_SIZE as u32 {
            return Err(Error::InvalidItem(
                "unsupported attachment chunk size".into(),
            ));
        }
        if self.chunk_count != expected_chunk_count(self.plaintext_size) {
            return Err(Error::InvalidItem(
                "attachment chunk count does not match plaintext size".into(),
            ));
        }
        parse_sha256_hex(&self.ciphertext_sha256)?;
        let _ = self.decode_key()?;
        if self
            .unknown_fields
            .keys()
            .any(|name| ATTACHMENT_FIELDS.contains(&name.as_str()))
        {
            return Err(Error::InvalidItem(
                "an attachment unknown field has the name of a known one".into(),
            ));
        }
        Ok(())
    }

    /// Decodes the 32-byte per-attachment data key `K_att` with canonical base64url check.
    pub fn decode_key(&self) -> Result<SecretKey> {
        let mut raw = Zeroizing::new([0_u8; KEY_LEN]);
        let decoded = Base64UrlUnpadded::decode(&self.key, raw.as_mut())
            .map_err(|_| Error::InvalidItem("invalid attachment key".into()))?;
        if decoded.len() != KEY_LEN {
            return Err(Error::InvalidItem("invalid attachment key length".into()));
        }
        let mut canonical = Zeroizing::new([0_u8; 43]);
        let encoded = Base64UrlUnpadded::encode(raw.as_ref(), canonical.as_mut())
            .map_err(|_| Error::Crypto)?;
        if encoded != self.key {
            return Err(Error::InvalidItem("non-canonical attachment key".into()));
        }
        Ok(raw)
    }

    /// Encodes a 32-byte key as canonical unpadded base64url.
    pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
        Base64UrlUnpadded::encode_string(key)
    }

    /// Non-secret summary for UI rendering.
    pub fn summary(&self, available_locally: bool, pruned: bool) -> AttachmentSummary {
        AttachmentSummary {
            id: self.id.clone(),
            filename: self.filename.clone(),
            mime_type: self.mime_type.clone(),
            plaintext_size: self.plaintext_size,
            created_at: self.created_at,
            available_locally,
            pruned,
            copyable_text: available_locally
                && is_likely_copyable_text(
                    &self.filename,
                    self.mime_type.as_deref(),
                    self.plaintext_size,
                ),
        }
    }

    /// Non-secret reference for conflict resolution lists.
    pub fn reference(&self) -> AttachmentRef {
        AttachmentRef {
            id: self.id.clone(),
            filename: self.filename.clone(),
            plaintext_size: self.plaintext_size,
        }
    }
}

/// Checks attachments on an item about to be written. Descriptors carried over
/// byte-for-byte from `followed` (e.g., written by a future build with newer
/// parameters) are kept intact, while any newly added or modified descriptor is
/// strictly validated.
pub(crate) fn check_written(item: &Item, followed: &[Item]) -> Result<()> {
    if item.attachments.len() > MAX_ATTACHMENTS_PER_ITEM {
        return Err(Error::InvalidItem(format!(
            "an item may have at most {MAX_ATTACHMENTS_PER_ITEM} attachments"
        )));
    }
    let mut seen_ids = BTreeSet::new();
    for descriptor in &item.attachments {
        if !seen_ids.insert(descriptor.id.as_str()) {
            return Err(Error::InvalidItem("duplicate attachment id on item".into()));
        }
        let carried = followed
            .iter()
            .any(|prev| prev.attachments.contains(descriptor));
        if !carried {
            descriptor.validate()?;
        }
    }
    Ok(())
}

/// Computes added and removed attachment references between `before` and `after`.
pub fn diff_attachments(
    before: &[AttachmentDescriptor],
    after: &[AttachmentDescriptor],
) -> AttachmentDiff {
    let before_ids: BTreeSet<&str> = before.iter().map(|d| d.id.as_str()).collect();
    let after_ids: BTreeSet<&str> = after.iter().map(|d| d.id.as_str()).collect();
    let added = after
        .iter()
        .filter(|d| !before_ids.contains(d.id.as_str()))
        .map(AttachmentDescriptor::reference)
        .collect();
    let removed = before
        .iter()
        .filter(|d| !after_ids.contains(d.id.as_str()))
        .map(AttachmentDescriptor::reference)
        .collect();
    AttachmentDiff { added, removed }
}

/// Derives the 32-byte per-attachment chunk encryption key:
/// `HMAC-SHA256(K_att, "osm-attachment-chunk-key-v1\0" || vault_id || attachment_id)`.
pub fn derive_chunk_key(
    k_att: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
) -> Result<SecretKey> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(k_att).map_err(|_| Error::Crypto)?;
    mac.update(CHUNK_KEY_DOMAIN);
    mac.update(vault_id);
    mac.update(attachment_id);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

/// Derives the deterministic 24-byte nonce for `chunk_index`:
/// `HMAC-SHA256(K_att, "osm-attachment-chunk-nonce-v1\0" || vault_id || attachment_id || be64(chunk_index))[..24]`.
pub fn derive_chunk_nonce(
    k_att: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
    chunk_index: u64,
) -> Result<[u8; NONCE_LEN]> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(k_att).map_err(|_| Error::Crypto)?;
    mac.update(CHUNK_NONCE_DOMAIN);
    mac.update(vault_id);
    mac.update(attachment_id);
    mac.update(&chunk_index.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&digest[..NONCE_LEN]);
    Ok(nonce)
}

/// Builds the authenticated associated data for chunk `chunk_index`:
/// `"osm-attachment-chunk-v1\0" || vault_id (32B) || attachment_id (16B) || be64(chunk_index) || be64(chunk_count) || is_final (1B)`.
pub fn chunk_aad(
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
    chunk_index: u64,
    chunk_count: u64,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + 32 + ATTACHMENT_ID_LEN + 8 + 8 + 1);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(attachment_id);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.extend_from_slice(&chunk_count.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Starts the SHA-256 hasher for `ciphertext_sha256`:
/// `SHA-256("osm-attachment-blob-v1\0" || be64(chunk_count) || ct_0 || ... || ct_{n-1})`.
pub fn new_blob_digest_hasher(chunk_count: u64) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(BLOB_DIGEST_DOMAIN);
    hasher.update(chunk_count.to_be_bytes());
    hasher
}

/// Encrypts one chunk under `K_att`, `vault_id`, and `attachment_id`.
pub fn encrypt_chunk(
    k_att: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
    chunk_index: u64,
    chunk_count: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if chunk_count == 0
        || chunk_count > MAX_ATTACHMENT_CHUNKS
        || chunk_index >= chunk_count
        || plaintext.len() > ATTACHMENT_CHUNK_SIZE
    {
        return Err(Error::InvalidItem("invalid attachment chunk bounds".into()));
    }
    let is_final = chunk_index + 1 == chunk_count;
    if !is_final && plaintext.len() != ATTACHMENT_CHUNK_SIZE {
        return Err(Error::InvalidItem(
            "non-final attachment chunk must be full size".into(),
        ));
    }
    let chunk_key = derive_chunk_key(k_att, vault_id, attachment_id)?;
    let nonce = derive_chunk_nonce(k_att, vault_id, attachment_id, chunk_index)?;
    let aad = chunk_aad(vault_id, attachment_id, chunk_index, chunk_count, is_final);
    encrypt(&chunk_key, &nonce, &aad, plaintext)
}

/// Decrypts and authenticates one chunk under `K_att`, `vault_id`, and `attachment_id`.
pub fn decrypt_chunk(
    k_att: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
    chunk_index: u64,
    chunk_count: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if chunk_count == 0
        || chunk_count > MAX_ATTACHMENT_CHUNKS
        || chunk_index >= chunk_count
        || ciphertext.len() < ATTACHMENT_TAG_LEN
        || ciphertext.len() > MAX_ENCRYPTED_CHUNK_BYTES
    {
        return Err(Error::Crypto);
    }
    let is_final = chunk_index + 1 == chunk_count;
    if !is_final && ciphertext.len() != MAX_ENCRYPTED_CHUNK_BYTES {
        return Err(Error::Crypto);
    }
    let chunk_key = derive_chunk_key(k_att, vault_id, attachment_id)?;
    let nonce = derive_chunk_nonce(k_att, vault_id, attachment_id, chunk_index)?;
    let aad = chunk_aad(vault_id, attachment_id, chunk_index, chunk_count, is_final);
    let plaintext = decrypt(&chunk_key, &nonce, &aad, ciphertext).map_err(|_| Error::Crypto)?;
    if !is_final && plaintext.len() != ATTACHMENT_CHUNK_SIZE {
        return Err(Error::Crypto);
    }
    Ok(plaintext)
}

/// Result returned by [`encrypt_blob_with_len`].
pub struct EncryptedBlobStats {
    pub chunk_count: u64,
    pub ciphertext_sha256: [u8; 32],
    pub total_blob_bytes: u64,
}

/// Streams exactly `plaintext_size` bytes from `reader`, writes the 24-byte
/// `OSMBLOB1` header followed by encrypted 256 KiB chunks to `writer` in O(1)
/// RAM, and returns the exact `ciphertext_sha256` digest and total bytes written.
///
/// Fails closed if `reader` yields fewer OR more than `plaintext_size` bytes.
pub fn encrypt_blob_with_len(
    vault_id: &[u8; 32],
    attachment_id: &[u8; ATTACHMENT_ID_LEN],
    k_att: &[u8; KEY_LEN],
    plaintext_size: u64,
    mut reader: impl Read,
    mut writer: impl Write,
) -> Result<EncryptedBlobStats> {
    if plaintext_size > MAX_ATTACHMENT_BYTES {
        return Err(Error::InvalidItem("attachment exceeds 10 MiB limit".into()));
    }
    let chunk_count = expected_chunk_count(plaintext_size);
    let header = BlobHeader {
        chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
        chunk_count,
    };
    writer.write_all(&header.encode())?;

    let chunk_key = derive_chunk_key(k_att, vault_id, attachment_id)?;
    let mut hasher = new_blob_digest_hasher(chunk_count);
    let mut plain_buf = Zeroizing::new(vec![0_u8; ATTACHMENT_CHUNK_SIZE]);
    let mut remaining = plaintext_size;
    let mut total_written = BLOB_HEADER_LEN as u64;

    for chunk_index in 0..chunk_count {
        let is_final = chunk_index + 1 == chunk_count;
        let expected_plain_len = if remaining > ATTACHMENT_CHUNK_SIZE as u64 {
            ATTACHMENT_CHUNK_SIZE
        } else {
            remaining as usize
        };
        read_exact_len(&mut reader, &mut plain_buf[..expected_plain_len])?;
        remaining -= expected_plain_len as u64;

        let nonce = derive_chunk_nonce(k_att, vault_id, attachment_id, chunk_index)?;
        let aad = chunk_aad(vault_id, attachment_id, chunk_index, chunk_count, is_final);
        let ciphertext = encrypt(&chunk_key, &nonce, &aad, &plain_buf[..expected_plain_len])?;
        hasher.update(&ciphertext);
        writer.write_all(&ciphertext)?;
        total_written += ciphertext.len() as u64;
    }

    // Ensure the input did not grow beyond `plaintext_size` (prevents silent truncation).
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing)? != 0 {
        trailing.zeroize();
        return Err(Error::InvalidItem(
            "attachment input changed size while reading".into(),
        ));
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(EncryptedBlobStats {
        chunk_count,
        ciphertext_sha256: digest,
        total_blob_bytes: total_written,
    })
}

/// Verifies an `.osmblob` stream against `descriptor` without producing plaintext
/// output: checks the 24-byte header, exact byte length, `ciphertext_sha256`,
/// and every chunk's AEAD tag under `K_att`. Runs in O(1) RAM.
pub fn verify_blob_stream(
    vault_id: &[u8; 32],
    descriptor: &AttachmentDescriptor,
    mut reader: impl Read,
) -> Result<()> {
    decrypt_blob_to_writer(vault_id, descriptor, &mut reader, std::io::sink())?;
    Ok(())
}

/// Streams and verifies an `.osmblob` from `reader`, writing decrypted chunks
/// to `writer` in O(1) RAM.
///
/// NOTE: Callers writing to a user-visible file MUST either pre-verify the blob
/// or write to a private temporary file and move it into place only after this
/// function returns `Ok`, so truncated/tampered blobs never leave partial
/// plaintext at the destination path.
pub fn decrypt_blob_to_writer(
    vault_id: &[u8; 32],
    descriptor: &AttachmentDescriptor,
    mut reader: impl Read,
    mut writer: impl Write,
) -> Result<u64> {
    descriptor.validate()?;
    let attachment_id = parse_attachment_id(&descriptor.id)?;
    let expected_digest = parse_sha256_hex(&descriptor.ciphertext_sha256)?;
    let k_att = descriptor.decode_key()?;

    let mut header_bytes = [0_u8; BLOB_HEADER_LEN];
    read_exact_len(&mut reader, &mut header_bytes).map_err(|_| Error::Crypto)?;
    let header = BlobHeader::decode(&header_bytes).map_err(|_| Error::Crypto)?;
    if header.chunk_count != descriptor.chunk_count || header.chunk_size != descriptor.chunk_size {
        return Err(Error::Crypto);
    }

    let chunk_key = derive_chunk_key(&k_att, vault_id, &attachment_id)?;
    let mut hasher = new_blob_digest_hasher(descriptor.chunk_count);
    let mut ct_buf = vec![0_u8; MAX_ENCRYPTED_CHUNK_BYTES];
    let mut remaining_plain = descriptor.plaintext_size;
    let mut total_plain = 0_u64;

    for chunk_index in 0..descriptor.chunk_count {
        let is_final = chunk_index + 1 == descriptor.chunk_count;
        let expected_plain_len = if remaining_plain > ATTACHMENT_CHUNK_SIZE as u64 {
            ATTACHMENT_CHUNK_SIZE
        } else {
            remaining_plain as usize
        };
        let expected_ct_len = expected_plain_len + ATTACHMENT_TAG_LEN;
        read_exact_len(&mut reader, &mut ct_buf[..expected_ct_len]).map_err(|_| Error::Crypto)?;
        let ct = &ct_buf[..expected_ct_len];
        hasher.update(ct);

        let nonce = derive_chunk_nonce(&k_att, vault_id, &attachment_id, chunk_index)?;
        let aad = chunk_aad(
            vault_id,
            &attachment_id,
            chunk_index,
            descriptor.chunk_count,
            is_final,
        );
        let plaintext = decrypt(&chunk_key, &nonce, &aad, ct).map_err(|_| Error::Crypto)?;
        if plaintext.len() != expected_plain_len {
            return Err(Error::Crypto);
        }
        writer.write_all(&plaintext)?;
        remaining_plain -= expected_plain_len as u64;
        total_plain += expected_plain_len as u64;
    }

    // Reject any trailing bytes after the final chunk.
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing).map_err(|_| Error::Crypto)? != 0 {
        return Err(Error::Crypto);
    }

    let actual_digest: [u8; 32] = hasher.finalize().into();
    if !constant_time_eq_32(&actual_digest, &expected_digest) {
        return Err(Error::Crypto);
    }
    if total_plain != descriptor.plaintext_size {
        return Err(Error::Crypto);
    }
    Ok(total_plain)
}

/// Computes `ciphertext_sha256` directly from an `.osmblob` reader without
/// needing `K_att`, checking header validity and exact byte bounds.
pub fn hash_blob_stream(mut reader: impl Read) -> Result<(BlobHeader, [u8; 32], u64)> {
    let mut header_bytes = [0_u8; BLOB_HEADER_LEN];
    read_exact_len(&mut reader, &mut header_bytes)?;
    let header = BlobHeader::decode(&header_bytes)?;
    let max_payload = MAX_ATTACHMENT_BYTES + header.chunk_count * ATTACHMENT_TAG_LEN as u64;
    let min_payload =
        (header.chunk_count - 1) * MAX_ENCRYPTED_CHUNK_BYTES as u64 + ATTACHMENT_TAG_LEN as u64;

    let mut hasher = new_blob_digest_hasher(header.chunk_count);
    let mut buf = vec![0_u8; 64 * 1024];
    let mut payload_bytes = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        payload_bytes = payload_bytes.saturating_add(n as u64);
        if payload_bytes > max_payload {
            return Err(Error::InvalidItem(
                "attachment blob exceeds maximum allowed size".into(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    if payload_bytes < min_payload {
        return Err(Error::InvalidItem(
            "attachment blob is shorter than declared chunk count".into(),
        ));
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((header, digest, BLOB_HEADER_LEN as u64 + payload_bytes))
}

fn read_exact_len(reader: &mut impl Read, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
            Ok(n) => {
                let (_, rest) = buf.split_at_mut(n);
                buf = rest;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(crate) fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// Computes the sibling attachment directory path for a vault SQLite path.
///
/// For the standard filename `vault.sqlite3`, returns `<parent>/attachments`
/// (ADR-0004). For custom filenames such as `restored.sqlite3` or test vaults
/// sharing a directory, returns `<parent>/<stem>.attachments` so separate
/// vaults in one folder never collide during GC or restore.
#[cfg(feature = "sqlite")]
pub fn attachments_dir_for(vault_path: &Path) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if vault_path.file_name().and_then(|n| n.to_str()) == Some("vault.sqlite3") {
        parent.join("attachments")
    } else {
        let stem = vault_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("vault");
        parent.join(format!("{stem}.attachments"))
    }
}

/// Local on-disk `0700`/`0600` content-addressed encrypted blob store.
#[cfg(feature = "sqlite")]
#[derive(Clone, Debug)]
pub struct BlobStore {
    root: PathBuf,
    max_vault_bytes: u64,
}

#[cfg(feature = "sqlite")]
impl BlobStore {
    pub fn for_vault(vault_path: &Path) -> Self {
        Self {
            root: attachments_dir_for(vault_path),
            max_vault_bytes: MAX_VAULT_ATTACHMENT_BYTES,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_max_bytes(mut self, max_vault_bytes: u64) -> Self {
        self.max_vault_bytes = max_vault_bytes;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn part_dir(&self) -> PathBuf {
        self.root.join(".part")
    }

    pub fn blob_path(&self, id: &str) -> Result<PathBuf> {
        parse_attachment_id(id)?;
        Ok(self.root.join(format!("{id}.osmblob")))
    }

    /// Returns true if `<id>.osmblob` exists as a regular non-symlink file.
    pub fn has(&self, id: &str) -> bool {
        let Ok(path) = self.blob_path(id) else {
            return false;
        };
        std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file())
    }

    /// Returns the total on-disk bytes of all regular `<32-hex>.osmblob` files.
    pub fn total_encrypted_bytes(&self) -> Result<u64> {
        if !self.root_is_real_dir()? {
            return Ok(0);
        }
        let mut total = 0_u64;
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                continue;
            }
            if blob_id_from_filename(&entry.file_name()).is_some() {
                total = total.saturating_add(meta.len());
            }
        }
        Ok(total)
    }

    /// Lists all regular `<32-hex>.osmblob` IDs present on disk.
    pub fn list_ids(&self) -> Result<BTreeSet<String>> {
        if !self.root_is_real_dir()? {
            return Ok(BTreeSet::new());
        }
        let mut ids = BTreeSet::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let meta = std::fs::symlink_metadata(entry.path())?;
            if !meta.file_type().is_file() {
                continue;
            }
            if let Some(id) = blob_id_from_filename(&entry.file_name()) {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    /// Removes any stale partial temp files in `.part/` without creating directories
    /// if the vault has no attachments directory yet.
    pub fn sweep_partials(&self) -> Result<()> {
        let part = self.part_dir();
        let Ok(meta) = std::fs::symlink_metadata(&part) else {
            return Ok(());
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Ok(());
        }
        for entry in std::fs::read_dir(&part)? {
            let entry = entry?;
            let path = entry.path();
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(())
    }

    /// Encrypts `plaintext_size` bytes from `reader` into a brand-new `.osmblob`
    /// atomically via `.part/<id>.<rand>.tmp`, enforcing the 512 MiB vault cap.
    #[allow(clippy::too_many_arguments)]
    pub fn write_encrypted_from_reader(
        &self,
        vault_id: &[u8; 32],
        filename: &str,
        mime_type: Option<&str>,
        plaintext_size: u64,
        created_at: u64,
        reader: impl Read,
    ) -> Result<AttachmentDescriptor> {
        let filename = sanitize_filename(filename)?;
        let mime_type = normalize_mime_type(mime_type)?;
        let expected_file_len = expected_blob_file_len(plaintext_size)?;

        let current_bytes = self.total_encrypted_bytes()?;
        if current_bytes.saturating_add(expected_file_len) > self.max_vault_bytes {
            return Err(Error::InvalidItem(
                "vault attachment storage exceeds 512 MiB limit".into(),
            ));
        }

        let id_bytes = random_array::<ATTACHMENT_ID_LEN>();
        let id = hex_encode(&id_bytes);
        let k_att = Zeroizing::new(random_array::<KEY_LEN>());

        self.ensure_dirs()?;
        let tmp_path = self.new_part_path(&id);
        let mut tmp_file = create_private_file(&tmp_path)?;

        let stats = match encrypt_blob_with_len(
            vault_id,
            &id_bytes,
            &k_att,
            plaintext_size,
            reader,
            &mut tmp_file,
        ) {
            Ok(stats) => stats,
            Err(err) => {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = tmp_file.sync_all() {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        drop(tmp_file);

        let dest = self.blob_path(&id)?;
        if let Err(err) = atomic_place_blob(&tmp_path, &dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(AttachmentDescriptor {
            id,
            filename,
            mime_type,
            plaintext_size,
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count: stats.chunk_count,
            ciphertext_sha256: hex_encode(&stats.ciphertext_sha256),
            key: AttachmentDescriptor::encode_key(&k_att),
            created_at,
            unknown_fields: BTreeMap::new(),
        })
    }

    /// Re-encrypts one locally stored attachment from `source_store` (under
    /// `source_vault_id`) into `self` (under `dest_vault_id`) with a fresh
    /// `attachment_id` and fresh `K_att`, streaming chunk-by-chunk in O(1) RAM.
    ///
    /// Used by `Vault::fork` and copying items out of an archived vault into
    /// a new trust domain.
    pub fn reencrypt_from(
        &self,
        source_store: &BlobStore,
        source_vault_id: &[u8; 32],
        dest_vault_id: &[u8; 32],
        descriptor: &AttachmentDescriptor,
    ) -> Result<AttachmentDescriptor> {
        descriptor.validate()?;
        let source_id = parse_attachment_id(&descriptor.id)?;
        let expected_source_digest = parse_sha256_hex(&descriptor.ciphertext_sha256)?;
        let source_k_att = descriptor.decode_key()?;
        let expected_file_len = expected_blob_file_len(descriptor.plaintext_size)?;

        let current_bytes = self.total_encrypted_bytes()?;
        if current_bytes.saturating_add(expected_file_len) > self.max_vault_bytes {
            return Err(Error::InvalidItem(
                "vault attachment storage exceeds 512 MiB limit".into(),
            ));
        }

        let mut source_file = source_store.open_blob(&descriptor.id)?;
        let mut header_bytes = [0_u8; BLOB_HEADER_LEN];
        read_exact_len(&mut source_file, &mut header_bytes).map_err(|_| Error::Crypto)?;
        let header = BlobHeader::decode(&header_bytes).map_err(|_| Error::Crypto)?;
        if header.chunk_count != descriptor.chunk_count
            || header.chunk_size != descriptor.chunk_size
        {
            return Err(Error::Crypto);
        }

        let new_id_bytes = random_array::<ATTACHMENT_ID_LEN>();
        let new_id = hex_encode(&new_id_bytes);
        let new_k_att = Zeroizing::new(random_array::<KEY_LEN>());

        self.ensure_dirs()?;
        let tmp_path = self.new_part_path(&new_id);
        let mut tmp_file = create_private_file(&tmp_path)?;

        let outcome = (|| -> Result<[u8; 32]> {
            tmp_file.write_all(&header.encode())?;
            let src_chunk_key = derive_chunk_key(&source_k_att, source_vault_id, &source_id)?;
            let dst_chunk_key = derive_chunk_key(&new_k_att, dest_vault_id, &new_id_bytes)?;
            let mut src_hasher = new_blob_digest_hasher(descriptor.chunk_count);
            let mut dst_hasher = new_blob_digest_hasher(descriptor.chunk_count);
            let mut ct_buf = vec![0_u8; MAX_ENCRYPTED_CHUNK_BYTES];
            let mut remaining = descriptor.plaintext_size;

            for chunk_index in 0..descriptor.chunk_count {
                let is_final = chunk_index + 1 == descriptor.chunk_count;
                let expected_plain_len = if remaining > ATTACHMENT_CHUNK_SIZE as u64 {
                    ATTACHMENT_CHUNK_SIZE
                } else {
                    remaining as usize
                };
                let expected_ct_len = expected_plain_len + ATTACHMENT_TAG_LEN;
                read_exact_len(&mut source_file, &mut ct_buf[..expected_ct_len])
                    .map_err(|_| Error::Crypto)?;
                let src_ct = &ct_buf[..expected_ct_len];
                src_hasher.update(src_ct);

                let src_nonce =
                    derive_chunk_nonce(&source_k_att, source_vault_id, &source_id, chunk_index)?;
                let src_aad = chunk_aad(
                    source_vault_id,
                    &source_id,
                    chunk_index,
                    descriptor.chunk_count,
                    is_final,
                );
                let plaintext = decrypt(&src_chunk_key, &src_nonce, &src_aad, src_ct)
                    .map_err(|_| Error::Crypto)?;
                if plaintext.len() != expected_plain_len {
                    return Err(Error::Crypto);
                }

                let dst_nonce =
                    derive_chunk_nonce(&new_k_att, dest_vault_id, &new_id_bytes, chunk_index)?;
                let dst_aad = chunk_aad(
                    dest_vault_id,
                    &new_id_bytes,
                    chunk_index,
                    descriptor.chunk_count,
                    is_final,
                );
                let dst_ct = encrypt(&dst_chunk_key, &dst_nonce, &dst_aad, &plaintext)?;
                drop(plaintext);
                dst_hasher.update(&dst_ct);
                tmp_file.write_all(&dst_ct)?;
                remaining -= expected_plain_len as u64;
            }

            let mut trailing = [0_u8; 1];
            if source_file.read(&mut trailing).map_err(|_| Error::Crypto)? != 0 {
                return Err(Error::Crypto);
            }
            let actual_source_digest: [u8; 32] = src_hasher.finalize().into();
            if !constant_time_eq_32(&actual_source_digest, &expected_source_digest) {
                return Err(Error::Crypto);
            }
            tmp_file.sync_all()?;
            Ok(dst_hasher.finalize().into())
        })();

        drop(tmp_file);
        let new_digest = match outcome {
            Ok(digest) => digest,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        let dest = self.blob_path(&new_id)?;
        if let Err(err) = atomic_place_blob(&tmp_path, &dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(AttachmentDescriptor {
            id: new_id,
            filename: descriptor.filename.clone(),
            mime_type: descriptor.mime_type.clone(),
            plaintext_size: descriptor.plaintext_size,
            chunk_size: descriptor.chunk_size,
            chunk_count: descriptor.chunk_count,
            ciphertext_sha256: hex_encode(&new_digest),
            key: AttachmentDescriptor::encode_key(&new_k_att),
            created_at: descriptor.created_at,
            unknown_fields: descriptor.unknown_fields.clone(),
        })
    }

    /// Stores a received encrypted blob (e.g., from Backup v5 restore or M3 peer
    /// sync) ONLY AFTER authenticating every chunk with `descriptor`'s `K_att`,
    /// verifying `ciphertext_sha256`, and enforcing the 512 MiB vault cap.
    ///
    /// Runs in O(1) RAM: streams chunks into `.part/`, verifies AEAD + digest
    /// before placing atomically into `<id>.osmblob`.
    pub fn store_verified_encrypted_chunks<I, E>(
        &self,
        vault_id: &[u8; 32],
        descriptor: &AttachmentDescriptor,
        chunks: I,
    ) -> Result<u64>
    where
        I: IntoIterator<Item = std::result::Result<Vec<u8>, E>>,
        Error: From<E>,
    {
        descriptor.validate()?;
        let attachment_id = parse_attachment_id(&descriptor.id)?;
        let expected_digest = parse_sha256_hex(&descriptor.ciphertext_sha256)?;
        let k_att = descriptor.decode_key()?;
        let expected_file_len = expected_blob_file_len(descriptor.plaintext_size)?;

        // If already stored locally and verified, succeed idempotently without consuming quota twice.
        let dest = self.blob_path(&descriptor.id)?;
        if self.has(&descriptor.id) {
            if let Ok(file) = open_regular_file(&dest) {
                if verify_blob_stream(vault_id, descriptor, file).is_ok() {
                    return Ok(expected_file_len);
                }
            }
        }

        let current_bytes = self.total_encrypted_bytes()?;
        let existing_len = std::fs::symlink_metadata(&dest)
            .ok()
            .filter(|m| m.file_type().is_file())
            .map_or(0, |m| m.len());
        let projected = current_bytes
            .saturating_sub(existing_len)
            .saturating_add(expected_file_len);
        if projected > self.max_vault_bytes {
            return Err(Error::InvalidItem(
                "vault attachment storage exceeds 512 MiB limit".into(),
            ));
        }

        self.ensure_dirs()?;
        let tmp_path = self.new_part_path(&descriptor.id);
        let mut tmp_file = create_private_file(&tmp_path)?;

        let result = (|| -> Result<u64> {
            let header = BlobHeader {
                chunk_size: descriptor.chunk_size,
                chunk_count: descriptor.chunk_count,
            };
            tmp_file.write_all(&header.encode())?;

            let chunk_key = derive_chunk_key(&k_att, vault_id, &attachment_id)?;
            let mut hasher = new_blob_digest_hasher(descriptor.chunk_count);
            let mut remaining_plain = descriptor.plaintext_size;
            let mut chunk_index = 0_u64;
            let mut total_bytes = BLOB_HEADER_LEN as u64;

            for chunk_res in chunks {
                let ct = chunk_res?;
                if chunk_index >= descriptor.chunk_count {
                    return Err(Error::Crypto);
                }
                let is_final = chunk_index + 1 == descriptor.chunk_count;
                let expected_plain_len = if remaining_plain > ATTACHMENT_CHUNK_SIZE as u64 {
                    ATTACHMENT_CHUNK_SIZE
                } else {
                    remaining_plain as usize
                };
                let expected_ct_len = expected_plain_len + ATTACHMENT_TAG_LEN;
                if ct.len() != expected_ct_len {
                    return Err(Error::Crypto);
                }
                let nonce = derive_chunk_nonce(&k_att, vault_id, &attachment_id, chunk_index)?;
                let aad = chunk_aad(
                    vault_id,
                    &attachment_id,
                    chunk_index,
                    descriptor.chunk_count,
                    is_final,
                );
                // Verify chunk authenticity under K_att before writing to disk; drop zeroized plaintext immediately.
                let plaintext =
                    decrypt(&chunk_key, &nonce, &aad, &ct).map_err(|_| Error::Crypto)?;
                if plaintext.len() != expected_plain_len {
                    return Err(Error::Crypto);
                }
                drop(plaintext);

                hasher.update(&ct);
                tmp_file.write_all(&ct)?;
                total_bytes += ct.len() as u64;
                remaining_plain -= expected_plain_len as u64;
                chunk_index += 1;
            }

            if chunk_index != descriptor.chunk_count || remaining_plain != 0 {
                return Err(Error::Crypto);
            }
            let actual_digest: [u8; 32] = hasher.finalize().into();
            if !constant_time_eq_32(&actual_digest, &expected_digest) {
                return Err(Error::Crypto);
            }
            tmp_file.sync_all()?;
            Ok(total_bytes)
        })();

        drop(tmp_file);
        match result {
            Ok(total_bytes) => {
                if let Err(err) = replace_blob_atomically(&tmp_path, &dest) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(err);
                }
                Ok(total_bytes)
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Reads one opaque encrypted chunk in O(1) seek time. Safe to call while
    /// the vault is LOCKED because it requires no decryption keys and reveals
    /// no plaintext or item metadata.
    pub fn read_encrypted_chunk(&self, id: &str, chunk_index: u64) -> Result<BlobChunk> {
        let path = self.blob_path(id)?;
        let mut file = open_regular_file(&path)?;
        let file_len = file.metadata()?.len();
        if file_len < BLOB_HEADER_LEN as u64 {
            return Err(Error::InvalidItem("truncated attachment blob".into()));
        }
        let mut header_bytes = [0_u8; BLOB_HEADER_LEN];
        read_exact_len(&mut file, &mut header_bytes)?;
        let header = BlobHeader::decode(&header_bytes)?;
        if chunk_index >= header.chunk_count {
            return Err(Error::NotFound);
        }
        let payload_len = file_len - BLOB_HEADER_LEN as u64;
        let min_payload =
            (header.chunk_count - 1) * MAX_ENCRYPTED_CHUNK_BYTES as u64 + ATTACHMENT_TAG_LEN as u64;
        let max_payload = header.chunk_count * MAX_ENCRYPTED_CHUNK_BYTES as u64;
        if payload_len < min_payload || payload_len > max_payload {
            return Err(Error::InvalidItem("corrupt attachment blob length".into()));
        }
        let offset = BLOB_HEADER_LEN as u64 + chunk_index * MAX_ENCRYPTED_CHUNK_BYTES as u64;
        let chunk_len = if chunk_index + 1 < header.chunk_count {
            MAX_ENCRYPTED_CHUNK_BYTES
        } else {
            let rem = file_len
                .checked_sub(offset)
                .ok_or_else(|| Error::InvalidItem("corrupt attachment blob offset".into()))?;
            if rem < ATTACHMENT_TAG_LEN as u64 || rem > MAX_ENCRYPTED_CHUNK_BYTES as u64 {
                return Err(Error::InvalidItem("corrupt final chunk length".into()));
            }
            rem as usize
        };
        file.seek(SeekFrom::Start(offset))?;
        let mut ciphertext = vec![0_u8; chunk_len];
        read_exact_len(&mut file, &mut ciphertext)?;
        Ok(BlobChunk {
            chunk_index,
            chunk_count: header.chunk_count,
            ciphertext,
        })
    }

    /// Reads the validated 24-byte header of a locally stored `.osmblob`.
    pub fn read_header(&self, id: &str) -> Result<BlobHeader> {
        let path = self.blob_path(id)?;
        let mut file = open_regular_file(&path)?;
        let mut header_bytes = [0_u8; BLOB_HEADER_LEN];
        read_exact_len(&mut file, &mut header_bytes)?;
        BlobHeader::decode(&header_bytes)
    }

    /// Opens a locally stored `.osmblob` (refusing symlinks) for verified reading.
    pub fn open_blob(&self, id: &str) -> Result<File> {
        let path = self.blob_path(id)?;
        open_regular_file(&path)
    }

    /// Removes one `.osmblob` file if present (ignoring `NotFound`).
    pub fn remove_blob(&self, id: &str) -> Result<()> {
        let path = self.blob_path(id)?;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                std::fs::remove_file(&path)?;
                Ok(())
            }
            Ok(_) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to remove non-regular blob path",
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Deletes every `<32-hex>.osmblob` file whose ID is not in `retained_ids`
    /// and sweeps stale `.part/` files.
    pub fn gc_unreferenced(&self, retained_ids: &BTreeSet<String>) -> Result<GcReport> {
        if !self.root_is_real_dir()? {
            return Ok(GcReport::default());
        }
        self.sweep_partials()?;
        let mut report = GcReport::default();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(id) = blob_id_from_filename(&entry.file_name()) else {
                continue;
            };
            let len = meta.len();
            if retained_ids.contains(&id) {
                report.retained_bytes = report.retained_bytes.saturating_add(len);
            } else {
                std::fs::remove_file(&path)?;
                report.removed_blobs += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(len);
            }
        }
        Ok(report)
    }

    fn root_is_real_dir(&self) -> Result<bool> {
        match std::fs::symlink_metadata(&self.root) {
            Ok(meta) if meta.file_type().is_symlink() => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "attachments directory must not be a symlink",
            ))),
            Ok(meta) if meta.file_type().is_dir() => Ok(true),
            Ok(_) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "attachments path is not a directory",
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn ensure_dirs(&self) -> Result<()> {
        ensure_private_dir(&self.root)?;
        ensure_private_dir(&self.part_dir())?;
        Ok(())
    }

    fn new_part_path(&self, id: &str) -> PathBuf {
        let suffix = hex_encode(&random_array::<8>());
        self.part_dir().join(format!("{id}.{suffix}.tmp"))
    }
}

#[cfg(feature = "sqlite")]
fn blob_id_from_filename(name: &std::ffi::OsStr) -> Option<String> {
    let text = name.to_str()?;
    let stem = text.strip_suffix(".osmblob")?;
    parse_attachment_id(stem).ok()?;
    Some(stem.to_owned())
}

#[cfg(feature = "sqlite")]
fn ensure_private_dir(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing symlinked attachment directory",
            )));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            set_dir_mode_0700(path)?;
            return Ok(());
        }
        Ok(_) => {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "attachment directory path is not a directory",
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        set_dir_mode_0700(path)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)?;
    }
    Ok(())
}

#[cfg(all(feature = "sqlite", unix))]
fn set_dir_mode_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(all(feature = "sqlite", not(unix)))]
fn set_dir_mode_0700(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(feature = "sqlite")]
pub(crate) fn create_private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

#[cfg(feature = "sqlite")]
pub(crate) fn open_regular_file(path: &Path) -> Result<File> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::NotFound
        } else {
            Error::Io(err)
        }
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing non-regular file or symlink",
        )));
    }
    let file = File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::NotFound
        } else {
            Error::Io(err)
        }
    })?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing non-regular file",
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "attachment path changed while opening",
            )));
        }
    }
    Ok(file)
}

#[cfg(feature = "sqlite")]
fn atomic_place_blob(from: &Path, to: &Path) -> Result<()> {
    if to.symlink_metadata().is_ok() {
        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
    }
    match std::fs::hard_link(from, to) {
        Ok(()) => std::fs::remove_file(from)?,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Err(err.into()),
        Err(_) if to.symlink_metadata().is_err() => std::fs::rename(from, to)?,
        Err(err) => return Err(err.into()),
    }
    sync_parent_dir(to);
    Ok(())
}

#[cfg(feature = "sqlite")]
fn replace_blob_atomically(from: &Path, to: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(to) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to replace symlink or non-regular blob path",
            )));
        }
        #[cfg(windows)]
        let _ = std::fs::remove_file(to);
    }
    std::fs::rename(from, to)?;
    sync_parent_dir(to);
    Ok(())
}

#[cfg(feature = "sqlite")]
fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = File::open(parent).and_then(|dir| dir.sync_all());
    }
}
