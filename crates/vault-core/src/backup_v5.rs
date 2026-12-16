// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Streaming single-file encrypted backup container (`OSM-BACKUP` v5, ADR-0004).
//!
//! Layout:
//! - Fixed 152-byte plaintext header (authenticated in every frame's AEAD AAD):
//!   `magic ("OSM-BACKUP5\0", 12B) || format_version (5u32 BE, 4B) || vault_id (32B)`
//!   `|| recovery_nonce (24B) || recovery_wrapped_key (48B) || backup_salt (32B)`
//! - Sequential length-framed XChaCha20-Poly1305 frames (`frame_index = 0, 1, ...`):
//!   `frame_type (1B) || ciphertext_len (u32 BE) || ciphertext (ciphertext_len B)`
//!   - `frame_type = 1`: `VaultPayloadChunk` (<= 256 KiB plaintext chunks of v4 `BackupPayload` JSON)
//!   - `frame_type = 2`: `AttachmentChunk` (`attachment_id (16B) || chunk_index (8B) || chunk_count (8B) || encrypted_chunk`)
//!   - `frame_type = 3`: `ManifestFooter` (final frame at EOF committing to `total_frames`,
//!     `vault_payload_bytes`, `vault_payload_sha256`, and the exact sorted list of attachment blobs)
//!
//! Runs in O(1) RAM for attachments on both export and restore, fails closed on
//! truncation, trailing garbage, reordering, blob swapping, or single-bit tamper,
//! and opens with the existing `OSM-RK1-...` recovery key.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    attachment::{
        constant_time_eq_32, create_private_file, decrypt_chunk, expected_blob_file_len,
        new_blob_digest_hasher, parse_attachment_id, parse_sha256_hex, AttachmentDescriptor,
        BlobHeader, BlobStore, ATTACHMENT_CHUNK_SIZE, ATTACHMENT_ID_LEN, ATTACHMENT_TAG_LEN,
        MAX_ENCRYPTED_CHUNK_BYTES, MAX_VAULT_ATTACHMENT_BYTES,
    },
    crypto::{decrypt, encrypt, hex_encode, random_array, SecretKey, KEY_LEN, NONCE_LEN},
    shared::{to_zeroizing_json_vec, BackupPayload, MAX_BACKUP_BYTES},
    Error, Result,
};

/// 12-byte file magic prefix identifying a streaming v5 backup.
pub const BACKUP_V5_MAGIC: &[u8; 12] = b"OSM-BACKUP5\0";
/// Binary streaming backup format version.
pub const BACKUP_V5_FORMAT_VERSION: u32 = 5;
/// Fixed header byte length.
pub const BACKUP_V5_HEADER_LEN: usize = 12 + 4 + 32 + NONCE_LEN + (KEY_LEN + 16) + 32; // 152

const FRAME_KEY_DOMAIN: &[u8] = b"osm-backup-v5-key\0";
const FRAME_NONCE_DOMAIN: &[u8] = b"osm-backup-v5-nonce\0";
const FRAME_AAD_DOMAIN: &[u8] = b"osm-backup-v5-frame\0";

const FRAME_TYPE_VAULT_PAYLOAD: u8 = 1;
const FRAME_TYPE_ATTACHMENT_CHUNK: u8 = 2;
const FRAME_TYPE_MANIFEST_FOOTER: u8 = 3;

const VAULT_PAYLOAD_CHUNK_LEN: usize = 256 * 1024;
const ATTACHMENT_FRAME_META_LEN: usize = ATTACHMENT_ID_LEN + 8 + 8; // 32
const MAX_DATA_FRAME_CT: usize =
    ATTACHMENT_FRAME_META_LEN + MAX_ENCRYPTED_CHUNK_BYTES + ATTACHMENT_TAG_LEN;
const MAX_FOOTER_FRAME_CT: usize = 4 * 1024 * 1024 + ATTACHMENT_TAG_LEN;
const MAX_BACKUP_V5_ATTACHMENTS: usize = 100_000;

/// Plaintext 152-byte header of an `OSM-BACKUP` v5 file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupV5Header {
    pub(crate) vault_id: [u8; 32],
    pub(crate) recovery_nonce: [u8; NONCE_LEN],
    pub(crate) recovery_wrapped_key: [u8; KEY_LEN + 16],
    pub(crate) backup_salt: [u8; 32],
}

impl BackupV5Header {
    pub(crate) fn encode(&self) -> [u8; BACKUP_V5_HEADER_LEN] {
        let mut out = [0_u8; BACKUP_V5_HEADER_LEN];
        out[0..12].copy_from_slice(BACKUP_V5_MAGIC);
        out[12..16].copy_from_slice(&BACKUP_V5_FORMAT_VERSION.to_be_bytes());
        out[16..48].copy_from_slice(&self.vault_id);
        out[48..72].copy_from_slice(&self.recovery_nonce);
        out[72..120].copy_from_slice(&self.recovery_wrapped_key);
        out[120..152].copy_from_slice(&self.backup_salt);
        out
    }

    pub(crate) fn decode(bytes: &[u8; BACKUP_V5_HEADER_LEN]) -> Result<Self> {
        if &bytes[0..12] != BACKUP_V5_MAGIC {
            return Err(Error::InvalidBackup("invalid v5 backup magic".into()));
        }
        let version = u32::from_be_bytes(bytes[12..16].try_into().unwrap());
        if version != BACKUP_V5_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        Ok(Self {
            vault_id: bytes[16..48].try_into().unwrap(),
            recovery_nonce: bytes[48..72].try_into().unwrap(),
            recovery_wrapped_key: bytes[72..120].try_into().unwrap(),
            backup_salt: bytes[120..152].try_into().unwrap(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BackupV5AttachmentEntry {
    id: String,
    chunk_count: u64,
    ciphertext_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupV5Footer {
    total_frames: u64,
    vault_payload_bytes: u64,
    vault_payload_sha256: String,
    attachments: Vec<BackupV5AttachmentEntry>,
}

/// Checks whether the file at `path` starts with `OSM-BACKUP5\0`.
pub(crate) fn is_backup_v5(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = [0_u8; 12];
    match read_exact_or_short(&mut file, &mut magic)? {
        12 => Ok(&magic == BACKUP_V5_MAGIC),
        _ => Ok(false),
    }
}

fn derive_frame_key(
    root_key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    backup_salt: &[u8; 32],
) -> Result<SecretKey> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(root_key).map_err(|_| Error::Crypto)?;
    mac.update(FRAME_KEY_DOMAIN);
    mac.update(vault_id);
    mac.update(backup_salt);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

fn derive_frame_nonce(
    root_key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    backup_salt: &[u8; 32],
    frame_index: u64,
) -> Result<[u8; NONCE_LEN]> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(root_key).map_err(|_| Error::Crypto)?;
    mac.update(FRAME_NONCE_DOMAIN);
    mac.update(vault_id);
    mac.update(backup_salt);
    mac.update(&frame_index.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&digest[..NONCE_LEN]);
    Ok(nonce)
}

fn frame_aad(
    header_bytes: &[u8; BACKUP_V5_HEADER_LEN],
    frame_index: u64,
    frame_type: u8,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FRAME_AAD_DOMAIN.len() + BACKUP_V5_HEADER_LEN + 8 + 1);
    aad.extend_from_slice(FRAME_AAD_DOMAIN);
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(&frame_index.to_be_bytes());
    aad.push(frame_type);
    aad
}

struct FrameSealer<'a> {
    root_key: &'a [u8; KEY_LEN],
    frame_key: &'a [u8; KEY_LEN],
    header: &'a BackupV5Header,
    header_bytes: &'a [u8; BACKUP_V5_HEADER_LEN],
}

impl FrameSealer<'_> {
    fn write(
        &self,
        writer: &mut impl Write,
        frame_index: u64,
        frame_type: u8,
        plaintext: &[u8],
    ) -> Result<()> {
        let nonce = derive_frame_nonce(
            self.root_key,
            &self.header.vault_id,
            &self.header.backup_salt,
            frame_index,
        )?;
        let aad = frame_aad(self.header_bytes, frame_index, frame_type);
        let ciphertext = encrypt(self.frame_key, &nonce, &aad, plaintext)?;
        let ct_len = u32::try_from(ciphertext.len())
            .map_err(|_| Error::InvalidBackup("backup frame too large".into()))?;
        writer.write_all(&[frame_type])?;
        writer.write_all(&ct_len.to_be_bytes())?;
        writer.write_all(&ciphertext)?;
        Ok(())
    }
}

/// Writes a complete streaming `OSM-BACKUP` v5 archive to `writer`.
///
/// Streams the `BackupPayload` JSON in 256 KiB frames followed by each locally
/// available attachment's encrypted chunks (verifying each local blob's
/// `ciphertext_sha256` while streaming) and finishes with the authenticated
/// `ManifestFooter`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_backup_v5(
    mut writer: impl Write,
    root_key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    recovery_nonce: &[u8; NONCE_LEN],
    recovery_wrapped_key: &[u8],
    payload: &BackupPayload,
    attachments: &BTreeMap<String, AttachmentDescriptor>,
    blob_store: &BlobStore,
) -> Result<()> {
    let wrapped: [u8; KEY_LEN + 16] = recovery_wrapped_key
        .try_into()
        .map_err(|_| Error::InvalidBackup("invalid recovery wrapping length".into()))?;
    let header = BackupV5Header {
        vault_id: *vault_id,
        recovery_nonce: *recovery_nonce,
        recovery_wrapped_key: wrapped,
        backup_salt: random_array::<32>(),
    };
    let header_bytes = header.encode();
    let frame_key = derive_frame_key(root_key, vault_id, &header.backup_salt)?;
    let sealer = FrameSealer {
        root_key,
        frame_key: &frame_key,
        header: &header,
        header_bytes: &header_bytes,
    };

    let payload_json = to_zeroizing_json_vec(payload)?;
    if payload_json.len() as u64 > MAX_BACKUP_BYTES {
        return Err(Error::InvalidBackup("backup is too large".into()));
    }
    let payload_sha256: [u8; 32] = Sha256::digest(&*payload_json).into();

    writer.write_all(&header_bytes)?;
    let mut frame_index = 0_u64;

    // Phase 1: stream VaultPayload JSON in <= 256 KiB frames (at least 1 frame).
    if payload_json.is_empty() {
        sealer.write(&mut writer, frame_index, FRAME_TYPE_VAULT_PAYLOAD, b"")?;
        frame_index += 1;
    } else {
        for piece in payload_json.chunks(VAULT_PAYLOAD_CHUNK_LEN) {
            sealer.write(&mut writer, frame_index, FRAME_TYPE_VAULT_PAYLOAD, piece)?;
            frame_index += 1;
        }
    }

    // Phase 2: stream verified encrypted chunks for each locally available attachment in sorted ID order.
    let mut footer_attachments = Vec::new();
    let mut total_attachment_bytes = 0_u64;
    for (id, desc) in attachments {
        if !blob_store.has(id) {
            continue;
        }
        desc.validate()?;
        let id_bytes = parse_attachment_id(id)?;
        let expected_digest = parse_sha256_hex(&desc.ciphertext_sha256)?;
        let expected_blob_len = expected_blob_file_len(desc.plaintext_size)?;
        total_attachment_bytes = total_attachment_bytes.saturating_add(expected_blob_len);
        if total_attachment_bytes > MAX_VAULT_ATTACHMENT_BYTES {
            return Err(Error::InvalidBackup(
                "backup attachments exceed 512 MiB limit".into(),
            ));
        }

        let mut hasher = new_blob_digest_hasher(desc.chunk_count);
        for chunk_index in 0..desc.chunk_count {
            let chunk = blob_store
                .read_encrypted_chunk(id, chunk_index)
                .map_err(|_| Error::InvalidBackup("failed to read local attachment blob".into()))?;
            if chunk.chunk_count != desc.chunk_count {
                return Err(Error::InvalidBackup(
                    "local attachment chunk count mismatch".into(),
                ));
            }
            hasher.update(&chunk.ciphertext);

            let mut frame_plain =
                Vec::with_capacity(ATTACHMENT_FRAME_META_LEN + chunk.ciphertext.len());
            frame_plain.extend_from_slice(&id_bytes);
            frame_plain.extend_from_slice(&chunk_index.to_be_bytes());
            frame_plain.extend_from_slice(&desc.chunk_count.to_be_bytes());
            frame_plain.extend_from_slice(&chunk.ciphertext);

            sealer.write(
                &mut writer,
                frame_index,
                FRAME_TYPE_ATTACHMENT_CHUNK,
                &frame_plain,
            )?;
            frame_index += 1;
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        if !constant_time_eq_32(&actual_digest, &expected_digest) {
            return Err(Error::InvalidBackup(
                "local attachment blob failed integrity check during backup".into(),
            ));
        }
        footer_attachments.push(BackupV5AttachmentEntry {
            id: id.clone(),
            chunk_count: desc.chunk_count,
            ciphertext_sha256: desc.ciphertext_sha256.clone(),
        });
    }

    // Phase 3: authenticated ManifestFooter as exact final frame.
    let footer = BackupV5Footer {
        total_frames: frame_index + 1,
        vault_payload_bytes: payload_json.len() as u64,
        vault_payload_sha256: hex_encode(&payload_sha256),
        attachments: footer_attachments,
    };
    let footer_bytes = to_zeroizing_json_vec(&footer)?;
    if footer_bytes.len() + ATTACHMENT_TAG_LEN > MAX_FOOTER_FRAME_CT {
        return Err(Error::InvalidBackup("backup footer is too large".into()));
    }
    sealer.write(
        &mut writer,
        frame_index,
        FRAME_TYPE_MANIFEST_FOOTER,
        &footer_bytes,
    )?;
    writer.flush()?;
    Ok(())
}

/// A verified attachment blob staged inside `<attachments>/.part/` awaiting
/// final atomic placement after the entire backup verifies through EOF.
pub(crate) struct StagedAttachmentBlob {
    tmp_path: PathBuf,
    dest_path: PathBuf,
}

impl StagedAttachmentBlob {
    pub(crate) fn commit_all(staged: Vec<Self>) -> Result<Vec<PathBuf>> {
        let mut placed = Vec::with_capacity(staged.len());
        let mut remaining = staged.into_iter();
        while let Some(item) = remaining.next() {
            if let Ok(meta) = std::fs::symlink_metadata(&item.dest_path) {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    let _ = std::fs::remove_file(&item.tmp_path);
                    for rest in remaining {
                        let _ = std::fs::remove_file(&rest.tmp_path);
                    }
                    for done in &placed {
                        let _ = std::fs::remove_file(done);
                    }
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing symlink or non-regular blob destination",
                    )));
                }
            }
            if let Err(err) = std::fs::rename(&item.tmp_path, &item.dest_path) {
                let _ = std::fs::remove_file(&item.tmp_path);
                for rest in remaining {
                    let _ = std::fs::remove_file(&rest.tmp_path);
                }
                for done in &placed {
                    let _ = std::fs::remove_file(done);
                }
                return Err(err.into());
            }
            placed.push(item.dest_path);
        }
        if let Some(parent) = placed.first().and_then(|p| p.parent()) {
            let _ = File::open(parent).and_then(|d| d.sync_all());
        }
        Ok(placed)
    }

    pub(crate) fn discard_all(staged: Vec<Self>) {
        for item in staged {
            let _ = std::fs::remove_file(&item.tmp_path);
        }
    }
}

/// Streaming reader for `OSM-BACKUP` v5 files.
pub(crate) struct BackupV5Reader<R: Read> {
    reader: R,
    header: BackupV5Header,
    header_bytes: [u8; BACKUP_V5_HEADER_LEN],
    root_key: SecretKey,
    frame_key: SecretKey,
    next_frame_index: u64,
    buffered_frame: Option<(u8, Zeroizing<Vec<u8>>)>,
    vault_payload_bytes: u64,
    vault_payload_sha256: [u8; 32],
}

impl<R: Read> BackupV5Reader<R> {
    /// Reads and validates the 152-byte header, then invokes `resolve_root_key`
    /// to either unwrap the root key via recovery key (`restore_backup`) or
    /// validate and borrow this device's root key (`check_backup`).
    pub(crate) fn open(
        mut reader: R,
        resolve_root_key: impl FnOnce(&BackupV5Header) -> Result<SecretKey>,
    ) -> Result<Self> {
        let mut header_bytes = [0_u8; BACKUP_V5_HEADER_LEN];
        read_exact_len(&mut reader, &mut header_bytes)
            .map_err(|_| Error::InvalidBackup("truncated v5 backup header".into()))?;
        let header = BackupV5Header::decode(&header_bytes)?;
        let root_key = resolve_root_key(&header)?;
        let frame_key = derive_frame_key(&root_key, &header.vault_id, &header.backup_salt)?;
        Ok(Self {
            reader,
            header,
            header_bytes,
            root_key,
            frame_key,
            next_frame_index: 0,
            buffered_frame: None,
            vault_payload_bytes: 0,
            vault_payload_sha256: [0_u8; 32],
        })
    }

    pub(crate) fn header(&self) -> &BackupV5Header {
        &self.header
    }

    fn read_next_frame(&mut self) -> Result<Option<(u8, Zeroizing<Vec<u8>>)>> {
        if let Some(buffered) = self.buffered_frame.take() {
            return Ok(Some(buffered));
        }
        let mut prefix = [0_u8; 5];
        let got = read_exact_or_short(&mut self.reader, &mut prefix)
            .map_err(|_| Error::InvalidBackup("truncated backup frame header".into()))?;
        if got == 0 {
            return Ok(None);
        }
        if got != 5 {
            return Err(Error::InvalidBackup("truncated backup frame header".into()));
        }
        let frame_type = prefix[0];
        let ct_len = u32::from_be_bytes(prefix[1..5].try_into().unwrap()) as usize;
        let max_ct = match frame_type {
            FRAME_TYPE_VAULT_PAYLOAD | FRAME_TYPE_ATTACHMENT_CHUNK => MAX_DATA_FRAME_CT,
            FRAME_TYPE_MANIFEST_FOOTER => MAX_FOOTER_FRAME_CT,
            _ => return Err(Error::InvalidBackup("unknown backup frame type".into())),
        };
        if ct_len < ATTACHMENT_TAG_LEN || ct_len > max_ct {
            return Err(Error::InvalidBackup("invalid backup frame length".into()));
        }
        let mut ct = vec![0_u8; ct_len];
        read_exact_len(&mut self.reader, &mut ct)
            .map_err(|_| Error::InvalidBackup("truncated backup frame body".into()))?;
        let frame_index = self.next_frame_index;
        let nonce = derive_frame_nonce(
            &self.root_key,
            &self.header.vault_id,
            &self.header.backup_salt,
            frame_index,
        )?;
        let aad = frame_aad(&self.header_bytes, frame_index, frame_type);
        let plaintext = decrypt(&self.frame_key, &nonce, &aad, &ct)
            .map_err(|_| Error::InvalidBackup("authentication failed".into()))?;
        self.next_frame_index = self
            .next_frame_index
            .checked_add(1)
            .ok_or_else(|| Error::InvalidBackup("backup frame index overflow".into()))?;
        Ok(Some((frame_type, plaintext)))
    }

    /// Reads Phase 1 (`VaultPayloadChunk`) frames and parses `BackupPayload`.
    pub(crate) fn read_vault_payload(&mut self) -> Result<BackupPayload> {
        let mut raw = Zeroizing::new(Vec::new());
        let mut hasher = Sha256::new();
        let mut saw_payload = false;

        while let Some((frame_type, piece)) = self.read_next_frame()? {
            if frame_type != FRAME_TYPE_VAULT_PAYLOAD {
                self.buffered_frame = Some((frame_type, piece));
                break;
            }
            saw_payload = true;
            if (raw.len() as u64).saturating_add(piece.len() as u64) > MAX_BACKUP_BYTES {
                return Err(Error::InvalidBackup("backup is too large".into()));
            }
            hasher.update(&*piece);
            raw.extend_from_slice(&piece);
        }

        if !saw_payload {
            return Err(Error::InvalidBackup("missing vault payload frame".into()));
        }
        self.vault_payload_bytes = raw.len() as u64;
        self.vault_payload_sha256 = hasher.finalize().into();
        serde_json::from_slice(&raw).map_err(|_| Error::InvalidBackup("invalid payload".into()))
    }

    /// Streams Phase 2 (`AttachmentChunk`) and Phase 3 (`ManifestFooter` + EOF).
    ///
    /// Authenticates every chunk under the descriptor's `K_att`, checks every
    /// `ciphertext_sha256` and footer commitment, and rejects trailing bytes.
    /// If `stage_into` is `Some(store)`, writes verified `.osmblob` files into
    /// `store/.part/` and returns [`StagedAttachmentBlob`] handles ready for
    /// atomic placement; on any error, cleans up all staged files before returning.
    pub(crate) fn finish_attachments_and_footer(
        mut self,
        retained: &BTreeMap<String, AttachmentDescriptor>,
        stage_into: Option<&BlobStore>,
    ) -> Result<(usize, Vec<StagedAttachmentBlob>)> {
        let mut staged: Vec<StagedAttachmentBlob> = Vec::new();
        let outcome = self.consume_phase2_and_phase3(retained, stage_into, &mut staged);
        match outcome {
            Ok(count) => Ok((count, staged)),
            Err(err) => {
                StagedAttachmentBlob::discard_all(staged);
                Err(err)
            }
        }
    }

    fn consume_phase2_and_phase3(
        &mut self,
        retained: &BTreeMap<String, AttachmentDescriptor>,
        stage_into: Option<&BlobStore>,
        staged: &mut Vec<StagedAttachmentBlob>,
    ) -> Result<usize> {
        struct ActiveAttachment<'a> {
            id: String,
            id_bytes: [u8; ATTACHMENT_ID_LEN],
            descriptor: &'a AttachmentDescriptor,
            k_att: SecretKey,
            next_chunk: u64,
            remaining_plain: u64,
            hasher: Sha256,
            tmp_file: Option<(File, PathBuf, PathBuf)>,
        }

        let mut seen_entries: Vec<BackupV5AttachmentEntry> = Vec::new();
        let mut last_finished_id: Option<String> = None;
        let mut active: Option<ActiveAttachment<'_>> = None;
        let mut total_staged_bytes = 0_u64;
        let mut footer_plain: Option<Zeroizing<Vec<u8>>> = None;

        let finalize_active = |mut act: ActiveAttachment<'_>,
                               seen: &mut Vec<BackupV5AttachmentEntry>,
                               last_id: &mut Option<String>,
                               staged: &mut Vec<StagedAttachmentBlob>|
         -> Result<()> {
            if act.next_chunk != act.descriptor.chunk_count || act.remaining_plain != 0 {
                if let Some((file, tmp, _)) = act.tmp_file.take() {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp);
                }
                return Err(Error::InvalidBackup(
                    "incomplete attachment chunks in backup".into(),
                ));
            }
            let actual_digest: [u8; 32] = act.hasher.finalize().into();
            let expected_digest = parse_sha256_hex(&act.descriptor.ciphertext_sha256)?;
            if !constant_time_eq_32(&actual_digest, &expected_digest) {
                if let Some((file, tmp, _)) = act.tmp_file.take() {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp);
                }
                return Err(Error::InvalidBackup(
                    "attachment digest mismatch in backup".into(),
                ));
            }
            if let Some((file, tmp_path, dest_path)) = act.tmp_file.take() {
                let sync_res = file.sync_all();
                drop(file);
                if let Err(err) = sync_res {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                staged.push(StagedAttachmentBlob {
                    tmp_path,
                    dest_path,
                });
            }
            seen.push(BackupV5AttachmentEntry {
                id: act.id.clone(),
                chunk_count: act.descriptor.chunk_count,
                ciphertext_sha256: act.descriptor.ciphertext_sha256.clone(),
            });
            *last_id = Some(act.id);
            Ok(())
        };

        while let Some((frame_type, plain)) = self.read_next_frame()? {
            match frame_type {
                FRAME_TYPE_ATTACHMENT_CHUNK => {
                    if plain.len() < ATTACHMENT_FRAME_META_LEN + ATTACHMENT_TAG_LEN {
                        return Err(Error::InvalidBackup("short attachment chunk frame".into()));
                    }
                    let id_bytes: [u8; ATTACHMENT_ID_LEN] =
                        plain[..ATTACHMENT_ID_LEN].try_into().unwrap();
                    let chunk_index = u64::from_be_bytes(plain[16..24].try_into().unwrap());
                    let chunk_count = u64::from_be_bytes(plain[24..32].try_into().unwrap());
                    let chunk_ct = &plain[ATTACHMENT_FRAME_META_LEN..];
                    let id = hex_encode(&id_bytes);

                    // If switching to a new attachment, finalize the previous one first.
                    let need_new = match &active {
                        Some(act) if act.id == id => false,
                        Some(_) => {
                            let prev = active.take().unwrap();
                            finalize_active(
                                prev,
                                &mut seen_entries,
                                &mut last_finished_id,
                                staged,
                            )?;
                            true
                        }
                        None => true,
                    };

                    if need_new {
                        if seen_entries.len() >= MAX_BACKUP_V5_ATTACHMENTS {
                            return Err(Error::InvalidBackup(
                                "too many attachments in backup".into(),
                            ));
                        }
                        if last_finished_id.as_ref().is_some_and(|prev| id <= *prev) {
                            return Err(Error::InvalidBackup(
                                "attachments in backup are not strictly sorted".into(),
                            ));
                        }
                        let descriptor = retained.get(&id).ok_or_else(|| {
                            Error::InvalidBackup(
                                "backup contains an unreferenced attachment".into(),
                            )
                        })?;
                        descriptor.validate()?;
                        if chunk_count != descriptor.chunk_count {
                            return Err(Error::InvalidBackup(
                                "attachment chunk count mismatch in backup".into(),
                            ));
                        }
                        let expected_blob_len = expected_blob_file_len(descriptor.plaintext_size)?;
                        total_staged_bytes = total_staged_bytes.saturating_add(expected_blob_len);
                        if total_staged_bytes > MAX_VAULT_ATTACHMENT_BYTES {
                            return Err(Error::InvalidBackup(
                                "backup attachments exceed 512 MiB limit".into(),
                            ));
                        }
                        let k_att = descriptor.decode_key()?;
                        let tmp_file = if let Some(store) = stage_into {
                            let dest_path = store.blob_path(&id)?;
                            let part_dir = store.root().join(".part");
                            ensure_staging_dirs(store.root(), &part_dir)?;
                            let suffix = hex_encode(&random_array::<8>());
                            let tmp_path = part_dir.join(format!("{id}.{suffix}.tmp"));
                            let mut f = create_private_file(&tmp_path)?;
                            let blob_header = BlobHeader {
                                chunk_size: descriptor.chunk_size,
                                chunk_count: descriptor.chunk_count,
                            };
                            if let Err(err) = f.write_all(&blob_header.encode()) {
                                drop(f);
                                let _ = std::fs::remove_file(&tmp_path);
                                return Err(err.into());
                            }
                            Some((f, tmp_path, dest_path))
                        } else {
                            None
                        };
                        active = Some(ActiveAttachment {
                            id,
                            id_bytes,
                            descriptor,
                            k_att,
                            next_chunk: 0,
                            remaining_plain: descriptor.plaintext_size,
                            hasher: new_blob_digest_hasher(descriptor.chunk_count),
                            tmp_file,
                        });
                    }

                    let act = active.as_mut().unwrap();
                    if chunk_index != act.next_chunk || chunk_count != act.descriptor.chunk_count {
                        if let Some((file, tmp, _)) = act.tmp_file.take() {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp);
                        }
                        return Err(Error::InvalidBackup(
                            "out-of-order attachment chunk in backup".into(),
                        ));
                    }
                    let expected_plain_len = if act.remaining_plain > ATTACHMENT_CHUNK_SIZE as u64 {
                        ATTACHMENT_CHUNK_SIZE
                    } else {
                        act.remaining_plain as usize
                    };
                    if chunk_ct.len() != expected_plain_len + ATTACHMENT_TAG_LEN {
                        if let Some((file, tmp, _)) = act.tmp_file.take() {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp);
                        }
                        return Err(Error::InvalidBackup(
                            "unexpected attachment chunk size in backup".into(),
                        ));
                    }
                    // Authenticate chunk under K_att (drop zeroized plaintext immediately).
                    let decrypted = decrypt_chunk(
                        &act.k_att,
                        &self.header.vault_id,
                        &act.id_bytes,
                        chunk_index,
                        act.descriptor.chunk_count,
                        chunk_ct,
                    )
                    .map_err(|_| {
                        if let Some((file, tmp, _)) = act.tmp_file.take() {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp);
                        }
                        Error::InvalidBackup("attachment chunk authentication failed".into())
                    })?;
                    if decrypted.len() != expected_plain_len {
                        if let Some((file, tmp, _)) = act.tmp_file.take() {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp);
                        }
                        return Err(Error::InvalidBackup(
                            "attachment chunk plaintext size mismatch".into(),
                        ));
                    }
                    drop(decrypted);

                    act.hasher.update(chunk_ct);
                    if let Some((file, tmp_path, _)) = act.tmp_file.as_mut() {
                        if let Err(err) = file.write_all(chunk_ct) {
                            let tmp = tmp_path.clone();
                            let _ = act.tmp_file.take();
                            let _ = std::fs::remove_file(&tmp);
                            return Err(err.into());
                        }
                    }
                    act.remaining_plain -= expected_plain_len as u64;
                    act.next_chunk += 1;
                }
                FRAME_TYPE_MANIFEST_FOOTER => {
                    if let Some(prev) = active.take() {
                        finalize_active(prev, &mut seen_entries, &mut last_finished_id, staged)?;
                    }
                    footer_plain = Some(plain);
                    break;
                }
                _ => {
                    if let Some(mut act) = active.take() {
                        if let Some((file, tmp, _)) = act.tmp_file.take() {
                            drop(file);
                            let _ = std::fs::remove_file(&tmp);
                        }
                    }
                    return Err(Error::InvalidBackup(
                        "unexpected frame type in backup stream".into(),
                    ));
                }
            }
        }

        if let Some(mut act) = active.take() {
            if let Some((file, tmp, _)) = act.tmp_file.take() {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
            }
            return Err(Error::InvalidBackup(
                "truncated backup before footer".into(),
            ));
        }

        let footer_raw = footer_plain
            .ok_or_else(|| Error::InvalidBackup("missing backup manifest footer".into()))?;

        // Refuse ANY trailing bytes after ManifestFooter.
        let mut trailing = [0_u8; 1];
        if read_exact_or_short(&mut self.reader, &mut trailing)? != 0 {
            return Err(Error::InvalidBackup(
                "unexpected trailing bytes after backup footer".into(),
            ));
        }

        let footer: BackupV5Footer = serde_json::from_slice(&footer_raw)
            .map_err(|_| Error::InvalidBackup("invalid backup footer".into()))?;
        if footer.total_frames != self.next_frame_index {
            return Err(Error::InvalidBackup("backup frame count mismatch".into()));
        }
        if footer.vault_payload_bytes != self.vault_payload_bytes {
            return Err(Error::InvalidBackup(
                "backup payload length mismatch".into(),
            ));
        }
        let footer_payload_sha = parse_sha256_hex(&footer.vault_payload_sha256)
            .map_err(|_| Error::InvalidBackup("invalid backup footer digest".into()))?;
        if !constant_time_eq_32(&footer_payload_sha, &self.vault_payload_sha256) {
            return Err(Error::InvalidBackup(
                "backup payload digest mismatch".into(),
            ));
        }
        if footer.attachments != seen_entries {
            return Err(Error::InvalidBackup(
                "backup attachment manifest mismatch".into(),
            ));
        }
        Ok(seen_entries.len())
    }
}

fn ensure_staging_dirs(root: &Path, part_dir: &Path) -> Result<()> {
    for dir in [root, part_dir] {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing symlinked attachment directory",
                )));
            }
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "attachment directory path is not a directory",
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(dir)?;
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(dir)?;
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn read_exact_or_short(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut read_total = 0;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(read_total)
}

fn read_exact_len(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<()> {
    if read_exact_or_short(reader, buf)? != buf.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unexpected EOF",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::encrypt_chunk;
    use std::io::Cursor;

    fn sample_payload() -> BackupPayload {
        BackupPayload {
            current_epoch: 1,
            write_fence: Some(1),
            epoch_keys: Vec::new(),
            devices: Vec::new(),
            revisions: Vec::new(),
            quarantine: Vec::new(),
            revoked: Vec::new(),
        }
    }

    fn make_attachment(
        vault_id: &[u8; 32],
        id_byte: u8,
        plain_chunks: &[&[u8]],
    ) -> (
        String,
        [u8; ATTACHMENT_ID_LEN],
        AttachmentDescriptor,
        Vec<Vec<u8>>,
    ) {
        let id_bytes = [id_byte; ATTACHMENT_ID_LEN];
        let id = hex_encode(&id_bytes);
        let k_att = [id_byte.wrapping_add(0x31); KEY_LEN];
        let chunk_count = plain_chunks.len() as u64;
        let plaintext_size: u64 = plain_chunks.iter().map(|c| c.len() as u64).sum();
        let mut hasher = new_blob_digest_hasher(chunk_count);
        let mut cts = Vec::with_capacity(plain_chunks.len());
        for (idx, chunk) in plain_chunks.iter().enumerate() {
            let ct =
                encrypt_chunk(&k_att, vault_id, &id_bytes, idx as u64, chunk_count, chunk).unwrap();
            hasher.update(&ct);
            cts.push(ct);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let desc = AttachmentDescriptor {
            id: id.clone(),
            filename: format!("file-{id_byte}.bin"),
            mime_type: Some("application/octet-stream".into()),
            plaintext_size,
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count,
            ciphertext_sha256: hex_encode(&digest),
            key: AttachmentDescriptor::encode_key(&k_att),
            created_at: 1_765_000_000,
            unknown_fields: BTreeMap::new(),
        };
        (id, id_bytes, desc, cts)
    }

    fn build_header_and_sealer(
        root_key: &[u8; KEY_LEN],
        vault_id: &[u8; 32],
    ) -> (BackupV5Header, [u8; BACKUP_V5_HEADER_LEN], SecretKey) {
        let header = BackupV5Header {
            vault_id: *vault_id,
            recovery_nonce: [0x11; NONCE_LEN],
            recovery_wrapped_key: [0x22; KEY_LEN + 16],
            backup_salt: [0x33; 32],
        };
        let header_bytes = header.encode();
        let frame_key = derive_frame_key(root_key, vault_id, &header.backup_salt).unwrap();
        (header, header_bytes, frame_key)
    }

    fn encode_attachment_frame(
        id_bytes: &[u8; ATTACHMENT_ID_LEN],
        chunk_index: u64,
        chunk_count: u64,
        ct: &[u8],
    ) -> Vec<u8> {
        let mut plain = Vec::with_capacity(ATTACHMENT_FRAME_META_LEN + ct.len());
        plain.extend_from_slice(id_bytes);
        plain.extend_from_slice(&chunk_index.to_be_bytes());
        plain.extend_from_slice(&chunk_count.to_be_bytes());
        plain.extend_from_slice(ct);
        plain
    }

    #[test]
    fn header_decode_and_is_backup_v5_edge_cases() {
        let mut raw = [0u8; BACKUP_V5_HEADER_LEN];
        raw[..12].copy_from_slice(b"BAD-MAGIC!\0\0");
        assert!(matches!(
            BackupV5Header::decode(&raw),
            Err(Error::InvalidBackup(msg)) if msg.contains("magic")
        ));

        raw[..12].copy_from_slice(BACKUP_V5_MAGIC);
        raw[12..16].copy_from_slice(&99u32.to_be_bytes());
        assert!(matches!(
            BackupV5Header::decode(&raw),
            Err(Error::UnsupportedVersion(99))
        ));

        let dir = tempfile::tempdir().unwrap();
        let short_path = dir.path().join("short.osmbackup");
        std::fs::write(&short_path, b"OSM").unwrap();
        assert!(!is_backup_v5(&short_path).unwrap());

        let v5_path = dir.path().join("v5.osmbackup");
        std::fs::write(&v5_path, BACKUP_V5_MAGIC).unwrap();
        assert!(is_backup_v5(&v5_path).unwrap());
    }

    #[test]
    fn write_backup_v5_validates_recovery_wrap_skips_missing_and_rejects_bad_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::for_vault(&dir.path().join("vault.sqlite3"));
        let root_key = [0xAA; KEY_LEN];
        let vault_id = [0xBB; 32];
        let recovery_nonce = [0xCC; NONCE_LEN];
        let payload = sample_payload();

        // Invalid recovery wrapping length.
        let mut out = Vec::new();
        assert!(matches!(
            write_backup_v5(
                &mut out,
                &root_key,
                &vault_id,
                &recovery_nonce,
                &[0u8; 10],
                &payload,
                &BTreeMap::new(),
                &store,
            ),
            Err(Error::InvalidBackup(msg)) if msg.contains("recovery wrapping")
        ));

        // Descriptor absent from local BlobStore is skipped cleanly.
        let (missing_id, _, missing_desc, _) = make_attachment(&vault_id, 0x01, &[b"hello"]);
        let mut attachments = BTreeMap::new();
        attachments.insert(missing_id, missing_desc);
        let mut out = Vec::new();
        write_backup_v5(
            &mut out,
            &root_key,
            &vault_id,
            &recovery_nonce,
            &[0xDD; KEY_LEN + 16],
            &payload,
            &attachments,
            &store,
        )
        .unwrap();
        let mut reader =
            BackupV5Reader::open(Cursor::new(&out), |_| Ok(Zeroizing::new(root_key))).unwrap();
        let _ = reader.read_vault_payload().unwrap();
        let (count, staged) = reader
            .finish_attachments_and_footer(&attachments, None)
            .unwrap();
        assert_eq!(count, 0);
        assert!(staged.is_empty());

        // Local blob with mismatched chunk count vs descriptor.
        let (id_mm, _, mut desc_mm, cts_mm) = make_attachment(&vault_id, 0x02, &[b"short"]);
        std::fs::create_dir_all(store.root()).unwrap();
        let mut blob_bytes = BlobHeader {
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count: 1,
        }
        .encode()
        .to_vec();
        blob_bytes.extend_from_slice(&cts_mm[0]);
        std::fs::write(store.blob_path(&id_mm).unwrap(), &blob_bytes).unwrap();
        desc_mm.plaintext_size = ATTACHMENT_CHUNK_SIZE as u64 + 1;
        desc_mm.chunk_count = 2;
        let mut mm_map = BTreeMap::new();
        mm_map.insert(id_mm.clone(), desc_mm);
        let mut out = Vec::new();
        assert!(matches!(
            write_backup_v5(
                &mut out,
                &root_key,
                &vault_id,
                &recovery_nonce,
                &[0xDD; KEY_LEN + 16],
                &payload,
                &mm_map,
                &store,
            ),
            Err(Error::InvalidBackup(msg)) if msg.contains("chunk count mismatch")
        ));

        // Local blob whose ciphertext fails SHA-256 integrity check during export.
        let (id_bad, _, desc_bad, cts_bad) = make_attachment(&vault_id, 0x03, &[b"integrity"]);
        let mut corrupted = BlobHeader {
            chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
            chunk_count: 1,
        }
        .encode()
        .to_vec();
        let mut bad_ct = cts_bad[0].clone();
        bad_ct[0] ^= 0xFF;
        corrupted.extend_from_slice(&bad_ct);
        std::fs::write(store.blob_path(&id_bad).unwrap(), &corrupted).unwrap();
        let mut bad_map = BTreeMap::new();
        bad_map.insert(id_bad, desc_bad);
        let mut out = Vec::new();
        assert!(matches!(
            write_backup_v5(
                &mut out,
                &root_key,
                &vault_id,
                &recovery_nonce,
                &[0xDD; KEY_LEN + 16],
                &payload,
                &bad_map,
                &store,
            ),
            Err(Error::InvalidBackup(msg)) if msg.contains("integrity check")
        ));

        // Corrupted/truncated local blob file that cannot be read as an encrypted chunk.
        let store_unreadable = BlobStore::for_vault(&dir.path().join("unreadable.sqlite3"));
        std::fs::create_dir_all(store_unreadable.root()).unwrap();
        let (id_unr, _, desc_unr, _) = make_attachment(&vault_id, 0x04, &[b"payload"]);
        std::fs::write(store_unreadable.blob_path(&id_unr).unwrap(), b"").unwrap();
        let mut unr_map = BTreeMap::new();
        unr_map.insert(id_unr, desc_unr);
        let mut out = Vec::new();
        assert!(matches!(
            write_backup_v5(
                &mut out,
                &root_key,
                &vault_id,
                &recovery_nonce,
                &[0xDD; KEY_LEN + 16],
                &payload,
                &unr_map,
                &store_unreadable,
            ),
            Err(Error::InvalidBackup(msg)) if msg.contains("failed to read local attachment blob")
        ));
    }

    #[test]
    fn staged_attachment_commit_all_rolls_back_on_non_file_destination_and_rename_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = |name: &str| dir.path().join(name);

        // Case 1: item 1 commits, item 2 destination is a directory (non-regular), item 3 remaining.
        std::fs::write(p("tmp1"), b"one").unwrap();
        std::fs::write(p("tmp2"), b"two").unwrap();
        std::fs::write(p("tmp3"), b"three").unwrap();
        std::fs::create_dir(p("dest2_dir")).unwrap();

        let err = StagedAttachmentBlob::commit_all(vec![
            StagedAttachmentBlob {
                tmp_path: p("tmp1"),
                dest_path: p("dest1"),
            },
            StagedAttachmentBlob {
                tmp_path: p("tmp2"),
                dest_path: p("dest2_dir"),
            },
            StagedAttachmentBlob {
                tmp_path: p("tmp3"),
                dest_path: p("dest3"),
            },
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
        ));
        // Previously placed dest1 and remaining tmp files were rolled back.
        assert!(!p("dest1").exists());
        assert!(!p("tmp2").exists());
        assert!(!p("tmp3").exists());

        // Case 2: rename failure after item 1 succeeds cleans up item 1 and remaining tmp files.
        std::fs::write(p("r_tmp1"), b"one").unwrap();
        std::fs::write(p("r_tmp3"), b"three").unwrap();
        let err = StagedAttachmentBlob::commit_all(vec![
            StagedAttachmentBlob {
                tmp_path: p("r_tmp1"),
                dest_path: p("r_dest1"),
            },
            StagedAttachmentBlob {
                tmp_path: p("r_missing_tmp2"),
                dest_path: p("r_dest2"),
            },
            StagedAttachmentBlob {
                tmp_path: p("r_tmp3"),
                dest_path: p("r_dest3"),
            },
        ])
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        assert!(!p("r_dest1").exists());
        assert!(!p("r_tmp3").exists());
    }

    #[test]
    fn ensure_staging_dirs_rejects_regular_file_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let file_root = dir.path().join("not_a_dir");
        std::fs::write(&file_root, b"x").unwrap();
        let err = ensure_staging_dirs(&file_root, &file_root.join(".part")).unwrap_err();
        assert!(matches!(
            err,
            Error::Io(ref io) if io.kind() == std::io::ErrorKind::InvalidInput
        ));

        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real");
            std::fs::create_dir(&real_dir).unwrap();
            let link_root = dir.path().join("sym_root");
            std::os::unix::fs::symlink(&real_dir, &link_root).unwrap();
            let err = ensure_staging_dirs(&link_root, &link_root.join(".part")).unwrap_err();
            assert!(matches!(
                err,
                Error::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));
        }
    }

    #[test]
    fn read_exact_or_short_handles_interrupted_and_propagates_io_error() {
        struct FlakyReader {
            step: usize,
            fail_hard: bool,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 => Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "retry",
                    )),
                    2 if self.fail_hard => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "broken",
                    )),
                    2 => {
                        buf[0] = 0x42;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }

        let mut buf = [0u8; 4];
        let n = read_exact_or_short(
            &mut FlakyReader {
                step: 0,
                fail_hard: false,
            },
            &mut buf,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf[0], 0x42);

        let err = read_exact_or_short(
            &mut FlakyReader {
                step: 0,
                fail_hard: true,
            },
            &mut buf,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn reader_rejects_frame_framing_phase1_and_footer_anomalies() {
        let root_key = [0x55; KEY_LEN];
        let vault_id = [0x66; 32];
        let (header, header_bytes, frame_key) = build_header_and_sealer(&root_key, &vault_id);
        let sealer = FrameSealer {
            root_key: &root_key,
            frame_key: &frame_key,
            header: &header,
            header_bytes: &header_bytes,
        };
        let payload_json = to_zeroizing_json_vec(&sample_payload()).unwrap();
        let payload_sha: [u8; 32] = Sha256::digest(&*payload_json).into();

        // 1. EOF right after header -> missing vault payload frame.
        let mut r = BackupV5Reader::open(Cursor::new(header_bytes.to_vec()), |_| {
            Ok(Zeroizing::new(root_key))
        })
        .unwrap();
        assert!(matches!(
            r.read_vault_payload(),
            Err(Error::InvalidBackup(msg)) if msg.contains("missing vault payload")
        ));

        // 2. Unknown frame type.
        let mut bad_type = header_bytes.to_vec();
        bad_type.push(99);
        bad_type.extend_from_slice(&32u32.to_be_bytes());
        let mut r =
            BackupV5Reader::open(Cursor::new(bad_type), |_| Ok(Zeroizing::new(root_key))).unwrap();
        assert!(matches!(
            r.read_vault_payload(),
            Err(Error::InvalidBackup(msg)) if msg.contains("unknown backup frame type")
        ));

        // 3. Invalid frame length (< 16 and > max_ct).
        for bad_len in [5u32, u32::MAX] {
            let mut buf = header_bytes.to_vec();
            buf.push(FRAME_TYPE_VAULT_PAYLOAD);
            buf.extend_from_slice(&bad_len.to_be_bytes());
            let mut r =
                BackupV5Reader::open(Cursor::new(buf), |_| Ok(Zeroizing::new(root_key))).unwrap();
            assert!(matches!(
                r.read_vault_payload(),
                Err(Error::InvalidBackup(msg)) if msg.contains("invalid backup frame length")
            ));
        }

        // 4. Footer mismatches: total_frames, vault_payload_bytes, invalid digest hex, wrong digest, attachment manifest mismatch.
        let cases: Vec<(BackupV5Footer, &str)> = vec![
            (
                BackupV5Footer {
                    total_frames: 99,
                    vault_payload_bytes: payload_json.len() as u64,
                    vault_payload_sha256: hex_encode(&payload_sha),
                    attachments: Vec::new(),
                },
                "frame count mismatch",
            ),
            (
                BackupV5Footer {
                    total_frames: 2,
                    vault_payload_bytes: payload_json.len() as u64 + 1,
                    vault_payload_sha256: hex_encode(&payload_sha),
                    attachments: Vec::new(),
                },
                "payload length mismatch",
            ),
            (
                BackupV5Footer {
                    total_frames: 2,
                    vault_payload_bytes: payload_json.len() as u64,
                    vault_payload_sha256: "not-hex".into(),
                    attachments: Vec::new(),
                },
                "invalid backup footer digest",
            ),
            (
                BackupV5Footer {
                    total_frames: 2,
                    vault_payload_bytes: payload_json.len() as u64,
                    vault_payload_sha256: "ff".repeat(32),
                    attachments: Vec::new(),
                },
                "payload digest mismatch",
            ),
            (
                BackupV5Footer {
                    total_frames: 2,
                    vault_payload_bytes: payload_json.len() as u64,
                    vault_payload_sha256: hex_encode(&payload_sha),
                    attachments: vec![BackupV5AttachmentEntry {
                        id: "01".repeat(16),
                        chunk_count: 1,
                        ciphertext_sha256: "00".repeat(32),
                    }],
                },
                "attachment manifest mismatch",
            ),
        ];
        for (footer, expected_msg) in cases {
            let mut stream = header_bytes.to_vec();
            sealer
                .write(&mut stream, 0, FRAME_TYPE_VAULT_PAYLOAD, &payload_json)
                .unwrap();
            let footer_bytes = to_zeroizing_json_vec(&footer).unwrap();
            sealer
                .write(&mut stream, 1, FRAME_TYPE_MANIFEST_FOOTER, &footer_bytes)
                .unwrap();
            let mut r = BackupV5Reader::open(Cursor::new(stream), |_| Ok(Zeroizing::new(root_key)))
                .unwrap();
            let _ = r.read_vault_payload().unwrap();
            let err = r
                .finish_attachments_and_footer(&BTreeMap::new(), None)
                .err()
                .expect("expected footer error");
            assert!(
                matches!(err, Error::InvalidBackup(ref msg) if msg.contains(expected_msg)),
                "expected '{expected_msg}', got {err:?}"
            );
        }
    }

    #[test]
    fn reader_rejects_malformed_attachment_streams_and_cleans_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::for_vault(&dir.path().join("restore.sqlite3"));
        let root_key = [0x77; KEY_LEN];
        let vault_id = [0x88; 32];
        let (header, header_bytes, frame_key) = build_header_and_sealer(&root_key, &vault_id);
        let sealer = FrameSealer {
            root_key: &root_key,
            frame_key: &frame_key,
            header: &header,
            header_bytes: &header_bytes,
        };
        let payload_json = to_zeroizing_json_vec(&sample_payload()).unwrap();
        let payload_sha: [u8; 32] = Sha256::digest(&*payload_json).into();

        let full_chunk = vec![0xABu8; ATTACHMENT_CHUNK_SIZE];
        let (id_a, bytes_a, desc_a, cts_a) =
            make_attachment(&vault_id, 0x10, &[full_chunk.as_slice(), b"tail"]);
        let (id_b, bytes_b, desc_b, cts_b) = make_attachment(&vault_id, 0x20, &[b"second"]);
        let mut retained = BTreeMap::new();
        retained.insert(id_a.clone(), desc_a.clone());
        retained.insert(id_b.clone(), desc_b.clone());

        let run_stream =
            |frames: Vec<(u8, Vec<u8>)>, retained_map: &BTreeMap<String, AttachmentDescriptor>| {
                let mut stream = header_bytes.to_vec();
                sealer
                    .write(&mut stream, 0, FRAME_TYPE_VAULT_PAYLOAD, &payload_json)
                    .unwrap();
                for (idx, (ft, plain)) in frames.into_iter().enumerate() {
                    sealer
                        .write(&mut stream, (idx + 1) as u64, ft, &plain)
                        .unwrap();
                }
                let mut r =
                    BackupV5Reader::open(Cursor::new(stream), |_| Ok(Zeroizing::new(root_key)))
                        .unwrap();
                let _ = r.read_vault_payload().unwrap();
                r.finish_attachments_and_footer(retained_map, Some(&store))
                    .err()
                    .expect("expected stream error")
            };

        let footer_json = |total_frames: u64| {
            to_zeroizing_json_vec(&BackupV5Footer {
                total_frames,
                vault_payload_bytes: payload_json.len() as u64,
                vault_payload_sha256: hex_encode(&payload_sha),
                attachments: Vec::new(),
            })
            .unwrap()
            .to_vec()
        };

        // 1. Short attachment frame (< 32 + 16).
        let err = run_stream(
            vec![(FRAME_TYPE_ATTACHMENT_CHUNK, vec![0u8; 20])],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("short attachment")));

        // 2. Unreferenced attachment.
        let (_, bytes_u, _, cts_u) = make_attachment(&vault_id, 0x99, &[b"stranger"]);
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_u, 0, 1, &cts_u[0]),
            )],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("unreferenced")));

        // 3. Unsorted attachments (id_b followed by id_a where id_a <= id_b).
        let err = run_stream(
            vec![
                (
                    FRAME_TYPE_ATTACHMENT_CHUNK,
                    encode_attachment_frame(&bytes_b, 0, 1, &cts_b[0]),
                ),
                (
                    FRAME_TYPE_ATTACHMENT_CHUNK,
                    encode_attachment_frame(&bytes_a, 0, 2, &cts_a[0]),
                ),
            ],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("not strictly sorted")));

        // 4. Chunk count mismatch in frame vs descriptor.
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_b, 0, 2, &cts_b[0]),
            )],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("chunk count mismatch")));

        // 5. Out-of-order chunk index (starts at 1 instead of 0).
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_a, 1, 2, &cts_a[1]),
            )],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("out-of-order")));

        // 6. Unexpected attachment chunk size.
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_b, 0, 1, &[0u8; 40]),
            )],
            &retained,
        );
        assert!(
            matches!(err, Error::InvalidBackup(msg) if msg.contains("unexpected attachment chunk size"))
        );

        // 7. Attachment chunk authentication failed under K_att (corrupted ct with exact length).
        let mut flipped = cts_b[0].clone();
        flipped[0] ^= 0x01;
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_b, 0, 1, &flipped),
            )],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("authentication failed")));

        // 8. Incomplete attachment chunks when footer arrives early.
        let err = run_stream(
            vec![
                (
                    FRAME_TYPE_ATTACHMENT_CHUNK,
                    encode_attachment_frame(&bytes_a, 0, 2, &cts_a[0]),
                ),
                (FRAME_TYPE_MANIFEST_FOOTER, footer_json(3)),
            ],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("incomplete attachment")));

        // 9. Attachment digest mismatch in finalize_active.
        let mut wrong_digest_map = retained.clone();
        wrong_digest_map.get_mut(&id_b).unwrap().ciphertext_sha256 = "ee".repeat(32);
        let err = run_stream(
            vec![
                (
                    FRAME_TYPE_ATTACHMENT_CHUNK,
                    encode_attachment_frame(&bytes_b, 0, 1, &cts_b[0]),
                ),
                (FRAME_TYPE_MANIFEST_FOOTER, footer_json(3)),
            ],
            &wrong_digest_map,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("digest mismatch")));

        // 10. Unexpected frame type (VaultPayload) while attachment is active.
        let err = run_stream(
            vec![
                (
                    FRAME_TYPE_ATTACHMENT_CHUNK,
                    encode_attachment_frame(&bytes_a, 0, 2, &cts_a[0]),
                ),
                (FRAME_TYPE_VAULT_PAYLOAD, payload_json.to_vec()),
            ],
            &retained,
        );
        assert!(matches!(err, Error::InvalidBackup(msg) if msg.contains("unexpected frame type")));

        // 11. Truncated stream before footer while attachment is active.
        let err = run_stream(
            vec![(
                FRAME_TYPE_ATTACHMENT_CHUNK,
                encode_attachment_frame(&bytes_a, 0, 2, &cts_a[0]),
            )],
            &retained,
        );
        assert!(
            matches!(err, Error::InvalidBackup(msg) if msg.contains("truncated backup before footer"))
        );

        // Verify zero stale `.tmp` files remain in `.part/` after every failed stream.
        let part_dir = store.root().join(".part");
        if part_dir.exists() {
            assert_eq!(std::fs::read_dir(&part_dir).unwrap().count(), 0);
        }
    }
}
