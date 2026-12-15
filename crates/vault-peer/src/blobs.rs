// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pull-only encrypted attachment blob synchronization (`osm-blob-sync-v1\0`, ADR-0004).
//!
//! Security boundary:
//! - **While unlocked:** A member computes its exact missing set of attachments
//!   referenced by live + Recently deleted heads (`Vault::missing_attachments`),
//!   asks peers which IDs they hold (`Have`), pulls 256 KiB chunks (`GetChunk`),
//!   authenticates every chunk immediately under `K_att` (`decrypt_chunk`) and
//!   full `ciphertext_sha256`, supports resuming interrupted downloads across
//!   transient network drops while unlocked via `attachments/.part/<id>.sync`,
//!   and atomically places each verified `.osmblob` into `attachments/`.
//! - **While locked:** A device NEVER accepts pushed blobs (there is no Push
//!   message in the protocol). It ONLY serves already-verified opaque ciphertext
//!   chunks read-only from `BlobStore` to authenticated enrolled members under
//!   strict per-peer concurrency, request-count, byte, and idle-timeout limits.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};

use osm_vault_core::{
    attachment::{
        decrypt_chunk, expected_blob_file_len, new_blob_digest_hasher, parse_attachment_id,
        parse_sha256_hex, AttachmentDescriptor, BlobHeader, BlobStore, ATTACHMENT_CHUNK_SIZE,
        ATTACHMENT_ID_LEN, ATTACHMENT_TAG_LEN, BLOB_HEADER_LEN, MAX_ENCRYPTED_CHUNK_BYTES,
        MAX_VAULT_ATTACHMENT_BYTES,
    },
    Error as CoreError, Vault,
};
use osm_vault_membership::{DeviceId, Directory};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_rustls::{client, server};

use crate::{
    transport::{read_frame_within, with_timeout, write_frame, SharedVault, NO_VAULT},
    Error, Result,
};

/// Domain-separated protocol identifier exchanged in `BlobMessage::Hello`.
pub const BLOB_SYNC_PROTOCOL: &str = "osm-blob-sync-v1\0";
/// Maximum attachment IDs queried in one `Have` request.
pub const MAX_HAVE_IDS: usize = 128;
/// Maximum request frame size accepted by a blob server (16 KiB).
pub const MAX_BLOB_REQUEST_BYTES: usize = 16 * 1024;
/// Maximum reply frame size accepted by a blob client (`256 KiB + 16 B tag + 1 KiB framing`).
pub const MAX_BLOB_REPLY_BYTES: usize = MAX_ENCRYPTED_CHUNK_BYTES + 1024;
/// Per-frame idle timeout during blob sync (matches `SYNC_SILENCE` / `FRAME_TIMEOUT`).
const BLOB_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard cap on total requests served on a single blob connection (covers full 512 MiB pull + Have).
const MAX_REQUESTS_PER_CONN: usize = 2_560;
/// Hard cap on total ciphertext bytes served on a single blob connection.
const MAX_SERVED_BYTES_PER_CONN: u64 = 560 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobMessage {
    Hello {
        protocol: String,
        vault_id: [u8; 32],
    },
    Ready,
    Have {
        ids: Vec<[u8; ATTACHMENT_ID_LEN]>,
    },
    HaveReply {
        present: Vec<[u8; ATTACHMENT_ID_LEN]>,
    },
    GetChunk {
        id: [u8; ATTACHMENT_ID_LEN],
        chunk_index: u64,
    },
    Chunk {
        id: [u8; ATTACHMENT_ID_LEN],
        chunk_index: u64,
        chunk_count: u64,
        ciphertext: Vec<u8>,
    },
    NotFound {
        id: [u8; ATTACHMENT_ID_LEN],
    },
    Done,
}

impl std::fmt::Debug for BlobMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello { protocol, .. } => write!(f, "BlobMessage::Hello({protocol:?})"),
            Self::Ready => f.write_str("BlobMessage::Ready"),
            Self::Have { ids } => write!(f, "BlobMessage::Have({})", ids.len()),
            Self::HaveReply { present } => write!(f, "BlobMessage::HaveReply({})", present.len()),
            Self::GetChunk { chunk_index, .. } => {
                write!(f, "BlobMessage::GetChunk(chunk={chunk_index})")
            }
            Self::Chunk {
                chunk_index,
                chunk_count,
                ciphertext,
                ..
            } => write!(
                f,
                "BlobMessage::Chunk({chunk_index}/{chunk_count}, {}B)",
                ciphertext.len()
            ),
            Self::NotFound { .. } => f.write_str("BlobMessage::NotFound"),
            Self::Done => f.write_str("BlobMessage::Done"),
        }
    }
}

/// Summary of one pull-only attachment sync run against a peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobSyncReport {
    /// Complete verified attachments downloaded and stored locally.
    pub downloaded: usize,
    /// Verified chunks fetched over the wire (excluding resumed local chunks).
    pub chunks_fetched: usize,
    /// Verified chunks reused from a prior interrupted partial transfer.
    pub chunks_resumed: usize,
    /// Missing attachments that this peer did not have locally.
    pub unavailable_on_peer: usize,
}

/// An incoming read-only blob sync connection from an enrolled member.
pub struct BlobServerConnection {
    pub(crate) stream: server::TlsStream<TcpStream>,
    pub(crate) device: DeviceId,
    pub(crate) vault_id: [u8; 32],
    pub(crate) directory: Directory,
}

impl BlobServerConnection {
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Serves opaque encrypted attachment chunks read-only from `store` (safe
    /// to run while the vault is LOCKED). Enforces live membership, protocol
    /// version, vault ID, and strict per-connection request/byte budgets.
    pub async fn serve(mut self, store: Option<BlobStore>) -> Result<()> {
        let Some(store) = store else {
            let _ = self.stream.shutdown().await;
            return Ok(());
        };

        // 1. Opening protocol handshake inside the already-authenticated mTLS channel.
        let hello: BlobMessage = with_timeout(
            BLOB_IDLE_TIMEOUT,
            read_frame_within(&mut self.stream, MAX_BLOB_REQUEST_BYTES),
        )
        .await??;
        match hello {
            BlobMessage::Hello { protocol, vault_id } => {
                if protocol != BLOB_SYNC_PROTOCOL {
                    return Err(Error::UnsupportedVersion);
                }
                if vault_id != self.vault_id {
                    return Err(Error::VaultMismatch);
                }
            }
            _ => return Err(Error::ProtocolViolation),
        }
        if !self.directory.is_member(self.device) {
            return Err(Error::NotAMember);
        }
        write_blob_frame(&mut self.stream, &BlobMessage::Ready).await?;

        // 2. Read-only serving loop.
        let mut requests = 0_usize;
        let mut served_bytes = 0_u64;
        loop {
            let message: BlobMessage = match with_timeout(
                BLOB_IDLE_TIMEOUT,
                read_frame_within(&mut self.stream, MAX_BLOB_REQUEST_BYTES),
            )
            .await?
            {
                Ok(msg) => msg,
                Err(Error::ConnectionClosed) => return Ok(()),
                Err(err) => return Err(err),
            };
            if !self.directory.is_member(self.device) {
                return Err(Error::NotAMember);
            }
            requests += 1;
            if requests > MAX_REQUESTS_PER_CONN {
                return Err(Error::ProtocolViolation);
            }
            match message {
                BlobMessage::Have { ids } => {
                    if ids.len() > MAX_HAVE_IDS {
                        return Err(Error::ProtocolViolation);
                    }
                    let present = ids
                        .into_iter()
                        .filter(|raw| store.has(&hex_id(raw)))
                        .collect();
                    write_blob_frame(&mut self.stream, &BlobMessage::HaveReply { present }).await?;
                }
                BlobMessage::GetChunk { id, chunk_index } => {
                    let id_hex = hex_id(&id);
                    let reply = match store.read_encrypted_chunk(&id_hex, chunk_index) {
                        Ok(chunk) => {
                            served_bytes =
                                served_bytes.saturating_add(chunk.ciphertext.len() as u64);
                            if served_bytes > MAX_SERVED_BYTES_PER_CONN {
                                return Err(Error::ProtocolViolation);
                            }
                            BlobMessage::Chunk {
                                id,
                                chunk_index: chunk.chunk_index,
                                chunk_count: chunk.chunk_count,
                                ciphertext: chunk.ciphertext,
                            }
                        }
                        Err(_) => BlobMessage::NotFound { id },
                    };
                    write_blob_frame(&mut self.stream, &reply).await?;
                }
                BlobMessage::Done => {
                    let _ = self.stream.shutdown().await;
                    return Ok(());
                }
                _ => return Err(Error::ProtocolViolation),
            }
        }
    }
}

/// Outbound pull-only blob sync client to one enrolled member.
pub struct MemberBlobClient {
    pub(crate) stream: client::TlsStream<TcpStream>,
    pub(crate) device: DeviceId,
    pub(crate) vault_id: [u8; 32],
    pub(crate) directory: Directory,
}

impl MemberBlobClient {
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Pulls missing attachments for an unlocked shared vault, verifying every
    /// chunk under `K_att` and `ciphertext_sha256` before atomic placement.
    ///
    /// Never holds the vault mutex across network I/O; refuses immediately if
    /// the vault is locked.
    pub async fn pull_missing_shared<V: SharedVault + ?Sized>(
        mut self,
        vault: &V,
    ) -> Result<BlobSyncReport> {
        let state = vault
            .with(|v| -> Result<_> {
                if !v.is_unlocked() {
                    return Err(Error::Vault(CoreError::Locked));
                }
                if v.vault_id() != self.vault_id {
                    return Err(Error::VaultMismatch);
                }
                let missing = v.missing_attachments()?;
                Ok((v.vault_id(), v.blob_store(), missing))
            })
            .await
            .ok_or(NO_VAULT);
        let (vault_id, store, missing) = match state {
            Ok(Ok(values)) => values,
            Ok(Err(err)) | Err(err) => {
                let _ = self.stream.shutdown().await;
                return Err(err);
            }
        };

        self.pull_descriptors(
            vault_id,
            &store,
            &missing
                .into_iter()
                .map(|m| m.descriptor)
                .collect::<Vec<_>>(),
            Some(vault),
        )
        .await
    }

    /// As [`Self::pull_missing_shared`], for an exclusively borrowed unlocked vault.
    pub async fn pull_missing(self, vault: &mut Vault) -> Result<BlobSyncReport> {
        self.pull_missing_shared(&tokio::sync::Mutex::new(vault))
            .await
    }

    async fn pull_descriptors<V: SharedVault + ?Sized>(
        &mut self,
        vault_id: [u8; 32],
        store: &BlobStore,
        descriptors: &[AttachmentDescriptor],
        vault_guard: Option<&V>,
    ) -> Result<BlobSyncReport> {
        if descriptors.is_empty() {
            let _ = self.stream.shutdown().await;
            return Ok(BlobSyncReport::default());
        }

        // Opening Hello -> Ready
        write_blob_frame(
            &mut self.stream,
            &BlobMessage::Hello {
                protocol: BLOB_SYNC_PROTOCOL.to_owned(),
                vault_id,
            },
        )
        .await?;
        match with_timeout(
            BLOB_IDLE_TIMEOUT,
            read_frame_within::<_, BlobMessage>(&mut self.stream, MAX_BLOB_REPLY_BYTES),
        )
        .await??
        {
            BlobMessage::Ready => {}
            _ => return Err(Error::ProtocolViolation),
        }

        // Query which missing IDs this peer actually holds in bounded batches.
        let mut peer_has: BTreeSet<[u8; ATTACHMENT_ID_LEN]> = BTreeSet::new();
        let all_ids: Vec<[u8; ATTACHMENT_ID_LEN]> = descriptors
            .iter()
            .filter_map(|d| parse_attachment_id(&d.id).ok())
            .collect();
        for batch in all_ids.chunks(MAX_HAVE_IDS) {
            if !self.directory.is_member(self.device) {
                return Err(Error::NotAMember);
            }
            write_blob_frame(
                &mut self.stream,
                &BlobMessage::Have {
                    ids: batch.to_vec(),
                },
            )
            .await?;
            match with_timeout(
                BLOB_IDLE_TIMEOUT,
                read_frame_within::<_, BlobMessage>(&mut self.stream, MAX_BLOB_REPLY_BYTES),
            )
            .await??
            {
                BlobMessage::HaveReply { present } => {
                    if present.len() > batch.len() {
                        return Err(Error::ProtocolViolation);
                    }
                    peer_has.extend(present);
                }
                _ => return Err(Error::ProtocolViolation),
            }
        }

        let mut report = BlobSyncReport::default();
        for desc in descriptors {
            // Re-check that the vault is still unlocked and peer is still a member.
            if !self.directory.is_member(self.device) {
                return Err(Error::NotAMember);
            }
            if let Some(vg) = vault_guard {
                let unlocked = vg.with(|v| v.is_unlocked()).await.unwrap_or(false);
                if !unlocked {
                    return Err(Error::Vault(CoreError::Locked));
                }
            }
            let id_bytes = parse_attachment_id(&desc.id)?;
            if !peer_has.contains(&id_bytes) {
                report.unavailable_on_peer += 1;
                continue;
            }
            match self
                .pull_one_resumable(&vault_id, store, desc, &id_bytes)
                .await
            {
                Ok((fetched, resumed)) => {
                    report.downloaded += 1;
                    report.chunks_fetched += fetched;
                    report.chunks_resumed += resumed;
                }
                Err(Error::Vault(CoreError::NotFound)) => {
                    report.unavailable_on_peer += 1;
                }
                Err(err) => return Err(err),
            }
        }

        let _ = write_blob_frame(&mut self.stream, &BlobMessage::Done).await;
        let _ = self.stream.shutdown().await;
        Ok(report)
    }

    /// Pulls a single attachment chunk-by-chunk, resuming from
    /// `attachments/.part/<id>.sync` if previously verified chunks are present,
    /// authenticating every chunk under `K_att` before writing it, verifying
    /// `ciphertext_sha256`, enforcing the 512 MiB vault cap, and placing
    /// `<id>.osmblob` atomically.
    async fn pull_one_resumable(
        &mut self,
        vault_id: &[u8; 32],
        store: &BlobStore,
        desc: &AttachmentDescriptor,
        id_bytes: &[u8; ATTACHMENT_ID_LEN],
    ) -> Result<(usize, usize)> {
        desc.validate()?;
        let expected_digest = parse_sha256_hex(&desc.ciphertext_sha256)?;
        let k_att = desc.decode_key()?;
        let expected_file_len = expected_blob_file_len(desc.plaintext_size)?;

        // Enforce 512 MiB vault cap before pulling.
        let dest = store.blob_path(&desc.id)?;
        let current_bytes = store.total_encrypted_bytes()?;
        let existing_len = std::fs::symlink_metadata(&dest)
            .ok()
            .filter(|m| m.file_type().is_file())
            .map_or(0, |m| m.len());
        if current_bytes
            .saturating_sub(existing_len)
            .saturating_add(expected_file_len)
            > MAX_VAULT_ATTACHMENT_BYTES
        {
            return Err(Error::Vault(CoreError::InvalidItem(
                "vault attachment storage exceeds 512 MiB limit".into(),
            )));
        }

        let part_dir = store.root().join(".part");
        ensure_sync_part_dirs(store.root(), &part_dir)?;
        let sync_part = part_dir.join(format!("{}.sync", desc.id));

        // Inspect any existing `.part/<id>.sync` for resumable already-verified prefix chunks.
        let (mut file, mut hasher, start_chunk, resumed) =
            open_or_reset_resumable(&sync_part, vault_id, id_bytes, &k_att, desc)?;
        let mut fetched = 0_usize;

        for chunk_index in start_chunk..desc.chunk_count {
            if !self.directory.is_member(self.device) {
                return Err(Error::NotAMember);
            }
            let expected_plain_len = expected_plain_len_for_chunk(desc.plaintext_size, chunk_index);
            let expected_ct_len = expected_plain_len + ATTACHMENT_TAG_LEN;

            write_blob_frame(
                &mut self.stream,
                &BlobMessage::GetChunk {
                    id: *id_bytes,
                    chunk_index,
                },
            )
            .await?;

            let ct = match with_timeout(
                BLOB_IDLE_TIMEOUT,
                read_frame_within::<_, BlobMessage>(&mut self.stream, MAX_BLOB_REPLY_BYTES),
            )
            .await??
            {
                BlobMessage::Chunk {
                    id,
                    chunk_index: got_idx,
                    chunk_count: got_count,
                    ciphertext,
                } => {
                    if id != *id_bytes
                        || got_idx != chunk_index
                        || got_count != desc.chunk_count
                        || ciphertext.len() != expected_ct_len
                    {
                        return Err(Error::ProtocolViolation);
                    }
                    ciphertext
                }
                BlobMessage::NotFound { id } if id == *id_bytes => {
                    return Err(Error::Vault(CoreError::NotFound));
                }
                _ => return Err(Error::ProtocolViolation),
            };

            // Authenticate chunk under K_att BEFORE writing to `.part/<id>.sync`.
            let plain = decrypt_chunk(
                &k_att,
                vault_id,
                id_bytes,
                chunk_index,
                desc.chunk_count,
                &ct,
            )
            .map_err(|_| Error::ProtocolViolation)?;
            if plain.len() != expected_plain_len {
                return Err(Error::ProtocolViolation);
            }
            drop(plain);

            hasher.update(&ct);
            file.write_all(&ct)?;
            fetched += 1;
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        if !constant_time_eq_32(&actual_digest, &expected_digest) {
            drop(file);
            let _ = std::fs::remove_file(&sync_part);
            return Err(Error::ProtocolViolation);
        }
        file.sync_all()?;
        drop(file);

        // Atomically move verified `.part/<id>.sync` into `attachments/<id>.osmblob`.
        if let Ok(meta) = std::fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let _ = std::fs::remove_file(&sync_part);
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing symlink blob destination",
                )));
            }
            #[cfg(windows)]
            let _ = std::fs::remove_file(&dest);
        }
        std::fs::rename(&sync_part, &dest)?;
        if let Some(parent) = dest.parent() {
            let _ = File::open(parent).and_then(|d| d.sync_all());
        }
        Ok((fetched, resumed))
    }
}

async fn write_blob_frame<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    message: &BlobMessage,
) -> Result<()> {
    with_timeout(BLOB_IDLE_TIMEOUT, async {
        write_frame(stream, message).await?;
        stream.flush().await.map_err(|_| Error::ConnectionClosed)
    })
    .await?
}

fn expected_plain_len_for_chunk(plaintext_size: u64, chunk_index: u64) -> usize {
    let offset = chunk_index * ATTACHMENT_CHUNK_SIZE as u64;
    let remaining = plaintext_size.saturating_sub(offset);
    remaining.min(ATTACHMENT_CHUNK_SIZE as u64) as usize
}

/// Validates any pre-existing `.part/<id>.sync` file by re-verifying its
/// header and every complete non-final chunk's AEAD tag under `K_att`, feeding
/// those verified chunks into the digest hasher and returning the file open in
/// append mode at the exact resume boundary. Falls back to creating a fresh
/// `.part/<id>.sync` if absent or invalid.
fn open_or_reset_resumable(
    sync_part: &PathBuf,
    vault_id: &[u8; 32],
    id_bytes: &[u8; ATTACHMENT_ID_LEN],
    k_att: &[u8; 32],
    desc: &AttachmentDescriptor,
) -> Result<(File, sha2::Sha256, u64, usize)> {
    if let Ok(meta) = std::fs::symlink_metadata(sync_part) {
        if meta.file_type().is_file() && meta.len() >= BLOB_HEADER_LEN as u64 {
            let payload_len = meta.len() - BLOB_HEADER_LEN as u64;
            let chunk_stride = MAX_ENCRYPTED_CHUNK_BYTES as u64;
            let full_chunks = payload_len / chunk_stride;
            if payload_len % chunk_stride == 0 && full_chunks > 0 && full_chunks < desc.chunk_count
            {
                if let Ok(mut existing) = File::open(sync_part) {
                    let mut hdr = [0_u8; BLOB_HEADER_LEN];
                    let valid_prefix = existing.read_exact(&mut hdr).is_ok()
                        && BlobHeader::decode(&hdr).is_ok_and(|h| {
                            h.chunk_count == desc.chunk_count && h.chunk_size == desc.chunk_size
                        });
                    if valid_prefix {
                        let mut hasher = new_blob_digest_hasher(desc.chunk_count);
                        let mut buf = vec![0_u8; MAX_ENCRYPTED_CHUNK_BYTES];
                        let mut ok = true;
                        for idx in 0..full_chunks {
                            if existing.read_exact(&mut buf).is_err()
                                || decrypt_chunk(
                                    k_att,
                                    vault_id,
                                    id_bytes,
                                    idx,
                                    desc.chunk_count,
                                    &buf,
                                )
                                .is_err()
                            {
                                ok = false;
                                break;
                            }
                            hasher.update(&buf);
                        }
                        drop(existing);
                        if ok {
                            let append = OpenOptions::new().append(true).open(sync_part)?;
                            return Ok((append, hasher, full_chunks, full_chunks as usize));
                        }
                    }
                }
            }
        }
        // Invalid or stale partial file -> delete before starting fresh.
        if meta.file_type().is_file() {
            let _ = std::fs::remove_file(sync_part);
        } else {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing non-regular sync partial path",
            )));
        }
    }

    let mut fresh = create_private_file(sync_part)?;
    let header = BlobHeader {
        chunk_size: desc.chunk_size,
        chunk_count: desc.chunk_count,
    };
    fresh.write_all(&header.encode())?;
    Ok((fresh, new_blob_digest_hasher(desc.chunk_count), 0, 0))
}

fn ensure_sync_part_dirs(root: &std::path::Path, part_dir: &std::path::Path) -> Result<()> {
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
                    "attachment path is not a directory",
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

fn hex_id(bytes: &[u8; ATTACHMENT_ID_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(ATTACHMENT_ID_LEN * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn create_private_file(path: &std::path::Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}
