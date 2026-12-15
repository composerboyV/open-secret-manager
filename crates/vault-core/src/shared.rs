// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust vault wire types, revision helpers, backup envelopes, and
//! pairing/enrollment primitives shared between the native SQLite `Vault`
//! (`storage.rs`) and the zero-SQLite `StandaloneVault` (`standalone.rs`,
//! compiled for both native and `wasm32-unknown-unknown`).

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    io::Write,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    crypto::{
        random_array, record_aad, revision_id, SecretKey, DEVICE_ID_LEN, KEY_LEN, NONCE_LEN,
        PUBLIC_KEY_LEN, SIGNATURE_LEN,
    },
    Error, Item, ItemKind, Origin, Result,
};

/// Signed revision envelope format version.
pub(crate) const RECORD_FORMAT_VERSION: u32 = 2;
/// Portable `.osmbackup` format version.
pub(crate) const BACKUP_FORMAT_VERSION: u32 = 4;
/// Upper bound on heads one revision may supersede.
pub(crate) const MAX_PARENTS: usize = 16;

/// The item ID under which a vault notes the backups its devices save
/// (since Phase 15): one deletion for each backup, which says when it was
/// saved, so that every device of the vault learns of it by syncing. No
/// item may take it, and it is never listed. Builds before Phase 15 list
/// neither it nor a deletion with nothing before it, and do not read a
/// deletion's content.
pub const BACKUPS_ID: &str = "osm-backups";

/// The item ID under which a vault keeps the code of the relay its devices
/// use (since Phase 16): one deletion for each time the owner set it or took
/// it away, whose content is `{"saved_at": <seconds>, "relay": <code or
/// null>}`; the latest is the vault's. Like [`BACKUPS_ID`], no item may take
/// it, and it is never listed.
pub const RELAY_ID: &str = "osm-relay";

/// The item ID under which a vault keeps that its devices agree on its
/// membership through a control plane (since 2026-11-28): a deletion the
/// leader of a control plane writes, or a desktop that finds itself without
/// the control plane of a vault with other devices, whose content is
/// `{"saved_at": <seconds>}`. A device whose control database is gone then
/// is not taken for one of a pair made before control planes. Like
/// [`BACKUPS_ID`], no item may take it, and it is never listed.
pub const CONTROL_ID: &str = "osm-control";

/// The item IDs the vault keeps notes of its own under.
pub(crate) const RESERVED_IDS: [&str; 3] = [BACKUPS_ID, RELAY_ID, CONTROL_ID];

/// Longest relay code the vault keeps.
#[cfg(feature = "sqlite")]
pub(crate) const MAX_RELAY_CODE: usize = 1024;
/// Longest relay WebSocket URL the vault keeps (`wss://.../osm-relay`).
#[cfg(feature = "sqlite")]
pub(crate) const MAX_RELAY_WS_URL: usize = 256;

/// The epoch every vault starts in, and the only epoch older formats used.
pub(crate) const FIRST_EPOCH: u64 = 1;
/// Bounds on epochs, so a malformed revision or grant cannot name absurd
/// values.
pub(crate) const MAX_EPOCH: u64 = 1 << 32;
pub(crate) const MAX_EPOCHS: usize = 1024;
pub(crate) const MAX_BACKUP_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_ITEM_BYTES: usize = 16 * 1024 * 1024;

/// Prepended to every pairing signature so one can never be mistaken for a
/// revision signature made with the same device key.
pub const PAIRING_SIGNATURE_DOMAIN: &[u8] = b"osm-pairing-signature-v1\0";

/// Prepended to every membership control signature.
pub const CONTROL_SIGNATURE_DOMAIN: &[u8] = b"osm-control-signature-v1\0";

/// What a version holds: the item's fields as JSON, with `saved_at` (the
/// time it was saved, in seconds since 1970) beside them; a deletion holds
/// `saved_at` alone. Builds before Phase 15 wrote no time, and an empty
/// deletion.
#[derive(Serialize)]
struct Saved<'a> {
    #[serde(flatten)]
    item: &'a Item,
    saved_at: u64,
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serializes `value` into a pre-sized `Zeroizing<Vec<u8>>` using two passes
/// so `Vec` never reallocates and leaves unzeroized plaintext fragments on the
/// heap.
pub(crate) fn to_zeroizing_json_vec<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *bytes, value)?;
    Ok(bytes)
}

pub(crate) fn tombstone_plaintext(saved_at: u64, purged: bool) -> Zeroizing<Vec<u8>> {
    if purged {
        Zeroizing::new(format!("{{\"saved_at\":{saved_at},\"purged\":true}}").into_bytes())
    } else {
        Zeroizing::new(format!("{{\"saved_at\":{saved_at}}}").into_bytes())
    }
}

pub(crate) fn version_plaintext(
    item: Option<&Item>,
    saved_at: Option<u64>,
) -> Result<Zeroizing<Vec<u8>>> {
    match (item, saved_at) {
        (Some(item), Some(saved_at)) => to_zeroizing_json_vec(&Saved { item, saved_at }),
        (Some(item), None) => to_zeroizing_json_vec(item),
        (None, Some(saved_at)) => Ok(tombstone_plaintext(saved_at, false)),
        (None, None) => Ok(Zeroizing::new(Vec::new())),
    }
}

/// When a version says it was saved: `None` if it does not say, or says
/// it in any other way than one whole number of seconds.
pub(crate) fn saved_at(plaintext: &[u8]) -> Option<u64> {
    #[derive(Deserialize)]
    struct Time {
        saved_at: Option<u64>,
    }
    serde_json::from_slice::<Time>(plaintext).ok()?.saved_at
}

/// Whether a tombstone revision was written to dismiss an item from
/// "Recently deleted" across devices without removing immutable history rows.
pub(crate) fn is_purged(plaintext: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Purged {
        #[serde(default)]
        purged: bool,
    }
    serde_json::from_slice::<Purged>(plaintext)
        .ok()
        .is_some_and(|flag| flag.purged)
}

/// What a note of the vault's relay holds.
///
/// `ws_url` is omitted when unset so older builds (`<= 0.3.1`) see the exact
/// original JSON shape and ignore `ws_url` when present.
#[cfg(feature = "sqlite")]
#[derive(Serialize, Deserialize)]
pub(crate) struct RelaySetting {
    pub(crate) saved_at: u64,
    pub(crate) relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ws_url: Option<String>,
}

#[cfg(feature = "sqlite")]
impl Drop for RelaySetting {
    fn drop(&mut self) {
        self.relay.zeroize();
        self.ws_url.zeroize();
    }
}

#[cfg(feature = "sqlite")]
pub(crate) fn is_valid_relay_ws_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_RELAY_WS_URL
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || url.contains('?')
        || url.contains('#')
        || url.contains('@')
    {
        return false;
    }
    let Some(rest) = url.strip_suffix("/osm-relay") else {
        return false;
    };
    if let Some(authority) = rest.strip_prefix("wss://") {
        return !authority.is_empty() && !authority.contains('/');
    }
    if let Some(authority) = rest.strip_prefix("ws://") {
        // Plain `ws://` is permitted only on explicit loopback host+port for
        // local development and automated tests.
        if let Some(port) = authority
            .strip_prefix("127.0.0.1:")
            .or_else(|| authority.strip_prefix("[::1]:"))
        {
            return port.parse::<u16>().is_ok_and(|p| p != 0);
        }
    }
    false
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedRevision {
    pub format_version: u32,
    pub vault_id: [u8; 32],
    pub item_id: String,
    /// Sorted, unique revision IDs of the same item that this revision
    /// supersedes: none for a new item, one for an edit, several for a
    /// conflict resolution.
    pub parents: Vec<String>,
    pub key_epoch: u64,
    pub author_device_id: [u8; DEVICE_ID_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tombstone: bool,
    /// Ed25519 signature (64 bytes) by `author_device_id`.
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for EncryptedRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedRevision")
            .field("format_version", &self.format_version)
            .field("vault_id", &"[REDACTED]")
            .field("item_id", &self.item_id)
            .field("parents", &self.parents)
            .field("key_epoch", &self.key_epoch)
            .field("author_device_id", &self.author_device_id)
            .field("nonce", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("tombstone", &self.tombstone)
            .finish()
    }
}

impl EncryptedRevision {
    pub fn revision_id(&self) -> String {
        revision_id(&self.aad(), &self.nonce, &self.ciphertext, &self.signature)
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        record_aad(
            &self.vault_id,
            &self.item_id,
            &self.parents,
            self.key_epoch,
            &self.author_device_id,
            self.tombstone,
        )
    }

    pub(crate) fn validate_shape(&self, expected_vault_id: &[u8; 32]) -> Result<()> {
        if self.format_version != RECORD_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(self.format_version));
        }
        if &self.vault_id != expected_vault_id
            || self.item_id.is_empty()
            || self.item_id.len() > 128
            || self.ciphertext.len() < 16
            || self.ciphertext.len() > MAX_ITEM_BYTES + 16
            || self.signature.len() != SIGNATURE_LEN
            || self.parents.len() > MAX_PARENTS
            || !self.parents.iter().all(|parent| is_revision_id(parent))
            // Strictly increasing: sorted and free of duplicates, so every
            // device derives the same AAD bytes for the same parent set.
            || self.parents.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Crypto);
        }
        if self.key_epoch == 0 || self.key_epoch > MAX_EPOCH {
            return Err(Error::Crypto);
        }
        Ok(())
    }
}

pub(crate) fn is_revision_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether an item of this kind and stored address is a login for `origin`.
pub(crate) fn fills(kind: ItemKind, address: &str, origin: &Origin) -> bool {
    kind == ItemKind::Login && Origin::of_url(address).as_ref() == Some(origin)
}

/// Public device identity carried in backups so restored revisions verify.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DeviceRecord {
    pub(crate) device_id: [u8; DEVICE_ID_LEN],
    pub(crate) public_key: [u8; PUBLIC_KEY_LEN],
}

#[derive(Serialize, Deserialize)]
pub(crate) struct EpochKeyRecord {
    pub(crate) epoch: u64,
    pub(crate) key: [u8; KEY_LEN],
}

impl Drop for EpochKeyRecord {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BackupPayload {
    pub(crate) current_epoch: u64,
    /// Write fence epoch carried forward across backup/restore so an active
    /// fence ahead of `current_epoch` is not lowered on restore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) write_fence: Option<u64>,
    pub(crate) epoch_keys: Vec<EpochKeyRecord>,
    pub(crate) devices: Vec<DeviceRecord>,
    pub(crate) revisions: Vec<EncryptedRevision>,
    /// Held revisions, so pending owner review survives a restore.
    #[serde(default)]
    pub(crate) quarantine: Vec<EncryptedRevision>,
    /// Authors removed by committed membership.
    #[serde(default)]
    pub(crate) revoked: Vec<[u8; DEVICE_ID_LEN]>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BackupEnvelope {
    pub(crate) magic: String,
    pub(crate) format_version: u32,
    pub(crate) vault_id: String,
    pub(crate) recovery_nonce: String,
    pub(crate) recovery_wrapped_key: String,
    pub(crate) nonce: String,
    pub(crate) ciphertext: String,
}

pub(crate) fn backup_aad(
    vault_id: &[u8; 32],
    recovery_nonce: &str,
    recovery_wrapped_key: &str,
) -> Vec<u8> {
    let mut aad = b"osm-portable-backup-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&(recovery_nonce.len() as u64).to_be_bytes());
    aad.extend_from_slice(recovery_nonce.as_bytes());
    aad.extend_from_slice(&(recovery_wrapped_key.len() as u64).to_be_bytes());
    aad.extend_from_slice(recovery_wrapped_key.as_bytes());
    aad
}

pub(crate) fn validate_backup_payload(payload: &BackupPayload, vault_id: &[u8; 32]) -> Result<()> {
    if payload.revisions.len() > 1_000_000
        || payload.devices.len() > 10_000
        || payload.epoch_keys.len() > MAX_EPOCHS
    {
        return Err(Error::InvalidBackup("too many revisions".into()));
    }
    if !(FIRST_EPOCH..=MAX_EPOCH).contains(&payload.current_epoch)
        || payload
            .write_fence
            .is_some_and(|fence| !(FIRST_EPOCH..=MAX_EPOCH).contains(&fence))
    {
        return Err(Error::InvalidBackup("invalid epoch".into()));
    }
    if payload
        .revisions
        .iter()
        .any(|revision| &revision.vault_id != vault_id)
    {
        return Err(Error::InvalidBackup("vault identity mismatch".into()));
    }
    Ok(())
}

pub(crate) fn encode(value: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(value)
}

pub(crate) fn decode(value: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(value).map_err(|_| Error::InvalidBackup("invalid base64".into()))
}

pub(crate) fn decode_array<const N: usize>(value: &str) -> Result<[u8; N]> {
    let decoded = decode(value)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidBackup("invalid field length".into()))
}

pub(crate) fn array<const N: usize>(value: &[u8]) -> Result<[u8; N]> {
    value.try_into().map_err(|_| Error::Crypto)
}

pub(crate) fn to_key(value: &[u8]) -> Result<SecretKey> {
    Ok(Zeroizing::new(array(value)?))
}

pub(crate) struct QueuedMeta {
    pub(crate) revision: String,
    pub(crate) parents: Vec<String>,
    #[cfg(feature = "sqlite")]
    pub(crate) author_device_id: [u8; DEVICE_ID_LEN],
    #[cfg(feature = "sqlite")]
    pub(crate) key_epoch: u64,
}

/// `revisions` with every one after the parents it names among them, and
/// otherwise in the order given.
pub(crate) fn parents_first(revisions: Vec<EncryptedRevision>) -> Vec<EncryptedRevision> {
    let metas = revisions
        .iter()
        .map(|revision| QueuedMeta {
            revision: revision.revision_id(),
            parents: revision.parents.clone(),
            #[cfg(feature = "sqlite")]
            author_device_id: revision.author_device_id,
            #[cfg(feature = "sqlite")]
            key_epoch: revision.key_epoch,
        })
        .collect::<Vec<_>>();
    let mut by_id: HashMap<String, EncryptedRevision> = metas
        .iter()
        .map(|meta| meta.revision.clone())
        .zip(revisions)
        .collect();
    kahn_topological_order(metas)
        .into_iter()
        .filter_map(|meta| by_id.remove(&meta.revision))
        .collect()
}

/// Orders queued revisions parent-before-child while preserving arrival order
/// among ready nodes (Kahn's algorithm with a min-heap over arrival indices).
/// Any nodes in a cycle are appended at the end in arrival order.
pub(crate) fn kahn_topological_order(rows: Vec<QueuedMeta>) -> Vec<QueuedMeta> {
    let n = rows.len();
    if n <= 1 {
        return rows;
    }
    let mut index_by_id: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (idx, meta) in rows.iter().enumerate() {
        index_by_id.insert(meta.revision.as_str(), idx);
    }
    let mut in_degree = vec![0_usize; n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, meta) in rows.iter().enumerate() {
        let mut seen_parents = HashSet::new();
        for parent in &meta.parents {
            if let Some(&p_idx) = index_by_id.get(parent.as_str()) {
                if p_idx != idx && seen_parents.insert(p_idx) {
                    in_degree[idx] += 1;
                    children[p_idx].push(idx);
                }
            }
        }
    }
    let mut ready = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }
    let mut order = Vec::with_capacity(n);
    let mut emitted = vec![false; n];
    while let Some(Reverse(idx)) = ready.pop() {
        emitted[idx] = true;
        order.push(idx);
        for &child in &children[idx] {
            in_degree[child] -= 1;
            if in_degree[child] == 0 {
                ready.push(Reverse(child));
            }
        }
    }
    for (idx, was_emitted) in emitted.into_iter().enumerate() {
        if !was_emitted {
            order.push(idx);
        }
    }
    let mut slots: Vec<Option<QueuedMeta>> = rows.into_iter().map(Some).collect();
    order
        .into_iter()
        .filter_map(|idx| slots[idx].take())
        .collect()
}

pub(crate) fn pairing_signature(key: &SigningKey, message: &[u8]) -> [u8; SIGNATURE_LEN] {
    let mut signed = PAIRING_SIGNATURE_DOMAIN.to_vec();
    signed.extend_from_slice(message);
    key.sign(&signed).to_bytes()
}

/// Verifies a signature from `Vault::sign_pairing`, `StandaloneVault::sign_pairing`,
/// or `PendingDevice::sign_pairing`.
pub fn verify_pairing_signature(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| Error::InvalidSignature)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
    let mut signed = PAIRING_SIGNATURE_DOMAIN.to_vec();
    signed.extend_from_slice(message);
    key.verify_strict(&signed, &signature)
        .map_err(|_| Error::InvalidSignature)
}

/// A device identity created before the device holds the vault key. Its
/// signing key is wrapped by the master key only when `Vault::join` or
/// `StandaloneVault::join` runs.
pub struct PendingDevice {
    pub(crate) device_id: [u8; DEVICE_ID_LEN],
    pub(crate) seed: Zeroizing<[u8; 32]>,
    /// Secret behind the device's HPKE recipient key; `join` wraps it under
    /// the new root key.
    pub(crate) recipient: SecretKey,
}

impl PendingDevice {
    pub fn generate() -> Self {
        Self {
            device_id: random_array(),
            seed: Zeroizing::new(random_array()),
            recipient: Zeroizing::new(random_array()),
        }
    }

    pub fn device_id(&self) -> [u8; DEVICE_ID_LEN] {
        self.device_id
    }

    /// The secret the device's HPKE recipient key pair is derived from.
    /// Epoch keys are sealed to that key; keep the secret in memory only.
    pub fn recipient_secret(&self) -> SecretKey {
        self.recipient.clone()
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }

    /// Signs a pairing message; `PAIRING_SIGNATURE_DOMAIN` is prepended.
    pub fn sign_pairing(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        pairing_signature(&SigningKey::from_bytes(&self.seed), message)
    }
}

impl std::fmt::Debug for PendingDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingDevice")
            .field("device_id", &self.device_id)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

/// What a newly paired device needs to open this vault besides its own
/// password. It carries epoch keys, never the root key, so the joiner wraps
/// them under a root key of its own.
pub struct EnrollmentMaterial {
    pub vault_id: [u8; 32],
    pub current_epoch: u64,
    /// Every epoch key this device holds. Each must leave this process only
    /// sealed to the joiner.
    pub epoch_keys: Vec<(u64, SecretKey)>,
    /// Lets the joiner verify the recovery key before enabling recovery.
    pub recovery_check: Option<[u8; 32]>,
    /// Authorized authors as (device ID, public key), including this device.
    pub devices: Vec<([u8; DEVICE_ID_LEN], [u8; PUBLIC_KEY_LEN])>,
    /// Authors among `devices` that committed membership has removed.
    pub revoked: Vec<[u8; DEVICE_ID_LEN]>,
}

impl std::fmt::Debug for EnrollmentMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentMaterial")
            .field("current_epoch", &self.current_epoch)
            .field("epoch_keys", &self.epoch_keys.len())
            .field("devices", &self.devices.len())
            .finish_non_exhaustive()
    }
}
