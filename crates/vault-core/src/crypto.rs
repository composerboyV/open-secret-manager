// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use argon2::{Algorithm, Argon2, Params, Version};
use base64ct::{Base64UrlUnpadded, Encoding};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const DEVICE_ID_LEN: usize = 16;
pub(crate) const PUBLIC_KEY_LEN: usize = 32;
pub(crate) const SIGNATURE_LEN: usize = 64;

pub(crate) type SecretKey = Zeroizing<[u8; KEY_LEN]>;

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct KdfConfig {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfConfig {
    fn default() -> Self {
        #[cfg(test)]
        return Self {
            memory_kib: 8192,
            iterations: 1,
            parallelism: 1,
        };
        #[cfg(not(test))]
        return Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        };
    }
}

pub(crate) fn fill_random(dest: &mut [u8]) {
    getrandom::fill(dest).expect("operating system CSPRNG failed");
}

pub(crate) fn random_array<const N: usize>() -> [u8; N] {
    let mut value = [0_u8; N];
    fill_random(&mut value);
    value
}

/// Unbiased uniform index in `0..upper` using rejection sampling over CSPRNG bytes.
pub(crate) fn random_index(upper: usize) -> usize {
    assert!(upper > 0, "random_index upper bound must be non-zero");
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    loop {
        let candidate = u64::from_le_bytes(random_array::<8>());
        if candidate < zone {
            return (candidate % upper_u64) as usize;
        }
    }
}

/// Version 4 random UUID derived from the unified CSPRNG (`getrandom 0.3`).
pub(crate) fn new_uuid_v4() -> String {
    uuid::Builder::from_random_bytes(random_array::<16>())
        .into_uuid()
        .to_string()
}

/// RFC 5869 HKDF-SHA256 deriving a single 32-byte key (used by WebAuthn PRF
/// wrapping in Track 2 standalone vaults).
pub(crate) fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey> {
    type HmacSha256 = Hmac<Sha256>;
    let mut extract = <HmacSha256 as KeyInit>::new_from_slice(salt).map_err(|_| Error::Crypto)?;
    extract.update(ikm);
    let mut prk = Zeroizing::new([0_u8; KEY_LEN]);
    prk.copy_from_slice(&extract.finalize().into_bytes());
    let mut expand = <HmacSha256 as KeyInit>::new_from_slice(&*prk).map_err(|_| Error::Crypto)?;
    expand.update(info);
    expand.update(&[1_u8]);
    let mut out = Zeroizing::new([0_u8; KEY_LEN]);
    out.copy_from_slice(&expand.finalize().into_bytes());
    Ok(out)
}

#[cfg(test)]
const MIN_KDF_MEMORY_KIB: u32 = 8 * 1024;
#[cfg(not(test))]
const MIN_KDF_MEMORY_KIB: u32 = 65_536;

#[cfg(test)]
const MIN_KDF_ITERATIONS: u32 = 1;
#[cfg(not(test))]
const MIN_KDF_ITERATIONS: u32 = 3;

pub(crate) fn derive_password_key(
    password: &str,
    salt: &[u8],
    config: KdfConfig,
) -> Result<SecretKey> {
    if password.is_empty() {
        return Err(Error::InvalidCredentials);
    }
    if salt.len() < SALT_LEN
        || !(MIN_KDF_MEMORY_KIB..=256 * 1024).contains(&config.memory_kib)
        || !(MIN_KDF_ITERATIONS..=10).contains(&config.iterations)
        || !(1..=16).contains(&config.parallelism)
    {
        return Err(Error::Crypto);
    }
    let params = Params::new(
        config.memory_kib,
        config.iterations,
        config.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::Crypto)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

pub(crate) fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from(*nonce).as_ref(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto)
}

pub(crate) fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let plaintext = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from(*nonce).as_ref(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::InvalidCredentials)?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn key_wrap_aad(vault_id: &[u8; 32], method: &[u8]) -> Vec<u8> {
    let mut aad = b"osm-key-wrap-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(method);
    aad
}

/// Prefix of device-local sealed blobs written by [`crate::Vault::seal_local`].
pub const LOCAL_SEAL_MAGIC: &[u8; 9] = b"OSM-SEAL1";

#[cfg(feature = "sqlite")]
pub(crate) fn local_seal_aad(vault_id: &[u8; 32], purpose: &str) -> Vec<u8> {
    let mut aad = b"osm-local-seal-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.push(0);
    aad.extend_from_slice(purpose.as_bytes());
    aad
}

/// Wraps a device signing key under the vault master key.
#[cfg(feature = "sqlite")]
pub(crate) fn device_key_aad(
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Vec<u8> {
    device_key_aad_labelled(
        b"osm-device-signing-key-v1\0",
        vault_id,
        device_id,
        public_key,
    )
}

/// From format 8: the same, under a label of its own, so that a file whose
/// header is set back to an earlier format no longer unlocks, rather than
/// being taken for one that was never sealed.
pub(crate) fn sealed_device_key_aad(
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Vec<u8> {
    device_key_aad_labelled(
        b"osm-device-signing-key-v2\0",
        vault_id,
        device_id,
        public_key,
    )
}

fn device_key_aad_labelled(
    label: &[u8],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut aad = label.to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(device_id);
    aad.extend_from_slice(public_key);
    aad
}

/// The keys of the rows a vault never changes or removes: revision IDs,
/// authorized and revoked device IDs, and epochs.
#[cfg(feature = "sqlite")]
pub(crate) struct RowSets {
    pub revisions: Vec<String>,
    pub devices: Vec<Vec<u8>>,
    pub revoked: Vec<Vec<u8>>,
    pub epochs: Vec<u64>,
}

/// From format 8: the key of the row seal, HMAC-SHA256 under the root key
/// of `osm-row-seal-key-v1`.
#[cfg(feature = "sqlite")]
pub(crate) fn row_seal_key(root_key: &[u8; KEY_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let mut derive =
        <Hmac<Sha256> as KeyInit>::new_from_slice(root_key).map_err(|_| Error::Crypto)?;
    derive.update(b"osm-row-seal-key-v1");
    Ok(Zeroizing::new(derive.finalize().into_bytes().into()))
}

/// One row's mark: HMAC-SHA256 under the row seal key over
/// `osm-row-mark-v1`, NUL, the name of the row's table, NUL, and the row's
/// key (a revision ID as its 64 characters, a device ID as its 16 bytes,
/// an epoch as 64 bits).
#[cfg(feature = "sqlite")]
pub(crate) fn row_mark(seal_key: &[u8; 32], table: &str, key: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(seal_key).map_err(|_| Error::Crypto)?;
    mac.update(b"osm-row-mark-v1\0");
    mac.update(table.as_bytes());
    mac.update(&[0]);
    mac.update(key);
    Ok(mac.finalize().into_bytes().into())
}

/// What the row seal keeps: the XOR of the marks of every row in the sets.
/// It is kept encrypted, so a row can be added to it without reading the
/// others, and not taken out by anyone who cannot open it.
#[cfg(feature = "sqlite")]
pub(crate) fn row_marks(seal_key: &[u8; 32], sets: &RowSets) -> Result<[u8; 32]> {
    let mut marks = [0; 32];
    let mut add = |table: &str, key: &[u8]| -> Result<()> {
        xor_into(&mut marks, &row_mark(seal_key, table, key)?);
        Ok(())
    };
    for revision in &sets.revisions {
        add("revisions", revision.as_bytes())?;
    }
    for device in &sets.devices {
        add("devices", device)?;
    }
    for device in &sets.revoked {
        add("revoked_devices", device)?;
    }
    for epoch in &sets.epochs {
        add("epoch_keys", &epoch.to_be_bytes())?;
    }
    Ok(marks)
}

#[cfg(feature = "sqlite")]
pub(crate) fn xor_into(marks: &mut [u8; 32], mark: &[u8; 32]) {
    for (byte, other) in marks.iter_mut().zip(mark) {
        *byte ^= other;
    }
}

/// The row seal is the marks encrypted by the root key under this AAD:
/// `osm-row-seal-v1`, NUL, and the vault ID.
#[cfg(feature = "sqlite")]
pub(crate) fn row_seal_aad(vault_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = b"osm-row-seal-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad
}

/// Authenticates a row of the local authorized-author table so that write
/// access to the SQLite file alone cannot add a signer.
pub(crate) fn device_authorization(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<[u8; 32]> {
    Ok(
        device_authorization_mac(key, vault_id, device_id, public_key)?
            .finalize()
            .into_bytes()
            .into(),
    )
}

pub(crate) fn verify_device_authorization(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
    tag: &[u8],
) -> Result<()> {
    device_authorization_mac(key, vault_id, device_id, public_key)?
        .verify_slice(tag)
        .map_err(|_| Error::Crypto)
}

fn device_authorization_mac(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<Hmac<Sha256>> {
    // Derive a separate subkey so the master key is never used directly as
    // both an AEAD key and a MAC key.
    let mut derive = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
    derive.update(b"osm-device-authorization-key-v1");
    let subkey = Zeroizing::new(<[u8; 32]>::from(derive.finalize().into_bytes()));
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(subkey.as_ref()).map_err(|_| Error::Crypto)?;
    mac.update(b"osm-device-authorization-v1\0");
    mac.update(vault_id);
    mac.update(device_id);
    mac.update(public_key);
    Ok(mac)
}

/// `parents` are sorted, unique 64-character revision IDs joined into one
/// length-prefixed field. Zero or one parent therefore encodes exactly as the
/// original single-parent layout, so existing signatures and IDs stay valid.
/// Wraps one epoch key under a device's root key.
pub(crate) fn epoch_key_aad(vault_id: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut aad = b"osm-epoch-key-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

/// A public value that lets a device check a typed recovery key without
/// storing it. The recovery key has 256 bits of entropy, so the check
/// reveals nothing useful about it.
pub(crate) fn recovery_check(recovery: &[u8; KEY_LEN], vault_id: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(recovery_check_mac(recovery, vault_id)?
        .finalize()
        .into_bytes()
        .into())
}

pub(crate) fn verify_recovery_check(
    recovery: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    expected: &[u8; 32],
) -> Result<()> {
    recovery_check_mac(recovery, vault_id)?
        .verify_slice(expected)
        .map_err(|_| Error::InvalidRecoveryKey)
}

fn recovery_check_mac(recovery: &[u8; KEY_LEN], vault_id: &[u8; 32]) -> Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(recovery).map_err(|_| Error::Crypto)?;
    mac.update(b"osm-recovery-check-v1\0");
    mac.update(vault_id);
    Ok(mac)
}

/// Wraps this device's HPKE recipient secret under its root key.
pub(crate) fn recipient_key_aad(vault_id: &[u8; 32], device_id: &[u8; DEVICE_ID_LEN]) -> Vec<u8> {
    let mut aad = b"osm-recipient-key-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(device_id);
    aad
}

/// Marks a device as removed from the vault, keyed by a subkey of this
/// device's root key so only a holder of it can write the mark.
pub(crate) fn device_revocation(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
) -> Result<[u8; 32]> {
    Ok(device_revocation_mac(key, vault_id, device_id)?
        .finalize()
        .into_bytes()
        .into())
}

pub(crate) fn verify_device_revocation(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    tag: &[u8],
) -> Result<()> {
    device_revocation_mac(key, vault_id, device_id)?
        .verify_slice(tag)
        .map_err(|_| Error::Crypto)
}

fn device_revocation_mac(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
) -> Result<Hmac<Sha256>> {
    let mut derive = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
    derive.update(b"osm-device-revocation-key-v1");
    let subkey = Zeroizing::new(<[u8; 32]>::from(derive.finalize().into_bytes()));
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(subkey.as_ref()).map_err(|_| Error::Crypto)?;
    mac.update(b"osm-device-revocation-v1\0");
    mac.update(vault_id);
    mac.update(device_id);
    Ok(mac)
}

/// A public commitment to an epoch key: HMAC-SHA256 keyed by the epoch key
/// over `osm-epoch-key-check-v1`, NUL, the vault ID, and the 64-bit epoch.
/// Committed membership records it, so every member can check that the key
/// it received is the one every other member holds. The key has 256 bits of
/// entropy, so the check reveals nothing useful about it.
pub fn epoch_key_check(vault_id: &[u8; 32], epoch: u64, key: &[u8; KEY_LEN]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(b"osm-epoch-key-check-v1\0");
    mac.update(vault_id);
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Compares two keys without an early exit.
pub(crate) fn keys_equal(left: &[u8; KEY_LEN], right: &[u8; KEY_LEN]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

pub(crate) fn record_aad(
    vault_id: &[u8; 32],
    item_id: &str,
    parents: &[String],
    key_epoch: u64,
    author_device_id: &[u8; DEVICE_ID_LEN],
    tombstone: bool,
) -> Vec<u8> {
    let mut aad = b"osm-item-revision-v2\0".to_vec();
    aad.extend_from_slice(vault_id);
    push_field(&mut aad, item_id.as_bytes());
    push_field(&mut aad, parents.concat().as_bytes());
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.extend_from_slice(author_device_id);
    aad.push(u8::from(tombstone));
    aad
}

/// The exact bytes the author device signs with Ed25519.
pub(crate) fn revision_signature_message(aad: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut message = b"osm-revision-signature-v2\0".to_vec();
    push_field(&mut message, aad);
    push_field(&mut message, nonce);
    push_field(&mut message, ciphertext);
    message
}

pub(crate) fn revision_id(aad: &[u8], nonce: &[u8], ciphertext: &[u8], signature: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-revision-id-v2\0");
    push_field_digest(&mut hasher, aad);
    push_field_digest(&mut hasher, nonce);
    push_field_digest(&mut hasher, ciphertext);
    push_field_digest(&mut hasher, signature);
    hex_encode(&hasher.finalize())
}

/// Format 1 record AAD, kept only to read vaults during migration.
#[cfg(feature = "sqlite")]
pub(crate) fn legacy_record_aad(
    vault_id: &[u8; 32],
    item_id: &str,
    parent: Option<&str>,
    key_epoch: u64,
    tombstone: bool,
) -> Vec<u8> {
    let mut aad = b"osm-item-revision-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    push_field(&mut aad, item_id.as_bytes());
    push_field(&mut aad, parent.unwrap_or("").as_bytes());
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.push(u8::from(tombstone));
    aad
}

/// Format 1 revision ID, kept only to validate vaults during migration.
#[cfg(feature = "sqlite")]
pub(crate) fn legacy_revision_id(aad: &[u8], nonce: &[u8], ciphertext: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-revision-id-v1\0");
    push_field_digest(&mut hasher, aad);
    push_field_digest(&mut hasher, nonce);
    push_field_digest(&mut hasher, ciphertext);
    hex_encode(&hasher.finalize())
}

fn push_field(target: &mut Vec<u8>, value: &[u8]) {
    target.extend_from_slice(&(value.len() as u64).to_be_bytes());
    target.extend_from_slice(value);
}

fn push_field_digest(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

pub(crate) fn hex_encode(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub struct RecoveryKey(Zeroizing<[u8; KEY_LEN]>);

impl RecoveryKey {
    pub(crate) fn generate() -> Self {
        Self(Zeroizing::new(random_array()))
    }

    pub fn parse(value: &str) -> Result<Self> {
        let encoded = value
            .strip_prefix("OSM-RK1-")
            .ok_or(Error::InvalidRecoveryKey)?;
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        let decoded = Base64UrlUnpadded::decode(encoded, key.as_mut())
            .map_err(|_| Error::InvalidRecoveryKey)?;
        if decoded.len() != KEY_LEN {
            return Err(Error::InvalidRecoveryKey);
        }
        Ok(Self(key))
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(key: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(key))
    }
}

impl std::fmt::Display for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut buf = Zeroizing::new([0_u8; 43]);
        let encoded = Base64UrlUnpadded::encode(self.0.as_ref(), buf.as_mut())
            .map_err(|_| std::fmt::Error)?;
        f.write_str("OSM-RK1-")?;
        f.write_str(encoded)
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

impl Drop for RecoveryKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
