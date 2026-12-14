// SPDX-License-Identifier: GPL-3.0-only
//! Zero-SQLite pure-Rust standalone vault engine for Track 2 (`ADR 0002`).
//!
//! Compiles on both native targets and `wasm32-unknown-unknown` with
//! `#![forbid(unsafe_code)]`, reusing the exact same cryptographic primitives,
//! signed revision v2 DAG, `.osmbackup` v4 envelopes, WebAuthn ES256 passkeys,
//! exact-origin matching, TOTP, password health, FIDO CXF export, and import
//! parsers as the native SQLite [`crate::Vault`].
//!
//! Security properties enforced here:
//! - **Zero Standing Key:** [`StandaloneVault::lock`] and [`Drop`] wipe all
//!   in-memory root, epoch, signing, and recipient keys.
//! - **WebAuthn PRF fast-unlock + password fallback:** optional second root-key
//!   wrapper keyed via `HKDF-SHA256(prf_output, salt, "osm-webauthn-prf-wrap-v1\0" || vault_id)`
//!   alongside the primary Argon2id password wrapper.
//! - **iOS-model encrypted network state:** transport keys, relay tokens, and
//!   learner state live inside `encrypted_network_state` sealed under
//!   `root_key` (unreadable while locked).
//! - **No wall-clock assumptions:** all timestamps are passed explicitly (`now_unix: u64`)
//!   so `wasm32-unknown-unknown` never invokes panicking `SystemTime::now()`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    card,
    crypto::{
        decrypt, derive_password_key, device_authorization, device_revocation, encrypt,
        epoch_key_aad, epoch_key_check, hkdf_sha256_32, key_wrap_aad, keys_equal, random_array,
        recipient_key_aad, recovery_check, revision_signature_message, sealed_device_key_aad,
        verify_device_authorization, verify_device_revocation, verify_recovery_check, KdfConfig,
        SecretKey, DEVICE_ID_LEN, KEY_LEN, NONCE_LEN, PUBLIC_KEY_LEN, SALT_LEN, SIGNATURE_LEN,
    },
    export::{export_fido_cxf_bytes, CxfExportOptions, CxfExportSummary},
    identity, passkey,
    shared::{
        backup_aad, decode, decode_array, encode, fills, is_purged, pairing_signature,
        parents_first, saved_at, to_key, to_zeroizing_json_vec, tombstone_plaintext,
        validate_backup_payload, version_plaintext, BackupEnvelope, BackupPayload, DeviceRecord,
        EncryptedRevision, EnrollmentMaterial, EpochKeyRecord, PendingDevice,
        BACKUP_FORMAT_VERSION, CONTROL_SIGNATURE_DOMAIN, FIRST_EPOCH, MAX_BACKUP_BYTES, MAX_EPOCH,
        MAX_EPOCHS, MAX_ITEM_BYTES, MAX_PARENTS, RECORD_FORMAT_VERSION, RESERVED_IDS,
    },
    util::{totp_code_with_ttl, TotpCode},
    DeletedItem, Error, FillCredentials, HistoryVersion, ImportPreview, IngressReport, Item,
    ItemKind, ItemSummary, ItemVersion, Origin, Passkey, QuarantinedRevision, RecoveryKey, Result,
    RevisionInfo, StageOutcome, UnlockSession, VaultItem,
};

/// Snapshot envelope magic for persisted encrypted Track 2 standalone vaults.
pub const STANDALONE_MAGIC: &str = "OSM-SV1";
/// Snapshot format version.
pub const STANDALONE_FORMAT_VERSION: u32 = 1;
/// Upper bound on a serialized standalone vault snapshot (64 MiB).
pub const MAX_STANDALONE_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on the encrypted network/sync state blob (4 MiB).
pub const MAX_NETWORK_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUARANTINE: usize = 10_000;
const MAX_INGRESS: usize = 100_000;

/// Non-secret WebAuthn PRF descriptor stored in the vault header so the browser
/// extension can request hardware biometric evaluation while the vault is locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthnPrfDescriptor {
    /// Base64url-encoded WebAuthn credential ID (1..=1024 raw bytes).
    pub credential_id: String,
    /// Base64url-encoded 32-byte random PRF salt (`eval.first`).
    pub salt: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredWrapper {
    nonce: String,
    wrapped_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredPrfWrapper {
    credential_id: String,
    salt: String,
    nonce: String,
    wrapped_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredAuthorizedDevice {
    device_id: String,
    public_key: String,
    auth_mac: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredRevokedDevice {
    device_id: String,
    rev_mac: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredEpochKey {
    epoch: u64,
    nonce: String,
    wrapped_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredBlob {
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StandaloneSnapshot {
    magic: String,
    format_version: u32,
    vault_id: String,
    kdf: KdfConfig,
    password_salt: String,
    password_nonce: String,
    password_wrapped_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<StoredWrapper>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unconfirmed_recovery: Option<StoredWrapper>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webauthn_prf: Option<StoredPrfWrapper>,
    current_epoch: u64,
    write_fence: u64,
    device_id: String,
    device_public_key: String,
    device_key_nonce: String,
    device_wrapped_signing_key: String,
    recipient_nonce: String,
    recipient_wrapped_secret: String,
    authorized_devices: Vec<StoredAuthorizedDevice>,
    #[serde(default)]
    revoked_devices: Vec<StoredRevokedDevice>,
    epoch_keys: Vec<StoredEpochKey>,
    revisions: Vec<EncryptedRevision>,
    #[serde(default)]
    quarantine: Vec<EncryptedRevision>,
    #[serde(default)]
    staged: Vec<EncryptedRevision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_network_state: Option<StoredBlob>,
}

/// Sensitive card values released for a single user-approved card fill.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StandaloneCardFill {
    pub cardholder: String,
    pub number: String,
    pub expiry_month: String,
    pub expiry_year: String,
    pub security_code: String,
}

impl Drop for StandaloneCardFill {
    fn drop(&mut self) {
        self.cardholder.zeroize();
        self.number.zeroize();
        self.expiry_month.zeroize();
        self.expiry_year.zeroize();
        self.security_code.zeroize();
    }
}

impl fmt::Debug for StandaloneCardFill {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StandaloneCardFill([REDACTED])")
    }
}

/// Non-secret contact and address values released for a single user-approved
/// identity fill. Government IDs (SSN, passport, license) are excluded by type.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StandaloneIdentityFill {
    pub full_name: String,
    pub title_prefix: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub company: String,
    pub email: String,
    pub phone: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
}

impl Drop for StandaloneIdentityFill {
    fn drop(&mut self) {
        self.full_name.zeroize();
        self.title_prefix.zeroize();
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.company.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.address1.zeroize();
        self.address2.zeroize();
        self.address3.zeroize();
        self.city.zeroize();
        self.state.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
    }
}

impl fmt::Debug for StandaloneIdentityFill {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StandaloneIdentityFill([REDACTED])")
    }
}

#[derive(Clone)]
struct KeyWrapper {
    nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
}

#[derive(Clone)]
struct PrfWrapper {
    credential_id: String,
    salt: [u8; 32],
    nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
}

#[derive(Clone)]
struct DeviceHeader {
    device_id: [u8; DEVICE_ID_LEN],
    public_key: [u8; PUBLIC_KEY_LEN],
    key_nonce: [u8; NONCE_LEN],
    wrapped_signing_key: Vec<u8>,
}

#[derive(Clone)]
struct AuthorizedDeviceRow {
    device_id: [u8; DEVICE_ID_LEN],
    public_key: [u8; PUBLIC_KEY_LEN],
    auth_mac: [u8; 32],
}

#[derive(Clone)]
struct RevokedDeviceRow {
    device_id: [u8; DEVICE_ID_LEN],
    rev_mac: [u8; 32],
}

#[derive(Clone)]
struct WrappedEpochKeyRow {
    epoch: u64,
    nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
}

#[derive(Clone)]
struct EncryptedBlob {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// Pure-Rust in-memory and snapshot-serializable vault implementing OSM's
/// full cryptographic contract without SQLite.
pub struct StandaloneVault {
    vault_id: [u8; 32],
    kdf: KdfConfig,
    password_salt: [u8; SALT_LEN],
    password_wrapper: KeyWrapper,
    recovery: Option<KeyWrapper>,
    recovery_check: Option<[u8; 32]>,
    unconfirmed_recovery: Option<KeyWrapper>,
    webauthn_prf: Option<PrfWrapper>,
    current_epoch: u64,
    write_fence: u64,
    device: DeviceHeader,
    recipient_wrapper: KeyWrapper,
    authorized_rows: BTreeMap<[u8; DEVICE_ID_LEN], AuthorizedDeviceRow>,
    revoked_rows: BTreeMap<[u8; DEVICE_ID_LEN], RevokedDeviceRow>,
    wrapped_epoch_keys: BTreeMap<u64, WrappedEpochKeyRow>,
    /// Revisions in arrival order (matching SQLite `rowid` order).
    revisions: Vec<EncryptedRevision>,
    revision_index: HashMap<String, usize>,
    /// Current head revision IDs per item ID.
    heads: BTreeMap<String, BTreeSet<String>>,
    quarantine: Vec<EncryptedRevision>,
    quarantine_index: HashMap<String, usize>,
    staged: Vec<EncryptedRevision>,
    staged_index: HashMap<String, usize>,
    encrypted_network_state: Option<EncryptedBlob>,

    // Unlocked runtime secrets — zeroized on `lock()` and `Drop`.
    root_key: Option<SecretKey>,
    epoch_keys: BTreeMap<u64, SecretKey>,
    signing_key: Option<SigningKey>,
    recipient_secret: Option<SecretKey>,
    devices: BTreeMap<[u8; DEVICE_ID_LEN], VerifyingKey>,
    revoked: BTreeSet<[u8; DEVICE_ID_LEN]>,
    unlock_session: Option<UnlockSession>,
    /// Last emitted passkey counter per `(rp_id, credential_id)` while open.
    passkey_counters: HashMap<(String, String), u32>,
}

impl fmt::Debug for StandaloneVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StandaloneVault")
            .field("unlocked", &self.is_unlocked())
            .field("current_epoch", &self.current_epoch)
            .field("revisions", &self.revisions.len())
            .field("has_prf", &self.webauthn_prf.is_some())
            .finish()
    }
}

impl Drop for StandaloneVault {
    fn drop(&mut self) {
        self.lock();
    }
}

fn prf_hkdf_info(vault_id: &[u8; 32]) -> Vec<u8> {
    let mut info = b"osm-webauthn-prf-wrap-v1\0".to_vec();
    info.extend_from_slice(vault_id);
    info
}

fn network_state_aad(vault_id: &[u8; 32], device_id: &[u8; DEVICE_ID_LEN]) -> Vec<u8> {
    let mut aad = b"osm-standalone-network-v1\0".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(device_id);
    aad
}

fn wrap_with_password(
    password: &str,
    salt: &[u8; SALT_LEN],
    kdf: KdfConfig,
    vault_id: &[u8; 32],
    root_key: &SecretKey,
) -> Result<KeyWrapper> {
    let derived = derive_password_key(password, salt, kdf)?;
    let nonce = random_array::<NONCE_LEN>();
    let wrapped_key = encrypt(
        &derived,
        &nonce,
        &key_wrap_aad(vault_id, b"password"),
        &**root_key,
    )?;
    Ok(KeyWrapper { nonce, wrapped_key })
}

fn wrap_with_recovery(
    recovery: &RecoveryKey,
    vault_id: &[u8; 32],
    root_key: &SecretKey,
) -> Result<KeyWrapper> {
    let nonce = random_array::<NONCE_LEN>();
    let wrapped_key = encrypt(
        recovery.expose(),
        &nonce,
        &key_wrap_aad(vault_id, b"recovery"),
        &**root_key,
    )?;
    Ok(KeyWrapper { nonce, wrapped_key })
}

fn wrap_unconfirmed_recovery(
    root_key: &SecretKey,
    vault_id: &[u8; 32],
    recovery: &RecoveryKey,
) -> Result<KeyWrapper> {
    let nonce = random_array::<NONCE_LEN>();
    let wrapped_key = encrypt(
        root_key,
        &nonce,
        &key_wrap_aad(vault_id, b"unconfirmed-recovery"),
        recovery.expose(),
    )?;
    Ok(KeyWrapper { nonce, wrapped_key })
}

fn wrap_signing_key(
    root_key: &SecretKey,
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    seed: &[u8; 32],
) -> Result<DeviceHeader> {
    let signing_key = SigningKey::from_bytes(seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let key_nonce = random_array::<NONCE_LEN>();
    let wrapped_signing_key = encrypt(
        root_key,
        &key_nonce,
        &sealed_device_key_aad(vault_id, device_id, &public_key),
        seed,
    )?;
    Ok(DeviceHeader {
        device_id: *device_id,
        public_key,
        key_nonce,
        wrapped_signing_key,
    })
}

fn wrap_recipient_secret(
    root_key: &SecretKey,
    vault_id: &[u8; 32],
    device_id: &[u8; DEVICE_ID_LEN],
    recipient: &SecretKey,
) -> Result<KeyWrapper> {
    let nonce = random_array::<NONCE_LEN>();
    let wrapped_key = encrypt(
        root_key,
        &nonce,
        &recipient_key_aad(vault_id, device_id),
        &**recipient,
    )?;
    Ok(KeyWrapper { nonce, wrapped_key })
}

fn wrap_epoch_key(
    root_key: &SecretKey,
    vault_id: &[u8; 32],
    epoch: u64,
    epoch_key: &SecretKey,
) -> Result<WrappedEpochKeyRow> {
    let nonce = random_array::<NONCE_LEN>();
    let wrapped_key = encrypt(
        root_key,
        &nonce,
        &epoch_key_aad(vault_id, epoch),
        &**epoch_key,
    )?;
    Ok(WrappedEpochKeyRow {
        epoch,
        nonce,
        wrapped_key,
    })
}

fn derive_heads(revisions: &[EncryptedRevision]) -> BTreeMap<String, BTreeSet<String>> {
    let mut heads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for revision in revisions {
        let entry = heads.entry(revision.item_id.clone()).or_default();
        for parent in &revision.parents {
            entry.remove(parent);
        }
        entry.insert(revision.revision_id());
    }
    heads
}

impl StandaloneVault {
    /// Creates a brand-new standalone vault encrypted under `password` with
    /// OSM's standard Argon2id parameters (64 MiB / 3 iterations in release,
    /// 8 MiB / 1 iteration in tests). Returns the unlocked vault and its
    /// `OSM-RK1-...` recovery key (also stored encrypted until confirmed).
    pub fn create(password: &str) -> Result<(Self, RecoveryKey)> {
        Self::create_with_kdf(password, KdfConfig::default())
    }

    /// Creates a brand-new standalone vault with explicit Argon2id parameters
    /// (still validated against `crypto::derive_password_key` bounds).
    pub(crate) fn create_with_kdf(password: &str, kdf: KdfConfig) -> Result<(Self, RecoveryKey)> {
        let vault_id = random_array::<32>();
        let root_key = Zeroizing::new(random_array::<KEY_LEN>());
        let epoch_key = Zeroizing::new(random_array::<KEY_LEN>());
        let recovery = RecoveryKey::generate();
        let password_salt = random_array::<SALT_LEN>();
        let password_wrapper =
            wrap_with_password(password, &password_salt, kdf, &vault_id, &root_key)?;
        let recovery_wrapper = wrap_with_recovery(&recovery, &vault_id, &root_key)?;
        let recovery_check_val = recovery_check(&vault_id, recovery.expose())?;
        let unconfirmed_recovery = wrap_unconfirmed_recovery(&root_key, &vault_id, &recovery)?;

        let device_id = random_array::<DEVICE_ID_LEN>();
        let signing_seed = Zeroizing::new(random_array::<32>());
        let device = wrap_signing_key(&root_key, &vault_id, &device_id, &signing_seed)?;
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let verifying_key = signing_key.verifying_key();

        let recipient_secret = Zeroizing::new(random_array::<KEY_LEN>());
        let recipient_wrapper =
            wrap_recipient_secret(&root_key, &vault_id, &device_id, &recipient_secret)?;

        let auth_mac = device_authorization(&root_key, &vault_id, &device_id, &device.public_key)?;
        let mut authorized_rows = BTreeMap::new();
        authorized_rows.insert(
            device_id,
            AuthorizedDeviceRow {
                device_id,
                public_key: device.public_key,
                auth_mac,
            },
        );
        let mut devices = BTreeMap::new();
        devices.insert(device_id, verifying_key);

        let wrapped_epoch = wrap_epoch_key(&root_key, &vault_id, FIRST_EPOCH, &epoch_key)?;
        let mut wrapped_epoch_keys = BTreeMap::new();
        wrapped_epoch_keys.insert(FIRST_EPOCH, wrapped_epoch);
        let mut epoch_keys = BTreeMap::new();
        epoch_keys.insert(FIRST_EPOCH, epoch_key);

        let vault = Self {
            vault_id,
            kdf,
            password_salt,
            password_wrapper,
            recovery: Some(recovery_wrapper),
            recovery_check: Some(recovery_check_val),
            unconfirmed_recovery: Some(unconfirmed_recovery),
            webauthn_prf: None,
            current_epoch: FIRST_EPOCH,
            write_fence: FIRST_EPOCH,
            device,
            recipient_wrapper,
            authorized_rows,
            revoked_rows: BTreeMap::new(),
            wrapped_epoch_keys,
            revisions: Vec::new(),
            revision_index: HashMap::new(),
            heads: BTreeMap::new(),
            quarantine: Vec::new(),
            quarantine_index: HashMap::new(),
            staged: Vec::new(),
            staged_index: HashMap::new(),
            encrypted_network_state: None,
            root_key: Some(root_key),
            epoch_keys,
            signing_key: Some(signing_key),
            recipient_secret: Some(recipient_secret),
            devices,
            revoked: BTreeSet::new(),
            unlock_session: Some(UnlockSession::new(random_array())),
            passkey_counters: HashMap::new(),
        };
        Ok((vault, recovery))
    }

    /// Joins an existing vault using a fresh [`PendingDevice`] identity and
    /// [`EnrollmentMaterial`] obtained from an inviter or control plane.
    /// Returns the unlocked standalone vault with recovery disabled until
    /// explicitly enabled with the vault's recovery key.
    pub fn join(
        pending: PendingDevice,
        material: EnrollmentMaterial,
        password: &str,
    ) -> Result<Self> {
        if !(FIRST_EPOCH..=MAX_EPOCH).contains(&material.current_epoch)
            || material.epoch_keys.is_empty()
            || material.epoch_keys.len() > MAX_EPOCHS
            || !material
                .epoch_keys
                .iter()
                .any(|(epoch, _)| *epoch == material.current_epoch)
        {
            return Err(Error::InvalidDevice("invalid enrollment epoch keys"));
        }
        let vault_id = material.vault_id;
        let root_key = Zeroizing::new(random_array::<KEY_LEN>());
        let kdf = KdfConfig::default();
        let password_salt = random_array::<SALT_LEN>();
        let password_wrapper =
            wrap_with_password(password, &password_salt, kdf, &vault_id, &root_key)?;

        let device_id = pending.device_id;
        let device = wrap_signing_key(&root_key, &vault_id, &device_id, &pending.seed)?;
        let signing_key = SigningKey::from_bytes(&pending.seed);
        let recipient_wrapper =
            wrap_recipient_secret(&root_key, &vault_id, &device_id, &pending.recipient)?;

        let mut authorized_rows = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for (author_id, public_key) in &material.devices {
            let vk = VerifyingKey::from_bytes(public_key).map_err(|_| Error::Crypto)?;
            let auth_mac = device_authorization(&root_key, &vault_id, author_id, public_key)?;
            authorized_rows.insert(
                *author_id,
                AuthorizedDeviceRow {
                    device_id: *author_id,
                    public_key: *public_key,
                    auth_mac,
                },
            );
            devices.insert(*author_id, vk);
        }
        // Ensure this newly joined device itself is authorized.
        if let std::collections::btree_map::Entry::Vacant(slot) = authorized_rows.entry(device_id) {
            let auth_mac =
                device_authorization(&root_key, &vault_id, &device_id, &device.public_key)?;
            slot.insert(AuthorizedDeviceRow {
                device_id,
                public_key: device.public_key,
                auth_mac,
            });
            devices.insert(device_id, signing_key.verifying_key());
        }

        let mut revoked_rows = BTreeMap::new();
        let mut revoked = BTreeSet::new();
        for removed_id in &material.revoked {
            if !authorized_rows.contains_key(removed_id) {
                return Err(Error::InvalidDevice("revoked device is not authorized"));
            }
            let rev_mac = device_revocation(&root_key, &vault_id, removed_id)?;
            revoked_rows.insert(
                *removed_id,
                RevokedDeviceRow {
                    device_id: *removed_id,
                    rev_mac,
                },
            );
            revoked.insert(*removed_id);
        }

        let mut wrapped_epoch_keys = BTreeMap::new();
        let mut epoch_keys = BTreeMap::new();
        for (epoch, key) in material.epoch_keys {
            if !(FIRST_EPOCH..=MAX_EPOCH).contains(&epoch) {
                return Err(Error::InvalidDevice("invalid epoch number"));
            }
            let wrapped = wrap_epoch_key(&root_key, &vault_id, epoch, &key)?;
            wrapped_epoch_keys.insert(epoch, wrapped);
            epoch_keys.insert(epoch, key);
        }

        Ok(Self {
            vault_id,
            kdf,
            password_salt,
            password_wrapper,
            recovery: None,
            recovery_check: material.recovery_check,
            unconfirmed_recovery: None,
            webauthn_prf: None,
            current_epoch: material.current_epoch,
            write_fence: material.current_epoch,
            device,
            recipient_wrapper,
            authorized_rows,
            revoked_rows,
            wrapped_epoch_keys,
            revisions: Vec::new(),
            revision_index: HashMap::new(),
            heads: BTreeMap::new(),
            quarantine: Vec::new(),
            quarantine_index: HashMap::new(),
            staged: Vec::new(),
            staged_index: HashMap::new(),
            encrypted_network_state: None,
            root_key: Some(root_key),
            epoch_keys,
            signing_key: Some(signing_key),
            recipient_secret: Some(pending.recipient),
            devices,
            revoked,
            unlock_session: Some(UnlockSession::new(random_array())),
            passkey_counters: HashMap::new(),
        })
    }

    /// Loads a locked standalone vault from its persisted `OSM-SV1` snapshot bytes.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STANDALONE_SNAPSHOT_BYTES {
            return Err(Error::InvalidBackup("snapshot is too large".into()));
        }
        let snap: StandaloneSnapshot = serde_json::from_slice(bytes)
            .map_err(|_| Error::InvalidBackup("invalid standalone vault snapshot".into()))?;
        if snap.magic != STANDALONE_MAGIC {
            return Err(Error::InvalidBackup("invalid snapshot magic".into()));
        }
        if snap.format_version != STANDALONE_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(snap.format_version));
        }
        if !(FIRST_EPOCH..=MAX_EPOCH).contains(&snap.current_epoch)
            || !(FIRST_EPOCH..=MAX_EPOCH).contains(&snap.write_fence)
            || snap.epoch_keys.is_empty()
            || snap.epoch_keys.len() > MAX_EPOCHS
            || snap.authorized_devices.len() > 10_000
            || snap.revoked_devices.len() > 10_000
            || snap.revisions.len() > 1_000_000
            || snap.quarantine.len() > MAX_QUARANTINE
            || snap.staged.len() > MAX_INGRESS
        {
            return Err(Error::InvalidBackup("snapshot bounds exceeded".into()));
        }
        let vault_id = decode_array::<32>(&snap.vault_id)?;
        let password_salt = decode_array::<SALT_LEN>(&snap.password_salt)?;
        let password_nonce = decode_array::<NONCE_LEN>(&snap.password_nonce)?;
        let password_wrapped_key = decode(&snap.password_wrapped_key)?;
        if password_wrapped_key.len() != KEY_LEN + 16 {
            return Err(Error::InvalidBackup("invalid password wrapper".into()));
        }
        let recovery = match snap.recovery {
            Some(w) => {
                let wrapped_key = decode(&w.wrapped_key)?;
                if wrapped_key.len() != KEY_LEN + 16 {
                    return Err(Error::InvalidBackup("invalid recovery wrapper".into()));
                }
                Some(KeyWrapper {
                    nonce: decode_array::<NONCE_LEN>(&w.nonce)?,
                    wrapped_key,
                })
            }
            None => None,
        };
        let recovery_check = match snap.recovery_check {
            Some(ref s) => Some(decode_array::<32>(s)?),
            None => None,
        };
        let unconfirmed_recovery = match snap.unconfirmed_recovery {
            Some(w) => {
                let wrapped_key = decode(&w.wrapped_key)?;
                if wrapped_key.len() != KEY_LEN + 16 {
                    return Err(Error::InvalidBackup("invalid unconfirmed recovery".into()));
                }
                Some(KeyWrapper {
                    nonce: decode_array::<NONCE_LEN>(&w.nonce)?,
                    wrapped_key,
                })
            }
            None => None,
        };
        let webauthn_prf = match snap.webauthn_prf {
            Some(p) => {
                let cred_raw = decode(&p.credential_id)?;
                if cred_raw.is_empty() || cred_raw.len() > 1024 {
                    return Err(Error::InvalidBackup("invalid PRF credential ID".into()));
                }
                let wrapped_key = decode(&p.wrapped_key)?;
                if wrapped_key.len() != KEY_LEN + 16 {
                    return Err(Error::InvalidBackup("invalid PRF wrapper".into()));
                }
                Some(PrfWrapper {
                    credential_id: p.credential_id,
                    salt: decode_array::<32>(&p.salt)?,
                    nonce: decode_array::<NONCE_LEN>(&p.nonce)?,
                    wrapped_key,
                })
            }
            None => None,
        };

        let device_id = decode_array::<DEVICE_ID_LEN>(&snap.device_id)?;
        let device_public_key = decode_array::<PUBLIC_KEY_LEN>(&snap.device_public_key)?;
        let device_key_nonce = decode_array::<NONCE_LEN>(&snap.device_key_nonce)?;
        let device_wrapped_signing_key = decode(&snap.device_wrapped_signing_key)?;
        if device_wrapped_signing_key.len() != KEY_LEN + 16 {
            return Err(Error::InvalidBackup(
                "invalid device signing wrapper".into(),
            ));
        }
        let recipient_nonce = decode_array::<NONCE_LEN>(&snap.recipient_nonce)?;
        let recipient_wrapped_secret = decode(&snap.recipient_wrapped_secret)?;
        if recipient_wrapped_secret.len() != KEY_LEN + 16 {
            return Err(Error::InvalidBackup("invalid recipient wrapper".into()));
        }

        let mut authorized_rows = BTreeMap::new();
        for row in snap.authorized_devices {
            let id = decode_array::<DEVICE_ID_LEN>(&row.device_id)?;
            let public_key = decode_array::<PUBLIC_KEY_LEN>(&row.public_key)?;
            let auth_mac = decode_array::<32>(&row.auth_mac)?;
            if authorized_rows
                .insert(
                    id,
                    AuthorizedDeviceRow {
                        device_id: id,
                        public_key,
                        auth_mac,
                    },
                )
                .is_some()
            {
                return Err(Error::InvalidBackup("duplicate authorized device".into()));
            }
        }

        let mut revoked_rows = BTreeMap::new();
        for row in snap.revoked_devices {
            let id = decode_array::<DEVICE_ID_LEN>(&row.device_id)?;
            let rev_mac = decode_array::<32>(&row.rev_mac)?;
            if revoked_rows
                .insert(
                    id,
                    RevokedDeviceRow {
                        device_id: id,
                        rev_mac,
                    },
                )
                .is_some()
            {
                return Err(Error::InvalidBackup("duplicate revoked device".into()));
            }
        }

        let mut wrapped_epoch_keys = BTreeMap::new();
        for row in snap.epoch_keys {
            if !(FIRST_EPOCH..=MAX_EPOCH).contains(&row.epoch) {
                return Err(Error::InvalidBackup("invalid epoch key number".into()));
            }
            let wrapped_key = decode(&row.wrapped_key)?;
            if wrapped_key.len() != KEY_LEN + 16 {
                return Err(Error::InvalidBackup("invalid epoch key wrapper".into()));
            }
            if wrapped_epoch_keys
                .insert(
                    row.epoch,
                    WrappedEpochKeyRow {
                        epoch: row.epoch,
                        nonce: decode_array::<NONCE_LEN>(&row.nonce)?,
                        wrapped_key,
                    },
                )
                .is_some()
            {
                return Err(Error::InvalidBackup("duplicate epoch key".into()));
            }
        }

        let mut revision_index = HashMap::with_capacity(snap.revisions.len());
        for (idx, rev) in snap.revisions.iter().enumerate() {
            rev.validate_shape(&vault_id)?;
            let rev_id = rev.revision_id();
            if revision_index.insert(rev_id, idx).is_some() {
                return Err(Error::InvalidBackup("duplicate revision".into()));
            }
        }
        let heads = derive_heads(&snap.revisions);

        let mut quarantine_index = HashMap::with_capacity(snap.quarantine.len());
        for (idx, rev) in snap.quarantine.iter().enumerate() {
            rev.validate_shape(&vault_id)?;
            let rev_id = rev.revision_id();
            if quarantine_index.insert(rev_id, idx).is_some() {
                return Err(Error::InvalidBackup(
                    "duplicate quarantined revision".into(),
                ));
            }
        }

        let mut staged_index = HashMap::with_capacity(snap.staged.len());
        for (idx, rev) in snap.staged.iter().enumerate() {
            rev.validate_shape(&vault_id)?;
            let rev_id = rev.revision_id();
            if staged_index.insert(rev_id, idx).is_some() {
                return Err(Error::InvalidBackup("duplicate staged revision".into()));
            }
        }

        let encrypted_network_state = match snap.encrypted_network_state {
            Some(blob) => {
                let ciphertext = decode(&blob.ciphertext)?;
                if ciphertext.len() < 16 || ciphertext.len() > MAX_NETWORK_STATE_BYTES + 16 {
                    return Err(Error::InvalidBackup(
                        "invalid encrypted network state".into(),
                    ));
                }
                Some(EncryptedBlob {
                    nonce: decode_array::<NONCE_LEN>(&blob.nonce)?,
                    ciphertext,
                })
            }
            None => None,
        };

        Ok(Self {
            vault_id,
            kdf: snap.kdf,
            password_salt,
            password_wrapper: KeyWrapper {
                nonce: password_nonce,
                wrapped_key: password_wrapped_key,
            },
            recovery,
            recovery_check,
            unconfirmed_recovery,
            webauthn_prf,
            current_epoch: snap.current_epoch,
            write_fence: snap.write_fence,
            device: DeviceHeader {
                device_id,
                public_key: device_public_key,
                key_nonce: device_key_nonce,
                wrapped_signing_key: device_wrapped_signing_key,
            },
            recipient_wrapper: KeyWrapper {
                nonce: recipient_nonce,
                wrapped_key: recipient_wrapped_secret,
            },
            authorized_rows,
            revoked_rows,
            wrapped_epoch_keys,
            revisions: snap.revisions,
            revision_index,
            heads,
            quarantine: snap.quarantine,
            quarantine_index,
            staged: snap.staged,
            staged_index,
            encrypted_network_state,
            root_key: None,
            epoch_keys: BTreeMap::new(),
            signing_key: None,
            recipient_secret: None,
            devices: BTreeMap::new(),
            revoked: BTreeSet::new(),
            unlock_session: None,
            passkey_counters: HashMap::new(),
        })
    }

    /// Serializes the encrypted vault snapshot (`OSM-SV1` JSON bytes) for
    /// persistence in `chrome.storage.local`. Never emits plaintext secrets.
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>> {
        let snap = StandaloneSnapshot {
            magic: STANDALONE_MAGIC.to_owned(),
            format_version: STANDALONE_FORMAT_VERSION,
            vault_id: encode(&self.vault_id),
            kdf: self.kdf,
            password_salt: encode(&self.password_salt),
            password_nonce: encode(&self.password_wrapper.nonce),
            password_wrapped_key: encode(&self.password_wrapper.wrapped_key),
            recovery: self.recovery.as_ref().map(|w| StoredWrapper {
                nonce: encode(&w.nonce),
                wrapped_key: encode(&w.wrapped_key),
            }),
            recovery_check: self.recovery_check.as_ref().map(|c| encode(c)),
            unconfirmed_recovery: self.unconfirmed_recovery.as_ref().map(|w| StoredWrapper {
                nonce: encode(&w.nonce),
                wrapped_key: encode(&w.wrapped_key),
            }),
            webauthn_prf: self.webauthn_prf.as_ref().map(|p| StoredPrfWrapper {
                credential_id: p.credential_id.clone(),
                salt: encode(&p.salt),
                nonce: encode(&p.nonce),
                wrapped_key: encode(&p.wrapped_key),
            }),
            current_epoch: self.current_epoch,
            write_fence: self.write_fence,
            device_id: encode(&self.device.device_id),
            device_public_key: encode(&self.device.public_key),
            device_key_nonce: encode(&self.device.key_nonce),
            device_wrapped_signing_key: encode(&self.device.wrapped_signing_key),
            recipient_nonce: encode(&self.recipient_wrapper.nonce),
            recipient_wrapped_secret: encode(&self.recipient_wrapper.wrapped_key),
            authorized_devices: self
                .authorized_rows
                .values()
                .map(|row| StoredAuthorizedDevice {
                    device_id: encode(&row.device_id),
                    public_key: encode(&row.public_key),
                    auth_mac: encode(&row.auth_mac),
                })
                .collect(),
            revoked_devices: self
                .revoked_rows
                .values()
                .map(|row| StoredRevokedDevice {
                    device_id: encode(&row.device_id),
                    rev_mac: encode(&row.rev_mac),
                })
                .collect(),
            epoch_keys: self
                .wrapped_epoch_keys
                .values()
                .map(|row| StoredEpochKey {
                    epoch: row.epoch,
                    nonce: encode(&row.nonce),
                    wrapped_key: encode(&row.wrapped_key),
                })
                .collect(),
            revisions: self.revisions.clone(),
            quarantine: self.quarantine.clone(),
            staged: self.staged.clone(),
            encrypted_network_state: self.encrypted_network_state.as_ref().map(|b| StoredBlob {
                nonce: encode(&b.nonce),
                ciphertext: encode(&b.ciphertext),
            }),
        };
        let bytes = serde_json::to_vec(&snap)?;
        if bytes.len() > MAX_STANDALONE_SNAPSHOT_BYTES {
            return Err(Error::InvalidBackup("snapshot exceeds size limit".into()));
        }
        Ok(bytes)
    }

    pub fn vault_id(&self) -> [u8; 32] {
        self.vault_id
    }

    pub fn device_id(&self) -> [u8; DEVICE_ID_LEN] {
        self.device.device_id
    }

    pub fn device_public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.device.public_key
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn write_fence(&self) -> u64 {
        self.write_fence
    }

    pub fn is_unlocked(&self) -> bool {
        self.root_key.is_some()
    }

    pub fn recovery_enabled(&self) -> bool {
        self.recovery.is_some()
    }

    pub fn recovery_check(&self) -> Option<[u8; 32]> {
        self.recovery_check
    }

    pub fn unlock_session(&self) -> Option<UnlockSession> {
        self.unlock_session
    }

    /// Returns whether a WebAuthn PRF fast-unlock credential is configured.
    pub fn has_prf(&self) -> bool {
        self.webauthn_prf.is_some()
    }

    /// Returns the non-secret WebAuthn PRF credential ID and salt (readable
    /// while locked so the extension can invoke `navigator.credentials.get`).
    pub fn prf_descriptor(&self) -> Option<WebAuthnPrfDescriptor> {
        self.webauthn_prf.as_ref().map(|p| WebAuthnPrfDescriptor {
            credential_id: p.credential_id.clone(),
            salt: encode(&p.salt),
        })
    }

    /// Checks `password` against this vault's password wrapper without changing
    /// lock state.
    pub fn check_password(&self, password: &str) -> Result<()> {
        let derived = derive_password_key(password, &self.password_salt, self.kdf)?;
        let unwrapped = decrypt(
            &derived,
            &self.password_wrapper.nonce,
            &key_wrap_aad(&self.vault_id, b"password"),
            &self.password_wrapper.wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let candidate = to_key(&unwrapped)?;
        if let Some(root) = self.root_key.as_ref() {
            if !keys_equal(root, &candidate) {
                return Err(Error::InvalidCredentials);
            }
        }
        Ok(())
    }

    /// Verifies `password` while already unlocked.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        self.key()?;
        self.check_password(password)
    }

    /// Unlocks the vault using its primary Argon2id password wrapper.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        if self.is_unlocked() {
            return Err(Error::AlreadyUnlocked);
        }
        let derived = derive_password_key(password, &self.password_salt, self.kdf)?;
        let unwrapped = decrypt(
            &derived,
            &self.password_wrapper.nonce,
            &key_wrap_aad(&self.vault_id, b"password"),
            &self.password_wrapper.wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let root_key = to_key(&unwrapped)?;
        self.finish_unlock(root_key)
    }

    /// Unlocks the vault using its `OSM-RK1-...` recovery key.
    pub fn unlock_with_recovery(&mut self, recovery: &RecoveryKey) -> Result<()> {
        if self.is_unlocked() {
            return Err(Error::AlreadyUnlocked);
        }
        let wrapper = self.recovery.as_ref().ok_or(Error::RecoveryNotEnabled)?;
        let unwrapped = decrypt(
            recovery.expose(),
            &wrapper.nonce,
            &key_wrap_aad(&self.vault_id, b"recovery"),
            &wrapper.wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let root_key = to_key(&unwrapped)?;
        self.finish_unlock(root_key)
    }

    /// Unlocks the vault using the 32-byte WebAuthn PRF output evaluated by a
    /// hardware authenticator over [`StandaloneVault::prf_descriptor`]'s salt.
    pub fn unlock_with_prf(&mut self, prf_output: &[u8]) -> Result<()> {
        if self.is_unlocked() {
            return Err(Error::AlreadyUnlocked);
        }
        if prf_output.len() != KEY_LEN {
            return Err(Error::InvalidCredentials);
        }
        let prf = self
            .webauthn_prf
            .as_ref()
            .ok_or(Error::InvalidCredentials)?;
        let wrap_key = hkdf_sha256_32(prf_output, &prf.salt, &prf_hkdf_info(&self.vault_id))?;
        let unwrapped = decrypt(
            &wrap_key,
            &prf.nonce,
            &key_wrap_aad(&self.vault_id, b"webauthn-prf"),
            &prf.wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let root_key = to_key(&unwrapped)?;
        self.finish_unlock(root_key)
    }

    fn finish_unlock(&mut self, root_key: SecretKey) -> Result<()> {
        // Unwrap and authenticate device signing key.
        let seed_bytes = decrypt(
            &root_key,
            &self.device.key_nonce,
            &sealed_device_key_aad(
                &self.vault_id,
                &self.device.device_id,
                &self.device.public_key,
            ),
            &self.device.wrapped_signing_key,
        )?;
        let seed = to_key(&seed_bytes)?;
        let signing_key = SigningKey::from_bytes(&seed);
        if signing_key.verifying_key().to_bytes() != self.device.public_key {
            return Err(Error::Crypto);
        }

        // Unwrap recipient secret.
        let recipient_bytes = decrypt(
            &root_key,
            &self.recipient_wrapper.nonce,
            &recipient_key_aad(&self.vault_id, &self.device.device_id),
            &self.recipient_wrapper.wrapped_key,
        )?;
        let recipient_secret = to_key(&recipient_bytes)?;

        // Verify MACs on all authorized devices.
        let mut devices = BTreeMap::new();
        for row in self.authorized_rows.values() {
            verify_device_authorization(
                &root_key,
                &self.vault_id,
                &row.device_id,
                &row.public_key,
                &row.auth_mac,
            )?;
            let vk = VerifyingKey::from_bytes(&row.public_key).map_err(|_| Error::Crypto)?;
            devices.insert(row.device_id, vk);
        }

        // Verify MACs on all revoked devices.
        let mut revoked = BTreeSet::new();
        for row in self.revoked_rows.values() {
            verify_device_revocation(&root_key, &self.vault_id, &row.device_id, &row.rev_mac)?;
            revoked.insert(row.device_id);
        }

        // Unwrap all epoch keys.
        let mut epoch_keys = BTreeMap::new();
        for row in self.wrapped_epoch_keys.values() {
            let raw = decrypt(
                &root_key,
                &row.nonce,
                &epoch_key_aad(&self.vault_id, row.epoch),
                &row.wrapped_key,
            )?;
            epoch_keys.insert(row.epoch, to_key(&raw)?);
        }
        if !epoch_keys.contains_key(&self.current_epoch) {
            return Err(Error::MissingEpochKey);
        }

        self.root_key = Some(root_key);
        self.signing_key = Some(signing_key);
        self.recipient_secret = Some(recipient_secret);
        self.devices = devices;
        self.revoked = revoked;
        self.epoch_keys = epoch_keys;
        self.unlock_session = Some(UnlockSession::new(random_array()));
        Ok(())
    }

    /// Immediately wipes all in-memory secret keys (Zero Standing Key).
    pub fn lock(&mut self) {
        self.root_key = None;
        self.epoch_keys.clear();
        self.signing_key = None;
        self.recipient_secret = None;
        self.devices.clear();
        self.revoked.clear();
        self.unlock_session = None;
    }

    /// Registers or replaces the WebAuthn PRF fast-unlock wrapper while unlocked.
    /// `credential_id` must be unpadded base64url (1..=1024 decoded bytes),
    /// `salt` is 32 random bytes, and `prf_output` is the 32-byte authenticator PRF result.
    pub fn enable_prf(
        &mut self,
        credential_id: &str,
        salt: [u8; 32],
        prf_output: &[u8],
    ) -> Result<()> {
        let root_key = self.key()?.clone();
        let cred_raw = decode(credential_id)?;
        if cred_raw.is_empty() || cred_raw.len() > 1024 {
            return Err(Error::InvalidItem("invalid WebAuthn credential ID".into()));
        }
        if prf_output.len() != KEY_LEN {
            return Err(Error::Crypto);
        }
        let wrap_key = hkdf_sha256_32(prf_output, &salt, &prf_hkdf_info(&self.vault_id))?;
        let nonce = random_array::<NONCE_LEN>();
        let wrapped_key = encrypt(
            &wrap_key,
            &nonce,
            &key_wrap_aad(&self.vault_id, b"webauthn-prf"),
            &*root_key,
        )?;
        self.webauthn_prf = Some(PrfWrapper {
            credential_id: encode(&cred_raw),
            salt,
            nonce,
            wrapped_key,
        });
        Ok(())
    }

    /// Removes the WebAuthn PRF wrapper (falling back to password-only unlock).
    pub fn disable_prf(&mut self) -> Result<()> {
        self.key()?;
        self.webauthn_prf = None;
        Ok(())
    }

    /// Changes this vault's password after verifying `current_password`.
    pub fn change_password(&mut self, current_password: &str, new_password: &str) -> Result<()> {
        let root_key = self.key()?.clone();
        self.check_password(current_password)?;
        let new_salt = random_array::<SALT_LEN>();
        let wrapper =
            wrap_with_password(new_password, &new_salt, self.kdf, &self.vault_id, &root_key)?;
        self.password_salt = new_salt;
        self.password_wrapper = wrapper;
        Ok(())
    }

    /// Resets a forgotten password using the vault's recovery key (works locked
    /// or unlocked, leaving the vault unlocked).
    pub fn reset_password(&mut self, recovery: &RecoveryKey, new_password: &str) -> Result<()> {
        let wrapper = self.recovery.as_ref().ok_or(Error::RecoveryNotEnabled)?;
        let unwrapped = decrypt(
            recovery.expose(),
            &wrapper.nonce,
            &key_wrap_aad(&self.vault_id, b"recovery"),
            &wrapper.wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let root_key = to_key(&unwrapped)?;
        let new_salt = random_array::<SALT_LEN>();
        let new_wrapper =
            wrap_with_password(new_password, &new_salt, self.kdf, &self.vault_id, &root_key)?;
        self.password_salt = new_salt;
        self.password_wrapper = new_wrapper;
        if !self.is_unlocked() {
            self.finish_unlock(root_key)?;
        }
        Ok(())
    }

    /// Enables recovery on a joined vault after verifying `recovery` against
    /// `recovery_check`.
    pub fn enable_recovery(&mut self, recovery: &RecoveryKey) -> Result<()> {
        let root_key = self.key()?.clone();
        let check = self.recovery_check.ok_or(Error::InvalidRecoveryKey)?;
        verify_recovery_check(&self.vault_id, recovery.expose(), &check)?;
        self.recovery = Some(wrap_with_recovery(recovery, &self.vault_id, &root_key)?);
        Ok(())
    }

    /// Returns the unconfirmed recovery key (only while unlocked, until
    /// [`StandaloneVault::confirm_recovery_key_stored`] is called).
    pub fn unconfirmed_recovery_key(&self) -> Result<Option<RecoveryKey>> {
        let root_key = self.key()?;
        let Some(wrapper) = self.unconfirmed_recovery.as_ref() else {
            return Ok(None);
        };
        let raw = decrypt(
            root_key,
            &wrapper.nonce,
            &key_wrap_aad(&self.vault_id, b"unconfirmed-recovery"),
            &wrapper.wrapped_key,
        )?;
        let key = to_key(&raw)?;
        Ok(Some(RecoveryKey::from_bytes(*key)))
    }

    /// Drops the stored unconfirmed recovery key once the owner confirms saving it.
    pub fn confirm_recovery_key_stored(&mut self) -> Result<()> {
        self.key()?;
        self.unconfirmed_recovery = None;
        Ok(())
    }

    /// Stores an opaque network/sync state blob encrypted under `root_key`
    /// (iOS model: unreadable when locked). Pass `None` to clear it.
    pub fn set_network_state(&mut self, plaintext: Option<&[u8]>) -> Result<()> {
        let root_key = self.key()?.clone();
        match plaintext {
            None => {
                self.encrypted_network_state = None;
                Ok(())
            }
            Some(bytes) => {
                if bytes.len() > MAX_NETWORK_STATE_BYTES {
                    return Err(Error::InvalidItem("network state is too large".into()));
                }
                let nonce = random_array::<NONCE_LEN>();
                let aad = network_state_aad(&self.vault_id, &self.device.device_id);
                let ciphertext = encrypt(&root_key, &nonce, &aad, bytes)?;
                self.encrypted_network_state = Some(EncryptedBlob { nonce, ciphertext });
                Ok(())
            }
        }
    }

    /// Decrypts the stored network/sync state blob while unlocked.
    pub fn get_network_state(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let root_key = self.key()?;
        let Some(blob) = self.encrypted_network_state.as_ref() else {
            return Ok(None);
        };
        let aad = network_state_aad(&self.vault_id, &self.device.device_id);
        let plaintext = decrypt(root_key, &blob.nonce, &aad, &blob.ciphertext)?;
        Ok(Some(plaintext))
    }

    fn key(&self) -> Result<&SecretKey> {
        self.root_key.as_ref().ok_or(Error::Locked)
    }

    fn signing_key(&self) -> Result<&SigningKey> {
        self.signing_key.as_ref().ok_or(Error::Locked)
    }

    fn current_epoch_key(&self) -> Result<&SecretKey> {
        if self.current_epoch < self.write_fence {
            return Err(Error::EpochPending);
        }
        self.epoch_keys
            .get(&self.current_epoch)
            .ok_or(Error::MissingEpochKey)
    }

    fn sign_and_seal_revision(
        &self,
        item_id: &str,
        mut parents: Vec<String>,
        plaintext: &[u8],
        tombstone: bool,
    ) -> Result<EncryptedRevision> {
        self.key()?;
        if item_id.is_empty() || item_id.len() > 128 {
            return Err(Error::InvalidItem("invalid item ID".into()));
        }
        if plaintext.len() > MAX_ITEM_BYTES {
            return Err(Error::InvalidItem("item is too large".into()));
        }
        parents.sort();
        parents.dedup();
        if parents.len() > MAX_PARENTS {
            return Err(Error::InvalidParent);
        }
        let epoch_key = self.current_epoch_key()?;
        let signing_key = self.signing_key()?;
        let nonce = random_array::<NONCE_LEN>();
        let mut rev = EncryptedRevision {
            format_version: RECORD_FORMAT_VERSION,
            vault_id: self.vault_id,
            item_id: item_id.to_owned(),
            parents,
            key_epoch: self.current_epoch,
            author_device_id: self.device.device_id,
            nonce,
            ciphertext: Vec::new(),
            tombstone,
            signature: Vec::new(),
        };
        let aad = rev.aad();
        rev.ciphertext = encrypt(epoch_key, &nonce, &aad, plaintext)?;
        let sig_msg = revision_signature_message(&aad, &nonce, &rev.ciphertext);
        rev.signature = signing_key.sign(&sig_msg).to_bytes().to_vec();
        Ok(rev)
    }

    fn store_accepted_revision(&mut self, revision: EncryptedRevision) -> RevisionInfo {
        let rev_id = revision.revision_id();
        let parents = revision.parents.clone();
        let item_id = revision.item_id.clone();
        if !self.revision_index.contains_key(&rev_id) {
            let idx = self.revisions.len();
            self.revisions.push(revision);
            self.revision_index.insert(rev_id.clone(), idx);
            let head_set = self.heads.entry(item_id.clone()).or_default();
            for p in &parents {
                head_set.remove(p);
            }
            head_set.insert(rev_id.clone());
        }
        RevisionInfo {
            item_id,
            revision: rev_id,
            parents,
        }
    }

    fn verify_and_decrypt_revision(&self, rev: &EncryptedRevision) -> Result<Zeroizing<Vec<u8>>> {
        self.key()?;
        rev.validate_shape(&self.vault_id)?;
        let author = self
            .devices
            .get(&rev.author_device_id)
            .ok_or(Error::UnknownAuthor)?;
        let aad = rev.aad();
        let sig_msg = revision_signature_message(&aad, &rev.nonce, &rev.ciphertext);
        let sig = Signature::from_slice(&rev.signature).map_err(|_| Error::InvalidSignature)?;
        author
            .verify_strict(&sig_msg, &sig)
            .map_err(|_| Error::InvalidSignature)?;
        let epoch_key = self
            .epoch_keys
            .get(&rev.key_epoch)
            .ok_or(Error::MissingEpochKey)?;
        decrypt(epoch_key, &rev.nonce, &aad, &rev.ciphertext)
    }

    fn open_version(&self, rev: &EncryptedRevision) -> Result<(Option<Item>, Option<u64>)> {
        let plaintext = self.verify_and_decrypt_revision(rev)?;
        let time = saved_at(&plaintext);
        if rev.tombstone {
            return Ok((None, time));
        }
        let item: Item = serde_json::from_slice(&plaintext).map_err(|_| Error::Crypto)?;
        Ok((Some(item), time))
    }

    fn open_item(&self, rev: &EncryptedRevision) -> Result<Item> {
        if rev.tombstone {
            return Err(Error::NotFound);
        }
        let plaintext = self.verify_and_decrypt_revision(rev)?;
        serde_json::from_slice(&plaintext).map_err(|_| Error::Crypto)
    }

    fn item_head_revisions(&self, item_id: &str) -> Vec<&EncryptedRevision> {
        let Some(set) = self.heads.get(item_id) else {
            return Vec::new();
        };
        set.iter()
            .filter_map(|id| self.revision_index.get(id).map(|&i| &self.revisions[i]))
            .collect()
    }

    /// Creates a new item in the unlocked vault.
    pub fn put(&mut self, item: Item, now_unix: u64) -> Result<RevisionInfo> {
        self.key()?;
        item.validate()?;
        passkey::check_written(&item, &[])?;
        crate::attachment::check_written(&item, &[])?;
        if self.heads.contains_key(&item.id) {
            return Err(Error::AlreadyExists);
        }
        let plaintext = version_plaintext(Some(&item), Some(now_unix))?;
        let rev = self.sign_and_seal_revision(&item.id, Vec::new(), &plaintext, false)?;
        Ok(self.store_accepted_revision(rev))
    }

    /// Updates an existing non-conflicted item using compare-and-swap on
    /// `expected_revision`.
    pub fn update(
        &mut self,
        item: Item,
        expected_revision: &str,
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        self.key()?;
        item.validate()?;
        let head_set = self.heads.get(&item.id).ok_or(Error::NotFound)?;
        if head_set.len() > 1 {
            return Err(Error::Unresolved);
        }
        let current = head_set.iter().next().ok_or(Error::NotFound)?;
        if current != expected_revision {
            return Err(Error::Conflict {
                expected: expected_revision.to_owned(),
                actual: current.clone(),
            });
        }
        let prev_rev = &self.revisions[self.revision_index[current]];
        if prev_rev.tombstone {
            return Err(Error::NotFound);
        }
        let before = self.open_item(prev_rev)?;
        passkey::check_written(&item, std::slice::from_ref(&before))?;
        crate::attachment::check_written(&item, &[before])?;
        let plaintext = version_plaintext(Some(&item), Some(now_unix))?;
        let rev =
            self.sign_and_seal_revision(&item.id, vec![current.clone()], &plaintext, false)?;
        Ok(self.store_accepted_revision(rev))
    }

    /// Deletes an existing non-conflicted item using compare-and-swap on
    /// `expected_revision`.
    pub fn delete(
        &mut self,
        item_id: &str,
        expected_revision: &str,
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        self.key()?;
        if RESERVED_IDS.contains(&item_id) {
            return Err(Error::InvalidItem("cannot delete reserved ID".into()));
        }
        let head_set = self.heads.get(item_id).ok_or(Error::NotFound)?;
        if head_set.len() > 1 {
            return Err(Error::Unresolved);
        }
        let current = head_set.iter().next().ok_or(Error::NotFound)?;
        if current != expected_revision {
            return Err(Error::Conflict {
                expected: expected_revision.to_owned(),
                actual: current.clone(),
            });
        }
        let plaintext = tombstone_plaintext(now_unix, false);
        let rev = self.sign_and_seal_revision(item_id, vec![current.clone()], &plaintext, true)?;
        Ok(self.store_accepted_revision(rev))
    }

    /// Resolves concurrent heads by superseding `expected_heads` with
    /// `replacement` (`None` writes a tombstone).
    pub fn resolve(
        &mut self,
        item_id: &str,
        expected_heads: &[String],
        replacement: Option<Item>,
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        self.key()?;
        if RESERVED_IDS.contains(&item_id) || expected_heads.is_empty() {
            return Err(Error::InvalidParent);
        }
        if let Some(ref item) = replacement {
            if item.id != item_id {
                return Err(Error::InvalidItem("item ID mismatch".into()));
            }
            item.validate()?;
        }
        let head_set = self.heads.get(item_id).ok_or(Error::NotFound)?;
        let mut parents = expected_heads.to_vec();
        parents.sort();
        parents.dedup();
        if parents.len() != expected_heads.len() || parents.iter().any(|p| !head_set.contains(p)) {
            let actual = head_set.iter().next().cloned().unwrap_or_default();
            return Err(Error::Conflict {
                expected: parents.join(","),
                actual,
            });
        }
        let plaintext = match replacement.as_ref() {
            Some(item) => version_plaintext(Some(item), Some(now_unix))?,
            None => tombstone_plaintext(now_unix, false),
        };
        let rev =
            self.sign_and_seal_revision(item_id, parents, &plaintext, replacement.is_none())?;
        Ok(self.store_accepted_revision(rev))
    }

    /// Returns a live item by ID (deterministic winning head if conflicted).
    pub fn get(&self, item_id: &str) -> Result<VaultItem> {
        self.key()?;
        if RESERVED_IDS.contains(&item_id) {
            return Err(Error::NotFound);
        }
        let heads = self.item_head_revisions(item_id);
        if heads.is_empty() {
            return Err(Error::NotFound);
        }
        let live: Vec<&EncryptedRevision> =
            heads.iter().copied().filter(|r| !r.tombstone).collect();
        if live.is_empty() {
            return Err(Error::NotFound);
        }
        // Deterministic tie-breaker: lowest revision ID (matches SQLite `ORDER BY revision`).
        let winner = live
            .into_iter()
            .min_by_key(|r| r.revision_id())
            .ok_or(Error::NotFound)?;
        let item = self.open_item(winner)?;
        Ok(VaultItem {
            item,
            revision: winner.revision_id(),
            conflict: heads.len() > 1,
        })
    }

    /// Returns all current heads of `item_id` for conflict review.
    pub fn versions(&self, item_id: &str) -> Result<Vec<ItemVersion>> {
        self.key()?;
        let mut heads = self.item_head_revisions(item_id);
        if heads.is_empty() {
            return Err(Error::NotFound);
        }
        heads.sort_by_key(|r| r.revision_id());
        heads
            .into_iter()
            .map(|rev| {
                let (item, _) = self.open_version(rev)?;
                Ok(ItemVersion {
                    revision: rev.revision_id(),
                    author_device_id: rev.author_device_id,
                    item,
                })
            })
            .collect()
    }

    /// Returns an item's revision history, newest stored revision first.
    pub fn history(&self, item_id: &str) -> Result<Vec<HistoryVersion>> {
        self.key()?;
        let head_set = self.heads.get(item_id).ok_or(Error::NotFound)?;
        let mut history: Vec<HistoryVersion> = self
            .revisions
            .iter()
            .rev()
            .filter(|r| r.item_id == item_id)
            .map(|rev| {
                let (item, time) = self.open_version(rev)?;
                let id = rev.revision_id();
                Ok(HistoryVersion {
                    current: head_set.contains(&id),
                    revision: id,
                    parents: rev.parents.clone(),
                    author_device_id: rev.author_device_id,
                    item,
                    changed: Vec::new(),
                    saved_at: time,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let carried: Vec<bool> = history
            .iter()
            .map(|version| {
                version.saved_at.is_some()
                    && version.parents.iter().any(|parent| {
                        history.iter().any(|other| {
                            &other.revision == parent
                                && other.saved_at == version.saved_at
                                && other.author_device_id != version.author_device_id
                        })
                    })
            })
            .collect();
        for (version, is_carried) in history.iter_mut().zip(carried) {
            if is_carried {
                version.saved_at = None;
            }
        }
        let changed: Vec<Vec<&'static str>> = history
            .iter()
            .map(|version| {
                let before = version.parents.iter().find_map(|parent| {
                    history
                        .iter()
                        .find(|other| &other.revision == parent)
                        .and_then(|other| other.item.as_ref())
                });
                match (before, version.item.as_ref()) {
                    (Some(before), Some(item)) => item.changed_from(before),
                    _ => Vec::new(),
                }
            })
            .collect();
        for (version, diff) in history.iter_mut().zip(changed) {
            version.changed = diff;
        }
        Ok(history)
    }

    /// Lists all live (non-deleted) non-reserved items as secret-free summaries.
    pub fn list(&self) -> Result<Vec<ItemSummary>> {
        self.key()?;
        let mut out = Vec::new();
        for (item_id, head_set) in &self.heads {
            if RESERVED_IDS.contains(&item_id.as_str()) {
                continue;
            }
            let has_live = head_set
                .iter()
                .any(|id| !self.revisions[self.revision_index[id]].tombstone);
            if has_live {
                out.push(self.get(item_id)?.into());
            }
        }
        Ok(out)
    }

    /// Case-insensitive search across item title, username, URL, and tags.
    pub fn search(&self, query: &str) -> Result<Vec<ItemSummary>> {
        let needle = query.trim().to_lowercase();
        let all = self.list()?;
        if needle.is_empty() {
            return Ok(all);
        }
        Ok(all
            .into_iter()
            .filter(|s| {
                s.title.to_lowercase().contains(&needle)
                    || s.username.to_lowercase().contains(&needle)
                    || s.url.to_lowercase().contains(&needle)
                    || s.tags.iter().any(|t| t.to_lowercase().contains(&needle))
            })
            .collect())
    }

    /// Lists deleted items not dismissed via `"purged": true`, newest deletion first.
    pub fn deleted_items(&self) -> Result<Vec<DeletedItem>> {
        self.key()?;
        let mut candidates: Vec<(usize, String)> = Vec::new();
        for (item_id, head_set) in &self.heads {
            if RESERVED_IDS.contains(&item_id.as_str()) || head_set.is_empty() {
                continue;
            }
            let all_tombstone = head_set
                .iter()
                .all(|id| self.revisions[self.revision_index[id]].tombstone);
            if !all_tombstone {
                continue;
            }
            let max_idx = head_set
                .iter()
                .map(|id| self.revision_index[id])
                .max()
                .unwrap_or(0);
            candidates.push((max_idx, item_id.clone()));
        }
        candidates.sort_by_key(|a| std::cmp::Reverse(a.0));

        let mut deleted = Vec::new();
        for (newest_idx, item_id) in candidates {
            let heads = self.item_head_revisions(&item_id);
            let mut purged = false;
            for head in &heads {
                if is_purged(&self.verify_and_decrypt_revision(head)?) {
                    purged = true;
                    break;
                }
            }
            if purged {
                continue;
            }
            let newest = &self.revisions[newest_idx];
            let mut waiting: Vec<String> = heads
                .iter()
                .flat_map(|h| h.parents.iter().cloned())
                .collect();
            let mut seen = BTreeSet::new();
            let mut last = None;
            while let Some(id) = waiting.pop() {
                if !seen.insert(id.clone()) {
                    continue;
                }
                let Some(&idx) = self.revision_index.get(&id) else {
                    continue;
                };
                let rev = &self.revisions[idx];
                if rev.tombstone {
                    waiting.extend(rev.parents.iter().cloned());
                    continue;
                }
                last = Some(rev);
                break;
            }
            let Some(last) = last else { continue };
            deleted.push(DeletedItem {
                last: ItemVersion {
                    revision: last.revision_id(),
                    author_device_id: last.author_device_id,
                    item: Some(self.open_item(last)?),
                },
                heads: heads.iter().map(|r| r.revision_id()).collect(),
                deleted_by: newest.author_device_id,
                deleted_at: self.open_version(newest)?.1,
                item_id,
            });
        }
        Ok(deleted)
    }

    /// Restores a non-tombstone historical version on top of `expected_heads`.
    pub fn restore(
        &mut self,
        item_id: &str,
        revision_id: &str,
        expected_heads: &[String],
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        self.key()?;
        let &idx = self
            .revision_index
            .get(revision_id)
            .ok_or(Error::NotFound)?;
        let rev = &self.revisions[idx];
        if rev.item_id != item_id || rev.tombstone {
            return Err(Error::InvalidItem("cannot restore that revision".into()));
        }
        let item = self.open_item(rev)?;
        self.resolve(item_id, expected_heads, Some(item), now_unix)
    }

    /// Writes a signed `"purged": true` tombstone on top of `heads` to dismiss
    /// a deleted item from Trash while keeping immutable signed history intact.
    pub fn dismiss_deleted(
        &mut self,
        item_id: &str,
        heads: &[String],
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        self.key()?;
        if RESERVED_IDS.contains(&item_id) || heads.is_empty() {
            return Err(Error::InvalidParent);
        }
        let current = self.heads.get(item_id).ok_or(Error::NotFound)?;
        if current
            .iter()
            .any(|id| !self.revisions[self.revision_index[id]].tombstone)
        {
            return Err(Error::InvalidItem("item is not deleted".into()));
        }
        let mut parents = heads.to_vec();
        parents.sort();
        parents.dedup();
        if parents.len() != current.len() || parents.iter().any(|p| !current.contains(p)) {
            return Err(Error::Conflict {
                expected: parents.join(","),
                actual: current.iter().cloned().collect::<Vec<_>>().join(","),
            });
        }
        let plaintext = tombstone_plaintext(now_unix, true);
        let rev = self.sign_and_seal_revision(item_id, parents, &plaintext, true)?;
        Ok(self.store_accepted_revision(rev))
    }

    /// Dismisses all items currently visible in Trash.
    pub fn empty_trash(&mut self, now_unix: u64) -> Result<usize> {
        let deleted = self.deleted_items()?;
        let count = deleted.len();
        for entry in deleted {
            self.dismiss_deleted(&entry.item_id, &entry.heads, now_unix)?;
        }
        Ok(count)
    }

    /// Computes local password health (weak + reused logins) without storing it.
    pub fn password_health(&self) -> Result<crate::health::PasswordHealth> {
        self.key()?;
        let mut check = crate::health::Check::default();
        for summary in self.list()? {
            check.add(&self.get(&summary.id)?.item);
        }
        Ok(check.finish())
    }

    /// Generates the current live TOTP code and remaining TTL for an item.
    pub fn item_totp_with_ttl(&self, item_id: &str, now_unix: u64) -> Result<TotpCode> {
        let item = self.get(item_id)?.item;
        let secret = item
            .totp_secret
            .as_deref()
            .ok_or_else(|| Error::InvalidItem("item has no TOTP secret".into()))?;
        totp_code_with_ttl(secret, now_unix)
    }

    /// Commits a confirmed import preview atomically (all-or-nothing validation).
    pub fn confirm_import(
        &mut self,
        preview: ImportPreview,
        now_unix: u64,
    ) -> Result<Vec<RevisionInfo>> {
        self.key()?;
        if preview.confirmation_id == [0; 16] {
            return Err(Error::InvalidImport("invalid confirmation".into()));
        }
        let mut prepared = Vec::with_capacity(preview.items.len());
        let mut seen_ids = BTreeSet::new();
        for item in &preview.items {
            item.validate()?;
            if self.heads.contains_key(&item.id) || !seen_ids.insert(item.id.clone()) {
                return Err(Error::AlreadyExists);
            }
            let plaintext = version_plaintext(Some(item), Some(now_unix))?;
            prepared.push(self.sign_and_seal_revision(&item.id, Vec::new(), &plaintext, false)?);
        }
        let infos = prepared
            .into_iter()
            .map(|rev| self.store_accepted_revision(rev))
            .collect();
        Ok(infos)
    }

    // -------------------------------------------------------------------------
    // Exact-origin browser fill & WebAuthn ES256 passkey operations
    // -------------------------------------------------------------------------

    /// Returns logins matching `origin` strictly (exact HTTPS scheme, host, and port).
    pub fn logins_for_origin(&self, origin: &Origin) -> Result<Vec<ItemSummary>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|item| fills(item.kind, &item.url, origin))
            .collect())
    }

    /// Releases username & password ONLY if `item_id` is a login for `origin`.
    pub fn credentials_for_origin(
        &self,
        item_id: &str,
        origin: &Origin,
    ) -> Result<FillCredentials> {
        let mut item = self.get(item_id)?.item;
        if !fills(item.kind, &item.url, origin) {
            return Err(Error::OriginMismatch);
        }
        Ok(FillCredentials {
            username: std::mem::take(&mut item.username),
            password: std::mem::take(&mut item.password),
        })
    }

    /// Releases username & password for an explicit owner-confirmed cross-origin
    /// override (never pre-selected).
    pub fn credentials_for_item_override(&self, item_id: &str) -> Result<FillCredentials> {
        let mut item = self.get(item_id)?.item;
        if item.kind != ItemKind::Login {
            return Err(Error::InvalidItem("item is not a login".into()));
        }
        Ok(FillCredentials {
            username: std::mem::take(&mut item.username),
            password: std::mem::take(&mut item.password),
        })
    }

    /// Creates and saves a new login for `origin` (used in sign-up flow) and
    /// returns the saved item's ID and credentials.
    pub fn save_new_login(
        &mut self,
        title: &str,
        username: &str,
        password: &str,
        origin: &Origin,
        now_unix: u64,
    ) -> Result<(RevisionInfo, FillCredentials)> {
        let mut item = Item::new(if title.trim().is_empty() {
            origin.host()
        } else {
            title.trim()
        });
        item.kind = ItemKind::Login;
        item.username = username.trim().to_owned();
        item.password = password.to_owned();
        item.url = origin.to_string();
        let creds = FillCredentials {
            username: item.username.clone(),
            password: item.password.clone(),
        };
        let info = self.put(item, now_unix)?;
        Ok((info, creds))
    }

    /// Updates the password of an existing non-conflicted exact-origin login
    /// (preserving history).
    pub fn update_login_password(
        &mut self,
        item_id: &str,
        new_password: &str,
        origin: &Origin,
        now_unix: u64,
    ) -> Result<(RevisionInfo, FillCredentials)> {
        if new_password.is_empty() {
            return Err(Error::InvalidItem("password must not be empty".into()));
        }
        let current = self.get(item_id)?;
        if current.conflict {
            return Err(Error::Unresolved);
        }
        if !fills(current.item.kind, &current.item.url, origin) {
            return Err(Error::OriginMismatch);
        }
        let mut updated = current.item;
        updated.password = new_password.to_owned();
        let creds = FillCredentials {
            username: updated.username.clone(),
            password: updated.password.clone(),
        };
        let info = self.update(updated, &current.revision, now_unix)?;
        Ok((info, creds))
    }

    /// Lists all non-conflicted cards in the vault.
    pub fn cards(&self) -> Result<Vec<ItemSummary>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|s| s.kind == ItemKind::Card && !s.conflict)
            .collect())
    }

    /// Releases a non-conflicted card's fields for a single approved card fill.
    pub fn fill_card(&self, item_id: &str) -> Result<StandaloneCardFill> {
        let current = self.get(item_id)?;
        if current.conflict {
            return Err(Error::Unresolved);
        }
        if current.item.kind != ItemKind::Card {
            return Err(Error::InvalidItem("item is not a card".into()));
        }
        let get = |k: &str| {
            current
                .item
                .custom_fields
                .get(k)
                .cloned()
                .unwrap_or_default()
        };
        Ok(StandaloneCardFill {
            cardholder: get(card::CARDHOLDER),
            number: card::compact(&get(card::NUMBER)),
            expiry_month: get(card::EXPIRY_MONTH),
            expiry_year: get(card::EXPIRY_YEAR),
            security_code: get(card::SECURITY_CODE),
        })
    }

    /// Lists all non-conflicted identities in the vault.
    pub fn identities(&self) -> Result<Vec<ItemSummary>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|s| s.kind == ItemKind::Identity && !s.conflict)
            .collect())
    }

    /// Releases ONLY the 15 non-secret contact/address fields for a single
    /// approved identity fill (government IDs are excluded by type).
    pub fn fill_identity(&self, item_id: &str) -> Result<StandaloneIdentityFill> {
        let current = self.get(item_id)?;
        if current.conflict {
            return Err(Error::Unresolved);
        }
        if current.item.kind != ItemKind::Identity {
            return Err(Error::InvalidItem("item is not an identity".into()));
        }
        let get = |k: &str| {
            current
                .item
                .custom_fields
                .get(k)
                .cloned()
                .unwrap_or_default()
        };
        let first = get(identity::FIRST_NAME);
        let middle = get(identity::MIDDLE_NAME);
        let last = get(identity::LAST_NAME);
        let full_name = [first.as_str(), middle.as_str(), last.as_str()]
            .into_iter()
            .filter(|part| !part.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        Ok(StandaloneIdentityFill {
            full_name,
            title_prefix: get(identity::TITLE),
            first_name: first,
            middle_name: middle,
            last_name: last,
            company: get(identity::COMPANY),
            email: get(identity::EMAIL),
            phone: get(identity::PHONE),
            address1: get(identity::ADDRESS_1),
            address2: get(identity::ADDRESS_2),
            address3: get(identity::ADDRESS_3),
            city: get(identity::CITY),
            state: get(identity::STATE),
            postal_code: get(identity::POSTAL_CODE),
            country: get(identity::COUNTRY),
        })
    }

    fn items_with_passkeys(&self) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        for summary in self.list()? {
            if summary.conflict {
                items.extend(
                    self.versions(&summary.id)?
                        .into_iter()
                        .filter_map(|v| v.item)
                        .filter(|item| !item.passkeys.is_empty()),
                );
            } else if summary.passkeys > 0 {
                items.push(self.get(&summary.id)?.item);
            }
        }
        Ok(items)
    }

    /// Returns passkeys matching `rp_id` (and `allowed` credential IDs if non-empty).
    pub fn passkeys_for(
        &self,
        rp_id: &str,
        allowed: &[Vec<u8>],
    ) -> Result<Vec<passkey::FoundPasskey>> {
        let mut found: Vec<passkey::FoundPasskey> = Vec::new();
        for item in self.items_with_passkeys()? {
            for pk in &item.passkeys {
                let named = || {
                    passkey::stored_bytes(&pk.credential_id, passkey::MAX_CREDENTIAL_ID)
                        .is_some_and(|id| allowed.contains(&id))
                };
                let listed = found
                    .iter()
                    .any(|o| o.item_id == item.id && o.passkey.credential_id == pk.credential_id);
                if pk.rp_id == rp_id
                    && pk.algorithm == passkey::ES256
                    && (allowed.is_empty() || named())
                    && !listed
                {
                    found.push(passkey::FoundPasskey {
                        item_id: item.id.clone(),
                        title: item.title.clone(),
                        passkey: pk.summary(),
                    });
                }
            }
        }
        found.sort_by(|a, b| {
            (&a.title, &a.passkey.user_name).cmp(&(&b.title, &b.passkey.user_name))
        });
        Ok(found)
    }

    /// Logins on or under `rp_id` that can receive a newly created passkey.
    pub fn logins_for_site(&self, rp_id: &str) -> Result<Vec<ItemSummary>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|item| {
                item.kind == ItemKind::Login
                    && !item.conflict
                    && Origin::of_url(&item.url)
                        .is_some_and(|origin| passkey::on_site(origin.host(), rp_id))
            })
            .collect())
    }

    /// Whether the vault already holds any passkey listed in `exclude_ids` for `rp_id`.
    pub fn holds_passkey(&self, rp_id: &str, exclude_ids: &[Vec<u8>]) -> Result<bool> {
        if exclude_ids.is_empty() {
            return Ok(false);
        }
        Ok(self.items_with_passkeys()?.iter().any(|item| {
            item.passkeys.iter().any(|pk| {
                pk.rp_id == rp_id
                    && passkey::stored_bytes(&pk.credential_id, passkey::MAX_CREDENTIAL_ID)
                        .is_some_and(|id| exclude_ids.contains(&id))
            })
        }))
    }

    /// Saves a newly created passkey as a new login.
    pub fn save_passkey_as_login(
        &mut self,
        pk: Passkey,
        title: &str,
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        let mut item = Item::new(if title.trim().is_empty() {
            pk.rp_id.as_str()
        } else {
            title.trim()
        });
        item.username = pk.user_name.clone();
        item.url = format!("https://{}", pk.rp_id);
        item.passkeys.push(pk);
        self.put(item, now_unix)
    }

    /// Adds a newly created passkey onto an existing non-conflicted login.
    pub fn add_passkey(
        &mut self,
        item_id: &str,
        expected_revision: &str,
        pk: Passkey,
        now_unix: u64,
    ) -> Result<RevisionInfo> {
        let mut item = self.get(item_id)?.item;
        if item.kind != ItemKind::Login {
            return Err(Error::InvalidItem("only a login keeps passkeys".into()));
        }
        item.passkeys.push(pk);
        self.update(item, expected_revision, now_unix)
    }

    /// Signs a WebAuthn passkey assertion (enforcing `UserVerification::Required`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_passkey(
        &mut self,
        item_id: &str,
        credential_id: &str,
        rp_id: &str,
        client_data_hash: &[u8; 32],
        verification: passkey::UserVerification,
        verified: bool,
        now_unix: u64,
    ) -> Result<passkey::Assertion> {
        if verification == passkey::UserVerification::Required && !verified {
            return Err(Error::UserVerificationRequired);
        }
        let items = self.items_with_passkeys()?;
        let mut matching = items
            .iter()
            .filter(|item| item.id == item_id)
            .flat_map(|item| &item.passkeys)
            .filter(|pk| pk.credential_id == credential_id)
            .peekable();
        if matching.peek().is_none() {
            return Err(Error::NotFound);
        }
        let pk = matching
            .find(|pk| pk.rp_id == rp_id)
            .ok_or(Error::OriginMismatch)?;
        let key = (pk.rp_id.clone(), pk.credential_id.clone());
        let effective_now = if pk.sign_count > 0 {
            let last = self.passkey_counters.get(&key).copied().unwrap_or(0);
            now_unix.max(u64::from(last).saturating_add(1))
        } else {
            now_unix
        };
        let assertion = pk.assert(client_data_hash, verified, effective_now)?;
        if pk.sign_count > 0 {
            if let Ok(bytes) = <[u8; 4]>::try_from(&assertion.authenticator_data[33..37]) {
                self.passkey_counters.insert(key, u32::from_be_bytes(bytes));
            }
        }
        Ok(assertion)
    }

    // -------------------------------------------------------------------------
    // Desktop-interoperable `.osmbackup` v4 & FIDO CXF 1.0 portable export
    // -------------------------------------------------------------------------

    /// Exports an encrypted `.osmbackup` v4 byte payload byte-for-byte compatible
    /// with the native desktop `Vault::restore_backup`.
    pub fn export_backup_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.key()?;
        let recovery = self.recovery.as_ref().ok_or(Error::RecoveryNotEnabled)?;
        let max_accepted_epoch = self
            .revisions
            .iter()
            .map(|r| r.key_epoch)
            .max()
            .unwrap_or(FIRST_EPOCH);
        let payload = BackupPayload {
            current_epoch: self.current_epoch,
            write_fence: Some(
                self.write_fence
                    .max(self.current_epoch)
                    .max(max_accepted_epoch),
            ),
            epoch_keys: self
                .epoch_keys
                .iter()
                .map(|(epoch, k)| EpochKeyRecord {
                    epoch: *epoch,
                    key: **k,
                })
                .collect(),
            devices: self
                .devices
                .iter()
                .map(|(device_id, public_key)| DeviceRecord {
                    device_id: *device_id,
                    public_key: public_key.to_bytes(),
                })
                .collect(),
            revisions: self.revisions.clone(),
            quarantine: self.quarantine.clone(),
            revoked: self.revoked.iter().copied().collect(),
        };
        let plaintext = to_zeroizing_json_vec(&payload)?;
        if plaintext.len() as u64 > MAX_BACKUP_BYTES {
            return Err(Error::InvalidBackup("backup is too large".into()));
        }
        let nonce = random_array::<NONCE_LEN>();
        let recovery_nonce = encode(&recovery.nonce);
        let recovery_wrapped_key = encode(&recovery.wrapped_key);
        let aad = backup_aad(&self.vault_id, &recovery_nonce, &recovery_wrapped_key);
        let ciphertext = encrypt(key, &nonce, &aad, &plaintext)?;
        let envelope = BackupEnvelope {
            magic: "OSM-BACKUP".to_owned(),
            format_version: BACKUP_FORMAT_VERSION,
            vault_id: encode(&self.vault_id),
            recovery_nonce,
            recovery_wrapped_key,
            nonce: encode(&nonce),
            ciphertext: encode(&ciphertext),
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&envelope)?);
        if encoded.len() as u64 > MAX_BACKUP_BYTES {
            return Err(Error::InvalidBackup("backup is too large".into()));
        }
        Ok(encoded)
    }

    /// Restores ANY `.osmbackup` v4 (written by Desktop or Standalone) into a
    /// fresh unlocked [`StandaloneVault`] with a new device identity & root key.
    pub fn restore_backup_bytes(
        backup_bytes: &[u8],
        recovery: &RecoveryKey,
        new_password: &str,
    ) -> Result<Self> {
        Self::restore_backup_bytes_with_kdf(
            backup_bytes,
            recovery,
            new_password,
            KdfConfig::default(),
        )
    }

    pub(crate) fn restore_backup_bytes_with_kdf(
        backup_bytes: &[u8],
        recovery: &RecoveryKey,
        new_password: &str,
        kdf: KdfConfig,
    ) -> Result<Self> {
        if backup_bytes.len() as u64 > MAX_BACKUP_BYTES {
            return Err(Error::InvalidBackup("backup is too large".into()));
        }
        let envelope: BackupEnvelope = serde_json::from_slice(backup_bytes)
            .map_err(|_| Error::InvalidBackup("invalid envelope".into()))?;
        if envelope.magic != "OSM-BACKUP" {
            return Err(Error::InvalidBackup("invalid magic".into()));
        }
        if envelope.format_version != BACKUP_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(envelope.format_version));
        }
        let vault_id = decode_array::<32>(&envelope.vault_id)?;
        let recovery_nonce = decode_array::<NONCE_LEN>(&envelope.recovery_nonce)?;
        let recovery_wrapped_key = decode(&envelope.recovery_wrapped_key)?;
        if recovery_wrapped_key.len() != KEY_LEN + 16 {
            return Err(Error::InvalidBackup(
                "invalid recovery wrapping length".into(),
            ));
        }
        let source_root_raw = decrypt(
            recovery.expose(),
            &recovery_nonce,
            &key_wrap_aad(&vault_id, b"recovery"),
            &recovery_wrapped_key,
        )
        .map_err(|_| Error::InvalidCredentials)?;
        let source_root = to_key(&source_root_raw)?;
        let nonce = decode_array::<NONCE_LEN>(&envelope.nonce)?;
        let ciphertext = decode(&envelope.ciphertext)?;
        let aad = backup_aad(
            &vault_id,
            &envelope.recovery_nonce,
            &envelope.recovery_wrapped_key,
        );
        let plaintext = decrypt(&source_root, &nonce, &aad, &ciphertext)
            .map_err(|_| Error::InvalidBackup("authentication failed".into()))?;
        let payload: BackupPayload = serde_json::from_slice(&plaintext)
            .map_err(|_| Error::InvalidBackup("invalid payload".into()))?;
        validate_backup_payload(&payload, &vault_id)?;

        let max_rev_epoch = payload
            .revisions
            .iter()
            .map(|r| r.key_epoch)
            .max()
            .unwrap_or(FIRST_EPOCH);
        if max_rev_epoch > MAX_EPOCH {
            return Err(Error::InvalidBackup("invalid revision epoch".into()));
        }
        let write_fence = payload
            .write_fence
            .unwrap_or(payload.current_epoch)
            .max(payload.current_epoch)
            .max(max_rev_epoch);

        let root_key = Zeroizing::new(random_array::<KEY_LEN>());
        let password_salt = random_array::<SALT_LEN>();
        let password_wrapper =
            wrap_with_password(new_password, &password_salt, kdf, &vault_id, &root_key)?;
        let recovery_wrapper = wrap_with_recovery(recovery, &vault_id, &root_key)?;
        let recovery_check_val = recovery_check(&vault_id, recovery.expose())?;

        let device_id = random_array::<DEVICE_ID_LEN>();
        let signing_seed = Zeroizing::new(random_array::<32>());
        let device = wrap_signing_key(&root_key, &vault_id, &device_id, &signing_seed)?;
        let signing_key = SigningKey::from_bytes(&signing_seed);

        let recipient_secret = Zeroizing::new(random_array::<KEY_LEN>());
        let recipient_wrapper =
            wrap_recipient_secret(&root_key, &vault_id, &device_id, &recipient_secret)?;

        let mut authorized_rows = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for rec in &payload.devices {
            let vk = VerifyingKey::from_bytes(&rec.public_key)
                .map_err(|_| Error::InvalidBackup("invalid author key".into()))?;
            let auth_mac =
                device_authorization(&root_key, &vault_id, &rec.device_id, &rec.public_key)?;
            authorized_rows.insert(
                rec.device_id,
                AuthorizedDeviceRow {
                    device_id: rec.device_id,
                    public_key: rec.public_key,
                    auth_mac,
                },
            );
            devices.insert(rec.device_id, vk);
        }
        let own_mac = device_authorization(&root_key, &vault_id, &device_id, &device.public_key)?;
        authorized_rows.insert(
            device_id,
            AuthorizedDeviceRow {
                device_id,
                public_key: device.public_key,
                auth_mac: own_mac,
            },
        );
        devices.insert(device_id, signing_key.verifying_key());

        let mut revoked_rows = BTreeMap::new();
        let mut revoked = BTreeSet::new();
        for removed_id in &payload.revoked {
            if !authorized_rows.contains_key(removed_id) {
                return Err(Error::InvalidBackup(
                    "revoked author missing from devices".into(),
                ));
            }
            let rev_mac = device_revocation(&root_key, &vault_id, removed_id)?;
            revoked_rows.insert(
                *removed_id,
                RevokedDeviceRow {
                    device_id: *removed_id,
                    rev_mac,
                },
            );
            revoked.insert(*removed_id);
        }

        let mut wrapped_epoch_keys = BTreeMap::new();
        let mut epoch_keys = BTreeMap::new();
        for rec in &payload.epoch_keys {
            if !(FIRST_EPOCH..=MAX_EPOCH).contains(&rec.epoch) {
                return Err(Error::InvalidBackup("invalid epoch key".into()));
            }
            let key = Zeroizing::new(rec.key);
            let wrapped = wrap_epoch_key(&root_key, &vault_id, rec.epoch, &key)?;
            wrapped_epoch_keys.insert(rec.epoch, wrapped);
            epoch_keys.insert(rec.epoch, key);
        }
        if !epoch_keys.contains_key(&payload.current_epoch) {
            return Err(Error::InvalidBackup("missing current epoch key".into()));
        }

        let mut vault = Self {
            vault_id,
            kdf,
            password_salt,
            password_wrapper,
            recovery: Some(recovery_wrapper),
            recovery_check: Some(recovery_check_val),
            unconfirmed_recovery: None,
            webauthn_prf: None,
            current_epoch: payload.current_epoch,
            write_fence,
            device,
            recipient_wrapper,
            authorized_rows,
            revoked_rows,
            wrapped_epoch_keys,
            revisions: Vec::new(),
            revision_index: HashMap::new(),
            heads: BTreeMap::new(),
            quarantine: Vec::new(),
            quarantine_index: HashMap::new(),
            staged: Vec::new(),
            staged_index: HashMap::new(),
            encrypted_network_state: None,
            root_key: Some(root_key),
            epoch_keys,
            signing_key: Some(signing_key),
            recipient_secret: Some(recipient_secret),
            devices,
            revoked,
            unlock_session: Some(UnlockSession::new(random_array())),
            passkey_counters: HashMap::new(),
        };

        // Replay revisions parent-first and verify every signature & ciphertext.
        for rev in parents_first(payload.revisions) {
            vault.verify_and_decrypt_revision(&rev)?;
            for parent in &rev.parents {
                let &p_idx = vault
                    .revision_index
                    .get(parent)
                    .ok_or(Error::InvalidBackup("missing parent revision".into()))?;
                if vault.revisions[p_idx].item_id != rev.item_id {
                    return Err(Error::InvalidBackup("cross-item parent".into()));
                }
            }
            vault.store_accepted_revision(rev);
        }

        // Preserve held quarantine revisions (verifying shape & ciphertext).
        for held in payload.quarantine {
            if vault.quarantine.len() >= MAX_QUARANTINE {
                return Err(Error::QuarantineFull);
            }
            held.validate_shape(&vault.vault_id)?;
            let id = held.revision_id();
            if !vault.revision_index.contains_key(&id) && !vault.quarantine_index.contains_key(&id)
            {
                let idx = vault.quarantine.len();
                vault.quarantine.push(held);
                vault.quarantine_index.insert(id, idx);
            }
        }

        Ok(vault)
    }

    /// Exports all live items as unencrypted FIDO CXF 1.0 JSON after verifying
    /// `password`.
    pub fn export_fido_cxf_bytes(
        &self,
        password: &str,
        now_unix: u64,
        options: CxfExportOptions,
    ) -> Result<(Zeroizing<Vec<u8>>, CxfExportSummary)> {
        self.verify_password(password)?;
        let summaries = self.list()?;
        let mut items = Vec::with_capacity(summaries.len());
        for summary in summaries {
            items.push(self.get(&summary.id)?.item);
        }
        let account_id = encode(&self.vault_id);
        export_fido_cxf_bytes(&items, &account_id, now_unix, options)
    }

    // -------------------------------------------------------------------------
    // Sync, revision verification, and membership control-plane hooks
    // -------------------------------------------------------------------------

    pub fn encrypted_revisions(&self) -> Vec<EncryptedRevision> {
        self.revisions.clone()
    }

    pub fn revision_ids(&self) -> Vec<String> {
        self.revisions
            .iter()
            .map(EncryptedRevision::revision_id)
            .collect()
    }

    pub fn revisions_by_id(&self, ids: &[String]) -> Vec<EncryptedRevision> {
        ids.iter()
            .filter_map(|id| {
                self.revision_index
                    .get(id)
                    .map(|&i| self.revisions[i].clone())
            })
            .collect()
    }

    /// Stored revisions matching `ids` in insertion (parents-first) order, with
    /// each ciphertext length, for Sync v2 batching.
    pub fn stored_revision_sizes(&self, ids: &[[u8; 32]]) -> Vec<([u8; 32], usize)> {
        let mut found = Vec::new();
        for id in ids {
            let hex = encode_hex_32(id);
            if let Some(&idx) = self.revision_index.get(&hex) {
                found.push((idx, *id, self.revisions[idx].ciphertext.len()));
            }
        }
        found.sort_by_key(|(idx, _, _)| *idx);
        found.dedup_by_key(|(idx, _, _)| *idx);
        found.into_iter().map(|(_, id, len)| (id, len)).collect()
    }

    /// Missing parent revision IDs referenced by currently staged revisions.
    pub fn staged_missing_parents(&self) -> Vec<String> {
        let mut missing = BTreeSet::new();
        for rev in &self.staged {
            for parent in &rev.parents {
                if !self.revision_index.contains_key(parent)
                    && !self.staged_index.contains_key(parent)
                {
                    missing.insert(parent.clone());
                }
            }
        }
        missing.into_iter().collect()
    }

    /// Number of revisions currently waiting in the staging queue.
    pub fn staged_count(&self) -> usize {
        self.staged.len()
    }

    /// All revision IDs held by this device (accepted, staged, or quarantined)
    /// as raw 32-byte digests for Sync v2 256-bucket summaries.
    pub fn held_revision_ids(&self) -> Vec<[u8; 32]> {
        let mut out =
            Vec::with_capacity(self.revisions.len() + self.staged.len() + self.quarantine.len());
        for id in self
            .revision_index
            .keys()
            .chain(self.staged_index.keys())
            .chain(self.quarantine_index.keys())
        {
            if let Some(raw) = decode_hex_32(id) {
                out.push(raw);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Stages a received revision for verification (works locked or unlocked).
    pub fn stage_revision(&mut self, revision: EncryptedRevision) -> Result<StageOutcome> {
        revision.validate_shape(&self.vault_id)?;
        let id = revision.revision_id();
        if self.revision_index.contains_key(&id)
            || self.staged_index.contains_key(&id)
            || self.quarantine_index.contains_key(&id)
        {
            return Ok(StageOutcome::Duplicate);
        }
        if self.staged.len() >= MAX_INGRESS {
            return Err(Error::IngressFull);
        }
        let idx = self.staged.len();
        self.staged.push(revision);
        self.staged_index.insert(id, idx);
        Ok(StageOutcome::Staged)
    }

    /// Verifies and applies a single encrypted revision (quarantining unknown
    /// or revoked authors that hold a valid epoch key).
    pub fn apply_encrypted_revision(
        &mut self,
        revision: EncryptedRevision,
    ) -> Result<RevisionInfo> {
        self.key()?;
        revision.validate_shape(&self.vault_id)?;
        let rev_id = revision.revision_id();
        if self.revision_index.contains_key(&rev_id) {
            return Ok(RevisionInfo {
                item_id: revision.item_id,
                revision: rev_id,
                parents: revision.parents,
            });
        }
        for parent in &revision.parents {
            let Some(&p_idx) = self.revision_index.get(parent) else {
                return Err(Error::MissingParent);
            };
            if self.revisions[p_idx].item_id != revision.item_id {
                return Err(Error::InvalidParent);
            }
        }
        let is_revoked = self.revoked.contains(&revision.author_device_id);
        let author = self.devices.get(&revision.author_device_id);
        match (author, is_revoked) {
            (Some(_), false) => {
                self.verify_and_decrypt_revision(&revision)?;
                Ok(self.store_accepted_revision(revision))
            }
            _ => {
                // Verify ciphertext authenticates under a known epoch key before
                // quarantining so strangers without the vault key cannot fill quarantine.
                let epoch_key = self
                    .epoch_keys
                    .get(&revision.key_epoch)
                    .ok_or(Error::MissingEpochKey)?;
                decrypt(
                    epoch_key,
                    &revision.nonce,
                    &revision.aad(),
                    &revision.ciphertext,
                )?;
                if self.quarantine.len() >= MAX_QUARANTINE {
                    return Err(Error::QuarantineFull);
                }
                if !self.quarantine_index.contains_key(&rev_id) {
                    let idx = self.quarantine.len();
                    self.quarantine.push(revision);
                    self.quarantine_index.insert(rev_id, idx);
                }
                Err(Error::Quarantined)
            }
        }
    }

    /// Processes staged revisions in topological parent-first order while unlocked.
    pub fn process_staged(&mut self) -> Result<IngressReport> {
        self.key()?;
        let pending = std::mem::take(&mut self.staged);
        self.staged_index.clear();
        let ordered = parents_first(pending);
        let mut report = IngressReport::default();
        let mut still_pending = Vec::new();
        for rev in ordered {
            match self.apply_encrypted_revision(rev.clone()) {
                Ok(_) => report.applied += 1,
                Err(Error::Quarantined) => report.quarantined += 1,
                Err(Error::MissingParent | Error::MissingEpochKey) => {
                    report.pending += 1;
                    still_pending.push(rev);
                }
                Err(err) => {
                    report.rejected += 1;
                    if report.first_rejection.is_none() {
                        report.first_rejection = Some(err);
                    }
                }
            }
        }
        for rev in still_pending {
            let id = rev.revision_id();
            let idx = self.staged.len();
            self.staged.push(rev);
            self.staged_index.insert(id, idx);
        }
        Ok(report)
    }

    /// Re-evaluates quarantined revisions whose authors are now authorized and
    /// not revoked, applying any whose parents and epoch keys are present.
    pub fn retry_quarantined(&mut self) -> Result<usize> {
        self.key()?;
        let held = std::mem::take(&mut self.quarantine);
        self.quarantine_index.clear();
        let ordered = parents_first(held);
        let mut applied = 0usize;
        let mut remaining = Vec::new();
        for rev in ordered {
            let active_author = self.devices.contains_key(&rev.author_device_id)
                && !self.revoked.contains(&rev.author_device_id);
            if !active_author {
                remaining.push(rev);
                continue;
            }
            match self.apply_encrypted_revision(rev.clone()) {
                Ok(_) => applied += 1,
                Err(Error::Quarantined | Error::MissingParent | Error::MissingEpochKey) => {
                    remaining.push(rev);
                }
                Err(err) => {
                    remaining.push(rev);
                    for rest in remaining {
                        let id = rest.revision_id();
                        if !self.quarantine_index.contains_key(&id) {
                            let idx = self.quarantine.len();
                            self.quarantine.push(rest);
                            self.quarantine_index.insert(id, idx);
                        }
                    }
                    return Err(err);
                }
            }
        }
        for rev in remaining {
            let id = rev.revision_id();
            if !self.quarantine_index.contains_key(&id) {
                let idx = self.quarantine.len();
                self.quarantine.push(rev);
                self.quarantine_index.insert(id, idx);
            }
        }
        Ok(applied)
    }

    pub fn quarantined(&self) -> Result<Vec<QuarantinedRevision>> {
        self.key()?;
        let mut out = Vec::with_capacity(self.quarantine.len());
        for rev in &self.quarantine {
            let epoch_key = self
                .epoch_keys
                .get(&rev.key_epoch)
                .ok_or(Error::MissingEpochKey)?;
            let plaintext = decrypt(epoch_key, &rev.nonce, &rev.aad(), &rev.ciphertext)?;
            let item = if rev.tombstone {
                None
            } else {
                Some(serde_json::from_slice(&plaintext).map_err(|_| Error::Crypto)?)
            };
            let known_author = self.devices.get(&rev.author_device_id).is_some_and(|vk| {
                let sig_msg = revision_signature_message(&rev.aad(), &rev.nonce, &rev.ciphertext);
                Signature::from_slice(&rev.signature)
                    .ok()
                    .is_some_and(|sig| vk.verify_strict(&sig_msg, &sig).is_ok())
            });
            out.push(QuarantinedRevision {
                revision: rev.revision_id(),
                item_id: rev.item_id.clone(),
                author_device_id: rev.author_device_id,
                known_author,
                parents: rev.parents.clone(),
                item,
            });
        }
        Ok(out)
    }

    pub fn authorize_device(
        &mut self,
        device_id: [u8; DEVICE_ID_LEN],
        public_key: [u8; PUBLIC_KEY_LEN],
    ) -> Result<()> {
        let root_key = self.key()?.clone();
        let vk = VerifyingKey::from_bytes(&public_key).map_err(|_| Error::Crypto)?;
        if let Some(existing) = self.authorized_rows.get(&device_id) {
            if existing.public_key != public_key {
                return Err(Error::InvalidDevice(
                    "device already registered with another key",
                ));
            }
            return Ok(());
        }
        let auth_mac = device_authorization(&root_key, &self.vault_id, &device_id, &public_key)?;
        self.authorized_rows.insert(
            device_id,
            AuthorizedDeviceRow {
                device_id,
                public_key,
                auth_mac,
            },
        );
        self.devices.insert(device_id, vk);
        Ok(())
    }

    pub fn revoke_device(&mut self, device_id: [u8; DEVICE_ID_LEN]) -> Result<bool> {
        let root_key = self.key()?.clone();
        if !self.authorized_rows.contains_key(&device_id) {
            return Err(Error::InvalidDevice("unknown device"));
        }
        if self.revoked_rows.contains_key(&device_id) {
            return Ok(false);
        }
        let rev_mac = device_revocation(&root_key, &self.vault_id, &device_id)?;
        self.revoked_rows
            .insert(device_id, RevokedDeviceRow { device_id, rev_mac });
        self.revoked.insert(device_id);
        Ok(true)
    }

    pub fn install_epoch_key(&mut self, epoch: u64, key: &[u8; KEY_LEN]) -> Result<()> {
        let root_key = self.key()?.clone();
        if !(FIRST_EPOCH..=MAX_EPOCH).contains(&epoch) {
            return Err(Error::Crypto);
        }
        if let Some(existing) = self.epoch_keys.get(&epoch) {
            if keys_equal(existing, key) {
                return Ok(());
            }
            return Err(Error::Crypto);
        }
        if self.epoch_keys.len() >= MAX_EPOCHS {
            return Err(Error::Crypto);
        }
        let secret = Zeroizing::new(*key);
        let wrapped = wrap_epoch_key(&root_key, &self.vault_id, epoch, &secret)?;
        self.wrapped_epoch_keys.insert(epoch, wrapped);
        self.epoch_keys.insert(epoch, secret);
        Ok(())
    }

    pub fn activate_epoch(&mut self, epoch: u64) -> Result<()> {
        self.key()?;
        if !self.epoch_keys.contains_key(&epoch) || epoch < self.current_epoch {
            return Err(Error::MissingEpochKey);
        }
        self.current_epoch = epoch;
        self.write_fence = self.write_fence.max(epoch);
        Ok(())
    }

    pub fn raise_write_fence(&mut self, epoch: u64) -> Result<()> {
        if !(FIRST_EPOCH..=MAX_EPOCH).contains(&epoch) {
            return Err(Error::Crypto);
        }
        self.write_fence = self.write_fence.max(epoch);
        Ok(())
    }

    pub fn epoch_keys(&self) -> Result<Vec<(u64, SecretKey)>> {
        self.key()?;
        Ok(self
            .epoch_keys
            .iter()
            .map(|(e, k)| (*e, k.clone()))
            .collect())
    }

    pub fn epoch_key_check_for(&self, epoch: u64) -> Result<[u8; 32]> {
        self.key()?;
        let key = self.epoch_keys.get(&epoch).ok_or(Error::MissingEpochKey)?;
        Ok(epoch_key_check(&self.vault_id, epoch, key))
    }

    pub fn recipient_secret(&self) -> Result<SecretKey> {
        self.recipient_secret.clone().ok_or(Error::Locked)
    }

    pub fn sign_pairing(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        Ok(pairing_signature(self.signing_key()?, message))
    }

    pub fn sign_control(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        let mut signed = CONTROL_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(message);
        Ok(self.signing_key()?.sign(&signed).to_bytes())
    }

    pub fn authorized_devices(&self) -> Result<Vec<([u8; DEVICE_ID_LEN], [u8; PUBLIC_KEY_LEN])>> {
        self.key()?;
        Ok(self
            .authorized_rows
            .values()
            .map(|r| (r.device_id, r.public_key))
            .collect())
    }

    pub fn revoked_devices(&self) -> Result<Vec<[u8; DEVICE_ID_LEN]>> {
        self.key()?;
        Ok(self.revoked.iter().copied().collect())
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = [0_u8; 32];
    for (byte, chunk) in out.iter_mut().zip(pairs) {
        let s = std::str::from_utf8(chunk).ok()?;
        *byte = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}
