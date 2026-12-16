#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

pub mod attachment;
#[cfg(feature = "sqlite")]
mod backup_v5;
pub mod card;
mod crypto;
mod error;
mod export;
pub mod health;
pub mod identity;
mod import;
pub mod kdbx;
mod kdbx_xml;
mod model;
pub mod passkey;
#[cfg(feature = "sqlite")]
pub mod registry;
mod shared;
pub mod ssh;
mod ssh_kdf;
mod ssh_kdf_tables;
pub mod standalone;
#[cfg(feature = "sqlite")]
mod storage;
mod util;
mod wordlist;

#[cfg(feature = "sqlite")]
pub use attachment::{attachments_dir_for, BlobStore};
pub use attachment::{
    AttachmentDescriptor, AttachmentDiff, AttachmentRef, AttachmentSummary, BlobChunk, BlobHeader,
    GcReport, MissingAttachment,
};
#[cfg(feature = "sqlite")]
pub use backup_v5::{BACKUP_V5_FORMAT_VERSION, BACKUP_V5_HEADER_LEN, BACKUP_V5_MAGIC};
pub use crypto::{epoch_key_check, RecoveryKey, LOCAL_SEAL_MAGIC};
pub use error::{Error, Result};
pub use export::{export_fido_cxf_bytes, CxfExportOptions, CxfExportSummary};
pub use import::preview_import;
pub use kdbx::{
    is_kdbx_bytes, preview_kdbx_import, preview_kdbx_import_with_limits, KdbxLimits,
    MAX_KDBX_BYTES, MAX_KDBX_DECOMPRESSED_BYTES, MAX_KEYFILE_BYTES,
};
pub use model::{
    normalize_tags, BackupCheck, BackupVerification, DeletedItem, FillCredentials, ForkReport,
    HistoryVersion, ImportFormat, ImportPreview, ImportWarning, IngressReport, Item, ItemKind,
    ItemSummary, ItemVersion, PassphrasePolicy, PasswordPolicy, QuarantinedRevision, RevisionInfo,
    StageOutcome, UnlockSession, VaultItem, MAX_TAGS, MAX_TAG_CHARS,
};
pub use osm_origin::Origin;
pub use passkey::{Passkey, PasskeySummary};
#[cfg(feature = "sqlite")]
pub use registry::{
    sanitize_vault_name, validate_badge_color, validate_slot_id, VaultRegistry, VaultSlotMeta,
    DEFAULT_BADGE_COLOR, DEFAULT_SLOT_ID, DEFAULT_VAULT_NAME, MAX_VAULT_NAME_CHARS,
    MAX_VAULT_SLOTS, REGISTRY_FILE_NAME, VAULTS_SUBDIR, VAULT_BADGE_COLORS, VAULT_FILE_NAME,
};
pub use shared::{
    verify_pairing_signature, EncryptedRevision, EnrollmentMaterial, PendingDevice, BACKUPS_ID,
    CONTROL_ID, CONTROL_SIGNATURE_DOMAIN, PAIRING_SIGNATURE_DOMAIN, RELAY_ID,
};
pub use ssh::{
    SshAgentIdentity, SshAgentRequest, SshAgentResponse, SshKey, SshKeyAlgorithm, SshKeySummary,
    SshSignContext, VaultSshKey,
};
pub use standalone::{
    StandaloneCardFill, StandaloneIdentityFill, StandaloneVault, WebAuthnPrfDescriptor,
    MAX_NETWORK_STATE_BYTES, MAX_STANDALONE_SNAPSHOT_BYTES, STANDALONE_FORMAT_VERSION,
    STANDALONE_MAGIC,
};
#[cfg(feature = "sqlite")]
pub use storage::{
    PendingFileAttachment, Vault, DEFAULT_INGRESS_BATCH_BYTES, DEFAULT_INGRESS_BATCH_ROWS,
};
pub use util::{
    generate_passphrase, generate_password, totp_code, totp_code_with_ttl, validate_totp_input,
    TotpCode, PASSPHRASE_SEPARATORS, PASSWORD_DIGITS, PASSWORD_LOOK_ALIKES, PASSWORD_LOWERCASE,
    PASSWORD_SYMBOLS, PASSWORD_UPPERCASE,
};
pub use wordlist::PASSPHRASE_WORDS;

#[cfg(feature = "sqlite")]
impl Vault {
    /// Generates the current TOTP code for an unlocked vault item.
    pub fn item_totp_code(&self, item_id: &str, unix_time: u64) -> Result<String> {
        let mut generated = self.item_totp_with_ttl(item_id, unix_time)?;
        Ok(std::mem::take(&mut generated.code))
    }

    /// Generates the current TOTP code and remaining lifetime for an unlocked vault item.
    pub fn item_totp_with_ttl(&self, item_id: &str, unix_time: u64) -> Result<TotpCode> {
        let item = self.get(item_id)?.item;
        let secret = item
            .totp_secret
            .as_deref()
            .ok_or_else(|| Error::InvalidItem("item has no TOTP secret".into()))?;
        totp_code_with_ttl(secret, unix_time)
    }

    pub fn confirm_import(&mut self, preview: ImportPreview) -> Result<Vec<RevisionInfo>> {
        if preview.confirmation_id == [0; 16] {
            return Err(Error::InvalidImport("invalid confirmation".into()));
        }
        self.put_items_atomic(preview.items, preview.attachments)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod attachment_tests;
#[cfg(all(test, feature = "sqlite"))]
mod fault_tests;
#[cfg(all(test, feature = "sqlite"))]
mod fixture_tests;
#[cfg(all(test, feature = "sqlite"))]
mod hostile_tests;
#[cfg(all(test, feature = "sqlite"))]
mod hygiene_tests;
#[cfg(test)]
mod import_edge_tests;
#[cfg(all(test, feature = "sqlite"))]
mod ingress_batch_tests;
#[cfg(test)]
mod kdbx_tests;
#[cfg(all(test, feature = "sqlite"))]
mod passkey_tests;
#[cfg(test)]
mod standalone_tests;
#[cfg(all(test, feature = "sqlite"))]
mod tests;
#[cfg(all(test, feature = "sqlite"))]
mod vector_tests;
