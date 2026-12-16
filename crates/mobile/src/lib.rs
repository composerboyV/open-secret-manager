// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The interface the phone apps use: one device of a vault, which joins
//! from another device by invitation, unlocks with its own password, shows
//! and copies what the vault holds, and stays in sync while the app is
//! open. Everything runs on the same code as the desktop app; the apps add
//! only what the system offers (autofill, secure key storage, lifecycle).
//!
//! The interface is blocking: every call returns when it is done, and the
//! apps make them off their main thread. Calls that reach other devices
//! can take seconds.
//!
//! Secrets cross into the app only where it needs them: a password or a
//! one-time code to copy or fill. What crosses cannot be wiped there. The
//! owner's edits cross the other way, into the shared code, which keeps
//! them only in the vault.
//!
//! On a phone the owner creates, edits, deletes, and restores logins, secure
//! notes, cards, and identities, and saves what another app's login form
//! submitted; conflicts between devices stay on a computer.
//!
//! This crate's own code has no `unsafe`; the foreign function interface
//! that UniFFI generates around it is made of it.

#![deny(unsafe_code)]

mod fill;
mod runtime;

use std::{collections::HashMap, path::PathBuf, sync::Arc};

use zeroize::Zeroizing;

pub use crate::fill::{Asks, Filled, Offer, Requester};
use crate::runtime::Runtime;

uniffi::setup_scaffolding!();

/// Why a call failed.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("the vault is locked")]
    Locked,
    #[error("that password or key was rejected")]
    InvalidCredentials,
    #[error("there is no such item")]
    NotFound,
    #[error("this device has no vault")]
    NoVault,
    #[error("this device already has a vault")]
    VaultExists,
    #[error("the vault file here cannot be opened: {reason}")]
    UnreadableVault { reason: String },
    #[error("start joining with an invitation first")]
    NotJoining,
    #[error("use at least {minimum} characters for this device's password")]
    PasswordTooShort { minimum: u32 },
    #[error("the other device did not confirm, or the codes differed")]
    NotConfirmed,
    #[error("the vault's devices did not finish enrolling this device in time")]
    EnrollmentTimeout,
    #[error("this device was removed from its vault")]
    Removed,
    #[error("that is not a valid invitation")]
    InvalidInvitation,
    #[error("the item has no one-time code")]
    NoOneTimeCode,
    #[error("the item has no such field")]
    NoSuchField,
    #[error("that is not an https origin")]
    InvalidOrigin,
    #[error("that login is not for this page")]
    NotForThisPage,
    #[error("that item is not a login")]
    NotALogin,
    #[error("that item is not a card")]
    NotACard,
    #[error("that item is not an identity")]
    NotAnIdentity,
    /// The login was not chosen for the app that asks, which is filled only
    /// one the owner chose for it.
    #[error("that login was not chosen for this app")]
    NotChosen,
    /// A save went to a login that the form could not be filled with, or
    /// one under another username.
    #[error("that login is not one this form could be saved into")]
    NotForThisForm,
    /// A requester with no origin, or an app with no key.
    #[error("that request names no one a login could go to")]
    InvalidRequester,
    /// A site's request for a passkey that is not answered here (see
    /// [`PasskeyRefusal`]): another provider, or the browser, may answer it.
    #[error("{reason}")]
    PasskeyRefused {
        refusal: PasskeyRefusal,
        reason: String,
    },
    /// The vault holds a passkey the site says it already has for the
    /// account, so another is not made.
    #[error("this vault already holds a passkey for that account")]
    PasskeyExists,
    /// The site requires the owner to be verified in this request, and the
    /// owner was not.
    #[error("the site requires you to be verified")]
    NotVerified,
    #[error("{reason}")]
    InvalidItem { reason: String },
    /// The item changed since it was read, here or on another device.
    #[error("the item changed since it was opened")]
    ChangedElsewhere,
    /// Two devices changed the item at once; a computer resolves that.
    #[error("two devices changed the item at once")]
    InConflict,
    /// Reserved for item kinds edited on a computer only.
    #[error("that kind of item is edited on a computer")]
    NotEditableHere,
    /// A file chosen to import is not a supported export or cannot be read.
    #[error("{reason}")]
    InvalidImport { reason: String },
    /// Confirmed an import when none was chosen or after the vault locked.
    #[error("choose an export file first")]
    NoImport,
    /// Update metadata check or 2-of-2 cryptographic verification failed.
    #[error("{reason}")]
    UpdateVerificationFailed { reason: String },
    /// Recovery key is not configured on this device yet, so it cannot write
    /// encrypted `.osmbackup` archives or verify them without a recovery key.
    #[error("recovery is not enabled on this phone")]
    RecoveryNotEnabled,
    /// A chosen `.osmbackup` file is malformed, tampered, or unsupported.
    #[error("{reason}")]
    InvalidBackup { reason: String },
    /// Export destination already exists and is never overwritten.
    #[error("a file of that name is already there")]
    FileExists,
    // Not `message`: in Kotlin every exception has one already.
    #[error("{reason}")]
    Network { reason: String },
    #[error("{reason}")]
    Storage { reason: String },
    /// The phone's keystore did not open this device's network key now.
    #[error("this phone's keystore did not answer")]
    KeystoreUnavailable,
    /// The phone's keystore no longer holds the key this device's network
    /// key was sealed with, as after these files were restored onto
    /// another phone: the device has to be removed and joined again.
    #[error("this phone no longer holds this device's network key")]
    KeystoreLost,
}

/// Why a request for a passkey is not answered here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyRefusal {
    /// It is not a request this app reads.
    Malformed,
    /// The site named a domain it may not use passkeys of, or one no
    /// passkey may be for.
    Site,
    /// The site takes no key of the kind this app makes.
    Algorithm,
}

impl From<osm_vault_core::passkey::Refusal> for MobileError {
    fn from(refusal: osm_vault_core::passkey::Refusal) -> Self {
        use osm_vault_core::passkey::Refusal;
        Self::PasskeyRefused {
            refusal: match refusal {
                Refusal::Malformed(_) => PasskeyRefusal::Malformed,
                Refusal::RelyingParty => PasskeyRefusal::Site,
                Refusal::Algorithm => PasskeyRefusal::Algorithm,
            },
            reason: refusal.to_string(),
        }
    }
}

impl From<osm_vault_core::Error> for MobileError {
    fn from(error: osm_vault_core::Error) -> Self {
        use osm_vault_core::Error;
        match error {
            Error::Locked => Self::Locked,
            Error::InvalidCredentials | Error::InvalidRecoveryKey => Self::InvalidCredentials,
            Error::RecoveryNotEnabled => Self::RecoveryNotEnabled,
            Error::InvalidBackup(reason) => Self::InvalidBackup { reason },
            Error::NotFound => Self::NotFound,
            Error::OriginMismatch => Self::NotForThisPage,
            Error::UserVerificationRequired => Self::NotVerified,
            Error::InvalidItem(reason) => Self::InvalidItem { reason },
            Error::InvalidImport(reason) => Self::InvalidImport { reason },
            Error::Conflict { .. } => Self::ChangedElsewhere,
            Error::Unresolved => Self::InConflict,
            error => Self::Storage {
                reason: error.to_string(),
            },
        }
    }
}

impl From<osm_vault_peer::Error> for MobileError {
    fn from(error: osm_vault_peer::Error) -> Self {
        use osm_vault_peer::Error;
        match error {
            Error::Removed => Self::Removed,
            Error::NotConfirmed => Self::NotConfirmed,
            Error::Vault(error) => error.into(),
            Error::Keystore(osm_vault_peer::KeystoreError::Lost) => Self::KeystoreLost,
            Error::Keystore(_) => Self::KeystoreUnavailable,
            error => Self::Network {
                reason: error.to_string(),
            },
        }
    }
}

impl From<std::io::Error> for MobileError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage {
            reason: error.to_string(),
        }
    }
}

/// The phone's keystore, which seals this device's network (TLS) key so
/// that its files alone do not give it away: the Android Keystore, the iOS
/// Keychain. The app gives its own to [`Device::open`].
#[uniffi::export(with_foreign)]
pub trait PhoneKeystore: Send + Sync {
    /// Seals `key`; what comes back is given to [`PhoneKeystore::unseal`].
    fn seal(&self, key: Vec<u8>) -> Result<Vec<u8>, KeystoreFailure>;
    /// Opens what [`PhoneKeystore::seal`] returned. Not named `open`:
    /// UniFFI writes that name into the C header for Swift as `` `open` ``,
    /// which does not compile.
    fn unseal(&self, sealed: Vec<u8>) -> Result<Vec<u8>, KeystoreFailure>;
}

/// Why the phone's keystore did not seal or open a key.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeystoreFailure {
    /// Not now: locked, refused, or not answering.
    #[error("the keystore did not answer")]
    Unavailable,
    /// The key it was sealed with is not there.
    #[error("the keystore does not hold that key")]
    Lost,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeystoreFailure {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unavailable
    }
}

/// The phone's keystore as the peer store asks for one.
struct ForeignKeystore(Arc<dyn PhoneKeystore>);

impl osm_vault_peer::Keystore for ForeignKeystore {
    fn seal(&self, key: &[u8]) -> Result<Vec<u8>, osm_vault_peer::KeystoreError> {
        self.0
            .seal(key.to_vec())
            .map_err(KeystoreFailure::into_peer)
    }

    fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, osm_vault_peer::KeystoreError> {
        self.0
            .unseal(sealed.to_vec())
            .map(Zeroizing::new)
            .map_err(KeystoreFailure::into_peer)
    }
}

impl KeystoreFailure {
    fn into_peer(self) -> osm_vault_peer::KeystoreError {
        match self {
            Self::Unavailable => osm_vault_peer::KeystoreError::Unavailable,
            Self::Lost => osm_vault_peer::KeystoreError::Lost,
        }
    }
}

/// Where this device stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceState {
    /// No vault: it can join one by invitation.
    NoVault,
    /// Joining: the owner compares the codes, then the vault's devices
    /// enroll this one.
    Joining,
    Locked,
    Unlocked,
    /// The vault's devices removed it: it receives nothing more.
    Removed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ItemKind {
    Login,
    SecureNote,
    Identity,
    Card,
}

impl From<osm_vault_core::ItemSummary> for ItemSummary {
    fn from(item: osm_vault_core::ItemSummary) -> Self {
        Self {
            id: item.id,
            title: item.title,
            kind: item.kind.into(),
            username: item.username,
            url: item.url,
            favorite: item.favorite,
            tags: item.tags,
            conflict: item.conflict,
            card_ending: item.card_ending,
            brand: item.brand,
            passkeys: item.passkeys as u32,
            attachments: item.attachments as u32,
            has_ssh_key: item.has_ssh_key,
        }
    }
}

impl From<osm_vault_core::ItemKind> for ItemKind {
    fn from(kind: osm_vault_core::ItemKind) -> Self {
        use osm_vault_core::ItemKind as Kind;
        match kind {
            Kind::Login => Self::Login,
            Kind::SecureNote => Self::SecureNote,
            Kind::Identity => Self::Identity,
            Kind::Card => Self::Card,
        }
    }
}

/// An item as the list shows it. No secret.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub url: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    /// Two devices changed it at once; a computer resolves that.
    pub conflict: bool,
    /// For a card, the last four digits of its number, which may be shown:
    /// nothing else of the number is here.
    pub card_ending: Option<String>,
    /// For a card, its brand as stored, or else as its number names it.
    pub brand: Option<String>,
    /// How many passkeys a login holds.
    pub passkeys: u32,
    /// How many encrypted file attachments this item holds.
    pub attachments: u32,
    /// Whether this item holds an SSH key (public metadata only; ADR-0006).
    pub has_ssh_key: bool,
}

/// Non-secret summary of an item's SSH key (never private key material; ADR-0006).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshKeySummary {
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub comment: String,
    pub created_at: u64,
}

impl From<osm_vault_core::SshKeySummary> for SshKeySummary {
    fn from(summary: osm_vault_core::SshKeySummary) -> Self {
        Self {
            key_type: summary.key_type,
            public_key: summary.public_key,
            fingerprint: summary.fingerprint,
            comment: summary.comment,
            created_at: summary.created_at,
        }
    }
}

/// Non-secret summary of one encrypted file attachment (never key or bytes).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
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

impl std::fmt::Debug for AttachmentSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachmentSummary([REDACTED])")
    }
}

impl From<osm_vault_core::AttachmentSummary> for AttachmentSummary {
    fn from(att: osm_vault_core::AttachmentSummary) -> Self {
        Self {
            id: att.id,
            filename: att.filename,
            mime_type: att.mime_type,
            plaintext_size: att.plaintext_size,
            created_at: att.created_at,
            available_locally: att.available_locally,
            pruned: att.pruned,
            copyable_text: att.copyable_text,
        }
    }
}

/// Why a password is called weak (see `osm_vault_core::health`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Weakness {
    TooShort,
    OneKind,
    Common,
    HoldsOwnName,
}

/// A login whose password is weak, and why. Never the password.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct WeakPassword {
    pub id: String,
    pub reasons: Vec<Weakness>,
}

impl std::fmt::Debug for WeakPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeakPassword")
            .field("reasons", &self.reasons)
            .finish_non_exhaustive()
    }
}

/// A set of logins that share one password.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReusedPassword {
    pub ids: Vec<String>,
}

// Which logins share a password is not printed, however a log is made.
impl std::fmt::Debug for ReusedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReusedPassword")
            .field("logins", &self.ids.len())
            .finish()
    }
}

/// Which logins hold a weak password or share one: ids and reasons, made
/// when asked for and kept by no one.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasswordHealth {
    pub weak: Vec<WeakPassword>,
    pub reused: Vec<ReusedPassword>,
}

impl std::fmt::Debug for PasswordHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHealth")
            .field("weak", &self.weak.len())
            .field("reused", &self.reused.len())
            .finish()
    }
}

/// Public 5-character SHA-1 prefix query plan for opt-in HIBP k-Anonymity
/// checks (suffixes stay sealed and zeroized inside Rust).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachCheckPlan {
    pub prefixes: Vec<String>,
    pub checked_logins: u32,
    pub truncated: bool,
}

impl std::fmt::Debug for BreachCheckPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachCheckPlan")
            .field("prefixes", &self.prefixes.len())
            .field("checked_logins", &self.checked_logins)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// One login whose password appeared in public breach corpora.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachedLogin {
    pub id: String,
    pub count: u64,
}

impl std::fmt::Debug for BreachedLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachedLogin")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// Ephemeral result of an opt-in HIBP k-Anonymity check (memory-only).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachCheckReport {
    pub breached: Vec<BreachedLogin>,
    pub checked_logins: u32,
    pub truncated: bool,
}

impl std::fmt::Debug for BreachCheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachCheckReport")
            .field("breached", &self.breached.len())
            .field("checked_logins", &self.checked_logins)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// A login's passkey as its page shows it: the site and the account it is
/// for. Never its key.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyDetail {
    /// Names it to [`Device::remove_passkey`].
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    /// In seconds since 1970; 0 when not known.
    pub created_at: u64,
}

impl From<osm_vault_core::PasskeySummary> for PasskeyDetail {
    fn from(passkey: osm_vault_core::PasskeySummary) -> Self {
        Self {
            credential_id: passkey.credential_id,
            rp_id: passkey.rp_id,
            user_name: passkey.user_name,
            user_display_name: passkey.user_display_name,
            created_at: passkey.created_at,
        }
    }
}

/// An item as its page shows it. Its password and one-time code are
/// fetched only to copy or fill them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ItemDetail {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub has_password: bool,
    pub has_one_time_code: bool,
    /// The names of the item's other fields, in the vault's order (by
    /// name): any extra custom fields beyond a card's or identity's own
    /// structured fields. Their values are not here; `Device::field` gives
    /// one to copy.
    pub fields: Vec<String>,
    /// For a card, its fields.
    pub card: Option<CardDetail>,
    /// For an identity, its structured fields (government ID numbers are
    /// write-only presence flags here, copied via `Device::field`).
    pub identity: Option<IdentityDetail>,
    /// A login's passkeys.
    pub passkeys: Vec<PasskeyDetail>,
    /// Encrypted file attachments (metadata only; bytes stay in native Rust).
    pub attachments: Vec<AttachmentSummary>,
    /// Non-secret SSH key metadata (private key stays strictly inside Rust; ADR-0006).
    pub ssh_key: Option<SshKeySummary>,
    pub conflict: bool,
    /// The revision it was read at, which an edit names: an edit of an item
    /// that changed since is refused.
    pub revision: String,
}

/// Who asks for a passkey.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyCaller {
    /// A page, shown by a browser this app trusts to say which page it shows
    /// (Android checked it against the list): the page's origin as Android
    /// gave it, which may end in `/`, and, if the browser made the client
    /// data, its hash, which is then signed as it is.
    Page {
        origin: String,
        client_data_hash: Option<Vec<u8>>,
    },
    /// An app, by the SHA-256 of its signing certificate. Its client data is
    /// made here, with the app's own origin, whatever hash it sent: an app
    /// that is not a trusted browser cannot speak for a site.
    App { certificate_sha256: Vec<u8> },
}

/// Whether the owner is to be verified, as the site asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyVerification {
    /// The site refuses an answer without it.
    Required,
    /// The site wants it: the owner is verified when the phone can.
    Preferred,
    /// The site does not want it.
    Discouraged,
}

impl From<osm_vault_core::passkey::UserVerification> for PasskeyVerification {
    fn from(verification: osm_vault_core::passkey::UserVerification) -> Self {
        use osm_vault_core::passkey::UserVerification;
        match verification {
            UserVerification::Required => Self::Required,
            UserVerification::Preferred => Self::Preferred,
            UserVerification::Discouraged => Self::Discouraged,
        }
    }
}

impl From<PasskeyVerification> for osm_vault_core::passkey::UserVerification {
    fn from(verification: PasskeyVerification) -> Self {
        match verification {
            PasskeyVerification::Required => Self::Required,
            PasskeyVerification::Preferred => Self::Preferred,
            PasskeyVerification::Discouraged => Self::Discouraged,
        }
    }
}

/// A site's request to make a passkey as iOS gives it: fields already parsed
/// by `AuthenticationServices`, with `client_data_hash` from the system.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IosPasskeyRegistrationRequest {
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub client_data_hash: Vec<u8>,
    /// COSE algorithm identifiers the site accepts; empty stands for the
    /// defaults, of which ES256 (-7) is one.
    pub algorithms: Vec<i64>,
    /// Credential IDs the site already holds for this account (iOS 18+).
    pub exclude_credential_ids: Vec<Vec<u8>>,
    pub verification: PasskeyVerification,
}

/// What iOS's `ASPasskeyRegistrationCredential` needs after making a passkey.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IosPasskeyRegistration {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// A site's request to sign in with a passkey as iOS gives it: fields already
/// parsed by `AuthenticationServices`, with `client_data_hash` from the system.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IosPasskeyAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    /// Credential IDs the site accepts; empty means any discoverable passkey for `rp_id`.
    pub allowed_credential_ids: Vec<Vec<u8>>,
    pub verification: PasskeyVerification,
}

/// What iOS's `ASPasskeyAssertionCredential` needs after signing an assertion.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IosPasskeyAssertion {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A site's request to make a passkey, as the owner is asked about it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCreation {
    /// The site it is for.
    pub rp_id: String,
    /// The site's name for itself, as it gave it: not checked.
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub verification: PasskeyVerification,
    /// The logins of that site it may be added to instead of a new one:
    /// those whose address is on the site, or under it, and not in
    /// conflict.
    pub logins: Vec<ItemSummary>,
}

/// A site's request to sign in, as the owner is asked about it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PasskeySignIn {
    pub rp_id: String,
    pub verification: PasskeyVerification,
    /// The passkeys the vault holds for the site, of those it takes.
    pub passkeys: Vec<PasskeyChoice>,
}

/// A passkey a site may be signed in to with, and the login it is on.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyChoice {
    pub item_id: String,
    pub title: String,
    pub credential_id: String,
    pub user_name: String,
    pub user_display_name: String,
}

/// An edit that met a change made elsewhere, put on top of the item as it
/// is now (see [`Device::rebase_edit`]).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RebasedEdit {
    /// The owner's changes on top of the item as it is now.
    pub draft: ItemDraft,
    /// The revision the item is at now, which saving the draft names.
    pub revision: String,
    /// What changed elsewhere since the edit began, by field name only.
    pub changed_elsewhere: Vec<String>,
}

/// A card's fields as its page shows them. Its number and security code
/// are not here: only the number's last four digits and whether each is
/// set. `Device::field` gives one to copy, by its name (`Number`,
/// `Security code`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CardDetail {
    pub cardholder: String,
    pub expiry_month: String,
    pub expiry_year: String,
    /// As stored; empty for none.
    pub brand: String,
    pub number_ending: Option<String>,
    pub has_number: bool,
    pub has_security_code: bool,
}

impl CardDetail {
    fn of(item: &osm_vault_core::Item) -> Self {
        use osm_vault_core::card;
        let field = |name: &str| item.custom_fields.get(name).cloned().unwrap_or_default();
        let number = item.custom_fields.get(card::NUMBER);
        Self {
            cardholder: field(card::CARDHOLDER),
            expiry_month: field(card::EXPIRY_MONTH),
            expiry_year: field(card::EXPIRY_YEAR),
            brand: field(card::BRAND),
            number_ending: number.and_then(|number| card::ending(number)),
            has_number: number.is_some(),
            has_security_code: item.custom_fields.contains_key(card::SECURITY_CODE),
        }
    }
}

/// What the owner writes into a card's fields. A number or a security code
/// of `None` keeps what the card has, and an empty one removes it. A brand
/// of `None` is the one a new number names, or else the one the card has.
/// The card's other fields are left as they are.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardDraft {
    pub cardholder: String,
    pub expiry_month: String,
    pub expiry_year: String,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub security_code: Option<String>,
}

impl CardDraft {
    /// This draft, made from the card as it was at `read`, put on top of
    /// the card as it is now, as [`ItemDraft::rebased`] does.
    fn rebased(self, read: &osm_vault_core::Item, now: &osm_vault_core::Item) -> CardDraft {
        use osm_vault_core::card;
        let field = |item: &osm_vault_core::Item, name: &str| {
            item.custom_fields.get(name).cloned().unwrap_or_default()
        };
        let pick = |mine: String, name: &str| {
            if mine != field(read, name) {
                mine
            } else {
                field(now, name)
            }
        };
        CardDraft {
            cardholder: pick(self.cardholder.trim().to_owned(), card::CARDHOLDER),
            expiry_month: pick(self.expiry_month, card::EXPIRY_MONTH),
            expiry_year: pick(self.expiry_year, card::EXPIRY_YEAR),
            brand: self.brand,
            number: self.number,
            security_code: self.security_code,
        }
    }
}

impl From<CardDraft> for osm_vault_core::card::CardChange {
    fn from(draft: CardDraft) -> Self {
        // Moved, not copied: the change wipes them when it goes.
        Self {
            cardholder: Some(draft.cardholder),
            number: draft.number,
            expiry_month: Some(draft.expiry_month),
            expiry_year: Some(draft.expiry_year),
            security_code: draft.security_code,
            brand: draft.brand,
        }
    }
}

/// An identity's fields as its page shows them. Sensitive government ID
/// numbers (`Social security number`, `Passport number`, `License number`)
/// are not here: only whether each is set. `Device::field` gives one to
/// copy by its name.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IdentityDetail {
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
    pub has_ssn: bool,
    pub has_passport_number: bool,
    pub has_license_number: bool,
}

impl IdentityDetail {
    fn of(item: &osm_vault_core::Item) -> Self {
        use osm_vault_core::identity;
        let field = |name: &str| item.custom_fields.get(name).cloned().unwrap_or_default();
        Self {
            title_prefix: field(identity::TITLE),
            first_name: field(identity::FIRST_NAME),
            middle_name: field(identity::MIDDLE_NAME),
            last_name: field(identity::LAST_NAME),
            company: field(identity::COMPANY),
            email: field(identity::EMAIL),
            phone: field(identity::PHONE),
            address1: field(identity::ADDRESS_1),
            address2: field(identity::ADDRESS_2),
            address3: field(identity::ADDRESS_3),
            city: field(identity::CITY),
            state: field(identity::STATE),
            postal_code: field(identity::POSTAL_CODE),
            country: field(identity::COUNTRY),
            has_ssn: item.custom_fields.contains_key(identity::SSN),
            has_passport_number: item.custom_fields.contains_key(identity::PASSPORT_NUMBER),
            has_license_number: item.custom_fields.contains_key(identity::LICENSE_NUMBER),
        }
    }
}

/// What the owner writes into an identity's fields. A government ID number
/// of `None` keeps what the identity has, and an empty one removes it. Any
/// other custom fields on the item are left untouched.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityDraft {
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
    pub ssn: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

impl IdentityDraft {
    fn wipe(&mut self) {
        use zeroize::Zeroize;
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
        if let Some(value) = self.ssn.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.passport_number.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.license_number.as_mut() {
            value.zeroize();
        }
    }

    fn rebased(self, read: &osm_vault_core::Item, now: &osm_vault_core::Item) -> IdentityDraft {
        use osm_vault_core::identity;
        let field = |item: &osm_vault_core::Item, name: &str| {
            item.custom_fields.get(name).cloned().unwrap_or_default()
        };
        let pick = |mine: String, name: &str| {
            let trimmed = mine.trim();
            if trimmed != field(read, name) {
                trimmed.to_owned()
            } else {
                field(now, name)
            }
        };
        IdentityDraft {
            title_prefix: pick(self.title_prefix, identity::TITLE),
            first_name: pick(self.first_name, identity::FIRST_NAME),
            middle_name: pick(self.middle_name, identity::MIDDLE_NAME),
            last_name: pick(self.last_name, identity::LAST_NAME),
            company: pick(self.company, identity::COMPANY),
            email: pick(self.email, identity::EMAIL),
            phone: pick(self.phone, identity::PHONE),
            address1: pick(self.address1, identity::ADDRESS_1),
            address2: pick(self.address2, identity::ADDRESS_2),
            address3: pick(self.address3, identity::ADDRESS_3),
            city: pick(self.city, identity::CITY),
            state: pick(self.state, identity::STATE),
            postal_code: pick(self.postal_code, identity::POSTAL_CODE),
            country: pick(self.country, identity::COUNTRY),
            ssn: self.ssn,
            passport_number: self.passport_number,
            license_number: self.license_number,
        }
    }
}

impl From<IdentityDraft> for osm_vault_core::identity::IdentityChange {
    fn from(draft: IdentityDraft) -> Self {
        Self {
            title_prefix: Some(draft.title_prefix),
            first_name: Some(draft.first_name),
            middle_name: Some(draft.middle_name),
            last_name: Some(draft.last_name),
            company: Some(draft.company),
            email: Some(draft.email),
            phone: Some(draft.phone),
            address1: Some(draft.address1),
            address2: Some(draft.address2),
            address3: Some(draft.address3),
            city: Some(draft.city),
            state: Some(draft.state),
            postal_code: Some(draft.postal_code),
            country: Some(draft.country),
            ssn: draft.ssn,
            passport_number: draft.passport_number,
            license_number: draft.license_number,
        }
    }
}

/// One extra custom field on an item draft. `value: None` keeps the stored
/// value for `name`; `Some(v)` sets or replaces it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CustomFieldDraft {
    pub name: String,
    pub value: Option<String>,
}

impl std::fmt::Debug for CustomFieldDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomFieldDraft")
            .field("name", &"[REDACTED]")
            .field("has_value", &self.value.is_some())
            .finish()
    }
}

/// Bounds on extra custom fields submitted through [`ItemDraft`].
const MAX_CUSTOM_FIELDS: usize = 64;
const MAX_CUSTOM_FIELD_NAME_CHARS: usize = 128;
const MAX_CUSTOM_FIELD_VALUE_CHARS: usize = 8192;

fn is_canonical_field(kind: osm_vault_core::ItemKind, name: &str) -> bool {
    (kind == osm_vault_core::ItemKind::Card && osm_vault_core::card::CARD_FIELDS.contains(&name))
        || (kind == osm_vault_core::ItemKind::Identity
            && osm_vault_core::identity::IDENTITY_FIELDS.contains(&name))
}

/// What the owner writes into a login, a secure note, a card, or an
/// identity. A password, one-time code secret, sensitive card/identity
/// number, or custom field value of `None` keeps what the item has; an empty
/// password/TOTP/card/identity secret removes it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemDraft {
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub password: Option<String>,
    pub one_time_code_secret: Option<String>,
    pub card: Option<CardDraft>,
    pub identity: Option<IdentityDraft>,
    /// Extra custom fields beyond structured card/identity fields. `None`
    /// keeps stored custom fields untouched; `Some` sets the extra field set.
    pub custom_fields: Option<Vec<CustomFieldDraft>>,
}

impl std::fmt::Debug for ItemDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemDraft")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl ItemDraft {
    fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.title.zeroize();
        self.username.zeroize();
        self.url.zeroize();
        self.notes.zeroize();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        if let Some(password) = self.password.as_mut() {
            password.zeroize();
        }
        if let Some(secret) = self.one_time_code_secret.as_mut() {
            secret.zeroize();
        }
        if let Some(card) = self.card.as_mut() {
            card.cardholder.zeroize();
            card.expiry_month.zeroize();
            card.expiry_year.zeroize();
            if let Some(brand) = card.brand.as_mut() {
                brand.zeroize();
            }
            if let Some(number) = card.number.as_mut() {
                number.zeroize();
            }
            if let Some(code) = card.security_code.as_mut() {
                code.zeroize();
            }
        }
        if let Some(identity) = self.identity.as_mut() {
            identity.wipe();
        }
        if let Some(fields) = self.custom_fields.as_mut() {
            for field in fields.iter_mut() {
                field.name.zeroize();
                if let Some(value) = field.value.as_mut() {
                    value.zeroize();
                }
            }
            fields.clear();
        }
    }

    /// Validates extra custom field bounds, uniqueness, canonical collisions,
    /// and that every `value: None` entry already exists on `item`.
    fn validate_for(&self, item: &osm_vault_core::Item) -> Result<(), MobileError> {
        let Some(fields) = self.custom_fields.as_ref() else {
            return Ok(());
        };
        if fields.len() > MAX_CUSTOM_FIELDS {
            return Err(MobileError::InvalidItem {
                reason: format!("at most {MAX_CUSTOM_FIELDS} custom fields are allowed"),
            });
        }
        let target_kind: osm_vault_core::ItemKind = self.kind.into();
        let mut seen = std::collections::HashSet::with_capacity(fields.len());
        for field in fields {
            let name = field.name.trim();
            if name.is_empty() {
                return Err(MobileError::InvalidItem {
                    reason: "each custom field needs a name".into(),
                });
            }
            if name.chars().count() > MAX_CUSTOM_FIELD_NAME_CHARS {
                return Err(MobileError::InvalidItem {
                    reason: format!(
                        "each custom field name must be at most {MAX_CUSTOM_FIELD_NAME_CHARS} characters"
                    ),
                });
            }
            if !seen.insert(name) {
                return Err(MobileError::InvalidItem {
                    reason: "custom field names must be unique".into(),
                });
            }
            if is_canonical_field(target_kind, name) {
                let section = if target_kind == osm_vault_core::ItemKind::Card {
                    "card"
                } else {
                    "identity"
                };
                return Err(MobileError::InvalidItem {
                    reason: format!("use the {section} section for that field"),
                });
            }
            match field.value.as_ref() {
                Some(value) if value.chars().count() > MAX_CUSTOM_FIELD_VALUE_CHARS => {
                    return Err(MobileError::InvalidItem {
                        reason: format!(
                            "each custom field value must be at most {MAX_CUSTOM_FIELD_VALUE_CHARS} characters"
                        ),
                    });
                }
                None if !item.custom_fields.contains_key(name) => {
                    return Err(MobileError::InvalidItem {
                        reason: "each new custom field needs a value".into(),
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Writes the draft over `item`, keeping what the draft leaves alone.
    /// Its values move into the item, which wipes them when it goes; what
    /// is left over is wiped here. (A record cannot wipe itself: the
    /// bindings move its fields out.)
    /// This draft, made from the item as it was at `read`, put on top of
    /// the item as it is now: each field the draft changed takes the
    /// draft's value, and each it left takes the one it has now. A password
    /// or a one-time code secret the draft leaves (`None`) stays as it is
    /// now; none of the item's secrets is put into the draft.
    fn rebased(self, read: &osm_vault_core::Item, now: &osm_vault_core::Item) -> ItemDraft {
        fn pick<T: PartialEq>(mine: T, read: T, now: T) -> T {
            if mine != read {
                mine
            } else {
                now
            }
        }
        let title = pick(self.title.trim(), read.title.as_str(), now.title.as_str()).to_owned();
        let url = pick(self.url.trim(), read.url.as_str(), now.url.as_str()).to_owned();
        let mine_tags = osm_vault_core::normalize_tags(self.tags);
        let tags = pick(&mine_tags, &read.tags, &now.tags).clone();
        let custom_fields = self.custom_fields.map(|mine| {
            fn extra_names(item: &osm_vault_core::Item) -> std::collections::BTreeSet<&str> {
                item.custom_fields
                    .keys()
                    .map(String::as_str)
                    .filter(|name| !is_canonical_field(item.kind, name))
                    .collect()
            }
            let read_names = extra_names(read);
            let now_names = extra_names(now);
            let mut merged = Vec::with_capacity(mine.len());
            let mut seen = std::collections::BTreeSet::new();
            for field in mine {
                let trimmed = field.name.trim().to_owned();
                if field.value.is_some() || now_names.contains(trimmed.as_str()) {
                    seen.insert(trimmed.clone());
                    merged.push(CustomFieldDraft {
                        name: trimmed,
                        value: field.value,
                    });
                }
            }
            for added in now_names.difference(&read_names) {
                if !seen.contains(*added) {
                    merged.push(CustomFieldDraft {
                        name: (*added).to_owned(),
                        value: None,
                    });
                }
            }
            merged
        });
        ItemDraft {
            title,
            kind: pick(
                self.kind,
                ItemKind::from(read.kind),
                ItemKind::from(now.kind),
            ),
            username: pick(&self.username, &read.username, &now.username).clone(),
            url,
            notes: pick(&self.notes, &read.notes, &now.notes).clone(),
            favorite: pick(self.favorite, read.favorite, now.favorite),
            tags,
            password: self.password,
            one_time_code_secret: self.one_time_code_secret,
            card: self.card.map(|card| card.rebased(read, now)),
            identity: self.identity.map(|identity| identity.rebased(read, now)),
            custom_fields,
        }
    }

    fn apply_to(self, item: &mut osm_vault_core::Item) {
        use zeroize::Zeroize;

        let title = Zeroizing::new(self.title);
        let url = Zeroizing::new(self.url);
        item.title = title.trim().to_owned();
        item.kind = self.kind.into();
        item.username = self.username;
        item.url = url.trim().to_owned();
        item.notes = self.notes;
        item.favorite = self.favorite;
        item.tags = osm_vault_core::normalize_tags(self.tags);
        if let Some(password) = self.password {
            item.password = password;
        }
        if let Some(secret) = self.one_time_code_secret {
            let secret = Zeroizing::new(secret);
            item.totp_secret = (!secret.trim().is_empty()).then(|| secret.trim().to_owned());
        }
        if let Some(fields) = self.custom_fields {
            let mut canonical = std::collections::BTreeMap::new();
            let mut previous = std::collections::BTreeMap::new();
            for (name, value) in std::mem::take(&mut item.custom_fields) {
                if is_canonical_field(item.kind, &name) {
                    canonical.insert(name, value);
                } else {
                    previous.insert(name, value);
                }
            }
            item.custom_fields = canonical;
            for mut field in fields {
                let name = field.name.trim().to_owned();
                field.name.zeroize();
                if name.is_empty() || is_canonical_field(item.kind, &name) {
                    if let Some(mut v) = field.value.take() {
                        v.zeroize();
                    }
                    continue;
                }
                if let Some(value) = field.value.take() {
                    item.custom_fields.insert(name, value);
                } else if let Some(existing) = previous.remove(&name) {
                    item.custom_fields.insert(name, existing);
                }
            }
            for (mut name, mut value) in previous {
                name.zeroize();
                value.zeroize();
            }
        }
        if let Some(change) = self.card.map(osm_vault_core::card::CardChange::from) {
            if item.kind == osm_vault_core::ItemKind::Card {
                change.apply_to(item);
            }
        }
        if let Some(change) = self
            .identity
            .map(osm_vault_core::identity::IdentityChange::from)
        {
            if item.kind == osm_vault_core::ItemKind::Identity {
                change.apply_to(item);
            }
        }
    }
}

/// Wipes an [`ItemDraft`]'s secret fields on drop unless taken by the caller.
/// Keeps `ItemDraft` itself free of `Drop` so UniFFI record bindings can still
/// move fields out of it without ABI changes.
pub(crate) struct DraftGuard(Option<ItemDraft>);

impl DraftGuard {
    pub(crate) fn new(draft: ItemDraft) -> Self {
        Self(Some(draft))
    }

    pub(crate) fn as_ref(&self) -> &ItemDraft {
        self.0.as_ref().expect("draft not yet taken")
    }

    pub(crate) fn take(mut self) -> ItemDraft {
        self.0.take().expect("draft not yet taken")
    }
}

impl Drop for DraftGuard {
    fn drop(&mut self) {
        if let Some(mut draft) = self.0.take() {
            draft.wipe();
        }
    }
}

impl ItemKind {
    /// Whether a phone edits items of this kind.
    fn editable_here(self) -> bool {
        matches!(
            self,
            Self::Login | Self::SecureNote | Self::Card | Self::Identity
        )
    }
}

impl From<ItemKind> for osm_vault_core::ItemKind {
    fn from(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Login => Self::Login,
            ItemKind::SecureNote => Self::SecureNote,
            ItemKind::Identity => Self::Identity,
            ItemKind::Card => Self::Card,
        }
    }
}

/// What a card's number says while it is typed, for the editor: the brand
/// its digits name, and whether it passes the check its last digit is for
/// (Luhn), which catches a mistyped digit. Which brand is stored is decided
/// when the card is saved.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CardNumberCheck {
    pub brand: Option<String>,
    /// It has the length of a card's number, so the check means something.
    pub complete: bool,
    pub passes: bool,
}

/// Non-secret summary of a FIDO CXF 1.0 portable export written to disk.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CxfExportSummary {
    pub items: u32,
    pub logins: u32,
    pub notes: u32,
    pub cards: u32,
    pub identities: u32,
    pub passkeys: u32,
    pub skipped_passkeys: u32,
}

/// Non-secret summary of an encrypted `.osmbackup` archive written and verified on disk.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct BackupExportSummary {
    /// Archive format version (`4` JSON without attachments, or `5` streaming binary with attachments).
    pub format_version: u32,
    pub items: u32,
    pub revisions: u32,
    pub held: u32,
    pub attachments: u32,
}

/// Non-secret result of read-only cryptographic verification of an `.osmbackup` file (v4 or v5).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct BackupVerificationSummary {
    pub file_name: String,
    pub format_version: u32,
    pub items: u32,
    pub revisions: u32,
    pub held: u32,
    pub attachments: u32,
    pub matches_active_vault: bool,
}

/// An entry in an imported export file that was skipped, with why. No secret.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ImportWarning {
    pub row: u32,
    pub message: String,
}

/// What a FIDO CXF 1.0 import would add, shown before the owner confirms. No secret.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CxfImportSummary {
    pub file: String,
    pub items: u32,
    pub logins: u32,
    pub notes: u32,
    pub cards: u32,
    pub identities: u32,
    pub passkeys: u32,
    /// Items with the same kind, website, and username as one already in the vault;
    /// added as items of their own all the same.
    pub already: u32,
    pub warnings: Vec<ImportWarning>,
}

/// A short-lived one-time code with its time step and remaining seconds.
/// Never carries the underlying TOTP secret.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct OneTimeCode {
    pub code: String,
    pub period: u32,
    pub remaining_seconds: u32,
}

impl std::fmt::Debug for OneTimeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneTimeCode")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_seconds", &self.remaining_seconds)
            .finish()
    }
}

/// Whether `text` is a supported `otpauth://totp/...` URI (as scanned from a QR code).
#[uniffi::export]
pub fn is_valid_totp_uri(text: String) -> bool {
    let text = Zeroizing::new(text);
    let trimmed = text.trim();
    trimmed.starts_with("otpauth://totp/") && osm_vault_core::validate_totp_input(trimmed).is_ok()
}

#[uniffi::export]
pub fn check_card_number(number: String) -> CardNumberCheck {
    use osm_vault_core::card;
    let number = Zeroizing::new(number);
    CardNumberCheck {
        brand: card::brand_of(&number).map(str::to_owned),
        complete: card::has_card_length(&number),
        passes: card::passes_check(&number),
    }
}

/// Whether a site's request for a passkey is one this app answers, for
/// `caller`, without the vault: read and checked as
/// [`Device::passkey_creation`] (when `creating`) or
/// [`Device::passkey_sign_in`] read and check it. For offering this app, or
/// leaving the request to others, while the vault is locked.
#[uniffi::export]
pub fn check_passkey_request(
    options: String,
    caller: PasskeyCaller,
    creating: bool,
) -> Result<(), MobileError> {
    use osm_vault_core::passkey::{Registering, Signing};
    let asking = runtime::Asking::of(&caller)?;
    if creating {
        Registering::from_options(&options, asking.page.as_ref())?;
    } else {
        Signing::from_options(&options, asking.page.as_ref())?;
    }
    Ok(())
}

/// What the generator makes: `length` characters, at least one of each
/// kind chosen, the look-alikes (l I 1 O 0) left out if asked, as the
/// shared code's `PasswordPolicy` says.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PasswordOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_look_alike: bool,
}

/// The generator's choice until the owner makes one: the shared code's.
#[uniffi::export]
pub fn default_password_options() -> PasswordOptions {
    let policy = osm_vault_core::PasswordPolicy::default();
    PasswordOptions {
        length: policy.length as u32,
        lowercase: policy.lowercase,
        uppercase: policy.uppercase,
        digits: policy.digits,
        symbols: policy.symbols,
        avoid_look_alike: policy.avoid_look_alike,
    }
}

/// A new password as `options` asks, from the shared code's generator, as
/// the desktop app makes them; refused with no kind chosen, or a length
/// below the number of kinds or above 1024.
#[uniffi::export]
pub fn generate_password(options: PasswordOptions) -> Result<String, MobileError> {
    let policy = osm_vault_core::PasswordPolicy {
        length: options.length as usize,
        lowercase: options.lowercase,
        uppercase: options.uppercase,
        digits: options.digits,
        symbols: options.symbols,
        avoid_look_alike: options.avoid_look_alike,
    };
    osm_vault_core::generate_password(&policy).map_err(Into::into)
}

/// What the passphrase generator makes: `words` random words (3 to 12) from
/// the built-in 1,024-word list joined by `separator` (`-`, `.`, `_`, ` `, or
/// empty), optionally capitalized and with one random digit.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PassphraseOptions {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

/// The passphrase generator's default choice: the shared code's.
#[uniffi::export]
pub fn default_passphrase_options() -> PassphraseOptions {
    let policy = osm_vault_core::PassphrasePolicy::default();
    PassphraseOptions {
        words: policy.words as u32,
        separator: policy.separator,
        capitalize: policy.capitalize,
        include_number: policy.include_number,
    }
}

/// A new multi-word passphrase from the shared code's 1,024-word generator.
#[uniffi::export]
pub fn generate_passphrase(options: PassphraseOptions) -> Result<String, MobileError> {
    let policy = osm_vault_core::PassphrasePolicy {
        words: options.words as usize,
        separator: options.separator,
        capitalize: options.capitalize,
        include_number: options.include_number,
    };
    osm_vault_core::generate_passphrase(&policy).map_err(Into::into)
}

/// What fills a login form: given only when the owner chose the login, and
/// for a page only when the login is for exactly its origin.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for FillCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FillCredentials { .. }")
    }
}

/// What fills a card form: the card's fields, given only when the owner
/// chose the card. A card belongs to no site, so it may go to any app or
/// page that asks; what it does not have is empty.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardFill {
    pub cardholder: String,
    /// Its digits only, as the card keeps it.
    pub number: String,
    pub expiry_month: String,
    pub expiry_year: String,
    pub security_code: String,
}

impl std::fmt::Debug for CardFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardFill { .. }")
    }
}

/// What fills an identity contact/address form on a phone: ONLY non-secret
/// contact and address fields. Government identification numbers (SSN,
/// passport, license) are never included here.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityFill {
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

impl std::fmt::Debug for IdentityFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityFill { .. }")
    }
}

/// A login that what a form submitted could be saved into: one that form
/// could be filled with, under the username it had.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SaveCandidate {
    pub id: String,
    pub title: String,
    pub username: String,
    /// The revision it was read at, which the update names.
    pub revision: String,
    /// It has the form's password already: there is nothing to save.
    pub has_this_password: bool,
}

/// One version of an item, as its history shows it: what it changed, by
/// field name, and what it held that may be shown. No secret.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct HistoryEntry {
    pub revision: String,
    /// It deleted the item.
    pub deleted: bool,
    /// It is one of the item's current versions.
    pub current: bool,
    /// It made the item.
    pub first: bool,
    /// It settled a conflict between versions.
    pub merged: bool,
    pub title: String,
    pub username: String,
    pub url: String,
    /// The fields it changed from the version it followed.
    pub changed: Vec<String>,
    /// The first eight hex digits of the device that made it.
    pub device: String,
    pub this_device: bool,
    /// When it was saved, by that device's clock, in seconds since 1970;
    /// none for a version that does not say.
    pub saved_at: Option<u64>,
}

/// An item deleted on every device that has it, as it was before. No secret.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeletedEntry {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub username: String,
    pub url: String,
    /// The version before the deletion, which a restore brings back.
    pub last: String,
    /// The deletions, which a restore follows.
    pub heads: Vec<String>,
    /// The first eight hex digits of the device that deleted it.
    pub device: String,
    pub this_device: bool,
    /// When, by that device's clock, in seconds since 1970, if it says.
    pub deleted_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SyncState {
    /// Not taking part: the app is in the background, or never went online.
    Offline,
    Idle,
    Syncing,
    Synced,
    Error,
    Removed,
}

/// How this device stands with the others: honest about when it last
/// heard from them, since a phone is often away.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SyncStatus {
    pub state: SyncState,
    /// The other members this device knows an address for.
    pub members: u32,
    /// When a sync last finished, in seconds since the Unix epoch.
    pub last_synced_at: Option<u64>,
    /// Received changes waiting to be verified at the next unlock.
    pub pending: u32,
    pub message: Option<String>,
}

/// One device of a vault, kept in a folder of the app's own.
#[derive(uniffi::Object)]
pub struct Device {
    tokio: tokio::runtime::Runtime,
    inner: Arc<Runtime>,
}

/// The port this device accepts its vault's members on, if it is free.
pub const SYNC_PORT: u16 = 47_820;

#[uniffi::export]
impl Device {
    /// Opens the device whose files are in `folder`, making the folder if
    /// it is new. A vault file there that cannot be opened is reported.
    /// `keystore` seals this device's network key.
    #[uniffi::constructor]
    pub fn open(
        folder: String,
        keystore: Arc<dyn PhoneKeystore>,
    ) -> Result<Arc<Self>, MobileError> {
        Self::open_with_keystore(
            PathBuf::from(folder),
            SYNC_PORT,
            Arc::new(ForeignKeystore(keystore)),
        )
        .map(Arc::new)
    }

    pub fn state(&self) -> DeviceState {
        self.tokio.block_on(self.inner.state())
    }

    pub fn unlock(&self, password: String) -> Result<(), MobileError> {
        let password = Zeroizing::new(password);
        self.tokio.block_on(self.inner.unlock(&password))
    }

    /// Unlocks with `password` (running Argon2id once) and returns the 32-byte
    /// derived password-wrapping key for hardware biometric storage (Android
    /// Keystore / iOS Keychain), avoiding both plaintext password persistence
    /// and repeated Argon2id work on subsequent biometric unlocks.
    pub fn unlock_for_biometric(&self, password: String) -> Result<Vec<u8>, MobileError> {
        let password = Zeroizing::new(password);
        self.tokio
            .block_on(self.inner.unlock_for_biometric(&password))
    }

    /// Unlocks using a 32-byte password-wrapping key previously returned by
    /// [`Device::unlock_for_biometric`] and unwrapped by hardware biometric
    /// authentication, skipping Argon2id while preserving full offline
    /// Argon2id protection of the vault file.
    pub fn unlock_with_key(&self, wrapping_key: Vec<u8>) -> Result<(), MobileError> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        self.tokio
            .block_on(self.inner.unlock_with_key(&wrapping_key))
    }

    pub fn lock(&self) {
        self.tokio.block_on(self.inner.lock())
    }

    /// Makes `new_password` the one that unlocks this device's vault from
    /// now on, given the current one, while the vault is unlocked. The new
    /// one needs at least 12 characters. A wrong current password changes
    /// nothing. The vault's other devices keep their own passwords.
    pub fn change_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), MobileError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        self.tokio
            .block_on(self.inner.change_password(&current_password, &new_password))
    }

    /// Whether an unlock found records taken out of the vault's file or
    /// changed in it (an item, an edit, or a device's keys), and the owner
    /// has not yet confirmed seeing it. What is gone comes back from the
    /// vault's other devices at the next sync. False while locked.
    pub fn rows_changed(&self) -> bool {
        self.tokio.block_on(self.inner.rows_changed())
    }

    /// The owner has seen that records were taken out: stop saying so.
    pub fn confirm_rows_changed(&self) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.confirm_rows_changed())
    }

    pub fn items(&self) -> Result<Vec<ItemSummary>, MobileError> {
        self.tokio.block_on(self.inner.items())
    }

    /// Which logins hold a weak password or share one, judged now.
    pub fn password_health(&self) -> Result<PasswordHealth, MobileError> {
        self.tokio.block_on(self.inner.password_health())
    }

    /// Starts an opt-in HIBP k-Anonymity check for the unlocked vault, returning
    /// only randomized, deduplicated 5-character SHA-1 prefixes. Suffixes stay
    /// inside Rust and are cleared immediately if the vault locks.
    pub fn start_breach_check(&self) -> Result<BreachCheckPlan, MobileError> {
        self.tokio.block_on(self.inner.start_breach_check())
    }

    /// Matches fetched HIBP `/range/{prefix}` response bodies against the
    /// active in-memory plan and immediately clears the plan.
    pub fn finish_breach_check(
        &self,
        ranges: std::collections::HashMap<String, String>,
    ) -> Result<BreachCheckReport, MobileError> {
        self.tokio.block_on(self.inner.finish_breach_check(ranges))
    }

    /// Discards any in-flight HIBP k-Anonymity plan.
    pub fn cancel_breach_check(&self) {
        self.tokio.block_on(self.inner.cancel_breach_check())
    }

    pub fn item(&self, id: String) -> Result<ItemDetail, MobileError> {
        self.tokio.block_on(self.inner.item(&id))
    }

    /// The item's password, to copy or fill.
    pub fn password(&self, id: String) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.password(&id))
    }

    /// The item's current one-time code.
    pub fn one_time_code(&self, id: String) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.one_time_code(&id))
    }

    /// The item's current one-time code together with its period and remaining seconds.
    pub fn one_time_code_with_ttl(&self, id: String) -> Result<OneTimeCode, MobileError> {
        self.tokio.block_on(self.inner.one_time_code_with_ttl(&id))
    }

    /// The value of one of the item's other fields, by a name `fields`
    /// gave, to copy.
    pub fn field(&self, id: String, name: String) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.field(&id, &name))
    }

    /// Reads and checks a site's request to make a passkey
    /// (`PublicKeyCredentialCreationOptionsJSON`), for [`caller`], and says
    /// what the owner is to be asked. Refused with
    /// [`MobileError::PasskeyRefused`] if it is not one this app answers.
    pub fn passkey_creation(
        &self,
        options: String,
        caller: PasskeyCaller,
    ) -> Result<PasskeyCreation, MobileError> {
        self.tokio
            .block_on(self.inner.passkey_creation(&options, &caller))
    }

    /// Makes the passkey a site asked for, once the owner chose to save it:
    /// on the login `into`, or else on a new login for the site. `verified`
    /// says the owner was verified in this request. Refused with
    /// [`MobileError::PasskeyExists`] if the vault holds one the site says
    /// it has, and with [`MobileError::NotVerified`] if the site requires
    /// verification and the owner was not. Gives the
    /// `RegistrationResponseJSON` for the site.
    pub fn create_passkey(
        &self,
        options: String,
        caller: PasskeyCaller,
        verified: bool,
        into: Option<String>,
    ) -> Result<String, MobileError> {
        self.tokio.block_on(
            self.inner
                .create_passkey(&options, &caller, verified, into.as_deref()),
        )
    }

    /// Reads and checks a site's request to sign in
    /// (`PublicKeyCredentialRequestOptionsJSON`), for [`caller`], and names
    /// the passkeys the vault holds for it.
    pub fn passkey_sign_in(
        &self,
        options: String,
        caller: PasskeyCaller,
    ) -> Result<PasskeySignIn, MobileError> {
        self.tokio
            .block_on(self.inner.passkey_sign_in(&options, &caller))
    }

    /// Signs in to the site with the passkey `credential_id` of the login
    /// `item_id`, which the owner chose. `verified` as for
    /// [`Device::create_passkey`]. Gives the `AuthenticationResponseJSON`
    /// for the site.
    pub fn sign_in_with_passkey(
        &self,
        options: String,
        caller: PasskeyCaller,
        item_id: String,
        credential_id: String,
        verified: bool,
    ) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.sign_in_with_passkey(
            &options,
            &caller,
            &item_id,
            &credential_id,
            verified,
        ))
    }

    /// Reads and checks an iOS `ASPasskeyCredentialRequest` to make a passkey,
    /// and says what the owner is to be asked. Refused with
    /// [`MobileError::PasskeyRefused`] if it is not one this app answers.
    pub fn ios_passkey_creation(
        &self,
        request: IosPasskeyRegistrationRequest,
    ) -> Result<PasskeyCreation, MobileError> {
        self.tokio
            .block_on(self.inner.ios_passkey_creation(request))
    }

    /// Makes the passkey an iOS request asked for, once the owner chose to
    /// save it: on the login `into`, or else on a new login for the site.
    /// `verified` says the owner was verified in this request. Refused with
    /// [`MobileError::PasskeyExists`] if the vault holds an excluded credential
    /// and with [`MobileError::NotVerified`] if the site requires verification
    /// and the owner was not.
    pub fn ios_create_passkey(
        &self,
        request: IosPasskeyRegistrationRequest,
        verified: bool,
        into: Option<String>,
    ) -> Result<IosPasskeyRegistration, MobileError> {
        self.tokio.block_on(
            self.inner
                .ios_create_passkey(request, verified, into.as_deref()),
        )
    }

    /// Reads and checks an iOS passkey assertion request, and names the
    /// passkeys the vault holds for the site.
    pub fn ios_passkey_sign_in(
        &self,
        request: IosPasskeyAssertionRequest,
    ) -> Result<PasskeySignIn, MobileError> {
        self.tokio.block_on(self.inner.ios_passkey_sign_in(request))
    }

    /// Signs an iOS passkey assertion over `request.client_data_hash` using
    /// the passkey `credential_id` of login `item_id` chosen by the owner.
    pub fn ios_sign_in_with_passkey(
        &self,
        request: IosPasskeyAssertionRequest,
        item_id: String,
        credential_id: String,
        verified: bool,
    ) -> Result<IosPasskeyAssertion, MobileError> {
        self.tokio.block_on(self.inner.ios_sign_in_with_passkey(
            request,
            &item_id,
            &credential_id,
            verified,
        ))
    }

    /// The logins `requester` is offered for a form that `asks` for them:
    /// for a page, those saved for its origins; for an app, those the owner
    /// chose for it, and apart from them, the logins of the sites its links
    /// were verified for; for no one named, none. For a code alone, only
    /// logins with a one-time code.
    pub fn offer(&self, requester: Requester, asks: Asks) -> Result<Offer, MobileError> {
        self.tokio.block_on(self.inner.offer(&requester, asks))
    }

    /// What fills the form `requester` shows from the login `id`, of what
    /// it `asks` for: for a page, only a login saved for its origins; for
    /// an app, only one the owner chose for it ([`MobileError::NotChosen`]
    /// otherwise); for no one named, nothing. A form that asks for a code
    /// with the password is filled without one when the login has none.
    pub fn fill(
        &self,
        requester: Requester,
        id: String,
        asks: Asks,
    ) -> Result<Filled, MobileError> {
        self.tokio
            .block_on(self.inner.fill(&requester, &id, asks, false))
    }

    /// As [`Device::fill`], for a login the owner chose on this phone's
    /// screen just now, for an app or a requester that names no one: it may
    /// be any login, and for an app it is remembered, to be offered to that
    /// app from now on. A page is still filled only the logins for its
    /// origins.
    pub fn fill_chosen(
        &self,
        requester: Requester,
        id: String,
        asks: Asks,
    ) -> Result<Filled, MobileError> {
        self.tokio
            .block_on(self.inner.fill(&requester, &id, asks, true))
    }

    /// Every login a form that `asks` could be filled with (for a code
    /// alone, those with a one-time code), for the owner to choose one from
    /// on this phone's screen for an app or a requester that names no one,
    /// with [`Device::fill_chosen`].
    pub fn logins_to_choose(&self, asks: Asks) -> Result<Vec<ItemSummary>, MobileError> {
        self.tokio.block_on(self.inner.logins_to_choose(asks))
    }

    /// The cards a card form is offered: every card not in conflict, for
    /// any app or page.
    pub fn offer_cards(&self) -> Result<Vec<ItemSummary>, MobileError> {
        self.tokio.block_on(self.inner.offer_cards())
    }

    /// The fields of the card the owner chose for a card form, in an app or
    /// on a page; refused for an item that is not a card, and for a card two
    /// devices changed at once, until a computer settles which version is
    /// meant.
    pub fn fill_card(&self, id: String) -> Result<CardFill, MobileError> {
        self.tokio.block_on(self.inner.fill_card(&id))
    }

    /// The identities an identity contact/address form is offered: every
    /// identity not in conflict, for any app or page.
    pub fn offer_identities(&self) -> Result<Vec<ItemSummary>, MobileError> {
        self.tokio.block_on(self.inner.offer_identities())
    }

    /// Non-secret contact and address fields of the identity the owner chose;
    /// government ID numbers (SSN, passport, license) are never included.
    /// Refused for non-identity items and conflicted identities.
    pub fn fill_identity(&self, id: String) -> Result<IdentityFill, MobileError> {
        self.tokio.block_on(self.inner.fill_identity(&id))
    }

    /// For saving what a form of `requester` submitted: the logins it could
    /// go into, which are those the form could be filled with (and for a
    /// requester that names no one, none), with the form's `username`
    /// (every one, if the form had none), not in conflict; and whether each
    /// has the form's `password` already.
    pub fn save_candidates_for(
        &self,
        requester: Requester,
        username: String,
        password: String,
    ) -> Result<Vec<SaveCandidate>, MobileError> {
        let password = Zeroizing::new(password);
        self.tokio.block_on(
            self.inner
                .save_candidates_for(&requester, &username, &password),
        )
    }

    /// Changes only the password of the login `id`, as read at `revision`,
    /// to the one a form of `requester` submitted under `username`; refused
    /// unless the login is one of [`Device::save_candidates_for`]
    /// ([`MobileError::NotForThisForm`]), or if it changed since. Online,
    /// it syncs at once.
    pub fn update_saved(
        &self,
        requester: Requester,
        id: String,
        revision: String,
        username: String,
        password: String,
    ) -> Result<(), MobileError> {
        self.tokio.block_on(
            self.inner
                .update_saved(&requester, &id, &revision, &username, password),
        )
    }

    /// Saves what a form of `requester` submitted as a new login titled
    /// `title`, and returns its ID: for a page, saved for its first origin;
    /// for an app, with no address, and remembered for that app; for a
    /// requester that names no one, with no address. Online, it syncs at
    /// once.
    pub fn save_new(
        &self,
        requester: Requester,
        title: String,
        username: String,
        password: String,
    ) -> Result<String, MobileError> {
        self.tokio
            .block_on(self.inner.save_new(&requester, title, username, password))
    }

    /// Adds the logins an earlier build of the app kept as chosen for each
    /// app, by the app's key, to those this device keeps; what is here
    /// already stays. Once it returns, the app may forget its own copy.
    pub fn import_app_choices(
        &self,
        chosen: HashMap<String, Vec<String>>,
    ) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.import_app_choices(chosen))
    }

    /// Makes a login, a secure note, or a card from `draft`, and returns its ID.
    /// Online, it syncs at once.
    pub fn create_item(&self, draft: ItemDraft) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.create_item(draft))
    }

    /// Writes `draft` over the login or secure note `id`, as read at
    /// `revision`; refused if it changed since, or is in conflict.
    pub fn update_item(
        &self,
        id: String,
        revision: String,
        draft: ItemDraft,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.update_item(&id, &revision, draft))
    }

    /// For an edit of `id` read at `revision` that [`Device::update_item`]
    /// refused as changed elsewhere: `draft` put on top of the item as it
    /// is now, which the owner sees before saving it again at the revision
    /// given. Nothing is written.
    pub fn rebase_edit(
        &self,
        id: String,
        revision: String,
        draft: ItemDraft,
    ) -> Result<RebasedEdit, MobileError> {
        self.tokio
            .block_on(self.inner.rebase_edit(&id, &revision, draft))
    }

    /// Deletes the login or secure note `id`, as read at `revision`, on
    /// every device. Its earlier versions stay in the vault's history.
    pub fn delete_item(&self, id: String, revision: String) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.delete_item(&id, &revision))
    }

    /// Removes the passkey `credential_id` of the login `id`, as read at
    /// `revision`, on every device. Its key stays in the login's earlier
    /// versions, and in backups.
    pub fn remove_passkey(
        &self,
        id: String,
        revision: String,
        credential_id: String,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.remove_passkey(&id, &revision, &credential_id))
    }

    /// Every version of an item, newest first.
    pub fn history(&self, id: String) -> Result<Vec<HistoryEntry>, MobileError> {
        self.tokio.block_on(self.inner.history(&id))
    }

    /// The items deleted, most recently first.
    pub fn deleted_items(&self) -> Result<Vec<DeletedEntry>, MobileError> {
        self.tokio.block_on(self.inner.deleted_items())
    }

    /// Brings back what version `revision` of the login or secure note
    /// `id` held, or the item as it was before it was deleted, following
    /// its current versions `heads`, which the owner was shown. Refused for
    /// an identity or a card, and for an item in conflict. Online, it syncs
    /// at once.
    pub fn restore(
        &self,
        id: String,
        revision: String,
        heads: Vec<String>,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.restore(&id, &revision, &heads))
    }

    /// Removes a deleted item from "Recently deleted" across devices by
    /// writing a signed purge tombstone on top of `heads`. Signed history
    /// stays encrypted in the vault log and backups for sync integrity.
    pub fn dismiss_deleted(&self, id: String, heads: Vec<String>) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.dismiss_deleted(&id, &heads))
    }

    /// Removes every item currently in "Recently deleted" across devices and
    /// returns how many were dismissed.
    pub fn empty_trash(&self) -> Result<u32, MobileError> {
        self.tokio.block_on(self.inner.empty_trash())
    }

    /// Verifies `current_password` and exports all live vault items as
    /// unencrypted FIDO CXF 1.0 JSON directly to `path` (`0600`, `create_new`)
    /// without returning plaintext across the FFI boundary.
    pub fn export_fido_cxf_to_file(
        &self,
        current_password: String,
        path: String,
        include_passkeys: bool,
    ) -> Result<CxfExportSummary, MobileError> {
        let current_password = Zeroizing::new(current_password);
        self.tokio.block_on(self.inner.export_fido_cxf_to_file(
            &current_password,
            std::path::Path::new(&path),
            include_passkeys,
        ))
    }

    /// Whether this phone's vault holds the recovery wrapper needed to write
    /// encrypted `.osmbackup` archives (false on a freshly joined phone until
    /// [`Device::enable_recovery`] is called once with the vault's recovery key).
    pub fn recovery_enabled(&self) -> Result<bool, MobileError> {
        self.tokio.block_on(self.inner.recovery_enabled())
    }

    /// Enables encrypted `.osmbackup` export on this phone after verifying
    /// `recovery_key` against the vault's recovery check. The key is zeroized
    /// immediately after wrapping.
    pub fn enable_recovery(&self, recovery_key: String) -> Result<(), MobileError> {
        let recovery_key = Zeroizing::new(recovery_key);
        self.tokio
            .block_on(self.inner.enable_recovery(&recovery_key))
    }

    /// Writes an encrypted `.osmbackup` archive (streaming v5 when attachments
    /// are present, v4 otherwise) directly to a new private file at `path`
    /// (`0600`, never overwriting), reads it back to verify cryptographic
    /// integrity, records the cross-device `osm-backups` timestamp, and
    /// schedules peer sync.
    pub fn export_backup_to_file(&self, path: String) -> Result<BackupExportSummary, MobileError> {
        self.tokio.block_on(
            self.inner
                .export_backup_to_file(std::path::Path::new(&path)),
        )
    }

    /// Pure read-only cryptographic verification of an existing `.osmbackup`
    /// file (v4 or v5) at `path`.
    ///
    /// - When `recovery_key` is `None` or blank, verifies against the active
    ///   unlocked vault (requiring recovery to be enabled on this phone).
    /// - When `recovery_key` is provided, verifies purely offline with that key
    ///   (even while the vault is locked) and wipes the key immediately.
    pub fn verify_backup_file(
        &self,
        path: String,
        file_name: String,
        recovery_key: Option<String>,
    ) -> Result<BackupVerificationSummary, MobileError> {
        let recovery_key = recovery_key.map(Zeroizing::new);
        self.tokio.block_on(self.inner.verify_backup_file(
            std::path::Path::new(&path),
            &file_name,
            recovery_key.as_deref().map(String::as_str),
        ))
    }

    /// Streams a local file (`<= 10 MiB`) into a new encrypted attachment on
    /// `item_id` in O(1) RAM and schedules peer sync.
    pub fn attach_file(
        &self,
        item_id: String,
        expected_revision: String,
        source_path: String,
        filename: Option<String>,
        mime_type: Option<String>,
    ) -> Result<AttachmentSummary, MobileError> {
        self.tokio.block_on(self.inner.attach_file(
            &item_id,
            &expected_revision,
            std::path::Path::new(&source_path),
            filename.as_deref(),
            mime_type.as_deref(),
        ))
    }

    /// Removes an attachment descriptor from `item_id`, reclaims local blob
    /// storage via GC if unreferenced, schedules peer sync, and returns the
    /// new item revision ID.
    pub fn remove_attachment(
        &self,
        item_id: String,
        expected_revision: String,
        attachment_id: String,
    ) -> Result<String, MobileError> {
        self.tokio.block_on(self.inner.remove_attachment(
            &item_id,
            &expected_revision,
            &attachment_id,
        ))
    }

    /// Streams a verified, decrypted copy of `attachment_id` directly to a new
    /// private file at `dest_path` (`0600`, never overwriting) without passing
    /// plaintext bytes through UI state.
    pub fn export_attachment_to_file(
        &self,
        item_id: String,
        attachment_id: String,
        dest_path: String,
    ) -> Result<u64, MobileError> {
        self.tokio.block_on(self.inner.export_attachment_to_file(
            &item_id,
            &attachment_id,
            std::path::Path::new(&dest_path),
        ))
    }

    /// Decrypts a small valid UTF-8 text attachment (`<= 64 KiB`, no NUL bytes)
    /// for 30-second concealed OS clipboard copy.
    pub fn read_attachment_text(
        &self,
        item_id: String,
        attachment_id: String,
    ) -> Result<String, MobileError> {
        self.tokio
            .block_on(self.inner.read_attachment_text(&item_id, &attachment_id))
    }

    /// Total on-disk encrypted attachment bytes currently stored beside this vault.
    pub fn attachment_storage_bytes(&self) -> Result<u64, MobileError> {
        self.tokio.block_on(self.inner.attachment_storage_bytes())
    }

    /// Number of attachments referenced by live or Recently deleted heads whose
    /// encrypted blob is not yet stored locally.
    pub fn missing_attachment_count(&self) -> Result<u32, MobileError> {
        self.tokio.block_on(self.inner.missing_attachment_count())
    }

    /// Reads and validates a FIDO CXF 1.0 JSON file at `path` (bounded to
    /// 128 MiB), keeps the parsed items in native memory until confirmed or
    /// locked, and returns only non-secret counts and warnings.
    pub fn preview_fido_cxf_file(
        &self,
        path: String,
        file_name: String,
    ) -> Result<CxfImportSummary, MobileError> {
        self.tokio.block_on(
            self.inner
                .preview_fido_cxf_file(std::path::Path::new(&path), &file_name),
        )
    }

    /// Commits the previously previewed FIDO CXF import into the vault as new
    /// items, returns how many were added, and schedules sync if online.
    pub fn confirm_import(&self) -> Result<u32, MobileError> {
        self.tokio.block_on(self.inner.confirm_import())
    }

    /// Drops any unconfirmed import preview from memory.
    pub fn cancel_import(&self) {
        self.tokio.block_on(self.inner.cancel_import())
    }

    /// Connects to the inviting device from an invitation and returns the
    /// code the owner compares with the one it shows.
    pub fn join_start(&self, invitation: String) -> Result<String, MobileError> {
        let invitation = Zeroizing::new(invitation);
        self.tokio.block_on(self.inner.join_start(&invitation))
    }

    /// After the owner confirmed the codes on both devices: waits for the
    /// vault's devices to enroll this one, and makes its vault with
    /// `password`, unlocked.
    pub fn join_finish(&self, password: String) -> Result<(), MobileError> {
        let password = Zeroizing::new(password);
        self.tokio.block_on(self.inner.join_finish(&password))
    }

    pub fn cancel_join(&self) {
        self.tokio.block_on(self.inner.cancel_join())
    }

    /// Takes part in the vault while the app is in front: accepts the
    /// other members, follows the vault's decisions, and syncs.
    pub fn go_online(&self) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.go_online())
    }

    /// Stops taking part, as the app goes to the background.
    pub fn go_offline(&self) {
        self.tokio.block_on(self.inner.go_offline())
    }

    /// Syncs with every member it can reach, and says how that went.
    pub fn sync_now(&self) -> Result<SyncStatus, MobileError> {
        self.tokio.block_on(self.inner.sync_now())
    }

    /// For a sync while the app is away from the screen: takes part just
    /// long enough to sync with every member it can reach, then stops,
    /// unless it was taking part already. It never unlocks the vault: a
    /// locked device sends what it wrote, and what arrives waits for the
    /// next unlock.
    pub fn sync_in_background(&self) -> Result<SyncStatus, MobileError> {
        self.tokio.block_on(self.inner.sync_in_background())
    }

    pub fn sync_status(&self) -> SyncStatus {
        self.inner.status()
    }

    /// The optional browser-facing WebSocket relay URL recorded in the vault.
    pub fn relay_ws_url(&self) -> Result<Option<String>, MobileError> {
        self.tokio.block_on(self.inner.relay_ws_url())
    }

    /// Paired Track 1 remote thin browser extensions stored in `browsers.sqlite3`.
    pub fn paired_browsers(&self) -> Vec<PairedBrowserInfo> {
        self.inner.paired_browsers()
    }

    /// Revokes a paired remote browser immediately by its 64-hex SHA-256 TLS pin.
    pub fn remove_paired_browser(&self, pin_hex: String) -> Result<bool, MobileError> {
        self.inner.remove_paired_browser(&pin_hex)
    }

    /// Starts a 5-minute pairing window (`OSM-BROWSER1-...`) for a thin browser
    /// extension to pair over `osm-relay`.
    pub fn start_browser_pairing(
        &self,
        relay_ws_url: String,
        device_label: String,
    ) -> Result<BrowserPairingStart, MobileError> {
        self.tokio.block_on(
            self.inner
                .start_browser_pairing(&relay_ws_url, &device_label),
        )
    }

    /// Blocks until a browser connects with the link code's pairing token and
    /// returns the 6-digit SAS code for owner comparison.
    pub fn await_browser_pairing(&self) -> Result<BrowserPairingPrompt, MobileError> {
        self.tokio.block_on(self.inner.await_browser_pairing())
    }

    /// Approves (persisting into `browsers.sqlite3`) or declines the browser
    /// waiting on SAS confirmation.
    pub fn confirm_browser_pairing(
        &self,
        approve: bool,
    ) -> Result<Option<PairedBrowserInfo>, MobileError> {
        self.tokio
            .block_on(self.inner.confirm_browser_pairing(approve))
    }

    /// Cancels an active browser pairing window immediately.
    pub fn cancel_browser_pairing(&self) {
        self.tokio.block_on(self.inner.cancel_browser_pairing())
    }

    /// The remote browser fill or passkey request currently waiting for owner
    /// approval on this device, if any.
    pub fn remote_browser_request(&self) -> Result<Option<RemoteBrowserRequest>, MobileError> {
        self.tokio.block_on(self.inner.remote_browser_request())
    }

    pub fn approve_remote_login(
        &self,
        request_id: String,
        item_id: String,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.approve_remote_login(&request_id, &item_id))
    }

    pub fn approve_remote_new_login(
        &self,
        request_id: String,
        title: String,
        username: String,
        password: String,
    ) -> Result<String, MobileError> {
        let password = Zeroizing::new(password);
        self.tokio.block_on(self.inner.approve_remote_new_login(
            &request_id,
            &title,
            &username,
            &password,
        ))
    }

    pub fn approve_remote_update_password(
        &self,
        request_id: String,
        item_id: String,
        password: String,
    ) -> Result<(), MobileError> {
        let password = Zeroizing::new(password);
        self.tokio
            .block_on(
                self.inner
                    .approve_remote_update_password(&request_id, &item_id, &password),
            )
    }

    pub fn approve_remote_card(
        &self,
        request_id: String,
        item_id: String,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.approve_remote_card(&request_id, &item_id))
    }

    pub fn approve_remote_identity(
        &self,
        request_id: String,
        item_id: String,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.approve_remote_identity(&request_id, &item_id))
    }

    pub fn approve_remote_passkey_create(
        &self,
        request_id: String,
        into_item_id: Option<String>,
        verified: bool,
    ) -> Result<(), MobileError> {
        self.tokio
            .block_on(self.inner.approve_remote_passkey_create(
                &request_id,
                into_item_id.as_deref(),
                verified,
            ))
    }

    pub fn approve_remote_passkey_get(
        &self,
        request_id: String,
        item_id: String,
        credential_id: String,
        verified: bool,
    ) -> Result<(), MobileError> {
        self.tokio.block_on(self.inner.approve_remote_passkey_get(
            &request_id,
            &item_id,
            &credential_id,
            verified,
        ))
    }

    pub fn use_browser_remote_passkey(&self, request_id: String) -> bool {
        self.inner.use_browser_remote_passkey(&request_id)
    }

    pub fn deny_remote_browser_request(&self, request_id: String) -> bool {
        self.inner.deny_remote_browser_request(&request_id)
    }
}

/// A paired Track 1 thin browser extension allowed to request fills on `b'B'`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PairedBrowserInfo {
    pub pin_hex: String,
    pub label: String,
    pub browser_kind: String,
    pub paired_at: u64,
}

/// Out-of-band `OSM-BROWSER1-...` code produced when the owner taps "Link a browser".
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BrowserPairingStart {
    pub link_code: String,
    pub expires_at: u64,
}

impl std::fmt::Debug for BrowserPairingStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserPairingStart")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Incoming thin browser awaiting 6-digit SAS comparison on the phone.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct BrowserPairingPrompt {
    pub browser_pin_hex: String,
    pub browser_kind: String,
    pub label: String,
    pub sas: String,
}

/// Kind of pending Track 1 remote browser request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RemoteBrowserKind {
    Login,
    Signup,
    Card,
    Identity,
    PasskeyCreate,
    PasskeyGet,
}

/// Non-secret passkey choice shown for a pending remote browser passkey sign-in.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RemotePasskeyOption {
    pub item_id: String,
    pub title: String,
    pub credential_id: String,
    pub user_name: String,
    pub user_display_name: String,
}

/// A pending Track 1 remote browser request awaiting owner decision on the phone.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RemoteBrowserRequest {
    pub request_id: String,
    pub origin: String,
    pub browser: String,
    pub browser_label: String,
    pub seconds_left: u64,
    pub locked: bool,
    pub kind: RemoteBrowserKind,
    pub logins: Vec<ItemSummary>,
    pub cards: Vec<ItemSummary>,
    pub identities: Vec<ItemSummary>,
    pub passkeys: Vec<RemotePasskeyOption>,
    pub rp_id: Option<String>,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub user_verification_required: bool,
    pub max_password_length: u32,
    pub has_current_password: bool,
}

impl Device {
    /// As [`Device::open`] with no keystore, so that the network key is
    /// kept unsealed, accepting members on `port` if it is free, and on any
    /// port otherwise (0 for any).
    pub fn open_listening_on(folder: PathBuf, port: u16) -> Result<Self, MobileError> {
        Self::open_with_keystore(folder, port, Arc::new(osm_vault_peer::NoKeystore))
    }

    /// As [`Device::open_listening_on`], with `keystore` sealing the
    /// network key.
    pub fn open_with_keystore(
        folder: PathBuf,
        port: u16,
        keystore: Arc<dyn osm_vault_peer::Keystore>,
    ) -> Result<Self, MobileError> {
        let tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let inner = tokio.block_on(Runtime::open(folder, port, keystore))?;
        Ok(Self {
            tokio,
            inner: Arc::new(inner),
        })
    }
    /// Enables loopback peer addresses on this device's address book for
    /// local integration tests.
    #[doc(hidden)]
    pub fn allow_loopback_for_tests(&self) {
        self.inner.allow_loopback();
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.tokio.block_on(self.inner.go_offline());
    }
}

/// Non-secret display metadata and directory path for one independent vault slot
/// on this phone (ADR-0005).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VaultSlotInfo {
    pub slot_id: String,
    pub name: String,
    pub badge_color: String,
    pub order: u32,
    /// Directory passed to [`Device::open`] for this slot.
    pub folder_path: String,
}

/// Outcome of copying or moving an item across two unlocked vaults on this phone.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TransferItemResult {
    pub dest_item_id: String,
    pub moved: bool,
}

fn slot_info_from(
    registry: &osm_vault_core::VaultRegistry,
    meta: &osm_vault_core::VaultSlotMeta,
) -> Result<VaultSlotInfo, MobileError> {
    let folder = registry.slot_dir(&meta.slot_id)?;
    Ok(VaultSlotInfo {
        slot_id: meta.slot_id.clone(),
        name: meta.name.clone(),
        badge_color: meta.badge_color.clone(),
        order: meta.order,
        folder_path: folder.to_string_lossy().into_owned(),
    })
}

/// Canonical allowlist of semantic vault badge color keys.
#[uniffi::export]
pub fn vault_badge_colors() -> Vec<String> {
    osm_vault_core::VAULT_BADGE_COLORS
        .iter()
        .map(|c| (*c).to_owned())
        .collect()
}

/// Lists all configured vault slots inside `data_dir` without modifying disk
/// (zero-migration: when `vaults.json` is absent, returns the single built-in
/// `"default"` slot pointing directly at `data_dir`).
#[uniffi::export]
pub fn list_vault_slots(data_dir: String) -> Result<Vec<VaultSlotInfo>, MobileError> {
    let registry = osm_vault_core::VaultRegistry::load(&data_dir)?;
    registry
        .slots()
        .iter()
        .map(|meta| slot_info_from(&registry, meta))
        .collect()
}

/// Creates a new isolated vault slot (`0700` folder under `<data_dir>/vaults/<slot_id>`)
/// and persists `vaults.json` (`0600` atomic write). Enforces the 8-slot device cap.
#[uniffi::export]
pub fn create_vault_slot(
    data_dir: String,
    name: String,
    badge_color: Option<String>,
) -> Result<VaultSlotInfo, MobileError> {
    let mut registry = osm_vault_core::VaultRegistry::load(&data_dir)?;
    let meta = registry.create_slot(&name, badge_color.as_deref())?;
    slot_info_from(&registry, &meta)
}

/// Renames and optionally recolors an existing vault slot in `vaults.json`.
#[uniffi::export]
pub fn rename_vault_slot(
    data_dir: String,
    slot_id: String,
    name: String,
    badge_color: Option<String>,
) -> Result<VaultSlotInfo, MobileError> {
    let mut registry = osm_vault_core::VaultRegistry::load(&data_dir)?;
    let meta = registry.update_slot(&slot_id, &name, badge_color.as_deref())?;
    slot_info_from(&registry, &meta)
}

/// Removes a vault slot from `vaults.json` and deletes its local vault files.
/// Refuses to remove the last remaining slot on this phone. Callers must close
/// (go offline / drop) any open [`Device`] for `slot_id` before removing it.
#[uniffi::export]
pub fn remove_vault_slot(
    data_dir: String,
    slot_id: String,
) -> Result<Vec<VaultSlotInfo>, MobileError> {
    let mut registry = osm_vault_core::VaultRegistry::load(&data_dir)?;
    let slot_dir = registry.slot_dir(&slot_id)?;
    let _removed = registry.remove_slot(&slot_id)?;

    if slot_id == osm_vault_core::DEFAULT_SLOT_ID {
        let vault_path = slot_dir.join("vault.sqlite3");
        let blobs_dir = osm_vault_core::BlobStore::for_vault(&vault_path)
            .root()
            .to_path_buf();
        if blobs_dir.exists() {
            let _ = std::fs::remove_dir_all(&blobs_dir);
        }
        for base in [
            "vault.sqlite3",
            "peers.sqlite3",
            "control.sqlite3",
            "browsers.sqlite3",
        ] {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(slot_dir.join(format!("{base}{suffix}")));
            }
        }
        for name in ["app-logins.json", "removed"] {
            let _ = std::fs::remove_file(slot_dir.join(name));
        }
    } else {
        let vaults_root = PathBuf::from(&data_dir).join(osm_vault_core::VAULTS_SUBDIR);
        if slot_dir.starts_with(&vaults_root) && slot_dir.exists() {
            let _ = std::fs::remove_dir_all(&slot_dir);
        }
    }

    registry
        .slots()
        .iter()
        .map(|meta| slot_info_from(&registry, meta))
        .collect()
}

/// Copies or moves an item (including secrets, passkeys, and ADR-0004 encrypted
/// attachments re-encrypted under fresh keys) directly inside Rust between two
/// simultaneously unlocked [`Device`]s. Plaintext never crosses the FFI bridge.
#[uniffi::export]
pub fn copy_or_move_item_between_devices(
    source: Arc<Device>,
    dest: Arc<Device>,
    item_id: String,
    expected_revision: String,
    move_item: bool,
) -> Result<TransferItemResult, MobileError> {
    let dest_item_id = source.tokio.block_on(Runtime::copy_or_move_item(
        &source.inner,
        &dest.inner,
        &item_id,
        &expected_revision,
        move_item,
    ))?;
    dest.tokio.block_on(dest.inner.sync_soon());
    if move_item {
        source.tokio.block_on(source.inner.sync_soon());
    }
    Ok(TransferItemResult {
        dest_item_id,
        moved: move_item,
    })
}

/// Summary of the highest published `android-vX.Y.Z` GitHub release parsed
/// from the GitHub Releases API JSON response (ADR-0003).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AndroidReleaseSummary {
    pub current: String,
    pub latest: String,
    pub available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub has_2of2_assets: bool,
    pub manifest_download_url: String,
    pub manifest_sig_download_url: String,
    pub sigstore_download_url: String,
}

/// Result of verifying an Android release under 2-of-2 dual trust (offline
/// maintainer Ed25519 manifest signature + GitHub Actions `attest-android.yml`
/// Sigstore SLSA v1/Rekor attestation over `apk-contents.sha256`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedAndroidRelease {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub released_at: String,
    pub release_url: String,
    pub apk_name: String,
    pub apk_sha256: String,
    pub apk_size: u64,
    pub apk_contents_sha256: String,
    pub signing_cert_sha256: String,
    pub manifest_key_id: String,
    pub rekor_log_index: u64,
    pub rekor_integrated_time: u64,
}

const MAX_GITHUB_RELEASES_JSON: usize = 512 * 1024;

/// Parses GitHub's releases API JSON response on the Rust side, ignoring
/// drafts, prereleases, and non-Android tags, and constructs canonical GitHub
/// release and download URLs without trusting API-supplied links.
#[uniffi::export]
pub fn parse_android_release_list(
    current_version: String,
    github_releases_json: Vec<u8>,
) -> Result<AndroidReleaseSummary, MobileError> {
    use osm_update_verify::trust_root::{DEFAULT_REPO_NAME, DEFAULT_REPO_OWNER};
    use osm_update_verify::version::{Platform, Version, ANDROID_CONTENTS_SIGSTORE_FILENAME};

    if github_releases_json.len() > MAX_GITHUB_RELEASES_JSON {
        return Err(MobileError::UpdateVerificationFailed {
            reason: "GitHub returned more data than expected".into(),
        });
    }
    let current =
        Version::parse(&current_version).ok_or_else(|| MobileError::UpdateVerificationFailed {
            reason: "this build's version could not be read".into(),
        })?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&github_releases_json).map_err(|_| {
            MobileError::UpdateVerificationFailed {
                reason: "GitHub's release list could not be read".into(),
            }
        })?;
    let releases = parsed
        .as_array()
        .ok_or_else(|| MobileError::UpdateVerificationFailed {
            reason: "GitHub's release list could not be read".into(),
        })?;

    let mut best: Option<(Version, Option<String>, Vec<String>)> = None;
    for release in releases {
        let Some(obj) = release.as_object() else {
            return Err(MobileError::UpdateVerificationFailed {
                reason: "GitHub's release list could not be read".into(),
            });
        };
        let Some(tag_name) = obj.get("tag_name").and_then(serde_json::Value::as_str) else {
            return Err(MobileError::UpdateVerificationFailed {
                reason: "GitHub's release list could not be read".into(),
            });
        };
        let draft = obj
            .get("draft")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let prerelease = obj
            .get("prerelease")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if draft || prerelease {
            continue;
        }
        let Some(ver_str) = tag_name.strip_prefix(Platform::Android.tag_prefix()) else {
            continue;
        };
        let Some(version) = Version::parse(ver_str) else {
            continue;
        };
        let is_newer = match &best {
            None => true,
            Some((best_v, _, _)) => version > *best_v,
        };
        if is_newer {
            let published = obj
                .get("published_at")
                .and_then(serde_json::Value::as_str)
                .and_then(|iso| iso.get(..10))
                .filter(|d| {
                    let b = d.as_bytes();
                    b.len() == 10
                        && b[4] == b'-'
                        && b[7] == b'-'
                        && b[0..4].iter().all(u8::is_ascii_digit)
                        && b[5..7].iter().all(u8::is_ascii_digit)
                        && b[8..10].iter().all(u8::is_ascii_digit)
                })
                .map(str::to_owned);
            let assets = obj
                .get("assets")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            item.get("name")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default();
            best = Some((version, published, assets));
        }
    }

    let (latest, published_at, assets) =
        best.ok_or_else(|| MobileError::UpdateVerificationFailed {
            reason: "no Android release was listed on GitHub".into(),
        })?;
    let has_2of2_assets = assets.iter().any(|n| n == "release-manifest.json")
        && assets.iter().any(|n| n == "release-manifest.json.sig")
        && assets
            .iter()
            .any(|n| n == ANDROID_CONTENTS_SIGSTORE_FILENAME);
    let download_base = format!(
        "https://github.com/{DEFAULT_REPO_OWNER}/{DEFAULT_REPO_NAME}/releases/download/{}",
        Platform::Android.expected_tag(latest)
    );
    Ok(AndroidReleaseSummary {
        current: current.to_string(),
        latest: latest.to_string(),
        available: latest > current,
        release_url: Platform::Android.release_url(DEFAULT_REPO_OWNER, DEFAULT_REPO_NAME, latest),
        published_at,
        has_2of2_assets,
        manifest_download_url: format!("{download_base}/release-manifest.json"),
        manifest_sig_download_url: format!("{download_base}/release-manifest.json.sig"),
        sigstore_download_url: format!("{download_base}/{ANDROID_CONTENTS_SIGSTORE_FILENAME}"),
    })
}

/// Verifies an Android release using 2-of-2 dual trust (offline maintainer
/// Ed25519 signature over `release-manifest.json` + GitHub Actions
/// `attest-android.yml` Sigstore SLSA v1/Rekor attestation over
/// `apk-contents.sha256`), pinned signing certificate check, and monotonic
/// semver anti-rollback.
#[uniffi::export]
pub fn verify_android_release_update(
    current_version: String,
    manifest_bytes: Vec<u8>,
    manifest_sig_bytes: Vec<u8>,
    sigstore_bundle_bytes: Vec<u8>,
) -> Result<VerifiedAndroidRelease, MobileError> {
    let policy = osm_update_verify::trust_root::TrustPolicy::production();
    let verified = osm_update_verify::verify_android_update(
        &current_version,
        &manifest_bytes,
        &manifest_sig_bytes,
        &sigstore_bundle_bytes,
        &policy,
    )
    .map_err(|err| MobileError::UpdateVerificationFailed {
        reason: err.to_string(),
    })?;
    Ok(VerifiedAndroidRelease {
        version: verified.version,
        tag: verified.tag,
        commit: verified.commit,
        released_at: verified.released_at,
        release_url: verified.release_url,
        apk_name: verified.apk_name,
        apk_sha256: verified.apk_sha256,
        apk_size: verified.apk_size,
        apk_contents_sha256: verified.apk_contents_sha256,
        signing_cert_sha256: verified.signing_cert_sha256,
        manifest_key_id: verified.manifest_key_id,
        rekor_log_index: verified.rekor_log_index,
        rekor_integrated_time: verified.rekor_integrated_time,
    })
}

#[cfg(test)]
mod update_tests {
    use super::*;

    #[test]
    fn parses_highest_android_release_and_detects_2of2_assets() {
        let json = br#"[
            {"tag_name": "desktop-v9.9.9", "draft": false, "prerelease": false, "published_at": "2026-12-12T00:00:00Z"},
            {"tag_name": "android-v0.6.0", "draft": true, "prerelease": false},
            {"tag_name": "android-v0.5.1", "draft": false, "prerelease": false, "published_at": "2026-12-12T03:00:00Z", "assets": [
                {"name": "release-manifest.json"},
                {"name": "release-manifest.json.sig"},
                {"name": "apk-contents.sha256.sigstore.json"}
            ]},
            {"tag_name": "android-v0.5.0", "draft": false, "prerelease": false}
        ]"#;
        let summary = parse_android_release_list("0.5.0".into(), json.to_vec()).unwrap();
        assert!(summary.available);
        assert_eq!(summary.latest, "0.5.1");
        assert!(summary.has_2of2_assets);
        assert_eq!(
            summary.release_url,
            "https://github.com/tksuns12/open-secret-manager/releases/tag/android-v0.5.1"
        );
        assert_eq!(summary.published_at.as_deref(), Some("2026-12-12"));
    }

    #[test]
    fn verify_android_release_update_fails_closed_on_invalid_inputs() {
        let res = verify_android_release_update(
            "0.5.0".into(),
            b"{}".to_vec(),
            b"{}".to_vec(),
            b"{}".to_vec(),
        );
        assert!(matches!(
            res,
            Err(MobileError::UpdateVerificationFailed { .. })
        ));
    }
}
