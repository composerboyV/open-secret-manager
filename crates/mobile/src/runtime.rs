// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The phone's side of a vault: the same steps as the desktop app's, over
//! the same shared code, without a window. While online it runs its
//! control-plane node, which follows the vault's decisions as a member
//! without a vote, and accepts the other members on one port; it keeps the
//! vault in line with what was decided, and syncs. Offline, nothing runs.
//!
//! Network waits never hold the vault: a sync session takes it one message
//! at a time, and nothing is locked while the owner compares the codes.

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use osm_browser_link::{
    Caller, Ceremony as BrowserCeremony, CHROMIUM_STORE_EXTENSION_ID, FIREFOX_EXTENSION_ID,
};
use osm_vault_browser::{Config as DeskConfig, Desk, Refused as DeskRefused};
use osm_vault_core::{
    passkey::{self, Ceremony, Registering, Signing, UserVerification},
    Item, ItemKind, Origin, RecoveryKey, Vault, VaultItem,
};
use osm_vault_membership::{ControlNode, DeviceId, NodeOptions};
use osm_vault_peer::{
    control, serve_browser_fills, serve_members, serve_relayed, start_node, AddressBook,
    BrowserKind, BrowserPairingListener, BrowserRegistry, IncomingBrowserPair, Invitation,
    MemberEndpoint, MemberSync, PairedBrowser, PairingConnection, PeerStore, PreparedJoin, Relay,
    RelayCode, SyncReport,
};
use tokio::{
    sync::{mpsc, Mutex},
    task::JoinHandle,
};

use zeroize::Zeroizing;

use crate::{
    fill::{self, AppChoices, Asks, Filled, Offer, Requester},
    AttachmentSummary, BackupExportSummary, BackupVerificationSummary, BreachCheckPlan,
    BreachCheckReport, BreachedLogin, BrowserPairingPrompt, BrowserPairingStart, CardDetail,
    CardFill, CxfExportSummary, CxfImportSummary, DeletedEntry, DeviceState, DraftGuard,
    HistoryEntry, IdentityDetail, IdentityFill, ImportWarning, IosPasskeyAssertion,
    IosPasskeyAssertionRequest, IosPasskeyRegistration, IosPasskeyRegistrationRequest, ItemDetail,
    ItemDraft, ItemSummary, MobileError, OneTimeCode, PairedBrowserInfo, PasskeyCaller,
    PasskeyChoice, PasskeyCreation, PasskeyRefusal, PasskeySignIn, PasswordHealth, RebasedEdit,
    RemoteBrowserKind, RemoteBrowserRequest, RemotePasskeyOption, ReusedPassword, SaveCandidate,
    SyncState, SyncStatus, WeakPassword, Weakness,
};

/// The first eight hex digits of a device's ID, as the screens name it.
fn short_device(id: &[u8; 16]) -> String {
    id[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The files of one device, as the desktop app names them.
const VAULT_FILE: &str = "vault.sqlite3";
const PEERS_FILE: &str = "peers.sqlite3";
const CONTROL_FILE: &str = "control.sqlite3";
const BROWSERS_FILE: &str = "browsers.sqlite3";
/// Present once this device has learned that it was removed.
const REMOVED_MARKER: &str = "removed";
/// How long a joining device waits for the vault's devices to enroll it.
const ENROLLMENT_TIMEOUT: Duration = Duration::from_secs(120);
/// How often an online device checks whether a member said it was removed.
const WATCH_INTERVAL: Duration = Duration::from_secs(5);
/// While online, how often it syncs without being asked.
const SYNC_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum size of an imported FIDO CXF JSON file (128 MiB), matching desktop.
const MAX_IMPORT_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum size of a verified `.osmbackup` archive (512 MiB), matching vault-core.
const MAX_BACKUP_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MIN_PASSWORD_CHARS: usize = 12;

struct Control {
    endpoint: MemberEndpoint,
    node: Arc<ControlNode>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    /// Where sync connections are handed to be run against the vault.
    sync: mpsc::Sender<MemberSync>,
    /// The relay this device reaches others through, while it uses one: its
    /// code, and what serves the connections that come through it.
    relay: StdMutex<Option<(Zeroizing<String>, JoinHandle<()>)>>,
    /// Guards background submission of PQ-registration / epoch-key grants so
    /// `unlock()` and `maintain()` never block on Raft network timeouts.
    submitting_grants: Arc<AtomicBool>,
}

impl Control {
    fn submit_grants_in_background(&self, grants: Vec<osm_vault_membership::SignedRequest>) {
        if grants.is_empty() || self.submitting_grants.swap(true, Ordering::SeqCst) {
            return;
        }
        struct ResetOnDrop(Arc<AtomicBool>);
        impl Drop for ResetOnDrop {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let node = self.node.clone();
        let flag = self.submitting_grants.clone();
        let task = tokio::spawn(async move {
            let _reset = ResetOnDrop(flag);
            for request in grants {
                // Every unlocked member offers the same grant; all but one are
                // refused or recognized as already made.
                let _ = control::submit(&node, request).await;
            }
        });
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }
    fn stop_relay(&self) {
        if let Some((_, serving)) = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            serving.abort();
        }
        self.endpoint.set_relay(None);
    }

    async fn stop(&self) {
        self.stop_relay();
        let tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for task in tasks {
            task.abort();
        }
        self.node.shutdown().await;
    }
}

/// Marks a sync under way until it ends, also when its task is stopped
/// part-way, as going offline stops it: a mark left behind would make
/// every later sync do nothing, and a sync in the background wait for it
/// without end.
struct SyncUnderWay<'a>(&'a AtomicBool);

impl Drop for SyncUnderWay<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// A join between showing the code and finishing.
struct JoinState {
    connection: PairingConnection,
    control: Arc<Control>,
}

/// In-flight Track 1 remote browser pairing (`b'B' || b'P'`).
enum BrowserPairState {
    Listening(Box<BrowserPairingListener>),
    Awaiting(tokio::sync::oneshot::Sender<()>),
    Confirming(Box<IncomingBrowserPair>),
}

pub(crate) struct Runtime {
    directory: PathBuf,
    port: u16,
    vault: Mutex<Option<Vault>>,
    /// Parsed FIDO CXF import awaiting owner confirmation; cleared on lock.
    /// Lock order: always acquire `vault` before `pending_import`.
    pending_import: Mutex<Option<osm_vault_core::ImportPreview>>,
    /// Ephemeral HIBP k-Anonymity plan bound to one unlock session; cleared on lock.
    /// Lock order: always acquire `vault` before `pending_breach`.
    pending_breach: Mutex<
        Option<(
            osm_vault_core::UnlockSession,
            osm_vault_core::health::BreachPlan,
        )>,
    >,
    peers: Mutex<PeerStore>,
    addresses: AddressBook,
    browsers: BrowserRegistry,
    remote_desk: Arc<Desk>,
    browser_pair: Mutex<Option<BrowserPairState>>,
    control: Mutex<Option<Arc<Control>>>,
    join: Mutex<Option<JoinState>>,
    status: StdMutex<SyncStatus>,
    removed: AtomicBool,
    syncing: AtomicBool,
    app_choices: AppChoices,
}

/// Checks that an OS- or browser-supplied `clientDataHash` is a 32-byte SHA-256 digest.
fn client_data_hash_of(hash: &[u8]) -> Result<[u8; 32], MobileError> {
    <[u8; 32]>::try_from(hash).map_err(|_| MobileError::PasskeyRefused {
        refusal: PasskeyRefusal::Malformed,
        reason: "the client data hash is not 32 bytes".into(),
    })
}

/// Who asks for a passkey, read: the page whose domains it may use, the
/// origin its client data names, and the hash of the client data a browser
/// made, if it did.
pub(crate) struct Asking {
    pub(crate) page: Option<Origin>,
    origin: String,
    client_data_hash: Option<[u8; 32]>,
}

impl Asking {
    pub(crate) fn of(caller: &PasskeyCaller) -> Result<Self, MobileError> {
        match caller {
            PasskeyCaller::Page {
                origin,
                client_data_hash,
            } => {
                let page = Origin::of_url(origin).ok_or(MobileError::InvalidOrigin)?;
                let client_data_hash = client_data_hash
                    .as_deref()
                    .map(client_data_hash_of)
                    .transpose()?;
                Ok(Self {
                    origin: page.to_string(),
                    page: Some(page),
                    client_data_hash,
                })
            }
            PasskeyCaller::App { certificate_sha256 } => {
                let certificate = <[u8; 32]>::try_from(certificate_sha256.as_slice())
                    .map_err(|_| MobileError::InvalidOrigin)?;
                Ok(Self {
                    page: None,
                    origin: passkey::android_app_origin(&certificate),
                    client_data_hash: None,
                })
            }
        }
    }

    /// The client data the site is sent, and the hash that is signed. A
    /// browser that made its own sends the site that one, so the response
    /// holds a placeholder, as Android's guide for providers says; otherwise
    /// it is made here.
    fn client_data(&self, ceremony: Ceremony, challenge: &[u8]) -> (Vec<u8>, [u8; 32]) {
        match self.client_data_hash {
            Some(hash) => (b"{}".to_vec(), hash),
            None => {
                let data = passkey::client_data(ceremony, challenge, &self.origin);
                let hash = passkey::client_data_hash(&data);
                (data, hash)
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// A device store that would not open: the device cannot be used, as with a
/// vault file it cannot open, and the store is named, and said to be a later
/// version's when it is. It is left as it is.
fn store_problem(file: &str, error: osm_vault_peer::Error) -> MobileError {
    let reason = if matches!(
        error,
        osm_vault_peer::Error::Sync(osm_vault_sync::Error::UnsupportedVersion)
    ) {
        format!("{file} was written by a later version of Open Secret Manager")
    } else {
        format!("{file} cannot be opened: {error}")
    };
    MobileError::UnreadableVault { reason }
}

impl Runtime {
    pub(crate) async fn open(
        directory: PathBuf,
        port: u16,
        keystore: Arc<dyn osm_vault_peer::Keystore>,
    ) -> Result<Self, MobileError> {
        std::fs::create_dir_all(&directory)?;
        let vault_path = directory.join(VAULT_FILE);
        let vault = if vault_path.symlink_metadata().is_ok() {
            Some(
                Vault::open(&vault_path).map_err(|error| MobileError::UnreadableVault {
                    reason: error.to_string(),
                })?,
            )
        } else {
            // Without a vault, a control database is what an unfinished
            // join left: its device identity is gone.
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(directory.join(format!("{CONTROL_FILE}{suffix}")));
            }
            None
        };
        let peers_path = directory.join(PEERS_FILE);
        let peers = PeerStore::open(&peers_path, keystore)
            .map_err(|error| store_problem(PEERS_FILE, error))?;
        let addresses =
            AddressBook::open(&peers_path).map_err(|error| store_problem(PEERS_FILE, error))?;
        let browsers = BrowserRegistry::open(directory.join(BROWSERS_FILE))
            .map_err(|error| store_problem(BROWSERS_FILE, error))?;
        let remote_desk = Desk::new(DeskConfig::default());
        remote_desk.reject_save_requests();
        let removed = directory.join(REMOVED_MARKER).exists();
        Ok(Self {
            port,
            vault: Mutex::new(vault),
            pending_import: Mutex::new(None),
            pending_breach: Mutex::new(None),
            peers: Mutex::new(peers),
            addresses,
            browsers,
            remote_desk,
            browser_pair: Mutex::new(None),
            control: Mutex::new(None),
            join: Mutex::new(None),
            status: StdMutex::new(SyncStatus {
                state: if removed {
                    SyncState::Removed
                } else {
                    SyncState::Offline
                },
                members: 0,
                last_synced_at: None,
                pending: 0,
                message: None,
            }),
            removed: AtomicBool::new(removed),
            syncing: AtomicBool::new(false),
            app_choices: AppChoices::in_folder(&directory),
            directory,
        })
    }

    pub(crate) fn allow_loopback(&self) {
        self.addresses.allow_loopback();
    }

    pub(crate) async fn state(&self) -> DeviceState {
        if self.removed.load(Ordering::SeqCst) {
            return DeviceState::Removed;
        }
        if self.join.lock().await.is_some() {
            return DeviceState::Joining;
        }
        match self.vault.lock().await.as_ref().map(Vault::is_unlocked) {
            None => DeviceState::NoVault,
            Some(false) => DeviceState::Locked,
            Some(true) => DeviceState::Unlocked,
        }
    }

    pub(crate) async fn unlock(self: &Arc<Self>, password: &str) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if vault.is_unlocked() {
                vault.check_password(password)?;
            } else {
                vault.unlock(password)?;
            }
        }
        // Membership first, then what arrived while locked.
        if let Some(control) = self.control.lock().await.clone() {
            self.maintain(&control).await;
        }
        Ok(())
    }

    pub(crate) async fn unlock_for_biometric(
        self: &Arc<Self>,
        password: &str,
    ) -> Result<Vec<u8>, MobileError> {
        let wrapping_key = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if vault.is_unlocked() {
                vault.derive_wrapping_key(password)?
            } else {
                vault.unlock_returning_wrapping_key(password)?
            }
        };
        if let Some(control) = self.control.lock().await.clone() {
            self.maintain(&control).await;
        }
        Ok(wrapping_key.to_vec())
    }

    pub(crate) async fn unlock_with_key(
        self: &Arc<Self>,
        wrapping_key: &[u8],
    ) -> Result<(), MobileError> {
        let key: [u8; 32] = wrapping_key
            .try_into()
            .map_err(|_| MobileError::InvalidCredentials)?;
        let key = Zeroizing::new(key);
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if vault.is_unlocked() {
                vault.check_wrapping_key(&key)?;
            } else {
                vault.unlock_with_wrapping_key(&key)?;
            }
        }
        if let Some(control) = self.control.lock().await.clone() {
            self.maintain(&control).await;
        }
        Ok(())
    }

    pub(crate) async fn lock(&self) {
        let mut vault = self.vault.lock().await;
        if let Some(vault) = vault.as_mut() {
            vault.lock();
        }
        self.pending_import.lock().await.take();
        self.pending_breach.lock().await.take();
    }

    pub(crate) async fn change_password(
        &self,
        current: &str,
        new: &str,
    ) -> Result<(), MobileError> {
        if new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(MobileError::PasswordTooShort {
                minimum: MIN_PASSWORD_CHARS as u32,
            });
        }
        let mut vault = self.vault.lock().await;
        let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
        vault.change_password(current, new)?;
        Ok(())
    }

    pub(crate) async fn rows_changed(&self) -> bool {
        self.vault
            .lock()
            .await
            .as_ref()
            .is_some_and(|vault| vault.is_unlocked() && vault.rows_changed())
    }

    pub(crate) async fn confirm_rows_changed(&self) -> Result<(), MobileError> {
        let mut vault = self.vault.lock().await;
        let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
        vault.confirm_rows_changed()?;
        Ok(())
    }

    pub(crate) async fn items(&self) -> Result<Vec<ItemSummary>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        Ok(vault.list()?.into_iter().map(ItemSummary::from).collect())
    }

    pub(crate) async fn password_health(&self) -> Result<PasswordHealth, MobileError> {
        use osm_vault_core::health::Weakness as Core;
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let health = vault.password_health()?;
        Ok(PasswordHealth {
            weak: health
                .weak
                .into_iter()
                .map(|weak| WeakPassword {
                    id: weak.id,
                    reasons: weak
                        .reasons
                        .into_iter()
                        .map(|reason| match reason {
                            Core::TooShort => Weakness::TooShort,
                            Core::OneKind => Weakness::OneKind,
                            Core::Common => Weakness::Common,
                            Core::HoldsOwnName => Weakness::HoldsOwnName,
                        })
                        .collect(),
                })
                .collect(),
            reused: health
                .reused
                .into_iter()
                .map(|ids| ReusedPassword { ids })
                .collect(),
        })
    }

    pub(crate) async fn start_breach_check(&self) -> Result<BreachCheckPlan, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let session = vault.unlock_session().ok_or(MobileError::Locked)?;
        let plan = vault.breach_check_plan()?;
        let out = BreachCheckPlan {
            prefixes: plan.prefixes().to_vec(),
            checked_logins: u32::try_from(plan.checked_logins()).unwrap_or(u32::MAX),
            truncated: plan.truncated(),
        };
        *self.pending_breach.lock().await = Some((session, plan));
        Ok(out)
    }

    pub(crate) async fn finish_breach_check(
        &self,
        ranges: std::collections::HashMap<String, String>,
    ) -> Result<BreachCheckReport, MobileError> {
        let plan = {
            let vault = self.vault.lock().await;
            let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
            let current = vault.unlock_session().ok_or(MobileError::Locked)?;
            let Some((expected, plan)) = self.pending_breach.lock().await.take() else {
                return Err(MobileError::Network {
                    reason: "breach check session expired".into(),
                });
            };
            if current != expected {
                return Err(MobileError::Locked);
            }
            plan
        };
        let ordered: std::collections::BTreeMap<String, String> = ranges.into_iter().collect();
        let report = plan
            .match_all(&ordered)
            .map_err(|err| MobileError::Network {
                reason: err.to_string(),
            })?;
        Ok(BreachCheckReport {
            breached: report
                .breached
                .into_iter()
                .map(|hit| BreachedLogin {
                    id: hit.id,
                    count: hit.count,
                })
                .collect(),
            checked_logins: u32::try_from(report.checked_logins).unwrap_or(u32::MAX),
            truncated: report.truncated,
        })
    }

    pub(crate) async fn cancel_breach_check(&self) {
        self.pending_breach.lock().await.take();
    }

    pub(crate) async fn item(&self, id: &str) -> Result<ItemDetail, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let found = vault.get(id)?;
        let item = &found.item;
        let attachments = vault
            .attachment_summaries(id)?
            .into_iter()
            .map(AttachmentSummary::from)
            .collect();
        Ok(ItemDetail {
            id: item.id.clone(),
            title: item.title.clone(),
            kind: item.kind.into(),
            username: item.username.clone(),
            url: item.url.clone(),
            notes: item.notes.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            has_password: !item.password.is_empty(),
            has_one_time_code: item.totp_secret.is_some(),
            fields: item
                .custom_fields
                .keys()
                .filter(|name| {
                    (item.kind != osm_vault_core::ItemKind::Card
                        || !osm_vault_core::card::CARD_FIELDS.contains(&name.as_str()))
                        && (item.kind != osm_vault_core::ItemKind::Identity
                            || !osm_vault_core::identity::IDENTITY_FIELDS.contains(&name.as_str()))
                })
                .cloned()
                .collect(),
            card: (item.kind == osm_vault_core::ItemKind::Card).then(|| CardDetail::of(item)),
            identity: (item.kind == osm_vault_core::ItemKind::Identity)
                .then(|| IdentityDetail::of(item)),
            passkeys: item
                .passkeys
                .iter()
                .map(|passkey| passkey.summary().into())
                .collect(),
            attachments,
            ssh_key: item.ssh_key.as_ref().map(|key| key.summary().into()),
            conflict: found.conflict,
            revision: found.revision.clone(),
        })
    }

    pub(crate) async fn create_item(
        self: &Arc<Self>,
        draft: ItemDraft,
    ) -> Result<String, MobileError> {
        let draft = DraftGuard::new(draft);
        if !draft.as_ref().kind.editable_here() {
            return Err(MobileError::NotEditableHere);
        }
        let id = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let mut item = Item::default();
            draft.as_ref().validate_for(&item)?;
            draft.take().apply_to(&mut item);
            let id = item.id.clone();
            vault.put(item)?;
            id
        };
        self.sync_soon().await;
        Ok(id)
    }

    pub(crate) async fn update_item(
        self: &Arc<Self>,
        id: &str,
        revision: &str,
        draft: ItemDraft,
    ) -> Result<(), MobileError> {
        let draft = DraftGuard::new(draft);
        if !draft.as_ref().kind.editable_here() {
            return Err(MobileError::NotEditableHere);
        }
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            // From the stored item, so that what the draft does not carry
            // (custom fields, tags) stays.
            let VaultItem {
                mut item, conflict, ..
            } = vault.get(id)?;
            if conflict {
                return Err(MobileError::InConflict);
            }
            if !crate::ItemKind::from(item.kind).editable_here() {
                return Err(MobileError::NotEditableHere);
            }
            draft.as_ref().validate_for(&item)?;
            draft.take().apply_to(&mut item);
            vault.update(item, revision)?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn rebase_edit(
        &self,
        id: &str,
        revision: &str,
        draft: ItemDraft,
    ) -> Result<RebasedEdit, MobileError> {
        let draft = DraftGuard::new(draft);
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let VaultItem {
            item: now,
            revision: current,
            conflict,
        } = vault.get(id)?;
        if conflict {
            return Err(MobileError::InConflict);
        }
        let read = vault
            .history(id)?
            .into_iter()
            .find(|version| version.revision == revision)
            .and_then(|version| version.item)
            .ok_or(MobileError::NotFound)?;
        Ok(RebasedEdit {
            changed_elsewhere: now
                .changed_from(&read)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            draft: draft.take().rebased(&read, &now),
            revision: current,
        })
    }

    pub(crate) async fn delete_item(
        self: &Arc<Self>,
        id: &str,
        revision: &str,
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let found = vault.get(id)?;
            if found.conflict {
                return Err(MobileError::InConflict);
            }
            if !crate::ItemKind::from(found.item.kind).editable_here() {
                return Err(MobileError::NotEditableHere);
            }
            vault.delete(id, revision)?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn remove_passkey(
        self: &Arc<Self>,
        id: &str,
        revision: &str,
        credential_id: &str,
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if vault.get(id)?.conflict {
                return Err(MobileError::InConflict);
            }
            vault.remove_passkey(id, revision, credential_id)?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn history(&self, id: &str) -> Result<Vec<HistoryEntry>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let this_device = vault.device_id();
        let history = vault.history(id)?;
        Ok(history
            .iter()
            .map(|version| {
                // What a deletion deleted: the version it followed.
                let shown = version.item.as_ref().or_else(|| {
                    version.parents.iter().find_map(|parent| {
                        history
                            .iter()
                            .find(|other| &other.revision == parent)
                            .and_then(|other| other.item.as_ref())
                    })
                });
                HistoryEntry {
                    revision: version.revision.clone(),
                    deleted: version.item.is_none(),
                    current: version.current,
                    first: version.parents.is_empty(),
                    merged: version.parents.len() > 1,
                    title: shown.map(|item| item.title.clone()).unwrap_or_default(),
                    username: shown.map(|item| item.username.clone()).unwrap_or_default(),
                    url: shown.map(|item| item.url.clone()).unwrap_or_default(),
                    changed: version
                        .changed
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect(),
                    device: short_device(&version.author_device_id),
                    this_device: Some(version.author_device_id) == this_device,
                    saved_at: version.saved_at,
                }
            })
            .collect())
    }

    pub(crate) async fn deleted_items(&self) -> Result<Vec<DeletedEntry>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let this_device = vault.device_id();
        Ok(vault
            .deleted_items()?
            .into_iter()
            .filter_map(|deleted| {
                let item = deleted.last.item.as_ref()?;
                Some(DeletedEntry {
                    id: deleted.item_id.clone(),
                    title: item.title.clone(),
                    kind: item.kind.into(),
                    username: item.username.clone(),
                    url: item.url.clone(),
                    last: deleted.last.revision.clone(),
                    device: short_device(&deleted.deleted_by),
                    this_device: Some(deleted.deleted_by) == this_device,
                    deleted_at: deleted.deleted_at,
                    heads: deleted.heads,
                })
            })
            .collect())
    }

    pub(crate) async fn restore(
        self: &Arc<Self>,
        id: &str,
        revision: &str,
        heads: &[String],
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let history = vault.history(id)?;
            if history.iter().filter(|version| version.current).count() > 1 {
                return Err(MobileError::InConflict);
            }
            let version = history
                .iter()
                .find(|version| version.revision == revision)
                .ok_or(MobileError::NotFound)?;
            let item = version
                .item
                .as_ref()
                .ok_or_else(|| MobileError::InvalidItem {
                    reason: "that version deletes the item: choose one before it".into(),
                })?;
            if !crate::ItemKind::from(item.kind).editable_here() {
                return Err(MobileError::NotEditableHere);
            }
            vault.restore(id, revision, heads)?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn dismiss_deleted(
        self: &Arc<Self>,
        id: &str,
        heads: &[String],
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            vault.dismiss_deleted(id, heads)?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn empty_trash(self: &Arc<Self>) -> Result<u32, MobileError> {
        let dismissed = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            vault.empty_trash()?
        };
        if dismissed > 0 {
            self.sync_soon().await;
        }
        Ok(u32::try_from(dismissed).unwrap_or(u32::MAX))
    }

    pub(crate) async fn export_fido_cxf_to_file(
        &self,
        current_password: &str,
        path: &std::path::Path,
        include_passkeys: bool,
    ) -> Result<CxfExportSummary, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let summary = vault
            .export_fido_cxf(
                current_password,
                path,
                osm_vault_core::CxfExportOptions { include_passkeys },
            )
            .map_err(|error| match error {
                osm_vault_core::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                    MobileError::FileExists
                }
                other => other.into(),
            })?;
        Ok(CxfExportSummary {
            items: u32::try_from(summary.items).unwrap_or(u32::MAX),
            logins: u32::try_from(summary.logins).unwrap_or(u32::MAX),
            notes: u32::try_from(summary.notes).unwrap_or(u32::MAX),
            cards: u32::try_from(summary.cards).unwrap_or(u32::MAX),
            identities: u32::try_from(summary.identities).unwrap_or(u32::MAX),
            passkeys: u32::try_from(summary.passkeys).unwrap_or(u32::MAX),
            skipped_passkeys: u32::try_from(summary.skipped_passkeys).unwrap_or(u32::MAX),
        })
    }

    pub(crate) async fn recovery_enabled(&self) -> Result<bool, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        if !vault.is_unlocked() {
            return Err(MobileError::Locked);
        }
        Ok(vault.recovery_enabled())
    }

    pub(crate) async fn enable_recovery(&self, recovery_key: &str) -> Result<(), MobileError> {
        let parsed = RecoveryKey::parse(recovery_key.trim())?;
        let mut vault = self.vault.lock().await;
        let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
        if !vault.is_unlocked() {
            return Err(MobileError::Locked);
        }
        vault.enable_recovery(&parsed)?;
        Ok(())
    }

    pub(crate) async fn export_backup_to_file(
        self: &Arc<Self>,
        path: &std::path::Path,
    ) -> Result<BackupExportSummary, MobileError> {
        let verification = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if !vault.is_unlocked() {
                return Err(MobileError::Locked);
            }
            if !vault.recovery_enabled() {
                return Err(MobileError::RecoveryNotEnabled);
            }
            vault.export_backup(path).map_err(|error| match error {
                osm_vault_core::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                    MobileError::FileExists
                }
                other => other.into(),
            })?;
            let verification = vault.verify_backup_with_vault(path)?;
            // Record the cross-device backup note in `osm-backups`; failure to
            // note the timestamp never invalidates the already-verified archive.
            let _ = vault.note_backup();
            verification
        };
        self.sync_soon().await;
        Ok(BackupExportSummary {
            format_version: verification.format_version,
            items: u32::try_from(verification.check.items).unwrap_or(u32::MAX),
            revisions: u32::try_from(verification.check.revisions).unwrap_or(u32::MAX),
            held: u32::try_from(verification.check.held).unwrap_or(u32::MAX),
            attachments: u32::try_from(verification.check.attachments).unwrap_or(u32::MAX),
        })
    }

    pub(crate) async fn verify_backup_file(
        &self,
        path: &std::path::Path,
        file_name: &str,
        recovery_key: Option<&str>,
    ) -> Result<BackupVerificationSummary, MobileError> {
        let meta = std::fs::metadata(path).map_err(|error| MobileError::InvalidBackup {
            reason: format!("the backup file cannot be read: {error}"),
        })?;
        if !meta.is_file() {
            return Err(MobileError::InvalidBackup {
                reason: "the chosen path is not a regular file".into(),
            });
        }
        if meta.len() > MAX_BACKUP_FILE_BYTES {
            return Err(MobileError::InvalidBackup {
                reason: "the backup file exceeds the 512 MiB limit".into(),
            });
        }

        let display_name = if file_name.trim().is_empty() {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "backup.osmbackup".into())
        } else {
            file_name.trim().to_owned()
        };

        let parsed_recovery = match recovery_key
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(raw) => Some(RecoveryKey::parse(raw)?),
            None => None,
        };

        let (verification, matches_active_vault) = match parsed_recovery {
            Some(key) => {
                let active_id = {
                    let vault = self.vault.lock().await;
                    vault
                        .as_ref()
                        .filter(|vault| vault.is_unlocked())
                        .map(Vault::vault_id)
                };
                let verification = Vault::verify_backup_file(path, &key)?;
                let matches = active_id == Some(verification.vault_id);
                (verification, matches)
            }
            None => {
                let vault = self.vault.lock().await;
                let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
                if !vault.is_unlocked() {
                    return Err(MobileError::Locked);
                }
                if !vault.recovery_enabled() {
                    return Err(MobileError::RecoveryNotEnabled);
                }
                let verification = vault.verify_backup_with_vault(path)?;
                (verification, true)
            }
        };

        Ok(BackupVerificationSummary {
            file_name: display_name,
            format_version: verification.format_version,
            items: u32::try_from(verification.check.items).unwrap_or(u32::MAX),
            revisions: u32::try_from(verification.check.revisions).unwrap_or(u32::MAX),
            held: u32::try_from(verification.check.held).unwrap_or(u32::MAX),
            attachments: u32::try_from(verification.check.attachments).unwrap_or(u32::MAX),
            matches_active_vault,
        })
    }

    pub(crate) async fn attach_file(
        self: &Arc<Self>,
        item_id: &str,
        expected_revision: &str,
        source_path: &std::path::Path,
        filename: Option<&str>,
        mime_type: Option<&str>,
    ) -> Result<AttachmentSummary, MobileError> {
        let summary = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let (desc, _) =
                vault.attach_file(item_id, expected_revision, source_path, filename, mime_type)?;
            AttachmentSummary::from(desc.summary(true, false))
        };
        self.sync_soon().await;
        Ok(summary)
    }

    pub(crate) async fn remove_attachment(
        self: &Arc<Self>,
        item_id: &str,
        expected_revision: &str,
        attachment_id: &str,
    ) -> Result<String, MobileError> {
        let revision = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            vault
                .remove_attachment(item_id, expected_revision, attachment_id)?
                .revision
        };
        self.sync_soon().await;
        Ok(revision)
    }

    pub(crate) async fn export_attachment_to_file(
        &self,
        item_id: &str,
        attachment_id: &str,
        dest_path: &std::path::Path,
    ) -> Result<u64, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        vault
            .export_attachment_to_file(item_id, attachment_id, dest_path)
            .map_err(|error| match error {
                osm_vault_core::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                    MobileError::FileExists
                }
                other => other.into(),
            })
    }

    pub(crate) async fn read_attachment_text(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<String, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let mut text = vault.read_attachment_text(item_id, attachment_id)?;
        Ok(std::mem::take(&mut *text))
    }

    pub(crate) async fn attachment_storage_bytes(&self) -> Result<u64, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        Ok(vault.attachment_storage_bytes()?)
    }

    pub(crate) async fn missing_attachment_count(&self) -> Result<u32, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        Ok(u32::try_from(vault.missing_attachments()?.len()).unwrap_or(u32::MAX))
    }

    pub(crate) async fn preview_fido_cxf_file(
        &self,
        path: &std::path::Path,
        file_name: &str,
    ) -> Result<CxfImportSummary, MobileError> {
        use std::io::Read as _;

        let file = std::fs::File::open(path).map_err(|error| MobileError::InvalidImport {
            reason: format!("the file cannot be read: {error}"),
        })?;
        let meta = file
            .metadata()
            .map_err(|error| MobileError::InvalidImport {
                reason: format!("the file cannot be read: {error}"),
            })?;
        if !meta.is_file() {
            return Err(MobileError::InvalidImport {
                reason: "the chosen path is not a regular file".into(),
            });
        }
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err(MobileError::InvalidImport {
                reason: "the file is too large to be an export of logins".into(),
            });
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_IMPORT_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| MobileError::InvalidImport {
                reason: format!("the file cannot be read: {error}"),
            })?;
        if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
            return Err(MobileError::InvalidImport {
                reason: "the file is too large to be an export of logins".into(),
            });
        }
        let preview =
            osm_vault_core::preview_import(osm_vault_core::ImportFormat::FidoCxfJson, &bytes)?;
        let vault = self.vault.lock().await;
        let existing = vault.as_ref().ok_or(MobileError::NoVault)?.list()?;
        let count = |kind: ItemKind| -> u32 {
            u32::try_from(
                preview
                    .items()
                    .iter()
                    .filter(|item| item.kind == kind)
                    .count(),
            )
            .unwrap_or(u32::MAX)
        };
        let passkeys = u32::try_from(
            preview
                .items()
                .iter()
                .map(|item| item.passkeys.len())
                .sum::<usize>(),
        )
        .unwrap_or(u32::MAX);
        let already = u32::try_from(
            preview
                .items()
                .iter()
                .filter(|item| {
                    existing.iter().any(|known| {
                        known.kind == item.kind
                            && known.url.trim() == item.url.trim()
                            && known.username.trim() == item.username.trim()
                            && (!item.url.trim().is_empty() || !item.username.trim().is_empty())
                    })
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        let display_name = if file_name.trim().is_empty() {
            path.file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned()
        } else {
            file_name.trim().to_owned()
        };
        let summary = CxfImportSummary {
            file: display_name,
            items: u32::try_from(preview.valid_count()).unwrap_or(u32::MAX),
            logins: count(ItemKind::Login),
            notes: count(ItemKind::SecureNote),
            cards: count(ItemKind::Card),
            identities: count(ItemKind::Identity),
            passkeys,
            already,
            warnings: preview
                .warnings()
                .iter()
                .map(|warning| ImportWarning {
                    row: u32::try_from(warning.row).unwrap_or(u32::MAX),
                    message: warning.message.clone(),
                })
                .collect(),
        };
        // Store while still holding `self.vault` so a concurrent lock cannot
        // clear `pending_import` before this preview is installed.
        *self.pending_import.lock().await = Some(preview);
        Ok(summary)
    }

    pub(crate) async fn confirm_import(self: &Arc<Self>) -> Result<u32, MobileError> {
        let added = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            if !vault.is_unlocked() {
                return Err(MobileError::Locked);
            }
            let preview = self
                .pending_import
                .lock()
                .await
                .take()
                .ok_or(MobileError::NoImport)?;
            vault.confirm_import(preview)?.len()
        };
        if added > 0 {
            self.sync_soon().await;
        }
        Ok(u32::try_from(added).unwrap_or(u32::MAX))
    }

    pub(crate) async fn cancel_import(&self) {
        self.pending_import.lock().await.take();
    }

    /// After a change here, online: syncs at once rather than at the next
    /// interval, tracked on the control plane so going offline aborts it.
    pub(crate) async fn sync_soon(self: &Arc<Self>) {
        if let Some(control) = self.control.lock().await.clone() {
            self.sync_once(&control);
        }
    }

    /// Zero-plaintext cross-vault copy or move between two simultaneously unlocked
    /// `Runtime` instances on the same phone (ADR-0005 M2/M4). Locks both vaults
    /// in canonical pointer order so concurrent opposite-direction transfers cannot
    /// deadlock; plaintext secrets and attachment bytes stay strictly in Rust.
    pub(crate) async fn copy_or_move_item(
        source: &Arc<Self>,
        dest: &Arc<Self>,
        item_id: &str,
        expected_revision: &str,
        move_item: bool,
    ) -> Result<String, MobileError> {
        if Arc::ptr_eq(source, dest) {
            return Err(MobileError::InvalidItem {
                reason: "choose a different destination vault".into(),
            });
        }
        let source_first = (Arc::as_ptr(source) as usize) < (Arc::as_ptr(dest) as usize);
        let (mut src_guard, mut dst_guard) = if source_first {
            let src_guard = source.vault.lock().await;
            let dst_guard = dest.vault.lock().await;
            (src_guard, dst_guard)
        } else {
            let dst_guard = dest.vault.lock().await;
            let src_guard = source.vault.lock().await;
            (src_guard, dst_guard)
        };
        let src_vault = src_guard.as_mut().ok_or(MobileError::NoVault)?;
        let dst_vault = dst_guard.as_mut().ok_or(MobileError::NoVault)?;
        if !src_vault.is_unlocked() || !dst_vault.is_unlocked() {
            return Err(MobileError::Locked);
        }
        if src_vault.get(item_id)?.conflict {
            return Err(MobileError::InConflict);
        }
        let created = if move_item {
            src_vault.move_item_to(item_id, expected_revision, dst_vault)?
        } else {
            src_vault.copy_item_to(item_id, dst_vault)?
        };
        Ok(created.item_id)
    }

    pub(crate) async fn password(&self, id: &str) -> Result<String, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        Ok(vault.get(id)?.item.password.clone())
    }

    pub(crate) async fn field(&self, id: &str, name: &str) -> Result<String, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let item = vault.get(id)?.item;
        item.custom_fields
            .get(name)
            .cloned()
            .ok_or(MobileError::NoSuchField)
    }

    pub(crate) async fn one_time_code(&self, id: &str) -> Result<String, MobileError> {
        Ok(self.one_time_code_with_ttl(id).await?.code)
    }

    pub(crate) async fn one_time_code_with_ttl(
        &self,
        id: &str,
    ) -> Result<OneTimeCode, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        if vault.get(id)?.item.totp_secret.is_none() {
            return Err(MobileError::NoOneTimeCode);
        }
        let mut generated = vault.item_totp_with_ttl(id, now())?;
        Ok(OneTimeCode {
            code: std::mem::take(&mut generated.code),
            period: u32::try_from(generated.period).unwrap_or(30),
            remaining_seconds: u32::try_from(generated.remaining_seconds).unwrap_or(30),
        })
    }

    pub(crate) async fn passkey_creation(
        &self,
        options: &str,
        caller: &PasskeyCaller,
    ) -> Result<PasskeyCreation, MobileError> {
        let asking = Asking::of(caller)?;
        let request = Registering::from_options(options, asking.page.as_ref())?;
        self.describe_passkey_creation(&request).await
    }

    pub(crate) async fn ios_passkey_creation(
        &self,
        request: IosPasskeyRegistrationRequest,
    ) -> Result<PasskeyCreation, MobileError> {
        let _ = client_data_hash_of(&request.client_data_hash)?;
        let request = Registering::from_parts(
            request.rp_id,
            request.user_handle,
            &request.user_name,
            &request.algorithms,
            request.exclude_credential_ids,
            request.verification.into(),
        )?;
        self.describe_passkey_creation(&request).await
    }

    async fn describe_passkey_creation(
        &self,
        request: &Registering,
    ) -> Result<PasskeyCreation, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let logins = vault
            .logins_for_site(&request.rp_id)?
            .into_iter()
            .map(ItemSummary::from)
            .collect();
        Ok(PasskeyCreation {
            rp_id: request.rp_id.clone(),
            rp_name: request.rp_name.clone(),
            user_name: request.user_name.clone(),
            user_display_name: request.user_display_name.clone(),
            verification: request.user_verification.into(),
            logins,
        })
    }

    pub(crate) async fn create_passkey(
        self: &Arc<Self>,
        options: &str,
        caller: &PasskeyCaller,
        verified: bool,
        into: Option<&str>,
    ) -> Result<String, MobileError> {
        let asking = Asking::of(caller)?;
        let request = Registering::from_options(options, asking.page.as_ref())?;
        let registration = self
            .create_passkey_checked(&request, verified, into)
            .await?;
        let (client_data, _) = asking.client_data(Ceremony::Create, &request.challenge);
        Ok(registration.response_json(&client_data))
    }

    pub(crate) async fn ios_create_passkey(
        self: &Arc<Self>,
        request: IosPasskeyRegistrationRequest,
        verified: bool,
        into: Option<&str>,
    ) -> Result<IosPasskeyRegistration, MobileError> {
        let _ = client_data_hash_of(&request.client_data_hash)?;
        let request = Registering::from_parts(
            request.rp_id,
            request.user_handle,
            &request.user_name,
            &request.algorithms,
            request.exclude_credential_ids,
            request.verification.into(),
        )?;
        let registration = self
            .create_passkey_checked(&request, verified, into)
            .await?;
        Ok(IosPasskeyRegistration {
            rp_id: request.rp_id,
            credential_id: registration.credential_id,
            attestation_object: registration.attestation_object,
        })
    }

    async fn create_passkey_checked(
        self: &Arc<Self>,
        request: &Registering,
        verified: bool,
        into: Option<&str>,
    ) -> Result<passkey::Registration, MobileError> {
        if request.user_verification == UserVerification::Required && !verified {
            return Err(MobileError::NotVerified);
        }
        let registration = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            // Asked only now that the owner chose to save, so that a site
            // learns nothing of the vault before.
            if vault.holds_passkey(&request.rp_id, &request.exclude)? {
                return Err(MobileError::PasskeyExists);
            }
            let target_revision = match into {
                Some(id) => {
                    let found = vault.get(id)?;
                    if found.conflict {
                        return Err(MobileError::InConflict);
                    }
                    if found.item.kind != ItemKind::Login {
                        return Err(MobileError::NotALogin);
                    }
                    if !Origin::of_url(&found.item.url)
                        .is_some_and(|origin| passkey::rp_id_allowed(&request.rp_id, &origin))
                    {
                        return Err(MobileError::NotForThisPage);
                    }
                    Some(found.revision)
                }
                None => None,
            };
            let created = request.create(verified, now())?;
            match (into, target_revision) {
                (Some(id), Some(revision)) => {
                    vault.add_passkey(id, &revision, created.passkey)?;
                }
                _ => {
                    vault.save_passkey_as_login(created.passkey, &request.rp_id)?;
                }
            }
            created.registration
        };
        self.sync_soon().await;
        Ok(registration)
    }

    pub(crate) async fn passkey_sign_in(
        &self,
        options: &str,
        caller: &PasskeyCaller,
    ) -> Result<PasskeySignIn, MobileError> {
        let asking = Asking::of(caller)?;
        let request = Signing::from_options(options, asking.page.as_ref())?;
        self.describe_passkey_sign_in(&request).await
    }

    pub(crate) async fn ios_passkey_sign_in(
        &self,
        request: IosPasskeyAssertionRequest,
    ) -> Result<PasskeySignIn, MobileError> {
        let _ = client_data_hash_of(&request.client_data_hash)?;
        let request = Signing::from_parts(
            request.rp_id,
            request.allowed_credential_ids,
            request.verification.into(),
        )?;
        self.describe_passkey_sign_in(&request).await
    }

    async fn describe_passkey_sign_in(
        &self,
        request: &Signing,
    ) -> Result<PasskeySignIn, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let passkeys = vault
            .passkeys_for(&request.rp_id, &request.allowed)?
            .into_iter()
            .map(|found| PasskeyChoice {
                item_id: found.item_id,
                title: found.title,
                credential_id: found.passkey.credential_id,
                user_name: found.passkey.user_name,
                user_display_name: found.passkey.user_display_name,
            })
            .collect();
        Ok(PasskeySignIn {
            rp_id: request.rp_id.clone(),
            verification: request.user_verification.into(),
            passkeys,
        })
    }

    pub(crate) async fn sign_in_with_passkey(
        &self,
        options: &str,
        caller: &PasskeyCaller,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<String, MobileError> {
        let asking = Asking::of(caller)?;
        let request = Signing::from_options(options, asking.page.as_ref())?;
        let (client_data, hash) = asking.client_data(Ceremony::Get, &request.challenge);
        let assertion = self
            .sign_in_checked(&request, &hash, item_id, credential_id, verified)
            .await?;
        Ok(assertion.response_json(&client_data))
    }

    pub(crate) async fn ios_sign_in_with_passkey(
        &self,
        request: IosPasskeyAssertionRequest,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<IosPasskeyAssertion, MobileError> {
        let hash = client_data_hash_of(&request.client_data_hash)?;
        let request = Signing::from_parts(
            request.rp_id,
            request.allowed_credential_ids,
            request.verification.into(),
        )?;
        let assertion = self
            .sign_in_checked(&request, &hash, item_id, credential_id, verified)
            .await?;
        Ok(IosPasskeyAssertion {
            rp_id: request.rp_id,
            credential_id: assertion.credential_id,
            user_handle: assertion.user_handle,
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
        })
    }

    async fn sign_in_checked(
        &self,
        request: &Signing,
        hash: &[u8; 32],
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<passkey::Assertion, MobileError> {
        if request.user_verification == UserVerification::Required && !verified {
            return Err(MobileError::NotVerified);
        }
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        // Only one the site takes, whatever was chosen.
        if !vault
            .passkeys_for(&request.rp_id, &request.allowed)?
            .iter()
            .any(|found| found.item_id == item_id && found.passkey.credential_id == credential_id)
        {
            return Err(MobileError::NotFound);
        }
        Ok(vault.sign_with_passkey(
            item_id,
            credential_id,
            &request.rp_id,
            hash,
            request.user_verification,
            verified,
            now(),
        )?)
    }

    pub(crate) async fn offer(
        &self,
        requester: &Requester,
        asks: Asks,
    ) -> Result<Offer, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::offer(vault, &self.app_choices, requester, asks)
    }

    pub(crate) async fn fill(
        &self,
        requester: &Requester,
        id: &str,
        asks: Asks,
        owner_chose: bool,
    ) -> Result<Filled, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::fill(
            vault,
            &self.app_choices,
            requester,
            id,
            asks,
            owner_chose,
            now(),
        )
    }

    pub(crate) async fn logins_to_choose(
        &self,
        asks: Asks,
    ) -> Result<Vec<ItemSummary>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::logins_to_choose(vault, asks)
    }

    pub(crate) async fn offer_cards(&self) -> Result<Vec<ItemSummary>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::offer_cards(vault)
    }

    pub(crate) async fn fill_card(&self, id: &str) -> Result<CardFill, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::fill_card(vault, id)
    }

    pub(crate) async fn offer_identities(&self) -> Result<Vec<ItemSummary>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::offer_identities(vault)
    }

    pub(crate) async fn fill_identity(&self, id: &str) -> Result<IdentityFill, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::fill_identity(vault, id)
    }

    pub(crate) async fn save_candidates_for(
        &self,
        requester: &Requester,
        username: &str,
        password: &str,
    ) -> Result<Vec<SaveCandidate>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        fill::save_candidates(vault, &self.app_choices, requester, username, password)
    }

    pub(crate) async fn update_saved(
        self: &Arc<Self>,
        requester: &Requester,
        id: &str,
        revision: &str,
        username: &str,
        password: String,
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            fill::update_saved(
                vault,
                &self.app_choices,
                requester,
                id,
                revision,
                username,
                password,
            )?;
        }
        self.sync_soon().await;
        Ok(())
    }

    pub(crate) async fn save_new(
        self: &Arc<Self>,
        requester: &Requester,
        title: String,
        username: String,
        password: String,
    ) -> Result<String, MobileError> {
        let id = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            fill::save_new(
                vault,
                &self.app_choices,
                requester,
                title,
                username,
                password,
            )?
        };
        self.sync_soon().await;
        Ok(id)
    }

    pub(crate) async fn import_app_choices(
        &self,
        earlier: std::collections::HashMap<String, Vec<String>>,
    ) -> Result<(), MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        self.app_choices.import(vault, earlier)
    }

    pub(crate) async fn join_start(self: &Arc<Self>, code: &str) -> Result<String, MobileError> {
        if self.removed.load(Ordering::SeqCst) {
            return Err(MobileError::Removed);
        }
        if self.vault.lock().await.is_some() {
            return Err(MobileError::VaultExists);
        }
        if let Some(earlier) = self.join.lock().await.take() {
            earlier.control.stop().await;
            self.forget_control().await;
        }
        let invitation = Invitation::decode(code).map_err(|_| MobileError::InvalidInvitation)?;
        let prepared = PreparedJoin::new(invitation, &mut *self.peers.lock().await, now())?;
        let mut connection = prepared.connect().await?;
        // The relay an invitation for a device that is away names: this
        // device is registered at it already, and the vault's devices reach
        // it there while they enroll it.
        let relay = connection.take_relay();
        let relay_code = connection
            .joiner()
            .invitation_relay()
            .and_then(|code| code.encode().ok());
        // The node runs from here on so that the leader can bring this
        // device up to date. It accepts no one until the inviting device
        // names the members.
        let joiner = connection.joiner();
        let control = self
            .start_control(joiner.vault_id(), joiner.control_device())
            .await?;
        if let (Some((relay, relayed)), Some(code)) = (relay, relay_code) {
            // Kept in memory while the join lasts, and in the peer store once
            // it has succeeded (`join_finish`): a join that is given up, or
            // quit, leaves nothing behind for the next vault to use.
            control.stop_relay();
            control.endpoint.set_relay(Some(relay));
            let serving = tokio::spawn(serve_relayed(
                relayed,
                control.endpoint.clone(),
                control.node.clone(),
                Some(control.sync.clone()),
            ));
            *control
                .relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((code, serving));
        }
        let sas = connection.sas();
        *self.join.lock().await = Some(JoinState {
            connection,
            control,
        });
        Ok(sas)
    }

    pub(crate) async fn join_finish(self: &Arc<Self>, password: &str) -> Result<(), MobileError> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(MobileError::PasswordTooShort {
                minimum: MIN_PASSWORD_CHARS as u32,
            });
        }
        let Some(JoinState {
            connection,
            control,
        }) = self.join.lock().await.take()
        else {
            return Err(MobileError::NotJoining);
        };
        if let Err(error) = self.finish_join(connection, &control, password).await {
            control.stop().await;
            self.forget_control().await;
            return Err(error);
        }
        // The relay the invitation named is this device's until the vault
        // says otherwise; kept now, for a start before the first sync.
        let from_invitation = control
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|(code, _)| code.clone());
        if let Some(code) = from_invitation {
            let _ = self.peers.lock().await.set_relay_code(Some(&code));
        }
        self.maintain(&control).await;
        // Fetch the vault's contents right away.
        self.sync_once(&control);
        Ok(())
    }

    async fn finish_join(
        &self,
        connection: PairingConnection,
        control: &Control,
        password: &str,
    ) -> Result<(), MobileError> {
        let (joiner, grant) = connection.receive_enrollment().await?;
        // The grant names the members: accept them, and keep telling them
        // where this device listens until one of them has brought it up to
        // date and the keys have arrived.
        control.endpoint.introduce_grant(&joiner, &grant)?;
        let deadline = tokio::time::Instant::now() + ENROLLMENT_TIMEOUT;
        while !joiner.enrolled(&control.node.state()) {
            if tokio::time::Instant::now() > deadline {
                return Err(MobileError::EnrollmentTimeout);
            }
            control.endpoint.announce_all().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let committed = control.node.state();
        let mut vault = self.vault.lock().await;
        if vault.is_some() {
            return Err(MobileError::VaultExists);
        }
        *vault = Some(joiner.finish_enrollment(
            &grant,
            true,
            &committed,
            self.directory.join(VAULT_FILE),
            password,
        )?);
        Ok(())
    }

    pub(crate) async fn cancel_join(&self) {
        if let Some(join) = self.join.lock().await.take() {
            join.control.stop().await;
            self.forget_control().await;
        }
    }

    /// Stops the control plane of a join that did not finish and deletes
    /// its database: its device identity belongs to no vault.
    async fn forget_control(&self) {
        if let Some(control) = self.control.lock().await.take() {
            control.stop().await;
        }
        let _ = self.peers.lock().await.set_relay_code(None);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(self.directory.join(format!("{CONTROL_FILE}{suffix}")));
        }
    }

    /// Starts the control plane if offline and reconciles committed state,
    /// without starting an extra background sync task. Returns `Some(control)`
    /// when this call brought the device online, or `None` if it was already
    /// online.
    async fn bring_online(self: &Arc<Self>) -> Result<Option<Arc<Control>>, MobileError> {
        if self.removed.load(Ordering::SeqCst) {
            return Err(MobileError::Removed);
        }
        if self.control.lock().await.is_some() {
            return Ok(None);
        }
        let identity = {
            let vault = self.vault.lock().await;
            let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
            vault.device_id().map(|device| (vault.vault_id(), device))
        };
        let Some((vault_id, device)) = identity else {
            return Err(MobileError::NoVault);
        };
        if !self.directory.join(CONTROL_FILE).exists() {
            return Err(MobileError::Network {
                reason: "this device does not belong to a vault's devices".into(),
            });
        }
        let control = self
            .start_control(vault_id, osm_vault_membership::device_id_from_bytes(device))
            .await?;
        self.update_status(|status| status.state = SyncState::Idle);
        self.maintain(&control).await;
        Ok(Some(control))
    }

    pub(crate) async fn go_online(self: &Arc<Self>) -> Result<(), MobileError> {
        if let Some(control) = self.bring_online().await? {
            self.sync_once(&control);
        }
        Ok(())
    }

    /// Starts a sync with the members as one of the control plane's tasks,
    /// so that going offline stops it with the others: one left running
    /// would still send what was written after.
    fn sync_once(self: &Arc<Self>, control: &Control) {
        let runtime = self.clone();
        let sync = tokio::spawn(async move {
            let _ = runtime.sync_with_members().await;
        });
        let mut tasks = control
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tasks.retain(|task| !task.is_finished());
        tasks.push(sync);
    }

    pub(crate) async fn go_offline(&self) {
        self.browser_pair.lock().await.take();
        if let Some(join) = self.join.lock().await.take() {
            join.control.stop().await;
        }
        if let Some(control) = self.control.lock().await.take() {
            control.stop().await;
        }
        self.update_status(|status| {
            if status.state != SyncState::Removed {
                status.state = SyncState::Offline;
            }
        });
    }

    pub(crate) async fn sync_now(self: &Arc<Self>) -> Result<SyncStatus, MobileError> {
        self.bring_online().await?;
        self.no_sync_under_way().await;
        self.sync_with_members().await?;
        Ok(self.status())
    }

    pub(crate) async fn sync_in_background(self: &Arc<Self>) -> Result<SyncStatus, MobileError> {
        let started = self.bring_online().await?.is_some();
        // Wait for any already-running foreground sync before running our own,
        // and ensure none is under way before going offline again.
        self.no_sync_under_way().await;
        let result = self.sync_with_members().await;
        if started {
            self.no_sync_under_way().await;
            self.go_offline().await;
        }
        result.map(|()| self.status())
    }

    async fn no_sync_under_way(&self) {
        while self.syncing.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(crate) fn status(&self) -> SyncStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn update_status(&self, change: impl FnOnce(&mut SyncStatus)) {
        change(
            &mut self
                .status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
    }

    /// Starts this device's control-plane node and listener, if they are
    /// not running.
    async fn start_control(
        self: &Arc<Self>,
        vault_id: [u8; 32],
        device: DeviceId,
    ) -> Result<Arc<Control>, MobileError> {
        let mut slot = self.control.lock().await;
        if let Some(control) = slot.as_ref() {
            return Ok(control.clone());
        }
        let endpoint = {
            let mut peers = self.peers.lock().await;
            MemberEndpoint::new(vault_id, &mut peers, self.addresses.clone())?
        };
        endpoint.set_blob_store(Some(osm_vault_core::BlobStore::for_vault(
            &self.directory.join(VAULT_FILE),
        )));
        let node = start_node(
            self.directory.join(CONTROL_FILE),
            device,
            &endpoint,
            NodeOptions::default(),
        )
        .await?;
        // Over IPv6 and IPv4 alike.
        let listener = match osm_vault_peer::listen(self.port) {
            Ok(listener) => listener,
            Err(_) => osm_vault_peer::listen(0)?,
        };
        endpoint.set_listen_port(listener.local_addr()?.port());
        let (sync, incoming) = mpsc::channel(4);
        let control = Arc::new(Control {
            endpoint: endpoint.clone(),
            node: node.clone(),
            tasks: StdMutex::new(Vec::new()),
            sync: sync.clone(),
            relay: StdMutex::new(None),
            submitting_grants: Arc::new(AtomicBool::new(false)),
        });
        let desk = self.remote_desk.clone();
        let browsers = self.browsers.clone();
        let browser_endpoint = endpoint.clone();
        let tasks = vec![
            tokio::spawn(serve_members(listener, endpoint, node, Some(sync))),
            tokio::spawn(async move {
                let _ =
                    serve_browser_fills(browser_endpoint, browsers, move |tls_stream, paired| {
                        let desk = desk.clone();
                        async move {
                            osm_vault_browser::serve_remote(
                                tls_stream,
                                caller_for_browser_kind(paired.browser_kind),
                                Some(paired.label),
                                &desk,
                            )
                            .await;
                        }
                    })
                    .await;
            }),
            tokio::spawn(self.clone().receive(control.clone(), incoming)),
            tokio::spawn(self.clone().watch(control.clone())),
            tokio::spawn(self.clone().sync_now_and_then()),
        ];
        *control
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = tasks;
        *slot = Some(control.clone());
        drop(slot);
        // The relay the vault named when it was last unlocked here, if any.
        let cached = self.peers.lock().await.relay_code().ok().flatten();
        self.use_relay(&control, cached).await;
        // Tell the members it knows where it listens now: a phone's
        // address changes from one network to the next.
        let announcer = control.clone();
        let announce = tokio::spawn(async move {
            announcer.endpoint.announce_all().await;
        });
        control
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(announce);
        Ok(control)
    }

    /// Runs the sync connections other members open to this device.
    async fn receive(
        self: Arc<Self>,
        control: Arc<Control>,
        mut incoming: mpsc::Receiver<MemberSync>,
    ) {
        while let Some(connection) = incoming.recv().await {
            self.update_status(|status| status.state = SyncState::Syncing);
            let peer = connection.device();
            let result = connection
                .run_shared(&self.vault, &control.node.state())
                .await;
            let ok = result.is_ok();
            self.finish_sync(&control, result.map(|report| vec![report]));
            if ok {
                self.pull_missing_blobs_from_peer(&control, peer).await;
            }
            self.refresh_relay(&control).await;
        }
    }

    async fn pull_missing_blobs_from_peer(&self, control: &Control, device: DeviceId) {
        let needs_pull = {
            let vault = self.vault.lock().await;
            vault
                .as_ref()
                .filter(|v| v.is_unlocked())
                .and_then(|v| v.missing_attachments().ok())
                .is_some_and(|missing| !missing.is_empty())
        };
        if !needs_pull {
            return;
        }
        if let Ok(client) = control.endpoint.connect_blobs(device).await {
            let _ = client.pull_missing_shared(&self.vault).await;
        }
    }

    /// Uses the relay `code` names, or none. A code that does not read as
    /// one is not used.
    async fn use_relay(&self, control: &Control, code: Option<Zeroizing<String>>) {
        let running = control
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|(code, _)| code.clone());
        if running.as_deref() == code.as_deref() {
            return;
        }
        control.stop_relay();
        let Some(code) = code else {
            return;
        };
        let Ok(relay_code) = RelayCode::decode(&code) else {
            return;
        };
        let Ok(identity) = self.peers.lock().await.transport_identity() else {
            return;
        };
        let (relay, relayed) = Relay::start(relay_code, identity);
        control.endpoint.set_relay(Some(relay));
        let serving = tokio::spawn(serve_relayed(
            relayed,
            control.endpoint.clone(),
            control.node.clone(),
            Some(control.sync.clone()),
        ));
        *control
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((code, serving));
    }

    /// While the vault is unlocked, brings this device's relay in line with
    /// the vault's: keeps its code for when the vault is locked, and uses it.
    async fn refresh_relay(&self, control: &Control) {
        let wanted = {
            let vault = self.vault.lock().await;
            match vault.as_ref().filter(|vault| vault.is_unlocked()) {
                Some(vault) => match (vault.relay(), vault.has_relay_setting()) {
                    (Ok(wanted), Ok(said)) if said || wanted.is_some() => wanted,
                    // The vault has not said yet: a device that joined
                    // through an invitation's relay keeps it until it does.
                    _ => return,
                },
                None => return,
            }
        };
        {
            let mut peers = self.peers.lock().await;
            if peers.relay_code().ok().flatten().as_deref() != wanted.as_deref() {
                let _ = peers.set_relay_code(wanted.as_deref().map(String::as_str));
            }
        }
        self.use_relay(control, wanted).await;
    }

    /// Keeps the vault in line with committed membership whenever it
    /// changes, and checks at intervals whether a member said this device
    /// was removed.
    async fn watch(self: Arc<Self>, control: Arc<Control>) {
        let mut applied = control.node.subscribe();
        loop {
            tokio::select! {
                changed = applied.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    self.maintain(&control).await;
                }
                _ = tokio::time::sleep(WATCH_INTERVAL) => {
                    if control.endpoint.told_removed() {
                        self.maintain(&control).await;
                    }
                }
            }
            if self.removed.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    /// Syncs at intervals while online.
    async fn sync_now_and_then(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SYNC_INTERVAL).await;
            let _ = self.sync_with_members().await;
        }
    }

    /// Brings the vault in line with committed control state. Unlocked, it
    /// also verifies what was received while locked and gives members the
    /// keys they lack.
    async fn maintain(&self, control: &Control) {
        let state = control.node.state();
        control.endpoint.forget_departed(&state);
        let mut removed = control.endpoint.told_removed();
        let mut grants = Vec::new();
        let mut pending = None;
        let mut failure = None;
        {
            let mut vault = self.vault.lock().await;
            if let Some(vault) = vault.as_mut() {
                match control::reconcile(vault, &state) {
                    Ok(reconciled) => removed |= reconciled.removed,
                    Err(error) => failure = Some(error.to_string()),
                }
                // A control state with no genesis, as one a writer of the
                // phone's files put there, says nothing of who may write.
                if failure.is_none() && !removed && vault.is_unlocked() && state.epoch > 0 {
                    match vault.process_staged() {
                        Ok(processed) => pending = Some(processed.pending),
                        Err(error) => failure = Some(error.to_string()),
                    }
                    if let Ok(Some(pq_reg)) = control::pq_key_registration_request(vault, &state) {
                        grants.push(pq_reg);
                    }
                    grants.extend(control::grant_requests(vault, &state).unwrap_or_default());
                }
            }
        }
        // Submit PQ-key registration and epoch-key grants asynchronously so
        // `unlock()` and `bring_online()` never stall waiting on a sleeping or
        // unreachable Raft leader (whose `write_timeout` is 10 seconds).
        control.submit_grants_in_background(grants);
        if removed {
            self.mark_removed();
        }
        let members = control.endpoint.sync_peers().len() as u32;
        self.update_status(|status| {
            status.members = members;
            if let Some(pending) = pending {
                status.pending = pending as u32;
            }
            if removed {
                status.state = SyncState::Removed;
                status.message = Some("this device was removed from the vault".into());
            } else if let Some(failure) = failure {
                status.state = SyncState::Error;
                status.message = Some(failure);
            }
        });
        self.refresh_relay(control).await;
    }

    /// Remembers, also across a restart, that this device was removed. It
    /// stops taking part; its copy stays as it was.
    fn mark_removed(&self) {
        if !self.removed.swap(true, Ordering::SeqCst) {
            let _ = std::fs::write(self.directory.join(REMOVED_MARKER), b"");
        }
    }

    /// Syncs with every other member it knows an address for. At most one
    /// round runs at a time.
    async fn sync_with_members(&self) -> Result<(), MobileError> {
        if self.removed.load(Ordering::SeqCst) {
            return Err(MobileError::Removed);
        }
        let Some(control) = self.control.lock().await.clone() else {
            return Ok(());
        };
        if self.syncing.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let under_way = SyncUnderWay(&self.syncing);
        let peers = control.endpoint.sync_peers();
        if !peers.is_empty() {
            self.update_status(|status| status.state = SyncState::Syncing);
        }
        let mut reports = Vec::new();
        let mut failure = None;
        for device in peers {
            let session = async {
                let connection = control.endpoint.connect_sync(device).await?;
                connection
                    .run_shared(&self.vault, &control.node.state())
                    .await
            };
            match session.await {
                Ok(report) => {
                    reports.push(report);
                    self.pull_missing_blobs_from_peer(&control, device).await;
                }
                Err(osm_vault_peer::Error::Removed)
                    if control.endpoint.told_removed()
                        || control
                            .node
                            .state()
                            .removed
                            .contains_key(&control.node.device()) =>
                {
                    failure = Some(osm_vault_peer::Error::Removed);
                    break;
                }
                Err(osm_vault_peer::Error::Removed) => {
                    failure = Some(osm_vault_peer::Error::NotAMember);
                }
                Err(error) => failure = Some(error),
            }
        }
        drop(under_way);
        // One member being away is not a failed sync if another answered.
        let result = match failure {
            Some(osm_vault_peer::Error::Removed) => Err(osm_vault_peer::Error::Removed),
            Some(error) if reports.is_empty() => Err(error),
            _ => Ok(reports),
        };
        let outcome = match &result {
            Err(osm_vault_peer::Error::Removed) => Err(MobileError::Removed),
            Err(error) => Err(MobileError::Network {
                reason: error.to_string(),
            }),
            Ok(_) => Ok(()),
        };
        self.finish_sync(&control, result);
        self.refresh_relay(&control).await;
        outcome
    }

    fn finish_sync(
        &self,
        control: &Control,
        result: Result<Vec<SyncReport>, osm_vault_peer::Error>,
    ) {
        let members = control.endpoint.sync_peers().len() as u32;
        match result {
            Ok(reports) => self.update_status(|status| {
                status.members = members;
                if status.state == SyncState::Removed {
                    return;
                }
                status.state = SyncState::Synced;
                status.last_synced_at = Some(now());
                status.message = None;
                if let Some(pending) = reports.iter().map(|report| report.pending).max() {
                    status.pending = pending as u32;
                }
            }),
            Err(osm_vault_peer::Error::Removed) => {
                self.mark_removed();
                self.update_status(|status| {
                    status.state = SyncState::Removed;
                    status.message = Some("this device was removed from the vault".into());
                });
            }
            Err(error) => self.update_status(|status| {
                status.members = members;
                if status.state != SyncState::Removed {
                    status.state = SyncState::Error;
                    status.message = Some(error.to_string());
                }
            }),
        }
    }

    // -----------------------------------------------------------------------
    // Track 1: Phone-backed thin browser extension (`b'B'` channel)
    // -----------------------------------------------------------------------

    pub(crate) async fn relay_ws_url(&self) -> Result<Option<String>, MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        Ok(vault.relay_ws_url()?)
    }

    pub(crate) fn paired_browsers(&self) -> Vec<PairedBrowserInfo> {
        self.browsers
            .list()
            .into_iter()
            .map(paired_browser_info)
            .collect()
    }

    pub(crate) fn remove_paired_browser(&self, pin_hex: &str) -> Result<bool, MobileError> {
        let pin = parse_hex_32(pin_hex).ok_or_else(|| MobileError::InvalidItem {
            reason: "invalid browser pin".into(),
        })?;
        Ok(self.browsers.remove(&pin)?)
    }

    pub(crate) async fn start_browser_pairing(
        self: &Arc<Self>,
        relay_ws_url: &str,
        device_label: &str,
    ) -> Result<BrowserPairingStart, MobileError> {
        self.bring_online().await?;
        let control = self
            .control
            .lock()
            .await
            .clone()
            .ok_or(MobileError::NoVault)?;
        // Refresh relay from vault if unlocked so `peers` holds the latest relay code.
        self.refresh_relay(&control).await;
        let relay_code_str =
            self.peers
                .lock()
                .await
                .relay_code()?
                .ok_or_else(|| MobileError::Network {
                    reason: "configure a relay before linking a browser".into(),
                })?;
        let relay_code = RelayCode::decode(&relay_code_str)?;
        self.use_relay(&control, Some(relay_code_str)).await;

        let listener = BrowserPairingListener::start(
            &control.endpoint,
            &relay_code,
            relay_ws_url,
            device_label,
        )?;
        let start = BrowserPairingStart {
            link_code: listener.link_code().to_owned(),
            expires_at: listener.expires_at(),
        };
        *self.browser_pair.lock().await = Some(BrowserPairState::Listening(Box::new(listener)));
        Ok(start)
    }

    pub(crate) async fn await_browser_pairing(&self) -> Result<BrowserPairingPrompt, MobileError> {
        let (listener, cancel_rx) = {
            let mut slot = self.browser_pair.lock().await;
            let Some(BrowserPairState::Listening(listener)) = slot.take() else {
                return Err(MobileError::NotJoining);
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            *slot = Some(BrowserPairState::Awaiting(tx));
            (listener, rx)
        };
        let outcome = tokio::select! {
            res = listener.next_request() => res,
            _ = cancel_rx => Err(osm_vault_peer::Error::NotConfirmed),
        };
        let incoming = match outcome {
            Ok(pair) => pair,
            Err(err) => {
                self.browser_pair.lock().await.take();
                return Err(err.into());
            }
        };
        let prompt = BrowserPairingPrompt {
            browser_pin_hex: encode_hex_32(&incoming.browser_pin()),
            browser_kind: incoming.browser_kind().as_str().to_owned(),
            label: incoming.label().to_owned(),
            sas: incoming.sas().to_owned(),
        };
        *self.browser_pair.lock().await = Some(BrowserPairState::Confirming(Box::new(incoming)));
        Ok(prompt)
    }

    pub(crate) async fn confirm_browser_pairing(
        &self,
        approve: bool,
    ) -> Result<Option<PairedBrowserInfo>, MobileError> {
        let incoming = {
            let mut slot = self.browser_pair.lock().await;
            let Some(BrowserPairState::Confirming(incoming)) = slot.take() else {
                return Err(MobileError::NotJoining);
            };
            incoming
        };
        if approve {
            let paired = incoming.approve(&self.browsers).await?;
            Ok(Some(paired_browser_info(paired)))
        } else {
            incoming.decline().await?;
            Ok(None)
        }
    }

    pub(crate) async fn cancel_browser_pairing(&self) {
        if let Some(state) = self.browser_pair.lock().await.take() {
            match state {
                BrowserPairState::Listening(listener) => drop(listener),
                BrowserPairState::Awaiting(tx) => {
                    let _ = tx.send(());
                }
                BrowserPairState::Confirming(incoming) => {
                    let _ = incoming.decline().await;
                }
            }
        }
    }

    pub(crate) async fn remote_browser_request(
        &self,
    ) -> Result<Option<RemoteBrowserRequest>, MobileError> {
        let vault = self.vault.lock().await;
        let Some(choices) = self.remote_desk.choices(vault.as_ref())? else {
            return Ok(None);
        };
        let locked = choices.session.is_none();
        let (
            kind,
            cards,
            identities,
            passkeys,
            rp_id,
            rp_name,
            user_name,
            user_display_name,
            uv,
            max_pw,
            has_cur,
            logins,
        ) = if let Some(passkey) = choices.passkey {
            let kind = match passkey.ceremony {
                BrowserCeremony::Create => RemoteBrowserKind::PasskeyCreate,
                BrowserCeremony::Get => RemoteBrowserKind::PasskeyGet,
            };
            let passkeys = passkey
                .passkeys
                .into_iter()
                .map(|p| RemotePasskeyOption {
                    item_id: p.item_id,
                    title: p.title,
                    credential_id: p.passkey.credential_id,
                    user_name: p.passkey.user_name,
                    user_display_name: p.passkey.user_display_name,
                })
                .collect();
            let logins = passkey.logins.into_iter().map(ItemSummary::from).collect();
            (
                kind,
                Vec::new(),
                Vec::new(),
                passkeys,
                Some(passkey.rp_id),
                Some(passkey.rp_name),
                Some(passkey.user_name),
                Some(passkey.user_display_name),
                passkey.verification == UserVerification::Required,
                0,
                false,
                logins,
            )
        } else if let Some(card) = choices.card {
            (
                RemoteBrowserKind::Card,
                card.cards.into_iter().map(ItemSummary::from).collect(),
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                None,
                false,
                0,
                false,
                Vec::new(),
            )
        } else if let Some(identity) = choices.identity {
            (
                RemoteBrowserKind::Identity,
                Vec::new(),
                identity
                    .identities
                    .into_iter()
                    .map(ItemSummary::from)
                    .collect(),
                Vec::new(),
                None,
                None,
                None,
                None,
                false,
                0,
                false,
                Vec::new(),
            )
        } else if let Some(sign_up) = choices.sign_up {
            (
                RemoteBrowserKind::Signup,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                None,
                false,
                sign_up.max_length,
                sign_up.has_current_password,
                choices.logins.into_iter().map(ItemSummary::from).collect(),
            )
        } else {
            (
                RemoteBrowserKind::Login,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
                None,
                None,
                None,
                false,
                0,
                false,
                choices.logins.into_iter().map(ItemSummary::from).collect(),
            )
        };
        Ok(Some(RemoteBrowserRequest {
            request_id: choices.request_id,
            origin: choices.origin,
            browser: choices.browser.to_owned(),
            browser_label: choices
                .browser_label
                .unwrap_or_else(|| choices.browser.to_owned()),
            seconds_left: choices.seconds_left,
            locked,
            kind,
            logins,
            cards,
            identities,
            passkeys,
            rp_id,
            rp_name,
            user_name,
            user_display_name,
            user_verification_required: uv,
            max_password_length: max_pw,
            has_current_password: has_cur,
        }))
    }

    pub(crate) async fn approve_remote_login(
        &self,
        request_id: &str,
        item_id: &str,
    ) -> Result<(), MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let session = vault.unlock_session().ok_or(MobileError::Locked)?;
        self.remote_desk
            .approve(request_id, item_id, session, vault)
            .map_err(desk_refused_to_mobile)
    }

    pub(crate) async fn approve_remote_new_login(
        self: &Arc<Self>,
        request_id: &str,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<String, MobileError> {
        let id = {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let session = vault.unlock_session().ok_or(MobileError::Locked)?;
            self.remote_desk
                .approve_new_login(request_id, session, vault, title, username, password)
                .map_err(desk_refused_to_mobile)?
        };
        if let Some(control) = self.control.lock().await.clone() {
            self.sync_once(&control);
        }
        Ok(id)
    }

    pub(crate) async fn approve_remote_update_password(
        self: &Arc<Self>,
        request_id: &str,
        item_id: &str,
        password: &str,
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let session = vault.unlock_session().ok_or(MobileError::Locked)?;
            self.remote_desk
                .approve_update_password(request_id, item_id, session, vault, password)
                .map_err(desk_refused_to_mobile)?;
        }
        if let Some(control) = self.control.lock().await.clone() {
            self.sync_once(&control);
        }
        Ok(())
    }

    pub(crate) async fn approve_remote_card(
        &self,
        request_id: &str,
        item_id: &str,
    ) -> Result<(), MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let session = vault.unlock_session().ok_or(MobileError::Locked)?;
        self.remote_desk
            .approve_card(request_id, item_id, session, vault)
            .map_err(desk_refused_to_mobile)
    }

    pub(crate) async fn approve_remote_identity(
        &self,
        request_id: &str,
        item_id: &str,
    ) -> Result<(), MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let session = vault.unlock_session().ok_or(MobileError::Locked)?;
        self.remote_desk
            .approve_identity(request_id, item_id, session, vault)
            .map_err(desk_refused_to_mobile)
    }

    pub(crate) async fn approve_remote_passkey_create(
        self: &Arc<Self>,
        request_id: &str,
        into_item_id: Option<&str>,
        verified: bool,
    ) -> Result<(), MobileError> {
        {
            let mut vault = self.vault.lock().await;
            let vault = vault.as_mut().ok_or(MobileError::NoVault)?;
            let session = vault.unlock_session().ok_or(MobileError::Locked)?;
            self.remote_desk
                .approve_passkey_create(request_id, session, vault, into_item_id, verified)
                .map_err(desk_refused_to_mobile)?;
        }
        if let Some(control) = self.control.lock().await.clone() {
            self.sync_once(&control);
        }
        Ok(())
    }

    pub(crate) async fn approve_remote_passkey_get(
        &self,
        request_id: &str,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<(), MobileError> {
        let vault = self.vault.lock().await;
        let vault = vault.as_ref().ok_or(MobileError::NoVault)?;
        let session = vault.unlock_session().ok_or(MobileError::Locked)?;
        self.remote_desk
            .approve_passkey_get(request_id, session, vault, item_id, credential_id, verified)
            .map_err(desk_refused_to_mobile)
    }

    pub(crate) fn use_browser_remote_passkey(&self, request_id: &str) -> bool {
        self.remote_desk.use_browser(request_id)
    }

    pub(crate) fn deny_remote_browser_request(&self, request_id: &str) -> bool {
        self.remote_desk.deny(request_id)
    }
}

fn caller_for_browser_kind(kind: BrowserKind) -> Caller {
    match kind {
        BrowserKind::Chromium => {
            Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/"))
        }
        BrowserKind::Firefox => Caller::Firefox(FIREFOX_EXTENSION_ID.to_owned()),
    }
}

fn paired_browser_info(browser: PairedBrowser) -> PairedBrowserInfo {
    PairedBrowserInfo {
        pin_hex: encode_hex_32(&browser.transport_pin),
        label: browser.label,
        browser_kind: browser.browser_kind.as_str().to_owned(),
        paired_at: browser.paired_at,
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn desk_refused_to_mobile(refused: DeskRefused) -> MobileError {
    match refused {
        DeskRefused::NotPending => MobileError::NotFound,
        DeskRefused::Locked => MobileError::Locked,
        DeskRefused::NotForThisPage => MobileError::NotForThisPage,
        DeskRefused::NotVerified => MobileError::NotVerified,
        DeskRefused::Exists => MobileError::PasskeyExists,
        DeskRefused::Vault(error) => error.into(),
    }
}
