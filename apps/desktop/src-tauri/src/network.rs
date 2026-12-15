// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Devices, pairing, and sync for the desktop shell.
//!
//! Which devices belong to a vault is decided by its control plane, in
//! which a majority of the devices must agree to every change. While the
//! app is open, locked or unlocked, this device runs its control-plane node
//! and one listener for the other members. Only their certificates are
//! accepted; anything else fails the TLS handshake before the vault is
//! touched. A locked vault still takes part in decisions and still
//! receives: revisions are staged and verified at the next unlock.
//!
//! Whenever committed membership changes, and right after unlock before
//! anything received is verified, the vault is brought in line with it:
//! authors, removed devices, and key epochs. This device syncs with every
//! member shortly after a local change, at unlock, and when the owner asks.
//! Status reaches the interface as `sync-status` and `devices-changed`
//! events.
//!
//! Network waits never hold the vault: handshakes happen first, a sync
//! session takes the vault one message at a time, and while the owner
//! compares pairing codes nothing is locked.

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use osm_vault_membership::{
    device_id_from_bytes, device_id_to_bytes, ControlNode, DeviceId, MembershipChange, NodeOptions,
    Rejection,
};
use osm_vault_peer::{
    control, invite, invite_through_relay, serve_members, serve_relayed, start_node, AddressBook,
    Invitation, KeyKept, Keystore, MemberEndpoint, MemberSync, PairingConnection, PairingListener,
    PeerStore, PendingJoin, PreparedJoin, Relay, RelayCode, Voting, MAX_INVITATION_TTL_SECS,
};
use osm_vault_sync::{InvitationPolicy, InvitationStore};
use serde::Serialize;
use tauri::{async_runtime::JoinHandle, AppHandle, Emitter, Manager, Runtime};
use tokio::sync::{mpsc, oneshot, Mutex};
use zeroize::Zeroizing;

use crate::{
    qr::{qr_of, QrInfo},
    workspaces::VaultSlot,
    AppState, CommandError,
};

/// Preferred port for the other members; another is used if it is taken.
const SYNC_PORT: u16 = 47_820;
/// Wait after a local change before dialing, so a burst of edits syncs once.
const SYNC_DELAY: Duration = Duration::from_secs(2);
/// How long a joining device waits to be enrolled and given the keys once
/// the inviting device has accepted it.
const ENROLLMENT_TIMEOUT: Duration = Duration::from_secs(120);
/// How often a device with nothing else to do checks whether a member has
/// told it that it was removed.
const WATCH_INTERVAL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    /// `local` (no other device to sync with), `idle`, `syncing`, `synced`,
    /// `received`, `error`, or `removed`.
    pub(crate) state: &'static str,
    last_synced_at: Option<u64>,
    pub(crate) message: Option<String>,
    /// How many other devices this one syncs with.
    devices: usize,
    /// Revisions received while locked, waiting for unlock.
    pending: usize,
    /// Members, as hex device IDs, at whose address something answered
    /// with a certificate other than the one membership records. This
    /// device refuses that, and nothing proves why it happened; it is what
    /// a device sees when another one started over as a new vault, so the
    /// interface asks the owner about it.
    pub(crate) replaced: Vec<String>,
}

/// This device's running control plane: its node, its endpoint, and the
/// tasks serving them.
struct Control {
    device: DeviceId,
    endpoint: MemberEndpoint,
    node: Arc<ControlNode>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    /// Where sync connections are handed to be run against the vault.
    sync: mpsc::Sender<MemberSync>,
    /// The relay this device reaches others through, while it uses one.
    relay: StdMutex<Option<RunningRelay>>,
    /// Guards background submission of PQ-registration / epoch-key grants so
    /// `after_unlock()` and `maintain()` never stall on Raft network timeouts.
    submitting_grants: Arc<AtomicBool>,
}

/// A relay in use: its code, its connection, and what serves the
/// connections that come through it.
struct RunningRelay {
    code: Zeroizing<String>,
    relay: Relay,
    serving: JoinHandle<()>,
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
        let task = tauri::async_runtime::spawn(async move {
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
        tasks.retain(|t| !t.inner().is_finished());
        tasks.push(task);
    }
    /// Stops using the relay, if this device uses one.
    fn stop_relay(&self) {
        if let Some(running) = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            running.serving.abort();
        }
        self.endpoint.set_relay(None);
    }

    async fn stop(&self) {
        let serving = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .map(|running| running.serving);
        self.endpoint.set_relay(None);
        if let Some(serving) = serving {
            serving.abort();
            let _ = serving.await;
        }
        let tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
        self.node.shutdown().await;
    }
}

pub struct Network {
    directory: PathBuf,
    /// What seals this device's TLS key in its peer store.
    keystore: Arc<dyn Keystore>,
    peers: Mutex<PeerStore>,
    invitations: Mutex<InvitationStore>,
    addresses: StdMutex<AddressBook>,
    status: StdMutex<SyncStatus>,
    control: Mutex<Option<Arc<Control>>>,
    /// The inviter's pending decision, while a joiner waits.
    invite: Mutex<Option<InviteState>>,
    /// This device's own join, between showing the code and finishing.
    join: Mutex<Option<JoinState>>,
    /// A member said this device was removed, or committed state does.
    removed: AtomicBool,
    /// A reset after removal is under way.
    resetting: AtomicBool,
    syncing: AtomicBool,
    sync_generation: AtomicU64,
    /// Why this device's control plane could not be set up or started,
    /// when the system's keystore is the reason: `keystore_unavailable` or
    /// `keystore_lost`. Said in Devices, in place of a setup that never
    /// comes.
    keystore_refused: StdMutex<Option<&'static str>>,
    /// The vault's devices agree on its membership through a control plane
    /// that this device does not hold: its control database is gone, or
    /// holds no genesis. It then judges nothing received and does not set
    /// one up from the vault's authors; starting over is what it offers.
    control_missing: AtomicBool,
}

struct InviteState {
    decision: Option<oneshot::Sender<bool>>,
    token_digest: [u8; 32],
    task: JoinHandle<()>,
}

struct JoinState {
    connection: PairingConnection,
    control: Arc<Control>,
}

fn open_address_book(peers_path: &Path) -> Result<AddressBook, CommandError> {
    #[cfg(test)]
    let opened = AddressBook::open_allowing_loopback(peers_path);
    #[cfg(not(test))]
    let opened = AddressBook::open(peers_path);
    opened.map_err(|error| store_error("peers.sqlite3", error))
}

impl Network {
    /// Opens this device's peer and invitation stores beside the vault. A
    /// store a later version wrote is refused, untouched, by name.
    /// `keystore` seals this device's TLS key.
    pub fn open(vault_path: &Path, keystore: Arc<dyn Keystore>) -> Result<Self, CommandError> {
        let directory = vault_path.parent().unwrap_or(Path::new(".")).to_owned();
        crate::ensure_private_dir(&directory).map_err(storage_error)?;
        let peers_path = directory.join("peers.sqlite3");
        let peers = PeerStore::open(&peers_path, keystore.clone())
            .map_err(|error| store_error("peers.sqlite3", error))?;
        let addresses = open_address_book(&peers_path)?;
        // One-use invitation tokens are recorded durably so a restart
        // cannot make a used token valid again.
        let invitations = InvitationStore::open(
            directory.join("invitations.sqlite3"),
            InvitationPolicy::default(),
        )
        .map_err(|error| store_error("invitations.sqlite3", error.into()))?;
        let removed = directory.join(REMOVED_MARKER).exists();
        Ok(Self {
            directory,
            keystore,
            peers: Mutex::new(peers),
            invitations: Mutex::new(invitations),
            addresses: StdMutex::new(addresses),
            status: StdMutex::new(SyncStatus {
                state: if removed { "removed" } else { "local" },
                message: removed.then(|| "this device was removed from the vault".into()),
                ..SyncStatus::default()
            }),
            control: Mutex::new(None),
            invite: Mutex::new(None),
            join: Mutex::new(None),
            removed: AtomicBool::new(removed),
            resetting: AtomicBool::new(false),
            syncing: AtomicBool::new(false),
            sync_generation: AtomicU64::new(0),
            keystore_refused: StdMutex::new(None),
            control_missing: AtomicBool::new(false),
        })
    }

    pub(crate) fn control_missing(&self) -> bool {
        self.control_missing.load(Ordering::SeqCst)
    }

    /// Notes whether setting up or starting the control plane came to
    /// nothing for the keystore's sake, and passes the result on.
    fn note_keystore<T>(&self, result: Result<T, CommandError>) -> Result<T, CommandError> {
        let refused = match &result {
            Err(error) if error.code.starts_with("keystore_") => Some(error.code),
            _ => None,
        };
        *self
            .keystore_refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = refused;
        result
    }

    fn keystore_refused(&self) -> Option<&'static str> {
        *self
            .keystore_refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records that this device was removed, durably.
    fn mark_removed(&self) {
        self.removed.store(true, Ordering::SeqCst);
        let _ = crate::atomic_write(&self.directory.join(REMOVED_MARKER), b"");
    }

    fn is_removed(&self) -> bool {
        self.removed.load(Ordering::SeqCst)
    }

    /// Forgets a removal that no longer concerns the vault on this device.
    fn clear_removed(&self) {
        self.removed.store(false, Ordering::SeqCst);
        let _ = std::fs::remove_file(self.directory.join(REMOVED_MARKER));
    }

    /// Why this device's copy of a vault was put away and where it was
    /// moved, if this device has had no vault since.
    fn reset_note(&self) -> Option<(PutAway, String)> {
        [PutAway::Removed, PutAway::Left]
            .into_iter()
            .find_map(|reason| {
                let archive = std::fs::read_to_string(self.directory.join(reason.note())).ok()?;
                Some((reason, archive))
            })
    }

    /// This device has a vault again: what happened to the last one no
    /// longer needs saying.
    fn clear_reset_note(&self) {
        for reason in [PutAway::Removed, PutAway::Left] {
            let _ = std::fs::remove_file(self.directory.join(reason.note()));
        }
        self.clear_removed();
    }

    /// An archived copy was deleted: a note that names its folder goes
    /// with it.
    pub(crate) fn forget_archive(&self, folder: &Path) {
        for reason in [PutAway::Removed, PutAway::Left] {
            let note = self.directory.join(reason.note());
            if std::fs::read_to_string(&note).is_ok_and(|named| Path::new(&named) == folder) {
                let _ = std::fs::remove_file(note);
            }
        }
    }

    fn control_path(&self) -> PathBuf {
        self.directory.join("control.sqlite3")
    }

    async fn control(&self) -> Option<Arc<Control>> {
        self.control.lock().await.clone()
    }

    /// Aborts and revokes any pending pairing invitation and abandons any
    /// in-flight join. Callers MUST NOT hold `state.vault`, `state.archive`,
    /// or `state.import` when calling this (lock order with `start_invite`).
    pub(crate) async fn cancel_pairing(&self) {
        if let Some(invite) = self.invite.lock().await.take() {
            invite.task.abort();
            let _ = self
                .invitations
                .lock()
                .await
                .revoke_by_digest(&invite.token_digest, now());
        }
        if let Some(join) = self.join.lock().await.take() {
            if let Some(control) = self.control.lock().await.take() {
                control.stop().await;
            } else {
                join.control.stop().await;
            }
            let _ = self.peers.lock().await.set_relay_code(None);
            self.delete_control_database();
        }
    }

    pub(crate) fn status_snapshot(&self) -> SyncStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) async fn shutdown(&self) {
        self.cancel_pairing().await;
        if let Some(control) = self.control.lock().await.take() {
            control.stop().await;
        }
        if let Ok(in_memory) = PeerStore::open_in_memory() {
            *self.peers.lock().await = in_memory;
        }
        if let Ok(in_memory) = InvitationStore::open_in_memory(InvitationPolicy::default()) {
            *self.invitations.lock().await = in_memory;
        }
        *self
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = AddressBook::default();
    }

    /// Deletes the control-plane database of a node that never became part
    /// of a control plane.
    fn delete_control_database(&self) {
        let path = self.control_path();
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }
}

/// The vault a recovery has finished writing, waiting to take the old
/// vault's place, and the same file while it is still being written.
const RECOVERED: &str = "recovered.sqlite3";
const RECOVERED_PARTIAL: &str = "recovered.sqlite3.partial";
/// Present once this device has learned that its vault's devices removed
/// it, so that it still knows after a restart: its own log may never say.
const REMOVED_MARKER: &str = "removed";
/// Left after a removed device was reset, naming the folder its copy was
/// moved to, until this device has a vault again. It lets the app say what
/// happened to the vault that was here.
const RESET_NOTE: &str = "reset-after-removal";
/// Left after the owner had this device's copy put away so that the device
/// can join another vault, naming the archive folder, until this device has
/// a vault again.
const LEFT_NOTE: &str = "left-vault";
/// Present while a copy is being put away: why, and the archive folder it
/// is going to, on two lines. An interruption is finished at the next
/// launch from this.
pub(crate) const PUTTING_AWAY: &str = "putting-away";
/// The files that belong to one vault on this device.
const VAULT_FILES: [&str; 4] = [
    "control.sqlite3",
    "peers.sqlite3",
    "invitations.sqlite3",
    REMOVED_MARKER,
];

/// Why a device's copy of its vault was put away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PutAway {
    /// The vault's devices removed this one.
    Removed,
    /// The owner asked for it on this device, to join another vault.
    Left,
}

impl PutAway {
    /// The note file that says so until this device has a vault again.
    pub(crate) fn note(self) -> &'static str {
        match self {
            Self::Removed => RESET_NOTE,
            Self::Left => LEFT_NOTE,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::Left => "left",
        }
    }

    fn named(name: &str) -> Option<Self> {
        [Self::Removed, Self::Left]
            .into_iter()
            .find(|reason| reason.name() == name)
    }
}

/// Makes a new, empty archive folder beside the vault.
fn new_archive(directory: &Path) -> std::io::Result<PathBuf> {
    let mut archive = directory.join(format!("archive-{}", now()));
    let mut attempt = 1;
    while archive.exists() {
        archive = directory.join(format!("archive-{}-{attempt}", now()));
        attempt += 1;
    }
    std::fs::create_dir(&archive)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(archive)
}

/// Moves the vault and everything that belongs to it into a new archive
/// folder beside it.
fn archive_vault_files(vault_path: &Path, vault_first: bool) -> std::io::Result<PathBuf> {
    let archive = new_archive(vault_path.parent().unwrap_or(Path::new(".")))?;
    move_vault_files(vault_path, &archive, vault_first)?;
    Ok(archive)
}

/// Moves a slot's vault files into a new archive folder under `archive_parent`.
pub(crate) fn archive_slot_into(
    vault_path: &Path,
    archive_parent: &Path,
) -> std::io::Result<PathBuf> {
    let archive = new_archive(archive_parent)?;
    move_vault_files(vault_path, &archive, true)?;
    Ok(archive)
}

/// Removes only the files belonging to the vault slot at `vault_path` without
/// touching device-wide files (such as `vaults.json`, `settings.json`, or
/// sibling slot directories) in its parent directory.
pub(crate) fn remove_slot_files(vault_path: &Path) -> std::io::Result<()> {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    let vault_name = vault_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut names: Vec<&str> = VAULT_FILES.to_vec();
    names.push(&vault_name);
    names.extend([
        "backups.json",
        "biometric-unlock.json",
        RESET_NOTE,
        LEFT_NOTE,
        PUTTING_AWAY,
        RECOVERED,
        RECOVERED_PARTIAL,
    ]);
    for name in names {
        for suffix in ["-wal", "-shm", "-journal", ""] {
            let path = directory.join(format!("{name}{suffix}"));
            if std::fs::symlink_metadata(&path).is_ok() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let attachments = osm_vault_core::attachments_dir_for(vault_path);
    if std::fs::symlink_metadata(&attachments)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
    {
        let _ = std::fs::remove_dir_all(&attachments);
    }
    Ok(())
}

/// Renames a file of the vault. On Windows a file that is open cannot be
/// moved, and a store that was just shut down can still be closing as it is
/// moved (a task that held it ends a moment after it was told to), so a
/// refusal for that reason is tried again for a few seconds.
fn rename_when_closed(from: &Path, to: &Path) -> std::io::Result<()> {
    // The system's "in use by another process" and "access denied".
    const IN_USE: [i32; 2] = [32, 5];
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(error)
                if cfg!(windows)
                    && tries < 50
                    && error
                        .raw_os_error()
                        .is_some_and(|code| IN_USE.contains(&code)) =>
            {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
}

/// Moves the vault and everything that belongs to it into `archive`. Each
/// step is a rename, and the steps can be repeated.
///
/// The vault file goes last when another vault is about to take its place,
/// so that a vault is there until then, and first when the device is being
/// reset, so that what an interruption leaves is a device without a vault
/// rather than a vault that has lost its control plane.
fn move_vault_files(vault_path: &Path, archive: &Path, vault_first: bool) -> std::io::Result<()> {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    let vault_name = vault_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut names: Vec<&str> = VAULT_FILES.to_vec();
    if vault_first {
        names.insert(0, &vault_name);
    } else {
        names.push(&vault_name);
    }
    for name in names {
        // The main file after its side files in either order.
        for suffix in ["-wal", "-shm", "-journal", ""] {
            let file = format!("{name}{suffix}");
            let from = directory.join(&file);
            if from.exists() {
                match rename_when_closed(&from, &archive.join(&file)) {
                    // SQLite deletes a database's side files when its last
                    // connection closes, which a store just shut down can
                    // still be doing as they are moved.
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
                    // Say which file, as the system's message does not.
                    result => result.map_err(|error| {
                        std::io::Error::new(error.kind(), format!("{file}: {error}"))
                    })?,
                }
            }
        }
    }
    let attachments = osm_vault_core::attachments_dir_for(vault_path);
    if std::fs::symlink_metadata(&attachments)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
    {
        if let Some(dir_name) = attachments.file_name() {
            rename_when_closed(&attachments, &archive.join(dir_name)).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("{}: {error}", dir_name.to_string_lossy()),
                )
            })?;
        }
    }
    Ok(())
}

/// Puts this device's copy of its vault away: everything moves to a new
/// archive folder, and a note says why and where. What is under way is
/// written down first, so that an interruption is finished at the next
/// launch instead of leaving half of the files behind.
pub(crate) fn put_away(vault_path: &Path, reason: PutAway) -> std::io::Result<PathBuf> {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    let archive = new_archive(directory)?;
    crate::atomic_write(
        &directory.join(PUTTING_AWAY),
        putting_away_note(reason, &archive).as_bytes(),
    )?;
    finish_put_away(vault_path, reason, &archive)?;
    Ok(archive)
}

/// What [`PUTTING_AWAY`] holds: why, and the archive folder, on two lines.
pub(crate) fn putting_away_note(reason: PutAway, archive: &Path) -> String {
    format!("{}\n{}", reason.name(), archive.to_string_lossy())
}

fn finish_put_away(vault_path: &Path, reason: PutAway, archive: &Path) -> std::io::Result<()> {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    move_vault_files(vault_path, archive, true)?;
    crate::atomic_write(
        &directory.join(reason.note()),
        archive.to_string_lossy().as_bytes(),
    )?;
    std::fs::remove_file(directory.join(PUTTING_AWAY))
}

/// Archives the old vault and puts the recovered vault in its place.
fn replace_with_recovered(vault_path: &Path) -> std::io::Result<PathBuf> {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    let archive = archive_vault_files(vault_path, false)?;
    let recovered_path = directory.join(RECOVERED);
    let recovered_attachments = osm_vault_core::attachments_dir_for(&recovered_path);
    if std::fs::symlink_metadata(&recovered_attachments)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
    {
        let dest_attachments = osm_vault_core::attachments_dir_for(vault_path);
        std::fs::rename(&recovered_attachments, &dest_attachments)?;
    }
    std::fs::rename(recovered_path, vault_path)?;
    // Nothing was here to put away: no folder is left for nothing.
    let _ = std::fs::remove_dir(&archive);
    Ok(archive)
}

/// Closes this device's peer and invitation stores, runs `step` on the
/// files beside the vault, and opens the stores again from what is there
/// afterwards: the same files, or new ones where `step` moved them away.
fn with_stores_closed<T>(
    net: &Network,
    peers: &mut PeerStore,
    invitations: &mut InvitationStore,
    step: impl FnOnce() -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    *peers = PeerStore::open_in_memory().map_err(network_error)?;
    *invitations = InvitationStore::open_in_memory(InvitationPolicy::default())
        .map_err(|error| network_error(error.into()))?;
    // The address book keeps the peer store's file open too, and Windows
    // does not move a file that is open.
    *net.addresses
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = AddressBook::default();
    let result = step();
    let peers_path = net.directory.join("peers.sqlite3");
    // The address book first, and whatever else fails, so that it is not
    // left empty by a store that did not open.
    let addresses = open_address_book(&peers_path);
    let opened_peers = PeerStore::open(&peers_path, net.keystore.clone())
        .map_err(|error| store_error("peers.sqlite3", error));
    let mut address_error = None;
    match addresses {
        Ok(book) => {
            *net.addresses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = book;
        }
        Err(error) => address_error = Some(error),
    }
    *peers = opened_peers?;
    *invitations = InvitationStore::open(
        net.directory.join("invitations.sqlite3"),
        InvitationPolicy::default(),
    )
    .map_err(|error| store_error("invitations.sqlite3", error.into()))?;
    if let Some(error) = address_error {
        return Err(error);
    }
    result
}

/// At launch, before the vault or any of its stores is opened: finishes a
/// recovery that was interrupted after the new vault was complete, discards
/// one that was interrupted before, and finishes putting a copy away.
pub fn finish_interrupted_recovery(vault_path: &Path) {
    let directory = vault_path.parent().unwrap_or(Path::new("."));
    let _ = std::fs::remove_file(directory.join(RECOVERED_PARTIAL));
    if directory.join(RECOVERED).exists() {
        let _ = replace_with_recovered(vault_path);
    }
    let marker = directory.join(PUTTING_AWAY);
    if let Ok(under_way) = std::fs::read_to_string(&marker) {
        let finished = under_way.split_once('\n').and_then(|(reason, archive)| {
            let archive = Path::new(archive);
            // Only a folder this app made beside the vault is trusted: one
            // with the name it gives an archive, and not a link, which
            // could lead anywhere.
            let made_here = archive.parent() == Some(directory)
                && archive
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| crate::archive::archived_at(name).is_some())
                && std::fs::symlink_metadata(archive).is_ok_and(|found| found.is_dir());
            made_here
                .then(|| finish_put_away(vault_path, PutAway::named(reason)?, archive).ok())
                .flatten()
        });
        if finished.is_none() {
            let _ = std::fs::remove_file(marker);
        }
    }
}

fn is_active_slot<R: Runtime>(app: &AppHandle<R>, slot: &VaultSlot) -> bool {
    app.state::<AppState>().active_slot_id() == slot.slot_id
}

fn emit_if_active<R: Runtime, S: Serialize + Clone>(
    app: &AppHandle<R>,
    slot: &VaultSlot,
    event: &str,
    payload: S,
) {
    if is_active_slot(app, slot) {
        let _ = app.emit(event, payload);
    }
}

fn update_status<R: Runtime>(
    app: &AppHandle<R>,
    slot: &VaultSlot,
    change: impl FnOnce(&mut SyncStatus),
) {
    let snapshot = {
        let mut status = slot
            .network
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        change(&mut status);
        status.clone()
    };
    emit_if_active(app, slot, "sync-status", snapshot);
    crate::workspaces::emit_workspaces_changed(app);
}

fn node_options() -> NodeOptions {
    if cfg!(test) {
        // Tests run several shells in one process and should not wait out
        // production election timeouts.
        NodeOptions {
            config: osm_vault_membership::timing(100, 600, 1200)
                .expect("test Raft timing is valid"),
            write_timeout: Duration::from_secs(4),
            ..NodeOptions::default()
        }
    } else {
        NodeOptions::default()
    }
}

/// Starts this slot's control-plane node and listener, if they are not
/// running: the node under `device` in the control plane of `vault_id`.
async fn start_control<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    vault_id: [u8; 32],
    device: DeviceId,
) -> Result<Arc<Control>, CommandError> {
    let started = start_control_node(app, slot, vault_id, device).await;
    slot.network.note_keystore(started)
}

async fn start_control_node<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    vault_id: [u8; 32],
    device: DeviceId,
) -> Result<Arc<Control>, CommandError> {
    let net = &slot.network;
    let mut control_guard = net.control.lock().await;
    if let Some(control) = control_guard.as_ref() {
        return Ok(control.clone());
    }
    let endpoint = {
        let mut peers = net.peers.lock().await;
        let addresses = net
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        MemberEndpoint::new(vault_id, &mut peers, addresses).map_err(network_error)?
    };
    endpoint.set_blob_store(Some(osm_vault_core::BlobStore::for_vault(&slot.path)));
    let node = start_node(net.control_path(), device, &endpoint, node_options())
        .await
        .map_err(network_error)?;
    // Over IPv6 and IPv4 alike.
    let listener = match osm_vault_peer::listen(SYNC_PORT) {
        Ok(listener) => listener,
        Err(_) => osm_vault_peer::listen(0).map_err(storage_error)?,
    };
    endpoint.set_listen_port(listener.local_addr().map_err(storage_error)?.port());
    let (sync, incoming) = mpsc::channel(4);
    let control = Arc::new(Control {
        device,
        endpoint: endpoint.clone(),
        node: node.clone(),
        tasks: StdMutex::new(Vec::new()),
        sync: sync.clone(),
        relay: StdMutex::new(None),
        submitting_grants: Arc::new(AtomicBool::new(false)),
    });
    let tasks = vec![
        tauri::async_runtime::spawn(serve_members(listener, endpoint, node, Some(sync))),
        tauri::async_runtime::spawn(receive(
            app.clone(),
            slot.clone(),
            control.clone(),
            incoming,
        )),
        tauri::async_runtime::spawn(watch(app.clone(), slot.clone(), control.clone())),
    ];
    *control
        .tasks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = tasks;
    *control_guard = Some(control.clone());
    drop(control_guard);
    // The relay the vault named when it was last unlocked here, if any.
    let cached = net.peers.lock().await.relay_code().ok().flatten();
    use_relay(slot, &control, cached).await;
    // Tell the members this device already knows where it listens now.
    let announcer = control.clone();
    let announce = tauri::async_runtime::spawn(async move {
        announcer.endpoint.announce_all().await;
    });
    control
        .tasks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(announce);
    Ok(control)
}

/// Stops the control plane and forgets a node that never joined one. Used
/// when a join is abandoned.
async fn abandon_control(slot: &VaultSlot) {
    let net = &slot.network;
    if let Some(control) = net.control.lock().await.take() {
        control.stop().await;
    }
    let _ = net.peers.lock().await.set_relay_code(None);
    net.delete_control_database();
}

/// The port this device accepts its active vault's members on.
#[cfg(test)]
pub async fn listen_port<R: Runtime>(app: &AppHandle<R>) -> Option<u16> {
    app.state::<AppState>()
        .active_slot()
        .network
        .control()
        .await?
        .endpoint
        .listen_port()
}

/// Records `address` as where this device last saw `device` listen.
#[cfg(test)]
pub async fn observe_address<R: Runtime>(app: &AppHandle<R>, device: &str, address: &str) {
    let control = app
        .state::<AppState>()
        .active_slot()
        .network
        .control()
        .await
        .unwrap();
    let device = device_id_from_bytes(parse_device(device).unwrap());
    control.endpoint.addresses().observe(device, address);
}

/// Stops every slot's control plane, as closing the app does.
#[cfg(test)]
pub async fn shutdown<R: Runtime>(app: &AppHandle<R>) {
    for (_, slot) in app.state::<AppState>().all_slots() {
        if let Some(control) = slot.network.control.lock().await.take() {
            control.stop().await;
        }
    }
}

/// Stops every slot's control plane and closes every database file the
/// simulated app opened, as ending the process does. Needed on Windows before
/// another simulated app opens or moves files in the same folder.
#[cfg(test)]
pub async fn close_all<R: Runtime>(app: &AppHandle<R>) {
    crate::idle::disarm(app);
    for (_, slot) in app.state::<AppState>().all_slots() {
        slot.network.shutdown().await;
        *slot.vault.lock().await = None;
    }
}

/// At launch: resumes the control plane for every configured vault slot,
/// locked or not, and clears what any abandoned join left behind.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    for (_, slot) in app.state::<AppState>().all_slots() {
        start_slot(app, slot);
    }
}

/// Starts background sync and control-plane maintenance for one vault slot.
pub(crate) fn start_slot<R: Runtime>(app: &AppHandle<R>, slot: Arc<VaultSlot>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let net = &slot.network;
        let (unreadable, identity) = {
            let vault = slot.vault.lock().await;
            (
                vault.is_none() && slot.path.symlink_metadata().is_ok(),
                vault
                    .as_ref()
                    .and_then(|vault| Some((vault.vault_id(), vault.device_id()?))),
            )
        };
        // A vault file this build cannot open, a later version's or a
        // damaged one: what is beside it belongs to it, and stays as it is.
        if unreadable {
            return;
        }
        let Some((vault_id, device)) = identity else {
            // Without a vault, a control database is what an unfinished
            // join left: its device identity is gone.
            net.delete_control_database();
            net.clear_removed();
            return;
        };
        // The app stopped after learning this device was removed and
        // before it was reset: finish that.
        if net.is_removed() {
            let _ = reset_removed(&app, &slot).await;
            return;
        }
        if !net.control_path().exists() {
            return;
        }
        let control = match start_control(&app, &slot, vault_id, device_id_from_bytes(device)).await
        {
            Ok(control) => control,
            Err(error) => {
                // Left as it is, most likely a later version's: this
                // device does not take part, and says why.
                update_status(&app, &slot, |status| {
                    status.state = "error";
                    status.message = Some(if error.code.starts_with("keystore_") {
                        error.message
                    } else {
                        format!("control.sqlite3 cannot be opened: {}", error.message)
                    });
                });
                return;
            }
        };
        // A node that was never initialized and received nothing belongs
        // to no control plane: an in-place join was abandoned.
        let initialized = control.node.raft().is_initialized().await.unwrap_or(true);
        if !initialized && control.node.state().epoch == 0 {
            abandon_control(&slot).await;
            return;
        }
        maintain(&app, &slot, &control).await;
    });
}

/// Runs the sync connections other members open to this slot.
async fn receive<R: Runtime>(
    app: AppHandle<R>,
    slot: Arc<VaultSlot>,
    control: Arc<Control>,
    mut incoming: mpsc::Receiver<MemberSync>,
) {
    while let Some(connection) = incoming.recv().await {
        update_status(&app, &slot, |status| status.state = "syncing");
        let peer = connection.device();
        let result = connection
            .run_shared(&*slot.vault, &control.node.state())
            .await;
        let ok = result.is_ok();
        finish_sync(&app, &slot, result.map(|report| vec![report])).await;
        if ok {
            pull_missing_blobs_from_peer(&app, &slot, &control, peer).await;
        }
    }
}

async fn pull_missing_blobs_from_peer<R: Runtime>(
    app: &AppHandle<R>,
    slot: &VaultSlot,
    control: &Control,
    device: DeviceId,
) {
    let needs_pull = {
        let vault = slot.vault.lock().await;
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
        if let Ok(report) = client.pull_missing_shared(&*slot.vault).await {
            if report.downloaded > 0 {
                emit_if_active(app, slot, "vault-changed", ());
            }
        }
    }
}

/// Keeps the vault in line with committed membership: whenever applied
/// state changes, and at intervals in case a member said this device was
/// removed. Ends, stopping the control plane, once it was.
async fn watch<R: Runtime>(app: AppHandle<R>, slot: Arc<VaultSlot>, control: Arc<Control>) {
    let mut applied = control.node.subscribe();
    loop {
        tokio::select! {
            changed = applied.changed() => {
                if changed.is_err() {
                    return;
                }
                maintain(&app, &slot, &control).await;
            }
            _ = tokio::time::sleep(WATCH_INTERVAL) => {
                if control.endpoint.told_removed() {
                    maintain(&app, &slot, &control).await;
                }
            }
        }
        if slot.network.is_removed() {
            // The reset that follows stops this slot's control plane.
            return;
        }
    }
}

/// Brings the vault in line with committed control state. While locked
/// that only stops writes under a superseded key. Unlocked, it also takes
/// in authors, removals, and epoch keys, then verifies what was received
/// and waiting, and gives members the keys they lack.
async fn maintain<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>, control: &Control) {
    let net = &slot.network;
    let state = control.node.state();
    control.endpoint.forget_departed(&state);
    let mut removed = control.endpoint.told_removed();
    let mut grants = Vec::new();
    let mut vault_changed = false;
    let mut pending = None;
    let mut failure = None;
    {
        let mut vault = slot.vault.lock().await;
        if let Some(vault) = vault.as_mut() {
            match control::reconcile(vault, &state) {
                Ok(reconciled) => removed |= reconciled.removed,
                Err(error) => failure = Some(error.to_string()),
            }
            // A control state with no genesis says nothing of who may
            // write, nor does one the device does not take for the vault's.
            if failure.is_none()
                && !removed
                && vault.is_unlocked()
                && state.epoch > 0
                && !net.control_missing()
            {
                match vault.process_staged() {
                    Ok(processed) => {
                        vault_changed = processed.applied > 0 || processed.quarantined > 0;
                        pending = Some(processed.pending);
                        if processed.rejected > 0 {
                            failure = Some(format!(
                                "{} received revisions failed verification and were discarded",
                                processed.rejected
                            ));
                        }
                    }
                    Err(error) => failure = Some(error.to_string()),
                }
                if vault_changed {
                    slot.rows_seen.keep_up(vault);
                }
                if let Ok(Some(pq_reg)) = control::pq_key_registration_request(vault, &state) {
                    grants.push(pq_reg);
                }
                grants.extend(control::grant_requests(vault, &state).unwrap_or_default());
                // Once in a control plane, the vault says so, for every
                // device it reaches: one of them whose control database is
                // gone is then not taken for a pair made before them. The
                // leader writes it, so that one device does, once.
                if state.epoch > 0
                    && control.node.current_leader() == Some(control.device)
                    && vault.note_managed().unwrap_or(false)
                {
                    slot.rows_seen.keep_up(vault);
                }
            }
        }
    }
    // Submit PQ-key registration and epoch-key grants asynchronously so
    // `after_unlock()` never blocks waiting on an unreachable Raft leader.
    control.submit_grants_in_background(grants);
    if removed {
        net.mark_removed();
        reset_soon(app, slot.clone());
    }
    let devices = control.endpoint.sync_peers().len();
    update_status(app, slot, |status| {
        status.devices = devices;
        if let Some(pending) = pending {
            status.pending = pending;
            if status.state == "received" {
                status.state = "synced";
            }
        }
        if removed {
            status.state = "removed";
            status.message = Some("this device was removed from the vault".into());
        } else if let Some(failure) = failure {
            status.state = "error";
            status.message = Some(failure);
        } else if devices == 0 {
            status.state = "local";
        } else if status.state == "local" {
            status.state = "idle";
        }
    });
    emit_if_active(app, slot, "devices-changed", ());
    if vault_changed {
        emit_if_active(app, slot, "vault-changed", ());
    }
    refresh_relay(slot, control).await;
}

/// Uses the relay `code` names, or none: starts, changes, or stops this
/// slot's use of it. A code that does not read as one is not used.
async fn use_relay(slot: &VaultSlot, control: &Control, code: Option<Zeroizing<String>>) {
    let running = control
        .relay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .map(|running| running.code.clone());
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
    let Ok(identity) = slot.network.peers.lock().await.transport_identity() else {
        return;
    };
    let (relay, relayed) = Relay::start(relay_code, identity);
    control.endpoint.set_relay(Some(relay.clone()));
    let serving = tauri::async_runtime::spawn(serve_relayed(
        relayed,
        control.endpoint.clone(),
        control.node.clone(),
        Some(control.sync.clone()),
    ));
    *control
        .relay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(RunningRelay {
        code,
        relay,
        serving,
    });
}

/// While the vault is unlocked, brings this slot's relay in line with the
/// vault's: keeps its code in the peer store for when the vault is locked,
/// and uses it.
async fn refresh_relay(slot: &VaultSlot, control: &Control) {
    let wanted = {
        let vault = slot.vault.lock().await;
        match vault.as_ref().filter(|vault| vault.is_unlocked()) {
            Some(vault) => match (vault.relay(), vault.has_relay_setting()) {
                (Ok(wanted), Ok(said)) if said || wanted.is_some() => wanted,
                // The vault has not said yet: a device that joined through an
                // invitation's relay keeps it until it does.
                _ => return,
            },
            None => return,
        }
    };
    {
        let mut peers = slot.network.peers.lock().await;
        if peers.relay_code().ok().flatten().as_deref() != wanted.as_deref() {
            let _ = peers.set_relay_code(wanted.as_deref().map(String::as_str));
        }
    }
    use_relay(slot, control, wanted).await;
}

/// Sets the relay the vault's devices use, from the code `osm-relay`
/// printed, or with `None` stops them using one. The vault carries it to the
/// other devices.
#[tauri::command]
pub async fn set_relay<R: Runtime>(
    code: Option<String>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let code = code
        .map(Zeroizing::new)
        .map(|code| Zeroizing::new(code.trim().to_owned()))
        .filter(|code| !code.is_empty());
    if let Some(code) = &code {
        RelayCode::decode(code).map_err(|_| CommandError {
            code: "invalid_relay_code",
            message: "that is not a relay code: copy the whole code the relay printed".into(),
        })?;
    }
    {
        let mut vault = slot.vault.lock().await;
        let vault = vault
            .as_mut()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        vault.set_relay(code.as_deref().map(String::as_str))?;
    }
    if let Some(control) = slot.network.control().await {
        refresh_relay(&slot, &control).await;
    }
    schedule_sync_slot(&app, &slot);
    emit_if_active(&app, &slot, "devices-changed", ());
    Ok(())
}

/// Founds the vault's control plane with this device as its first member.
async fn found<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Result<Arc<Control>, CommandError> {
    let founded = found_control(app, slot).await;
    let net = &slot.network;
    if founded.is_ok() {
        // This device now holds the vault's control plane: a new vault's,
        // after starting over.
        net.control_missing.store(false, Ordering::SeqCst);
    }
    net.note_keystore(founded)
}

async fn found_control<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Result<Arc<Control>, CommandError> {
    let net = &slot.network;
    let (vault_id, device, founding) = {
        // Both guards first: a `&Vault` cannot be held across an await.
        let vault = slot.vault.lock().await;
        let mut peers = net.peers.lock().await;
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        let device = vault.device_id().ok_or_else(locked)?;
        let founding = control::Founding::prepare(vault, &mut peers).map_err(network_error)?;
        (vault.vault_id(), device_id_from_bytes(device), founding)
    };
    let control = start_control(app, slot, vault_id, device).await?;
    founding
        .commit(&control.node)
        .await
        .map_err(network_error)?;
    // The device paired with before is an author from genesis on; it joins
    // as a member by invitation.
    net.peers
        .lock()
        .await
        .clear_legacy_peers()
        .map_err(network_error)?;
    maintain(app, slot, &control).await;
    Ok(control)
}

/// Whether this device was paired by an older build, before vaults had a
/// control plane. The owner then chooses which of the two devices founds
/// it; the other joins with the vault it has.
async fn paired_before(slot: &VaultSlot) -> bool {
    slot.network
        .peers
        .lock()
        .await
        .legacy_peers()
        .is_ok_and(|peers| !peers.is_empty())
}

/// Sets this vault up for device management if nothing stands in the way:
/// a vault that was never paired is founded here without asking.
async fn ensure_control<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Option<Arc<Control>> {
    let net = &slot.network;
    net.control_missing.store(false, Ordering::SeqCst);
    let joining = net.join.lock().await.is_some();
    let mut running = net.control().await;
    // A control database there that did not start at launch, as when the
    // keystore did not answer then, is started again: that founds nothing.
    if running.is_none() && !joining && !net.is_removed() && net.control_path().exists() {
        running = restart_control(app, slot).await;
    }
    if let Some(control) = running {
        // Founding was interrupted before genesis: finish it, as this
        // device may set one up alone, or the owner chose to for a pair
        // made before control planes. Otherwise this genesis-less database
        // is not the vault's control plane.
        if control.node.state().epoch == 0 && !joining {
            let owner_chose = paired_before(slot).await;
            if !may_found(slot, owner_chose).await {
                // Its node is not the vault's control plane: it stops, and
                // takes nothing in.
                if let Some(control) = net.control.lock().await.take() {
                    control.stop().await;
                }
                mark_control_missing(slot).await;
                return None;
            }
            let _ = found(app, slot).await;
        }
        return Some(control);
    }
    // A removed device still holds its vault but belongs to no control
    // plane; it must not found one for a vault that is not its to run.
    if net.is_removed() || joining {
        return None;
    }
    // A control database there that would not start, as a later version's:
    // what arrived waits for it, unjudged.
    if net.control_path().exists() {
        return None;
    }
    // A pair made before control planes waits for the owner to choose
    // which device sets one up, unless the vault says it has one.
    if paired_before(slot).await && !is_managed(slot).await {
        return None;
    }
    if !may_found(slot, false).await {
        mark_control_missing(slot).await;
        return None;
    }
    found(app, slot).await.ok()
}

/// Starts the control database this slot has, founding nothing.
async fn restart_control<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Option<Arc<Control>> {
    let (vault_id, device) = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().filter(|vault| vault.is_unlocked())?;
        (vault.vault_id(), device_id_from_bytes(vault.device_id()?))
    };
    start_control(app, slot, vault_id, device).await.ok()
}

/// This device holds no control plane of a vault with other devices: it
/// takes nothing in, and the vault says from now on that its devices keep
/// one, so that the owner confirming rows taken out of its file, the note
/// among them, does not have the next unlock take it for a pair made
/// before control planes.
async fn mark_control_missing(slot: &VaultSlot) {
    slot.network.control_missing.store(true, Ordering::SeqCst);
    let mut vault = slot.vault.lock().await;
    if let Some(vault) = vault.as_mut().filter(|vault| vault.is_unlocked()) {
        if vault.note_managed().unwrap_or(false) {
            slot.rows_seen.keep_up(vault);
        }
    }
}

/// Whether a control plane runs on the active slot, for tests.
#[cfg(test)]
pub(crate) async fn control_running<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.state::<AppState>()
        .active_slot()
        .network
        .control()
        .await
        .is_some()
}

/// Starts this device's control plane as a founding stopped before genesis
/// leaves it, whatever the vault is: for tests of a control database a
/// writer of the folder put there.
#[cfg(test)]
pub(crate) async fn found_without_genesis<R: Runtime>(app: &AppHandle<R>) {
    let slot = app.state::<AppState>().active_slot();
    let net = &slot.network;
    let (vault_id, device, founding) = {
        let vault = slot.vault.lock().await;
        let mut peers = net.peers.lock().await;
        let vault = vault.as_ref().filter(|vault| vault.is_unlocked()).unwrap();
        let founding = control::Founding::prepare(vault, &mut peers).unwrap();
        (
            vault.vault_id(),
            device_id_from_bytes(vault.device_id().unwrap()),
            founding,
        )
    };
    let control = start_control(app, &slot, vault_id, device).await.unwrap();
    founding
        .commit_membership_only(&control.node)
        .await
        .unwrap();
}

/// Whether the unlocked vault says its devices agree on its membership
/// through a control plane, or cannot be taken at its word that they do
/// not: a file whose rows were taken out may have lost the note.
async fn is_managed(slot: &VaultSlot) -> bool {
    let vault = slot.vault.lock().await;
    vault
        .as_ref()
        .filter(|vault| vault.is_unlocked())
        .is_some_and(says_managed)
}

fn says_managed(vault: &osm_vault_core::Vault) -> bool {
    vault.rows_changed() || vault.is_managed().unwrap_or(true)
}

/// Whether this device may set the vault's control plane up from the
/// authors its vault holds: when it is the vault's one author, as in a
/// vault never shared, where no author can be stale; or, with
/// `owner_chose`, for a pair made before control planes, which the vault
/// does not say has one. A vault of other devices whose control database
/// is gone may hold an author the others removed while it was locked.
async fn may_found(slot: &VaultSlot, owner_chose: bool) -> bool {
    let vault = slot.vault.lock().await;
    let Some(vault) = vault.as_ref().filter(|vault| vault.is_unlocked()) else {
        return false;
    };
    let Some(device) = vault.device_id() else {
        return false;
    };
    let alone = vault
        .authorized_devices()
        .is_ok_and(|authors| authors.iter().all(|(author, _)| *author == device));
    alone || (owner_chose && !says_managed(vault))
}

/// After this device creates a vault in `slot`: its control plane starts with
/// this device as the only member. If that fails now, the next unlock does it.
pub(crate) async fn after_create_slot<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>) {
    slot.network.clear_reset_note();
    let _ = ensure_control(app, slot).await;
}

/// After unlock in `slot`: the vault is first brought in line with committed
/// membership, only then is what arrived while locked verified, and then
/// this device catches up with the others. Rollback checking
/// (`rows_seen.check`) already ran atomically under the unlock lock.
pub(crate) async fn after_unlock_slot<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>) {
    match ensure_control(app, slot).await {
        Some(control) => maintain(app, slot, &control).await,
        // A control database there but not running, as one that would not
        // open, one being joined, or a removed device's, is no control
        // plane to judge against: what arrived waits, unjudged. Joining
        // and resetting judge it when they finish.
        None if slot.network.control_path().exists() => {}
        // The vault's devices agree on its membership elsewhere: nothing
        // here can say who may write.
        None if slot.network.control_missing() => {}
        None => {
            // No control plane yet, so no membership to judge against.
            let mut vault = slot.vault.lock().await;
            if let Some(vault) = vault.as_mut().filter(|vault| vault.is_unlocked()) {
                if vault
                    .process_staged()
                    .is_ok_and(|processed| processed.applied > 0 || processed.quarantined > 0)
                {
                    slot.rows_seen.keep_up(vault);
                }
            }
        }
    }
    emit_if_active(app, slot, "vault-changed", ());
    schedule_sync_slot(app, slot);
}

/// Records how a sync ended, for one or more sessions.
async fn finish_sync<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    result: Result<Vec<osm_vault_peer::SyncReport>, osm_vault_peer::Error>,
) {
    let changed = result.as_ref().is_ok_and(|reports| {
        reports
            .iter()
            .any(|report| report.applied > 0 || report.quarantined > 0)
    });
    let unlocked = {
        let vault = slot.vault.lock().await;
        if let Some(vault) = vault.as_ref().filter(|vault| vault.is_unlocked()) {
            if changed {
                slot.rows_seen.keep_up(vault);
            }
            true
        } else {
            false
        }
    };
    match result {
        Ok(reports) => {
            let received: usize = reports.iter().map(|report| report.received).sum();
            let pending = reports.iter().map(|report| report.pending).max();
            update_status(app, slot, |status| {
                if status.state == "removed" {
                    return;
                }
                status.state = if unlocked || received == 0 {
                    "synced"
                } else {
                    "received"
                };
                status.last_synced_at = Some(now());
                status.message = None;
                if let Some(pending) = pending {
                    status.pending = pending;
                }
            });
            if changed {
                emit_if_active(app, slot, "vault-changed", ());
            }
            // What arrived may have set or changed the vault's relay.
            if let Some(control) = slot.network.control().await {
                refresh_relay(slot, &control).await;
            }
        }
        Err(osm_vault_peer::Error::Removed) => {
            slot.network.mark_removed();
            update_status(app, slot, |status| {
                status.state = "removed";
                status.message = Some("this device was removed from the vault".into());
            });
            emit_if_active(app, slot, "devices-changed", ());
            reset_soon(app, slot.clone());
        }
        Err(error) => update_status(app, slot, |status| {
            if status.state != "removed" {
                status.state = "error";
                status.message = Some(error.to_string());
            }
        }),
    }
}

/// Syncs `slot` with every other member. At most one round runs at a time.
async fn sync_with_members<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Result<(), CommandError> {
    let net = &slot.network;
    if net.is_removed() {
        return Err(network_error(osm_vault_peer::Error::Removed));
    }
    let Some(control) = net.control().await else {
        return Ok(());
    };
    if net.syncing.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let peers = control.endpoint.sync_peers();
    let mut reports = Vec::new();
    let mut failure = None;
    // Members that answered as themselves, and members at whose address
    // something else did.
    let (mut answered, mut replaced) = (Vec::new(), Vec::new());
    let member_ids: Vec<String> = peers
        .iter()
        .map(|device| hex(&device_id_to_bytes(*device)))
        .collect();
    if !peers.is_empty() {
        update_status(app, slot, |status| status.state = "syncing");
    }
    for device in peers {
        let session = async {
            let connection = control.endpoint.connect_sync(device).await?;
            connection
                .run_shared(&*slot.vault, &control.node.state())
                .await
        };
        let id = hex(&device_id_to_bytes(device));
        match session.await {
            Ok(report) => {
                answered.push(id);
                reports.push(report);
                pull_missing_blobs_from_peer(app, slot, &control, device).await;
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
            Err(error) => {
                if matches!(error, osm_vault_peer::Error::PinMismatch) {
                    replaced.push(id);
                }
                failure = Some(error);
            }
        }
    }
    update_status(app, slot, |status| {
        // A member that could not be reached this time stays as it was.
        status
            .replaced
            .retain(|id| member_ids.contains(id) && !answered.contains(id));
        for id in replaced {
            if !status.replaced.contains(&id) {
                status.replaced.push(id);
            }
        }
    });
    net.syncing.store(false, Ordering::SeqCst);
    // One member being away is not a failed sync if another answered.
    let result = match failure {
        Some(osm_vault_peer::Error::Removed) => Err(osm_vault_peer::Error::Removed),
        Some(error) if reports.is_empty() => Err(error),
        _ => Ok(reports),
    };
    let outcome = match &result {
        Err(osm_vault_peer::Error::Removed) => Err(network_error(osm_vault_peer::Error::Removed)),
        Err(error) => Err(CommandError {
            code: "network",
            message: error.to_string(),
        }),
        Ok(_) => Ok(()),
    };
    if control.endpoint.sync_peers().is_empty() && result.is_ok() {
        return Ok(());
    }
    finish_sync(app, slot, result).await;
    outcome
}

/// Syncs `slot` shortly after a local change. A newer change restarts the wait.
pub(crate) fn schedule_sync_slot<R: Runtime>(app: &AppHandle<R>, slot: &Arc<VaultSlot>) {
    let generation = slot.network.sync_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let app = app.clone();
    let slot = slot.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(SYNC_DELAY).await;
        if slot.network.sync_generation.load(Ordering::SeqCst) == generation {
            // Every write of the owner's, and every unlock, leads here.
            crate::rows_seen::keep_up_slot(&slot).await;
            let _ = sync_with_members(&app, &slot).await;
            crate::rows_seen::keep_up_slot(&slot).await;
        }
    });
}

#[cfg(test)]
pub fn schedule_sync<R: Runtime>(app: &AppHandle<R>) {
    let slot = app.state::<AppState>().active_slot();
    schedule_sync_slot(app, &slot);
}

#[tauri::command]
pub async fn sync_status(state: tauri::State<'_, AppState>) -> Result<SyncStatus, CommandError> {
    Ok(state.active_slot().network.status_snapshot())
}

#[tauri::command]
pub async fn sync_now<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    sync_with_members(&app, &slot).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberInfo {
    /// The device ID in hex.
    pub(crate) id: String,
    pub(crate) this_device: bool,
    /// Where this device tries it first.
    pub(crate) address: Option<String>,
    /// Every address this device would try it at, best first; for this
    /// device, the addresses it tells the others it has.
    pub(crate) addresses: Vec<String>,
    leader: bool,
    /// Whether it counts toward the majority a change needs. A member
    /// without a vote, such as a phone, is given the keys and syncs.
    pub(crate) votes: bool,
    /// Its signed enrollment stands, but a membership change no device
    /// signed took it out of the membership: it is no member, so it cannot
    /// be removed, and its revisions are still taken as an author's. One
    /// without a vote is put back by a leader of this build once no change
    /// is pending.
    pub(crate) cut_off: bool,
    /// Whether this device has registered a signed ML-KEM-768 recipient key
    /// in the control plane (`OSK2` hybrid epoch envelopes).
    pub(crate) pq_ready: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingInfo {
    /// `enroll` or `remove`.
    pub(crate) kind: &'static str,
    pub(crate) device: String,
    /// Whether the device being enrolled or removed votes.
    pub(crate) votes: bool,
    /// An enrollment that was cancelled and is being undone.
    cancelled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicesInfo {
    /// `none`: no vault. `unmanaged`: a vault without device management,
    /// set up at the next unlock. `paired-before`: paired by an older
    /// build; the owner chooses which device sets management up. `joining`,
    /// `ready`, or `removed`. `control_missing`: the vault has other
    /// devices and this device holds no control plane of theirs: it takes
    /// nothing in and offers to start over.
    /// `keystore_unavailable` or `keystore_lost`:
    /// the system's keystore did not give this device its network key, so
    /// management could not be set up or started.
    pub(crate) setup: &'static str,
    pub(crate) this_device: Option<String>,
    pub(crate) members: Vec<MemberInfo>,
    pub(crate) pending: Option<PendingInfo>,
    /// The key epoch committed membership has reached.
    pub(crate) epoch: u64,
    /// How the current epoch's key envelopes are sealed in the control plane:
    /// `hybrid` (all `OSK2`, ML-KEM-768 + X25519), `classical` (at least one
    /// `OSK1` envelope), `local` (no envelopes stored for this epoch yet), or
    /// `none` (no control plane).
    pub(crate) epoch_pq: &'static str,
    /// How many members must be reachable for any change.
    pub(crate) quorum: usize,
    /// For a device without a vault whose copy of one was put away: the
    /// folder it was moved to.
    pub(crate) reset_archive: Option<String>,
    /// Why it was put away: `removed` by the vault's devices, or `left` at
    /// the owner's request on this device.
    pub(crate) reset_reason: Option<&'static str>,
    /// How this device's network (TLS) key is kept: `sealed` by the
    /// system's keystore, or `in_file` where no keystore sealed it.
    pub(crate) network_key: Option<&'static str>,
    /// The relay this device reaches others through, if it uses one.
    pub(crate) relay: Option<RelayInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayInfo {
    /// Where the relay is, as `host:port`.
    pub(crate) address: String,
    /// This device is connected to it now.
    pub(crate) connected: bool,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_device(text: &str) -> Result<[u8; 16], CommandError> {
    let invalid = || CommandError {
        code: "invalid_device",
        message: "that is not a device of this vault".into(),
    };
    if text.len() != 32 || !text.is_ascii() {
        return Err(invalid());
    }
    let mut device = [0; 16];
    for (index, byte) in device.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(device)
}

/// The vault's devices as committed membership records them.
#[tauri::command]
pub async fn devices<R: Runtime>(app: AppHandle<R>) -> Result<DevicesInfo, CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let net = &slot.network;
    let this_device = slot
        .vault
        .lock()
        .await
        .as_ref()
        .and_then(|vault| vault.device_id());
    let has_vault = this_device.is_some();
    let joining = net.join.lock().await.is_some();
    let note = if has_vault { None } else { net.reset_note() };
    let network_key = match net.peers.lock().await.key_kept() {
        Ok(Some(KeyKept::Sealed)) => Some("sealed"),
        Ok(Some(KeyKept::InFile)) => Some("in_file"),
        Ok(None) | Err(_) => None,
    };
    let empty = |setup| DevicesInfo {
        setup,
        this_device: this_device.map(|device| hex(&device)),
        members: Vec::new(),
        pending: None,
        epoch: 0,
        epoch_pq: "none",
        quorum: 0,
        reset_reason: note.as_ref().map(|(reason, _)| reason.name()),
        reset_archive: note.as_ref().map(|(_, archive)| archive.clone()),
        network_key,
        relay: None,
    };
    if has_vault && net.is_removed() {
        return Ok(empty("removed"));
    }
    if has_vault && net.control_missing() {
        return Ok(empty("control_missing"));
    }
    let Some(control) = net.control().await else {
        return Ok(empty(if !has_vault {
            "none"
        } else if paired_before(&slot).await {
            // Its choices stay, whatever the keystore said last: a choice
            // the keystore refuses says so when it is made.
            "paired-before"
        } else if let Some(refused) = net.keystore_refused() {
            refused
        } else {
            "unmanaged"
        }));
    };
    let state = control.node.state();
    if joining || state.epoch == 0 {
        return Ok(empty("joining"));
    }
    let leader = control.node.current_leader();
    let listed = state.members();
    let cut_off = state.cut_off();
    // By device ID, the cut off among the members.
    let mut listed: Vec<(DeviceId, bool)> = listed
        .iter()
        .map(|device| (*device, false))
        .chain(cut_off.into_iter().map(|device| (device, true)))
        .collect();
    listed.sort_unstable();
    let members: Vec<MemberInfo> = listed
        .into_iter()
        .map(|(device, cut_off)| MemberInfo {
            id: hex(&device_id_to_bytes(device)),
            this_device: device == control.device,
            address: control.endpoint.addresses().get(device),
            addresses: if device == control.device {
                control.endpoint.own_addresses()
            } else {
                control.endpoint.addresses().all(device)
            },
            leader: leader == Some(device),
            votes: if cut_off {
                !state.without_vote.contains(&device)
            } else {
                state.votes(device)
            },
            cut_off,
            pq_ready: state
                .enrolled_node(device)
                .and_then(|node| node.pq_recipient_key.as_ref())
                .is_some(),
        })
        .collect();
    let pending = state.pending.as_ref().map(|pending| PendingInfo {
        kind: match pending.change {
            MembershipChange::Enroll { .. } => "enroll",
            MembershipChange::Remove { .. } => "remove",
        },
        device: hex(&device_id_to_bytes(pending.subject())),
        votes: match &pending.change {
            MembershipChange::Enroll { votes, .. } => *votes,
            MembershipChange::Remove { device, .. } => state.voters().contains(device),
        },
        cancelled: pending.cancelled,
    });
    let relay = control
        .relay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .map(|running| RelayInfo {
            address: running.relay.address().to_owned(),
            connected: running.relay.connected(),
        });
    let epoch_pq = match state.epoch_has_only_hybrid_envelopes(state.epoch) {
        Some(true) => "hybrid",
        Some(false) => "classical",
        None => "local",
    };
    Ok(DevicesInfo {
        setup: if net.is_removed() { "removed" } else { "ready" },
        this_device: this_device.map(|device| hex(&device)),
        quorum: state.voters().len() / 2 + 1,
        members,
        pending,
        epoch: state.epoch,
        epoch_pq,
        reset_archive: None,
        reset_reason: None,
        network_key,
        relay,
    })
}

/// The running control plane of a vault slot that is unlocked and still a
/// member, for commands that change membership.
async fn member_control(slot: &VaultSlot) -> Result<Arc<Control>, CommandError> {
    let net = &slot.network;
    if net.is_removed() {
        return Err(network_error(osm_vault_peer::Error::Removed));
    }
    if net.control_missing() {
        return Err(CommandError {
            code: "control_missing",
            message: "this device does not hold the vault's control plane: start over from this device's copy".into(),
        });
    }
    if let Some(control) = net.control().await {
        return Ok(control);
    }
    Err(match net.keystore_refused() {
        Some(code) => CommandError {
            code,
            message: "this computer's keystore did not give this device its network key".into(),
        },
        None => CommandError {
            code: "unmanaged",
            message: "this vault is not set up for more than one device yet".into(),
        },
    })
}

/// Sets device management up on this device, for a vault that was paired
/// by an older build. Do this on one of the two devices only; the other
/// joins by invitation, keeping its vault.
#[tauri::command]
pub async fn found_control_plane<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let net = &slot.network;
    if net.control().await.is_some() || net.join.lock().await.is_some() {
        return Err(CommandError {
            code: "already_managed",
            message: "device management is already set up or being joined".into(),
        });
    }
    if !may_found(&slot, true).await {
        return Err(CommandError {
            code: "control_missing",
            message: "this vault's devices already agree on its membership through a control plane this device does not hold: start over from this device's copy".into(),
        });
    }
    found(&app, &slot).await.map(|_| ())
}

/// Removes a device: the others agree on it and move to a new key, which
/// the removed device never receives.
#[tauri::command]
pub async fn remove_device<R: Runtime>(
    device: String,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let control = member_control(&slot).await?;
    let device = parse_device(&device)?;
    let request = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        control::removal_request(vault, &control.node.state(), device).map_err(network_error)?
    };
    control::submit(&control.node, request)
        .await
        .map_err(network_error)?;
    emit_if_active(&app, &slot, "devices-changed", ());
    Ok(())
}

/// Abandons an enrollment whose device never caught up. It never received
/// a key.
#[tauri::command]
pub async fn cancel_enrollment<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let control = member_control(&slot).await?;
    let pending = control
        .node
        .state()
        .pending
        .filter(|pending| {
            matches!(pending.change, MembershipChange::Enroll { .. }) && !pending.cancelled
        })
        .ok_or(CommandError {
            code: "no_enrollment",
            message: "no device is waiting to be enrolled".into(),
        })?;
    let request = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        control::cancel_request(vault, pending.request_id).map_err(network_error)?
    };
    control::submit(&control.node, request)
        .await
        .map_err(network_error)?;
    emit_if_active(&app, &slot, "devices-changed", ());
    Ok(())
}

/// Rotates the vault to a fresh key epoch without removing any device,
/// sealing the new epoch key to every enrolled member (with hybrid
/// ML-KEM-768 + X25519 envelopes for every device that has registered its
/// post-quantum recipient key).
#[tauri::command]
pub async fn rotate_vault_key<R: Runtime>(app: AppHandle<R>) -> Result<u64, CommandError> {
    let slot = app.state::<AppState>().active_slot();
    let control = member_control(&slot).await?;
    let request = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        control::rotation_request(vault, &control.node.state()).map_err(network_error)?
    };
    control::submit(&control.node, request)
        .await
        .map_err(network_error)?;
    maintain(&app, &slot, &control).await;
    let epoch = control.node.state().epoch;
    emit_if_active(&app, &slot, "devices-changed", ());
    Ok(epoch)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recovered {
    /// The new vault's recovery key, to show the owner once.
    pub(crate) recovery_key: String,
    pub(crate) items: usize,
    /// Items carried with more than one version, still to be resolved.
    pub(crate) conflicts: usize,
    /// Revisions that were held for review and stay in the old vault.
    pub(crate) held_left_behind: usize,
    /// Where the old vault and its files were moved.
    pub(crate) archive: String,
}

/// Starts over from this device when too many of the vault's devices are
/// lost for the rest to remove them: a new vault, with a new identity and
/// new keys, holding what this one shows now. The old vault and its files
/// are moved aside untouched, and this device becomes the first member of
/// the new vault. The other devices are not part of it until they join
/// again.
///
/// This is not a way around the other devices' agreement: nothing in the
/// old vault's membership changes, and the new vault is a different vault.
#[tauri::command]
pub async fn recover_vault<R: Runtime>(
    password: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Recovered, CommandError> {
    let slot = state.active_slot();
    let password = zeroize::Zeroizing::new(password);
    let net = &slot.network;
    if net.join.lock().await.is_some() {
        return Err(CommandError {
            code: "joining",
            message: "finish or cancel joining first".into(),
        });
    }
    if net.is_removed() {
        return Err(network_error(osm_vault_peer::Error::Removed));
    }
    // A device whose control plane is missing starts over from its own
    // copy: there is no committed state here to take in first.
    if net.control().await.is_none() && !net.control_missing() {
        return Err(CommandError {
            code: "unmanaged",
            message: "this vault has no other devices to start over from".into(),
        });
    }
    // The password is asked again: it confirms the owner's intent and
    // becomes the new vault's password. Offload Argon2id to the blocking pool
    // and verify rollback state inside the same lock before forking.
    {
        let mut vault = slot.vault.clone().lock_owned().await;
        let path = slot.path.clone();
        let verify_password = password.clone();
        vault = tokio::task::spawn_blocking(move || -> Result<_, CommandError> {
            {
                let inner = vault.as_mut().ok_or(CommandError {
                    code: "vault_missing",
                    message: "vault has not been configured".into(),
                })?;
                if inner.is_unlocked() {
                    osm_vault_core::Vault::open(&path)?.unlock(&verify_password)?;
                } else {
                    inner.unlock(&verify_password)?;
                }
            }
            Ok(vault)
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
        if let Some(inner) = vault.as_mut() {
            slot.rows_seen.check(inner);
            if inner.rows_changed() {
                return Err(CommandError {
                    code: "rows_changed",
                    message: "records in this vault's file changed outside the app: confirm the warning before starting over".into(),
                });
            }
        }
    }
    if let Some(invite) = net.invite.lock().await.take() {
        invite.task.abort();
        let _ = net
            .invitations
            .lock()
            .await
            .revoke_by_digest(&invite.token_digest, now());
    }
    // Take in whatever committed state and received revisions this device
    // already has, then stop taking part in the old vault.
    if let Some(control) = net.control().await {
        if !net.is_removed() && !net.control_missing() {
            maintain(&app, &slot, &control).await;
        }
    }
    if let Some(control) = net.control.lock().await.take() {
        control.stop().await;
    }

    let directory = net.directory.clone();
    let (partial, complete) = (directory.join(RECOVERED_PARTIAL), directory.join(RECOVERED));
    let (recovery_key, report) = {
        let vault = slot.vault.clone().lock_owned().await;
        let fork_password = password.clone();
        tokio::task::spawn_blocking(move || -> Result<_, CommandError> {
            let inner = vault
                .as_ref()
                .filter(|vault| vault.is_unlocked())
                .ok_or_else(locked)?;
            let _ = std::fs::remove_file(&partial);
            let (mut fork, recovery, report) = inner.fork(&partial, &fork_password)?;
            // The new vault keeps its recovery key until the owner confirms
            // having stored it: this can stop before the key is shown.
            fork.keep_recovery_key_until_confirmed(&recovery)?;
            drop(fork);
            // From here on the recovery is finished at the next launch even if
            // the app stops.
            std::fs::rename(&partial, &complete).map_err(storage_error)?;
            Ok((recovery.to_string(), report))
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??
    };

    let archive = {
        let mut vault = slot.vault.clone().lock_owned().await;
        let archive = {
            let mut invitations = net.invitations.lock().await;
            let mut peers = net.peers.lock().await;
            // Close every file of the old vault before moving it. The new vault
            // has its own transport identity and address book.
            *vault = None;
            with_stores_closed(net, &mut peers, &mut invitations, || {
                replace_with_recovered(&slot.path).map_err(storage_error)
            })?
        };
        let path = slot.path.clone();
        let unlock_password = password.clone();
        let recovered =
            tokio::task::spawn_blocking(move || -> Result<osm_vault_core::Vault, CommandError> {
                let mut recovered = osm_vault_core::Vault::open(&path)?;
                recovered.unlock(&unlock_password)?;
                Ok(recovered)
            })
            .await
            .map_err(|error| CommandError {
                code: "storage",
                message: error.to_string(),
            })??;
        slot.rows_seen.keep_up(&recovered);
        slot.biometric.disable(&slot.path);
        *vault = Some(recovered);
        archive
    };
    crate::idle::arm_backstop(&app);
    net.removed.store(false, Ordering::SeqCst);
    // The new vault is this device's alone: nothing of the old one's
    // control plane is missing from it.
    net.control_missing.store(false, Ordering::SeqCst);
    update_status(&app, &slot, |status| {
        *status = SyncStatus {
            state: "local",
            ..SyncStatus::default()
        }
    });
    // The new vault's control plane starts with this device alone. The
    // vault is already the new one: if that cannot be done now, as when
    // the keystore does not answer, Devices says why and the next unlock
    // tries again, and the owner is still shown the new recovery key.
    let _ = found(&app, &slot).await;
    emit_if_active(&app, &slot, "vault-changed", ());
    emit_if_active(&app, &slot, "devices-changed", ());
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(Recovered {
        recovery_key,
        items: report.items,
        conflicts: report.conflicts,
        held_left_behind: report.held_left_behind,
        archive: archive.to_string_lossy().into_owned(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    /// The new vault's recovery key, to show the owner once.
    pub(crate) recovery_key: String,
    pub(crate) items: usize,
    /// Items carried with more than one version, still to be resolved.
    pub(crate) conflicts: usize,
    /// Revisions held for review in the backup, which stay in the copy
    /// restored as it was.
    pub(crate) held_left_behind: usize,
    /// The folder holding the backup restored as it was, with its history,
    /// which the new password opens from the Archive dialog.
    pub(crate) archive: String,
}

/// Makes a new vault in `slot` from a backup, for when no device of
/// the vault is left to join from. The backup is restored as it was into an
/// archive folder, with its history, and the new vault is made from what it
/// shows, as starting over does: a new identity, new keys, and a new
/// recovery key, with this device its first member. A device of the old
/// vault that still exists is left behind as after starting over.
///
/// Only a slot without a vault restores, and not over a vault file that
/// could not be opened: that is put away first ([`put_unreadable_away`]).
pub(crate) async fn restore_slot<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    backup: &Path,
    recovery: &osm_vault_core::RecoveryKey,
    password: &str,
) -> Result<Restored, CommandError> {
    crate::check_new_password(password)?;
    let net = &slot.network;
    if net.join.lock().await.is_some() {
        return Err(CommandError {
            code: "joining",
            message: "finish or cancel joining first".into(),
        });
    }
    // Held throughout, so that no vault is made here meanwhile.
    let mut vault = slot.vault.clone().lock_owned().await;
    if vault.is_some() {
        return Err(CommandError {
            code: "vault_exists",
            message: "this device has a vault; only a device without one restores".into(),
        });
    }
    if slot.path.symlink_metadata().is_ok() {
        return Err(unreadable_here());
    }
    let directory = net.directory.clone();
    let backup = backup.to_path_buf();
    let recovery = osm_vault_core::RecoveryKey::parse(&Zeroizing::new(recovery.to_string()))?;
    let password = Zeroizing::new(password.to_owned());
    let vault_path = slot.path.clone();
    let (made, new_recovery_text, report, kept) =
        tokio::task::spawn_blocking(move || -> Result<_, CommandError> {
            let kept = new_archive(&directory).map_err(storage_error)?;
            let file_name = vault_path.file_name().unwrap_or_default();
            let restored = match osm_vault_core::Vault::restore_backup(
                &backup,
                kept.join(file_name),
                &recovery,
                &password,
            ) {
                Ok(restored) => restored,
                Err(error) => {
                    // The folder was made above and holds nothing.
                    let _ = std::fs::remove_dir_all(&kept);
                    return Err(error.into());
                }
            };
            let (partial, complete) =
                (directory.join(RECOVERED_PARTIAL), directory.join(RECOVERED));
            let _ = std::fs::remove_file(&partial);
            let (mut fork, new_recovery, report) = restored.fork(&partial, &password)?;
            // Kept until the owner confirms having stored it: this can stop before
            // the key is shown.
            fork.keep_recovery_key_until_confirmed(&new_recovery)?;
            drop((fork, restored));
            // From here on the new vault takes its place at the next launch even if
            // the app stops.
            std::fs::rename(&partial, &complete).map_err(storage_error)?;
            std::fs::rename(&complete, &vault_path).map_err(storage_error)?;
            let mut made = osm_vault_core::Vault::open(&vault_path)?;
            made.unlock(&password)?;
            Ok((made, new_recovery.to_string(), report, kept))
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
    slot.rows_seen.keep_up(&made);
    *vault = Some(made);
    drop(vault);
    crate::idle::arm_backstop(app);
    update_status(app, slot, |status| {
        *status = SyncStatus {
            state: "local",
            ..SyncStatus::default()
        }
    });
    // The new vault's control plane starts with this device alone.
    slot.biometric.disable(&slot.path);
    after_create_slot(app, slot).await;
    emit_if_active(app, slot, "vault-changed", ());
    emit_if_active(app, slot, "devices-changed", ());
    crate::workspaces::emit_workspaces_changed(app);
    Ok(Restored {
        recovery_key: new_recovery_text,
        items: report.items,
        conflicts: report.conflicts,
        held_left_behind: report.held_left_behind,
        archive: kept.to_string_lossy().into_owned(),
    })
}

#[cfg(test)]
pub async fn restore<R: Runtime>(
    app: &AppHandle<R>,
    backup: &Path,
    recovery: &osm_vault_core::RecoveryKey,
    password: &str,
) -> Result<Restored, CommandError> {
    let slot = app.state::<AppState>().active_slot();
    restore_slot(app, &slot, backup, recovery, password).await
}

fn unreadable_here() -> CommandError {
    CommandError {
        code: "unreadable_vault",
        message: "a vault file this device cannot open is here; put it away first".into(),
    }
}

/// Moves a vault file this device cannot open, with the files that belong
/// to it, to an archive folder, leaving a slot without a vault that can
/// join, restore, or create one. Nothing is deleted. Returns the folder.
#[tauri::command]
pub async fn put_unreadable_away<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<String, CommandError> {
    let slot = state.active_slot();
    let net = &slot.network;
    let mut vault = slot.vault.lock().await;
    if vault.is_some() || slot.path.symlink_metadata().is_err() {
        return Err(CommandError {
            code: "not_unreadable",
            message: "there is no vault file here that cannot be opened".into(),
        });
    }
    // If it opens now, it is used rather than moved.
    if let Ok(opened) = osm_vault_core::Vault::open(&slot.path) {
        *vault = Some(opened);
        return Err(CommandError {
            code: "opened",
            message: "the vault file opens now".into(),
        });
    }
    let mut invitations = net.invitations.lock().await;
    let mut peers = net.peers.lock().await;
    let archive = with_stores_closed(net, &mut peers, &mut invitations, || {
        archive_vault_files(&slot.path, true).map_err(storage_error)
    })?;
    drop((vault, invitations, peers));
    slot.biometric.disable(&slot.path);
    emit_if_active(&app, &slot, "devices-changed", ());
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(archive.to_string_lossy().into_owned())
}

/// Returns a removed slot to the state of a slot without a vault, so
/// that it can join again. Its copy of the vault, which the other devices
/// no longer accept anything from, is moved to an archive folder, not
/// deleted; the slot then gets a new transport identity and, on joining,
/// a new device identity. Returns the archive folder.
///
/// This happens on its own as soon as the device learns that it was
/// removed, and at the next launch if the app stopped before it finished.
async fn reset_removed<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
) -> Result<String, CommandError> {
    put_copy_away(app, slot, PutAway::Removed).await
}

/// Stops taking part in the vault in `slot` and moves its copy and
/// everything that belongs to it to an archive folder, leaving a slot
/// without a vault. Returns the archive folder.
async fn put_copy_away<R: Runtime>(
    app: &AppHandle<R>,
    slot: &Arc<VaultSlot>,
    reason: PutAway,
) -> Result<String, CommandError> {
    let net = &slot.network;
    if net.resetting.swap(true, Ordering::SeqCst) {
        return Err(CommandError {
            code: "resetting",
            message: "this device is already being reset".into(),
        });
    }
    let result = async {
        if let Some(invite) = net.invite.lock().await.take() {
            invite.task.abort();
            let _ = net
                .invitations
                .lock()
                .await
                .revoke_by_digest(&invite.token_digest, now());
        }
        net.join.lock().await.take();
        if let Some(control) = net.control.lock().await.take() {
            control.stop().await;
        }
        let mut vault = slot.vault.lock().await;
        let mut invitations = net.invitations.lock().await;
        let mut peers = net.peers.lock().await;
        if vault.is_none() {
            return Err(CommandError {
                code: "vault_missing",
                message: "this device has no vault to reset".into(),
            });
        }
        // Close every file before moving it.
        *vault = None;
        let archive = with_stores_closed(net, &mut peers, &mut invitations, || {
            put_away(&slot.path, reason).map_err(storage_error)
        })?;
        Ok(archive.to_string_lossy().into_owned())
    }
    .await;
    net.resetting.store(false, Ordering::SeqCst);
    let archive = result?;
    slot.biometric.disable(&slot.path);
    net.clear_removed();
    update_status(app, slot, |status| {
        *status = SyncStatus {
            state: "local",
            ..SyncStatus::default()
        }
    });
    emit_if_active(app, slot, "device-reset", archive.clone());
    emit_if_active(app, slot, "vault-changed", ());
    emit_if_active(app, slot, "devices-changed", ());
    Ok(archive)
}

/// Resets this slot in the background once it has learned that it was
/// removed. If that fails, the slot stays in the removed state, from
/// which the owner can ask for the reset again.
fn reset_soon<R: Runtime>(app: &AppHandle<R>, slot: Arc<VaultSlot>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = reset_removed(&app, &slot).await;
    });
}

/// Resets a removed device on request, for when the reset that follows a
/// removal did not go through.
#[tauri::command]
pub async fn reset_device<R: Runtime>(app: AppHandle<R>) -> Result<String, CommandError> {
    let slot = app.state::<AppState>().active_slot();
    if !slot.network.is_removed() {
        return Err(CommandError {
            code: "not_removed",
            message: "only a device that was removed from its vault can be reset".into(),
        });
    }
    reset_removed(&app, &slot).await
}

/// Puts this device's copy of its vault away at the owner's request, so
/// that the device can join another vault: the one another device started
/// over as when this vault's devices could no longer agree. Nothing tells a
/// device that this happened, and nothing removed it, so only the owner can
/// say so, on this device, with its password. The copy is moved to an
/// archive folder, not deleted. Returns that folder.
///
/// It changes nothing in the vault's membership: the devices that still
/// use this vault keep counting this one, which no longer answers. That is
/// why it is for a vault that was replaced, and why a device of a vault
/// still in use is removed from another device instead.
#[tauri::command]
pub async fn leave_vault<R: Runtime>(
    password: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<String, CommandError> {
    let slot = state.active_slot();
    let password = zeroize::Zeroizing::new(password);
    let net = &slot.network;
    if net.join.lock().await.is_some() {
        return Err(CommandError {
            code: "joining",
            message: "finish or cancel joining first".into(),
        });
    }
    let others = match net.control().await {
        Some(control) => control.node.state().members().len() > 1,
        None => false,
    };
    if !others {
        return Err(CommandError {
            code: "only_device",
            message: "this device is the only device of its vault".into(),
        });
    }
    {
        // The password is the owner's confirmation. It is checked on a
        // second handle on the blocking pool, so a locked vault stays locked
        // if it is wrong and Argon2id does not starve async tasks.
        let vault = slot.vault.clone().lock_owned().await;
        if vault.is_none() {
            return Err(CommandError {
                code: "vault_missing",
                message: "this device has no vault".into(),
            });
        }
        let path = slot.path.clone();
        tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
            let _hold = vault;
            osm_vault_core::Vault::open(&path)?.unlock(&password)?;
            Ok(())
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
    }
    put_copy_away(&app, &slot, PutAway::Left).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteInfo {
    pub(crate) code: String,
    expires_at: u64,
    /// The same invitation as a QR code, which a phone scans.
    qr: QrInfo,
}

/// Issues an invitation and waits in the background for the joiner. When
/// one arrives with a valid request, the short code is sent to the interface
/// as `pairing-code`, and the owner answers with [`confirm_invite`].
///
/// `votes` says whether the new device will count toward the majority a
/// change needs: yes for a computer that is usually on, no for a phone.
/// `away` is for a device that is on none of this one's networks: the
/// invitation then carries the relay this device uses, which holds its token,
/// so it is made only when asked for and only while the relay is in use.
#[tauri::command]
pub async fn start_invite<R: Runtime>(
    votes: bool,
    away: Option<bool>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<InviteInfo, CommandError> {
    let slot = state.active_slot();
    let voting = if votes {
        Voting::Votes
    } else {
        Voting::WithoutVote
    };
    let net = &slot.network;
    let control = member_control(&slot).await?;
    let relay_code = if away.unwrap_or(false) {
        let code = control
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|running| running.code.clone())
            .ok_or_else(|| CommandError {
                code: "no_relay",
                message:
                    "this device is not using a relay: set one up first (Devices, On different \
                          networks?)"
                        .into(),
            })?;
        Some(RelayCode::decode(&code).map_err(network_error)?)
    } else {
        None
    };
    let mut invite_slot = net.invite.lock().await;
    if let Some(previous) = invite_slot.take() {
        previous.task.abort();
        let _ = net
            .invitations
            .lock()
            .await
            .revoke_by_digest(&previous.token_digest, now());
    }
    let (listener, invitation) = {
        // Take every guard before borrowing the vault: a shared `&Vault`
        // cannot be held across an await. Order: vault, invitations, peers.
        let vault = slot.vault.lock().await;
        let mut invitations = net.invitations.lock().await;
        let mut peers = net.peers.lock().await;
        let listener = PairingListener::listen(0, &mut peers).map_err(network_error)?;
        let port = listener.local_addr().map_err(network_error)?.port();
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        let _ = invitations.revoke_all_unused(osm_vault_sync::VaultId(vault.vault_id()), now());
        let invitation = match &relay_code {
            Some(relay) => invite_through_relay(
                vault,
                &mut invitations,
                &mut peers,
                invitation_addresses(port),
                relay,
                now(),
                MAX_INVITATION_TTL_SECS,
            ),
            None => invite(
                vault,
                &mut invitations,
                &mut peers,
                invitation_addresses(port),
                now(),
                MAX_INVITATION_TTL_SECS,
            ),
        }
        .map_err(network_error)?;
        listener.expect_token(invitation.token_digest());
        if relay_code.is_some() {
            // A joiner that comes through the relay reaches this
            // invitation, as long as it is open.
            listener.through(&control.endpoint);
        }
        (listener, invitation)
    };
    let token_digest = invitation.token_digest();
    let code = invitation.encode().map_err(network_error)?.to_string();
    let info = InviteInfo {
        qr: qr_of(&code)?,
        code,
        expires_at: invitation.expires_at(),
    };
    let (decision, decided) = oneshot::channel();
    let task = tauri::async_runtime::spawn(wait_for_joiner(
        app.clone(),
        slot.clone(),
        control,
        listener,
        token_digest,
        voting,
        relay_code,
        decided,
    ));
    *invite_slot = Some(InviteState {
        decision: Some(decision),
        token_digest,
        task,
    });
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
async fn wait_for_joiner<R: Runtime>(
    app: AppHandle<R>,
    slot: Arc<VaultSlot>,
    control: Arc<Control>,
    listener: PairingListener,
    token_digest: [u8; 32],
    voting: Voting,
    relay_code: Option<RelayCode>,
    decided: oneshot::Receiver<bool>,
) {
    let outcome = tokio::time::timeout(
        Duration::from_secs(MAX_INVITATION_TTL_SECS),
        pair_one(
            &app,
            &slot,
            &control,
            &listener,
            voting,
            relay_code.as_ref(),
            decided,
        ),
    )
    .await
    .unwrap_or_else(|_| {
        Err(CommandError {
            code: "invitation_expired",
            message: "the invitation expired".into(),
        })
    });
    // Ensure any unapproved/declined/expired token is permanently consumed.
    let _ = slot
        .network
        .invitations
        .lock()
        .await
        .revoke_by_digest(&token_digest, now());
    emit_if_active(
        &app,
        &slot,
        "pairing-finished",
        PairingFinished {
            paired: outcome.is_ok(),
            code: outcome.as_ref().err().map(|error| error.code),
            message: outcome.err().map(|error| error.message),
        },
    );
    emit_if_active(&app, &slot, "devices-changed", ());
    *slot.network.invite.lock().await = None;
}

/// Reviews one joiner, asks the owner, and proposes the enrollment. It
/// succeeds once the vault's devices accepted the proposal and the joiner
/// was told; the joiner then catches up and becomes a member on its own.
async fn pair_one<R: Runtime>(
    app: &AppHandle<R>,
    slot: &VaultSlot,
    control: &Control,
    listener: &PairingListener,
    voting: Voting,
    relay: Option<&RelayCode>,
    decided: oneshot::Receiver<bool>,
) -> Result<(), CommandError> {
    let net = &slot.network;
    let gone = || CommandError {
        code: "locked",
        message: "unlock the vault to finish pairing".into(),
    };
    let pending: PendingJoin = loop {
        let incoming = listener.next_request().await.map_err(network_error)?;
        let challenged = {
            let vault = slot.vault.lock().await;
            let invitations = net.invitations.lock().await;
            let mut peers = net.peers.lock().await;
            let vault = vault.as_ref().ok_or_else(gone)?;
            incoming.review(vault, &invitations, &mut peers, voting, relay, now())
        };
        let Ok(challenged) = challenged else {
            continue;
        };
        if let Ok(pending) = challenged.complete().await {
            break pending;
        }
    };
    emit_if_active(app, slot, "pairing-code", pending.sas());
    // Nothing is locked while the owner compares the codes.
    if !decided.await.unwrap_or(false) {
        let _ = pending.decline().await;
        return Err(network_error(osm_vault_peer::Error::NotConfirmed));
    }
    let (proposal, approved) = {
        let vault = slot.vault.lock().await;
        let mut invitations = net.invitations.lock().await;
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(gone)?;
        pending
            .approve_enrollment(
                vault,
                &mut invitations,
                &control.node.state(),
                control.endpoint.roster(),
                voting,
                control.endpoint.listen_port(),
                now(),
            )
            .map_err(network_error)?
    };
    // The owner's confirmation becomes a proposal that a majority of the
    // vault's devices must accept.
    if let Err(error) = control::submit(&control.node, proposal).await {
        let _ = approved.refuse().await;
        return Err(network_error(error));
    }
    let request_id = approved.request_id();
    match approved.send(&control.node).await {
        // The vault changed between the owner's approval and the proposal,
        // or this device did not see the proposal applied, so the joiner
        // was told it was refused: give the proposal up rather than leave
        // it pending, or tell the owner to.
        Err(
            error @ (osm_vault_peer::Error::UnvouchedMembership | osm_vault_peer::Error::Timeout),
        ) => {
            let cancel = {
                let vault = slot.vault.lock().await;
                vault
                    .as_ref()
                    .filter(|vault| vault.is_unlocked())
                    .map(|vault| control::cancel_request(vault, request_id))
            };
            let cancelled = match cancel {
                Some(Ok(cancel)) => control::submit(&control.node, cancel).await.is_ok(),
                _ => false,
            };
            let why = match error {
                osm_vault_peer::Error::Timeout => {
                    "this device did not see the vault's devices take the new device in"
                }
                _ => "the vault changed while the devices were pairing",
            };
            Err(CommandError {
                code: "pairing_refused",
                message: if cancelled {
                    format!("{why} · the new device was refused; pair again")
                } else {
                    format!("{why} · the new device was refused; cancel the device waiting to join, then pair again")
                },
            })
        }
        sent => sent.map_err(network_error),
    }
}

#[derive(Clone, Serialize)]
struct PairingFinished {
    paired: bool,
    code: Option<&'static str>,
    message: Option<String>,
}

/// The owner's answer after comparing the codes on both devices. Requires the
/// vault to be unlocked.
#[tauri::command]
pub async fn confirm_invite(
    accept: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    // Check and release `vault` before locking `invite` (avoiding ABBA with
    // `start_invite`).
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(osm_vault_core::Vault::is_unlocked)
    {
        return Err(locked());
    }
    let mut invite = slot.network.invite.lock().await;
    let decision = invite
        .as_mut()
        .and_then(|invite| invite.decision.take())
        .ok_or(CommandError {
            code: "no_invitation",
            message: "no pairing is waiting for a decision".into(),
        })?;
    let _ = decision.send(accept);
    Ok(())
}

#[tauri::command]
pub async fn cancel_invite(state: tauri::State<'_, AppState>) -> Result<(), CommandError> {
    let slot = state.active_slot();
    if let Some(invite) = slot.network.invite.lock().await.take() {
        invite.task.abort();
        let _ = slot
            .network
            .invitations
            .lock()
            .await
            .revoke_by_digest(&invite.token_digest, now());
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinInfo {
    pub(crate) sas: String,
    /// This device already holds the vault and keeps it.
    pub(crate) keeps_vault: bool,
}

/// Connects to the inviting device from an invitation code. A slot
/// without a vault joins as a new device. A slot that was paired by an
/// older build joins with the vault it has, which must be unlocked.
#[tauri::command]
pub async fn join_start<R: Runtime>(
    code: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<JoinInfo, CommandError> {
    let slot = state.active_slot();
    // An invitation holds a bearer token.
    let code = zeroize::Zeroizing::new(code);
    let net = &slot.network;
    if net.join.lock().await.take().is_some() {
        abandon_control(&slot).await;
    }
    if net.control().await.is_some() {
        return Err(CommandError {
            code: "vault_exists",
            message: "this device already belongs to a vault's devices".into(),
        });
    }
    let invitation = Invitation::decode(&code).map_err(network_error)?;
    let (prepared, keeps_vault) = {
        let vault = slot.vault.lock().await;
        let mut peers = net.peers.lock().await;
        match vault.as_ref() {
            None => (PreparedJoin::new(invitation, &mut peers, now()), false),
            Some(vault) if vault.is_unlocked() => (
                PreparedJoin::with_vault(invitation, vault, &mut peers, now()),
                true,
            ),
            Some(_) => return Err(locked()),
        }
    };
    let mut connection = prepared
        .map_err(network_error)?
        .connect()
        .await
        .map_err(network_error)?;
    // The relay an invitation for a device that is away names: this device
    // is registered at it already, and the vault's devices reach it there
    // while they enroll it.
    let relay = connection.take_relay();
    let relay_code = connection
        .joiner()
        .invitation_relay()
        .and_then(|code| code.encode().ok());
    // The node runs from here on so that the leader can bring this device
    // up to date. It accepts no one until the inviting device names the
    // members.
    let joiner = connection.joiner();
    let control = start_control(&app, &slot, joiner.vault_id(), joiner.control_device()).await?;
    if let (Some((relay, relayed)), Some(code)) = (relay, relay_code) {
        // Kept in memory while the join lasts, and in the peer store once it
        // has succeeded (`join_finish`): a join that is given up, or quit,
        // leaves nothing behind for the next vault to use.
        control.stop_relay();
        control.endpoint.set_relay(Some(relay.clone()));
        let serving = tauri::async_runtime::spawn(serve_relayed(
            relayed,
            control.endpoint.clone(),
            control.node.clone(),
            Some(control.sync.clone()),
        ));
        *control
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(RunningRelay {
            code,
            relay,
            serving,
        });
    }
    let sas = connection.sas();
    *net.join.lock().await = Some(JoinState {
        connection,
        control,
    });
    emit_if_active(&app, &slot, "devices-changed", ());
    Ok(JoinInfo { sas, keeps_vault })
}

/// Called when the owner confirms the codes match on this device. Waits for
/// the inviting device's approval and for the vault's devices to enroll
/// this one, then creates its vault, or for a device that keeps its vault,
/// brings that vault in line.
#[tauri::command]
pub async fn join_finish<R: Runtime>(
    password: Option<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let password = password.map(zeroize::Zeroizing::new);
    let net = &slot.network;
    let keeps_vault = match net.join.lock().await.as_ref() {
        Some(join) => join.connection.joiner().has_vault(),
        None => {
            return Err(CommandError {
                code: "no_pairing",
                message: "start joining with an invitation code first".into(),
            })
        }
    };
    let password = password.unwrap_or_default();
    if !keeps_vault {
        crate::check_new_password(&password)?;
    }
    let Some(JoinState {
        connection,
        control,
    }) = net.join.lock().await.take()
    else {
        return Err(CommandError {
            code: "no_pairing",
            message: "start joining with an invitation code first".into(),
        });
    };
    let joined = finish_join(&slot, connection, &control, &password).await;
    if let Err(error) = joined {
        abandon_control(&slot).await;
        emit_if_active(&app, &slot, "devices-changed", ());
        return Err(error);
    }
    net.clear_reset_note();
    // The relay the invitation named is this device's until the vault says
    // otherwise; kept now, for a start before the first sync.
    let from_invitation = control
        .relay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .map(|running| running.code.clone());
    if let Some(code) = from_invitation {
        let _ = net.peers.lock().await.set_relay_code(Some(&code));
    }
    crate::idle::arm_backstop(&app);
    maintain(&app, &slot, &control).await;
    crate::workspaces::emit_workspaces_changed(&app);
    // Fetch the vault's contents right away.
    let sync_app = app.clone();
    let sync_slot = slot.clone();
    tauri::async_runtime::spawn(async move {
        let _ = sync_with_members(&sync_app, &sync_slot).await;
    });
    Ok(())
}

async fn finish_join(
    slot: &VaultSlot,
    connection: PairingConnection,
    control: &Control,
    password: &str,
) -> Result<(), CommandError> {
    let (joiner, grant) = connection
        .receive_enrollment()
        .await
        .map_err(network_error)?;
    // The grant names the members: accept them, and keep telling them where
    // this device listens until one of them has brought it up to date.
    control
        .endpoint
        .introduce_grant(&joiner, &grant)
        .map_err(network_error)?;
    let deadline = tokio::time::Instant::now() + ENROLLMENT_TIMEOUT;
    while !joiner.enrolled(&control.node.state()) {
        if tokio::time::Instant::now() > deadline {
            return Err(CommandError {
                code: "enrollment_timeout",
                message: "the vault's devices did not finish enrolling this device; \
                          cancel the enrollment on the inviting device and try again"
                    .into(),
            });
        }
        control.endpoint.announce_all().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let committed = control.node.state();
    let mut vault = slot.vault.lock().await;
    if joiner.has_vault() {
        let vault = vault
            .as_mut()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        joiner
            .finish_in_place(&grant, true, &committed, vault)
            .map_err(network_error)?;
        slot.network
            .peers
            .lock()
            .await
            .clear_legacy_peers()
            .map_err(network_error)?;
    } else {
        drop(vault);
        let mut vault = slot.vault.clone().lock_owned().await;
        if vault.is_some() {
            return Err(CommandError {
                code: "vault_exists",
                message: "this device already has a vault".into(),
            });
        }
        let path = slot.path.clone();
        let password = Zeroizing::new(password.to_owned());
        let enrolled = tokio::task::spawn_blocking(move || {
            joiner
                .finish_enrollment(&grant, true, &committed, &path, &password)
                .map_err(network_error)
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
        slot.rows_seen.keep_up(&enrolled);
        slot.biometric.disable(&slot.path);
        *vault = Some(enrolled);
    }
    Ok(())
}

#[tauri::command]
pub async fn cancel_join<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    if slot.network.join.lock().await.take().is_some() {
        abandon_control(&slot).await;
        emit_if_active(&app, &slot, "devices-changed", ());
    }
    Ok(())
}

/// Where an invitation says this device can be reached on `port`: up to
/// four of its addresses, on its home network, a VPN, or IPv6 (see
/// [`osm_vault_peer::local_addresses`]), or this computer alone when it has
/// none.
fn invitation_addresses(port: u16) -> Vec<String> {
    let addresses = osm_vault_peer::local_addresses(port);
    if addresses.is_empty() {
        return vec![format!("127.0.0.1:{port}")];
    }
    addresses
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "unlock the vault first".into(),
    }
}

fn storage_error(error: std::io::Error) -> CommandError {
    CommandError {
        code: "storage",
        message: error.to_string(),
    }
}

/// A device store that would not open, named, and said to be a later
/// version's when it is.
fn store_error(file: &str, error: osm_vault_peer::Error) -> CommandError {
    if matches!(
        error,
        osm_vault_peer::Error::Sync(osm_vault_sync::Error::UnsupportedVersion)
    ) {
        CommandError {
            code: "later_version",
            message: format!("{file} was written by a later version of Open Secret Manager"),
        }
    } else {
        CommandError {
            code: "storage",
            message: format!("{file} cannot be opened: {error}"),
        }
    }
}

fn network_error(error: osm_vault_peer::Error) -> CommandError {
    use osm_vault_peer::Error;
    let code = match &error {
        Error::NotConfirmed => "not_confirmed",
        Error::PinMismatch => "pin_mismatch",
        Error::InvitationExpired | Error::Sync(osm_vault_sync::Error::InvitationExpired) => {
            "invitation_expired"
        }
        Error::InvalidInvitation => "invalid_invitation",
        Error::VaultMismatch => "vault_mismatch",
        Error::Timeout => "timeout",
        Error::Removed => "removed",
        Error::EnrollmentRefused => "enrollment_refused",
        Error::Vault(osm_vault_core::Error::Locked) => "locked",
        Error::Membership(inner) => match **inner {
            osm_vault_membership::Error::QuorumUnavailable
            | osm_vault_membership::Error::NotLeader(_) => "quorum_unavailable",
            _ => "network",
        },
        Error::Rejected(Rejection::ChangeInProgress) => "change_in_progress",
        Error::Rejected(_) => "rejected",
        Error::Keystore(osm_vault_peer::KeystoreError::Lost) => "keystore_lost",
        Error::Keystore(_) => "keystore_unavailable",
        _ => "network",
    };
    CommandError {
        code,
        message: error.to_string(),
    }
}
