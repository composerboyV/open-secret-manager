// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in local SSH Agent server and SSH key management commands (ADR-0006).
//!
//! Security boundary:
//! - Disabled by default (`settings.ssh_agent_enabled == false`). No socket or
//!   named pipe is created unless the owner explicitly turns it on in Settings.
//! - Unix: `<data_dir>/agent.sock` inside a `0o700` directory, atomically bound
//!   and `0o600`-chmodded before rename, verifying peer UID equals current UID
//!   on every connection.
//! - Windows: `\\.\pipe\osm-ssh-agent` created with an owner-only SID DACL via
//!   `osm_win_pipe_acl::create_owner_only_pipe` and rejecting remote clients.
//! - Private key bytes stay strictly inside Rust (`Vault`); WebView JS only
//!   receives non-secret `SshKeySummary` and approval prompts.
//! - Every `SSH_AGENTC_SIGN_REQUEST` requires explicit owner approval unless
//!   covered by a bounded 10-minute per-key RAM grace grant tied to
//!   `(slot_id, item_id, unlock_session, fingerprint)`. All grace grants and
//!   pending requests are cleared immediately on vault lock, sleep/away, or
//!   turning the SSH Agent off.

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use osm_vault_core::{
    ssh::{
        classify_sign_request, decode_agent_message, encode_agent_frame, SshAgentIdentity,
        SshAgentRequest, SshAgentResponse, SshKey, SshKeyAlgorithm, SshKeySummary, SshSignContext,
        MAX_SSH_AGENT_FRAME_BYTES, MAX_SSH_KEY_PEM_BYTES,
    },
    UnlockSession, VaultItem,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{network, settings, workspaces, AppState, CommandError};

/// Socket filename inside `<data_dir>` on Unix platforms.
#[cfg(unix)]
pub const AGENT_SOCKET_NAME: &str = "agent.sock";

/// Named pipe path on Windows (OpenSSH `IdentityAgent //./pipe/osm-ssh-agent`).
#[cfg(windows)]
pub const AGENT_PIPE_NAME: &str = r"\\.\pipe\osm-ssh-agent";

/// Maximum concurrent client connections served at once.
const MAX_AGENT_CONNECTIONS: usize = 16;
/// Maximum sequential requests served on a single persistent client socket.
const MAX_FRAMES_PER_CONNECTION: usize = 64;
/// Per-frame read/write deadline.
const SSH_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Owner approval deadline for one `SSH_AGENTC_SIGN_REQUEST`.
const SSH_SIGN_TIMEOUT: Duration = Duration::from_secs(60);
/// Optional in-RAM grace duration when the owner picks "Allow for 10 min".
const SSH_GRACE_DURATION: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GraceKey {
    slot_id: String,
    item_id: String,
    unlock_session: UnlockSession,
    fingerprint: String,
}

#[derive(Clone, Copy, Debug)]
enum SignDecision {
    Approve { allow_for_ten_minutes: bool },
    Deny,
}

struct PendingSign {
    request_id: String,
    slot_id: String,
    item_id: String,
    asked: SshSignAsked,
    deadline: Instant,
    responder: Option<oneshot::Sender<SignDecision>>,
}

#[derive(Clone)]
struct PendingSshImport {
    slot_id: String,
    item_id: String,
    expected_revision: String,
    comment: Option<String>,
    pem: Zeroizing<String>,
}

#[derive(Default)]
struct AgentInner {
    running: bool,
    last_error: Option<String>,
    stop_tx: Option<watch::Sender<bool>>,
    listener_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pending: Option<PendingSign>,
    pending_import: Option<PendingSshImport>,
    grants: HashMap<GraceKey, Instant>,
    next_request_seq: u64,
}

/// Device-wide SSH Agent state owned by [`AppState`].
pub struct SshAgent {
    socket_path: PathBuf,
    inner: StdMutex<AgentInner>,
}

/// Non-secret status returned to Settings.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    pub enabled: bool,
    pub running: bool,
    pub socket_path: String,
    pub config_snippet: String,
    pub unlocked_key_count: usize,
    pub error: Option<String>,
}

/// Non-secret prompt sent to the Desktop approval modal on `SSH_AGENTC_SIGN_REQUEST`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSignAsked {
    pub request_id: String,
    pub slot_id: String,
    pub vault_name: String,
    pub vault_color: String,
    pub item_id: String,
    pub item_title: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
    /// `"userauth"`, `"sshsig"`, or `"unknown"`.
    pub operation_kind: String,
    /// Username (for `"userauth"`), namespace (for `"sshsig"`), or empty.
    pub operation_detail: String,
    pub seconds_left: u64,
}

/// Returned after generating or importing an SSH key onto an item.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyUpdateResult {
    pub ssh_key: SshKeySummary,
    pub revision: String,
}

/// Returned by [`import_ssh_key`]: either saved directly (unencrypted key) or
/// staged in Rust RAM awaiting a write-only passphrase from the owner.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum SshKeyImportResult {
    #[serde(rename_all = "camelCase")]
    Imported {
        ssh_key: SshKeySummary,
        revision: String,
    },
    #[serde(rename_all = "camelCase")]
    NeedsPassphrase { file_name: String },
}

fn lock<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl SshAgent {
    pub fn open(data_dir: &Path) -> Self {
        #[cfg(unix)]
        let socket_path = data_dir.join(AGENT_SOCKET_NAME);
        #[cfg(windows)]
        let socket_path = {
            let _ = data_dir;
            PathBuf::from(AGENT_PIPE_NAME)
        };
        Self {
            socket_path,
            inner: StdMutex::new(AgentInner::default()),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn socket_path_display(&self) -> String {
        self.socket_path.to_string_lossy().into_owned()
    }

    pub fn config_snippet(&self) -> String {
        #[cfg(unix)]
        {
            let escaped = self.socket_path_display().replace('"', "\\\"");
            format!("Host *\n    IdentityAgent \"{escaped}\"")
        }
        #[cfg(windows)]
        {
            "Host *\n    IdentityAgent //./pipe/osm-ssh-agent".to_owned()
        }
    }

    /// Immediately clears all 10-minute grace grants, pending encrypted SSH
    /// key imports, and denies any pending sign request. Called on lock-all,
    /// idle lock, sleep/away, and exit.
    pub fn clear_all(&self) {
        let mut inner = lock(&self.inner);
        inner.grants.clear();
        inner.pending_import = None;
        if let Some(mut pending) = inner.pending.take() {
            if let Some(tx) = pending.responder.take() {
                let _ = tx.send(SignDecision::Deny);
            }
        }
    }

    /// Immediately clears grace grants, pending encrypted SSH key imports, and
    /// denies any pending sign request belonging to `slot_id`.
    pub fn clear_slot(&self, slot_id: &str) {
        let mut inner = lock(&self.inner);
        inner.grants.retain(|key, _| key.slot_id != slot_id);
        if inner
            .pending_import
            .as_ref()
            .is_some_and(|pending| pending.slot_id == slot_id)
        {
            inner.pending_import = None;
        }
        let matches_slot = inner
            .pending
            .as_ref()
            .is_some_and(|pending| pending.slot_id == slot_id);
        if matches_slot {
            if let Some(mut pending) = inner.pending.take() {
                if let Some(tx) = pending.responder.take() {
                    let _ = tx.send(SignDecision::Deny);
                }
            }
        }
    }

    /// Immediately clears grace grants, pending encrypted SSH key imports, and
    /// denies any pending sign request for one `(slot_id, item_id)` pair.
    pub fn clear_item(&self, slot_id: &str, item_id: &str) {
        let mut inner = lock(&self.inner);
        inner
            .grants
            .retain(|key, _| !(key.slot_id == slot_id && key.item_id == item_id));
        if inner
            .pending_import
            .as_ref()
            .is_some_and(|pending| pending.slot_id == slot_id && pending.item_id == item_id)
        {
            inner.pending_import = None;
        }
        let matches_item = inner
            .pending
            .as_ref()
            .is_some_and(|pending| pending.slot_id == slot_id && pending.item_id == item_id);
        if matches_item {
            if let Some(mut pending) = inner.pending.take() {
                if let Some(tx) = pending.responder.take() {
                    let _ = tx.send(SignDecision::Deny);
                }
            }
        }
    }

    fn set_pending_import(&self, pending: PendingSshImport) {
        lock(&self.inner).pending_import = Some(pending);
    }

    fn peek_pending_import(&self) -> Option<PendingSshImport> {
        lock(&self.inner).pending_import.clone()
    }

    fn clear_pending_import(&self) {
        lock(&self.inner).pending_import = None;
    }

    /// Stops the listener task, clears all grants/pending requests, and removes
    /// the Unix socket if present.
    pub fn stop(&self) {
        let (stop_tx, task) = {
            let mut inner = lock(&self.inner);
            inner.running = false;
            inner.last_error = None;
            inner.grants.clear();
            inner.pending_import = None;
            if let Some(mut pending) = inner.pending.take() {
                if let Some(tx) = pending.responder.take() {
                    let _ = tx.send(SignDecision::Deny);
                }
            }
            (inner.stop_tx.take(), inner.listener_task.take())
        };
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = task {
            handle.abort();
        }
        #[cfg(unix)]
        remove_own_socket(&self.socket_path);
    }

    pub fn current_asked(&self) -> Option<SshSignAsked> {
        let inner = lock(&self.inner);
        let pending = inner.pending.as_ref()?;
        let now = Instant::now();
        if now >= pending.deadline {
            return None;
        }
        let mut asked = pending.asked.clone();
        asked.seconds_left = pending.deadline.saturating_duration_since(now).as_secs();
        Some(asked)
    }

    fn has_valid_grant(&self, key: &GraceKey) -> bool {
        let mut inner = lock(&self.inner);
        let now = Instant::now();
        inner.grants.retain(|_, &mut expires| now < expires);
        inner.grants.contains_key(key)
    }

    fn record_grant(&self, key: GraceKey) {
        let mut inner = lock(&self.inner);
        inner
            .grants
            .insert(key, Instant::now() + SSH_GRACE_DURATION);
    }

    fn begin_pending(
        &self,
        matched: &MatchedKey,
        context: SshSignContext,
    ) -> Option<(String, SshSignAsked, oneshot::Receiver<SignDecision>)> {
        let mut inner = lock(&self.inner);
        if let Some(existing) = inner.pending.as_ref() {
            if Instant::now() < existing.deadline {
                return None;
            }
            if let Some(mut stale) = inner.pending.take() {
                if let Some(tx) = stale.responder.take() {
                    let _ = tx.send(SignDecision::Deny);
                }
            }
        }
        inner.next_request_seq = inner.next_request_seq.wrapping_add(1);
        let mut rand_bytes = [0u8; 8];
        let _ = getrandom::fill(&mut rand_bytes);
        let mut request_id = format!("ssh-{}-", inner.next_request_seq);
        for b in rand_bytes {
            request_id.push_str(&format!("{b:02x}"));
        }
        let (operation_kind, operation_detail) = match context {
            SshSignContext::UserAuth { username } => ("userauth".to_owned(), username),
            SshSignContext::SshSig { namespace } => ("sshsig".to_owned(), namespace),
            SshSignContext::Unknown => ("unknown".to_owned(), String::new()),
        };
        let asked = SshSignAsked {
            request_id: request_id.clone(),
            slot_id: matched.slot_id.clone(),
            vault_name: matched.vault_name.clone(),
            vault_color: matched.vault_color.clone(),
            item_id: matched.item_id.clone(),
            item_title: matched.item_title.clone(),
            algorithm: matched.summary.key_type.clone(),
            fingerprint: matched.summary.fingerprint.clone(),
            comment: matched.summary.comment.clone(),
            operation_kind,
            operation_detail,
            seconds_left: SSH_SIGN_TIMEOUT.as_secs(),
        };
        let (tx, rx) = oneshot::channel();
        inner.pending = Some(PendingSign {
            request_id: request_id.clone(),
            slot_id: matched.slot_id.clone(),
            item_id: matched.item_id.clone(),
            asked: asked.clone(),
            deadline: Instant::now() + SSH_SIGN_TIMEOUT,
            responder: Some(tx),
        });
        Some((request_id, asked, rx))
    }

    fn finish_pending(&self, request_id: &str) {
        let mut inner = lock(&self.inner);
        if inner
            .pending
            .as_ref()
            .is_some_and(|pending| pending.request_id == request_id)
        {
            inner.pending = None;
        }
    }

    fn decide(&self, request_id: &str, decision: SignDecision) -> Result<(), CommandError> {
        let responder = {
            let mut inner = lock(&self.inner);
            let matches = inner
                .pending
                .as_ref()
                .is_some_and(|pending| pending.request_id == request_id);
            if !matches {
                return Err(CommandError {
                    code: "not_found",
                    message: "that SSH signing request is no longer waiting".into(),
                });
            }
            inner.pending.take().and_then(|mut p| p.responder.take())
        };
        if let Some(tx) = responder {
            let _ = tx.send(decision);
        }
        Ok(())
    }

    fn snapshot_running(&self) -> (bool, Option<String>) {
        let inner = lock(&self.inner);
        (inner.running, inner.last_error.clone())
    }
}

/// Starts the SSH Agent listener on app startup if the owner previously
/// enabled `sshAgentEnabled` in `settings.json`.
pub fn start_if_enabled<R: Runtime>(app: &AppHandle<R>) {
    let state = app.state::<AppState>();
    let cfg = settings::read(&state.settings_anchor());
    if cfg.ssh_agent_enabled {
        let _ = start_listener(app);
    }
}

/// Starts the background SSH Agent socket/pipe listener if not already running.
pub fn start_listener<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    let state = app.state::<AppState>();
    {
        let inner = lock(&state.ssh_agent.inner);
        if inner.running {
            return Ok(());
        }
    }

    #[cfg(unix)]
    let bound = bind_unix_socket(state.ssh_agent.socket_path()).map_err(|error| {
        let mut inner = lock(&state.ssh_agent.inner);
        inner.running = false;
        inner.last_error = Some(error.to_string());
        CommandError {
            code: "ssh_agent",
            message: format!("SSH agent could not bind socket: {error}"),
        }
    })?;

    #[cfg(windows)]
    let first_pipe =
        osm_win_pipe_acl::create_owner_only_pipe(AGENT_PIPE_NAME, true).map_err(|error| {
            let mut inner = lock(&state.ssh_agent.inner);
            inner.running = false;
            inner.last_error = Some(error.to_string());
            CommandError {
                code: "ssh_agent",
                message: format!("SSH agent could not open named pipe: {error}"),
            }
        })?;

    let (stop_tx, stop_rx) = watch::channel(false);
    let app_for_task = app.clone();
    let task = tauri::async_runtime::spawn(async move {
        #[cfg(unix)]
        let result = serve_unix(bound, app_for_task.clone(), stop_rx).await;
        #[cfg(windows)]
        let result = serve_windows(first_pipe, app_for_task.clone(), stop_rx).await;
        let state = app_for_task.state::<AppState>();
        let mut inner = lock(&state.ssh_agent.inner);
        inner.running = false;
        if let Err(err) = result {
            inner.last_error = Some(err.to_string());
        }
    });

    let mut inner = lock(&state.ssh_agent.inner);
    inner.running = true;
    inner.last_error = None;
    inner.stop_tx = Some(stop_tx);
    inner.listener_task = Some(task);
    Ok(())
}

/// Stops the background SSH Agent listener and emits cleared sign state.
pub fn stop_listener<R: Runtime>(app: &AppHandle<R>) {
    let state = app.state::<AppState>();
    state.ssh_agent.stop();
    let _ = app.emit("ssh-sign-request", Option::<SshSignAsked>::None);
    stop_asking_for_attention(app);
}

#[cfg(unix)]
struct UnlinkOnDrop(PathBuf);

#[cfg(unix)]
impl Drop for UnlinkOnDrop {
    fn drop(&mut self) {
        remove_own_socket(&self.0);
    }
}

#[cfg(unix)]
fn remove_own_socket(path: &Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let own = osm_browser_link::endpoint::own_user();
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() && meta.uid() == own {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
struct BoundUnix {
    listener: std::os::unix::net::UnixListener,
    unlink: UnlinkOnDrop,
}

#[cfg(unix)]
fn bind_unix_socket(path: &Path) -> io::Result<BoundUnix> {
    use std::{
        fs::DirBuilder,
        os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    };

    let own = osm_browser_link::endpoint::own_user();
    let folder = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH agent socket path has no parent directory",
        )
    })?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;

    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => {
            if found.uid() != own {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "existing SSH agent socket is owned by another account",
                ));
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another SSH agent session is already listening",
                ));
            }
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "something other than a socket is at the SSH agent socket path",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut suffix = [0_u8; 4];
    getrandom::fill(&mut suffix).map_err(|error| io::Error::other(error.to_string()))?;
    let tmp = folder.join(format!(
        ".a-{:02x}{:02x}{:02x}{:02x}.sock",
        suffix[0], suffix[1], suffix[2], suffix[3]
    ));
    let listener = std::os::unix::net::UnixListener::bind(&tmp)?;
    if let Err(error) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .and_then(|()| std::fs::rename(&tmp, path))
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    listener.set_nonblocking(true)?;
    Ok(BoundUnix {
        listener,
        unlink: UnlinkOnDrop(path.to_owned()),
    })
}

#[cfg(unix)]
async fn serve_unix<R: Runtime>(
    bound: BoundUnix,
    app: AppHandle<R>,
    mut stop_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let BoundUnix { listener, unlink } = bound;
    let _unlink = unlink;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let mut conns = JoinSet::new();
    let own = osm_browser_link::endpoint::own_user();

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                if conns.len() < MAX_AGENT_CONNECTIONS {
                    let app_clone = app.clone();
                    let stop_clone = stop_rx.clone();
                    conns.spawn(async move {
                        let same_user = stream
                            .peer_cred()
                            .is_ok_and(|peer| peer.uid() == own);
                        if same_user {
                            handle_connection(stream, app_clone, stop_clone).await;
                        }
                    });
                }
            }
            Some(_) = conns.join_next() => {}
        }
    }
    conns.abort_all();
    Ok(())
}

#[cfg(windows)]
async fn serve_windows<R: Runtime>(
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
    app: AppHandle<R>,
    mut stop_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut conns = JoinSet::new();
    const MAX_CONSECUTIVE_ERRORS: usize = 50;

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            connected = server.connect() => {
                let mut errors = 0usize;
                let next = loop {
                    match osm_win_pipe_acl::create_owner_only_pipe(AGENT_PIPE_NAME, false) {
                        Ok(next) => break next,
                        Err(err) => {
                            errors += 1;
                            if errors >= MAX_CONSECUTIVE_ERRORS {
                                return Err(err);
                            }
                            let backoff_ms = 50_u64.saturating_mul(errors as u64).min(500);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        }
                    }
                };
                let stream = std::mem::replace(&mut server, next);
                if connected.is_ok() && conns.len() < MAX_AGENT_CONNECTIONS {
                    let app_clone = app.clone();
                    let stop_clone = stop_rx.clone();
                    conns.spawn(async move {
                        handle_connection(stream, app_clone, stop_clone).await;
                    });
                }
            }
            Some(_) = conns.join_next() => {}
        }
    }
    conns.abort_all();
    Ok(())
}

async fn read_agent_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SSH agent frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn write_agent_response(
    writer: &mut (impl AsyncWrite + Unpin),
    response: &SshAgentResponse,
) -> io::Result<()> {
    let frame = encode_agent_frame(response);
    timeout(SSH_IO_TIMEOUT, async {
        writer.write_all(&frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH agent write timed out"))?
}

async fn handle_connection<R: Runtime>(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    app: AppHandle<R>,
    mut stop_rx: watch::Receiver<bool>,
) {
    for _ in 0..MAX_FRAMES_PER_CONNECTION {
        let payload = tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    return;
                }
                continue;
            }
            read = timeout(SSH_IO_TIMEOUT, read_agent_frame(&mut stream)) => {
                match read {
                    Ok(Ok(Some(payload))) => payload,
                    _ => return,
                }
            }
        };

        let response = match decode_agent_message(&payload) {
            Ok(SshAgentRequest::RequestIdentities) => handle_request_identities(&app).await,
            Ok(SshAgentRequest::SignRequest {
                key_blob,
                data,
                flags,
            }) => handle_sign_request(&app, &key_blob, &data, flags, &mut stop_rx).await,
            Ok(SshAgentRequest::Unsupported(_)) | Err(_) => SshAgentResponse::Failure,
        };

        if write_agent_response(&mut stream, &response).await.is_err() {
            return;
        }
    }
}

async fn handle_request_identities<R: Runtime>(app: &AppHandle<R>) -> SshAgentResponse {
    let state = app.state::<AppState>();
    let mut identities = Vec::new();
    for (meta, slot) in state.all_slots() {
        let vault_guard = slot.vault.lock().await;
        let Some(vault) = vault_guard.as_ref().filter(|v| v.is_unlocked()) else {
            continue;
        };
        if let Ok(keys) = vault.list_ssh_keys() {
            for key in keys {
                let comment = if !key.summary.comment.is_empty() {
                    key.summary.comment
                } else {
                    format!("{} ({})", key.title, meta.name)
                };
                identities.push(SshAgentIdentity {
                    key_blob: key.key_blob,
                    comment,
                });
            }
        }
    }
    SshAgentResponse::IdentitiesAnswer(identities)
}

struct MatchedKey {
    slot_id: String,
    vault_name: String,
    vault_color: String,
    slot: Arc<workspaces::VaultSlot>,
    unlock_session: UnlockSession,
    item_id: String,
    item_title: String,
    summary: SshKeySummary,
}

async fn find_unlocked_key(state: &AppState, key_blob: &[u8]) -> Option<MatchedKey> {
    for (meta, slot) in state.all_slots() {
        let vault_guard = slot.vault.lock().await;
        let Some(vault) = vault_guard.as_ref().filter(|v| v.is_unlocked()) else {
            continue;
        };
        let Some(unlock_session) = vault.unlock_session() else {
            continue;
        };
        let Ok(keys) = vault.list_ssh_keys() else {
            continue;
        };
        for entry in keys {
            if entry.key_blob.as_slice() == key_blob {
                return Some(MatchedKey {
                    slot_id: meta.slot_id,
                    vault_name: meta.name,
                    vault_color: meta.badge_color,
                    slot: slot.clone(),
                    unlock_session,
                    item_id: entry.item_id,
                    item_title: entry.title,
                    summary: entry.summary,
                });
            }
        }
    }
    None
}

async fn sign_under_session(
    matched: &MatchedKey,
    key_blob: &[u8],
    data: &[u8],
    flags: u32,
) -> Option<Vec<u8>> {
    let vault_guard = matched.slot.vault.lock().await;
    let vault = vault_guard.as_ref().filter(|v| v.is_unlocked())?;
    if vault.unlock_session() != Some(matched.unlock_session) {
        return None;
    }
    vault
        .sign_ssh_key(&matched.item_id, key_blob, data, flags)
        .ok()
}

async fn handle_sign_request<R: Runtime>(
    app: &AppHandle<R>,
    key_blob: &[u8],
    data: &[u8],
    flags: u32,
    stop_rx: &mut watch::Receiver<bool>,
) -> SshAgentResponse {
    if flags != 0 {
        return SshAgentResponse::Failure;
    }
    let state = app.state::<AppState>();
    let Some(matched) = find_unlocked_key(&state, key_blob).await else {
        return SshAgentResponse::Failure;
    };

    let grace_key = GraceKey {
        slot_id: matched.slot_id.clone(),
        item_id: matched.item_id.clone(),
        unlock_session: matched.unlock_session,
        fingerprint: matched.summary.fingerprint.clone(),
    };
    if state.ssh_agent.has_valid_grant(&grace_key) {
        return match sign_under_session(&matched, key_blob, data, flags).await {
            Some(sig) => SshAgentResponse::SignResponse(sig),
            None => SshAgentResponse::Failure,
        };
    }

    let context = classify_sign_request(data);
    let Some((request_id, asked, decision_rx)) = state.ssh_agent.begin_pending(&matched, context)
    else {
        // Another SSH sign prompt is already waiting on the owner.
        return SshAgentResponse::Failure;
    };

    let _ = app.emit("ssh-sign-request", Some(&asked));
    come_forward(app);

    let decision = tokio::select! {
        res = timeout(SSH_SIGN_TIMEOUT, decision_rx) => {
            match res {
                Ok(Ok(decision)) => decision,
                _ => SignDecision::Deny,
            }
        }
        changed = stop_rx.changed() => {
            let _ = changed;
            SignDecision::Deny
        }
    };

    state.ssh_agent.finish_pending(&request_id);
    let _ = app.emit("ssh-sign-request", Option::<SshSignAsked>::None);
    stop_asking_for_attention(app);

    match decision {
        SignDecision::Approve {
            allow_for_ten_minutes,
        } => {
            let Some(sig) = sign_under_session(&matched, key_blob, data, flags).await else {
                return SshAgentResponse::Failure;
            };
            if allow_for_ten_minutes {
                state.ssh_agent.record_grant(grace_key);
            }
            SshAgentResponse::SignResponse(sig)
        }
        SignDecision::Deny => SshAgentResponse::Failure,
    }
}

fn come_forward<R: Runtime>(app: &AppHandle<R>) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let was_behind = !window.is_focused().unwrap_or(false);
    #[cfg(target_os = "macos")]
    let _ = app.show();
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
    if was_behind {
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
    }
}

fn stop_asking_for_attention<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.request_user_attention(None);
    }
}

async fn count_unlocked_keys(state: &AppState) -> usize {
    let mut total = 0usize;
    for (_, slot) in state.all_slots() {
        let vault_guard = slot.vault.lock().await;
        if let Some(vault) = vault_guard.as_ref().filter(|v| v.is_unlocked()) {
            if let Ok(keys) = vault.list_ssh_keys() {
                total = total.saturating_add(keys.len());
            }
        }
    }
    total
}

async fn build_status(state: &AppState) -> SshAgentStatus {
    let cfg = settings::read(&state.settings_anchor());
    let (running, error) = state.ssh_agent.snapshot_running();
    let unlocked_key_count = count_unlocked_keys(state).await;
    SshAgentStatus {
        enabled: cfg.ssh_agent_enabled,
        running,
        socket_path: state.ssh_agent.socket_path_display(),
        config_snippet: state.ssh_agent.config_snippet(),
        unlocked_key_count,
        error,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn file_dialog<R: Runtime>(app: &AppHandle<R>) -> FileDialogBuilder<R> {
    let mut dialog = app.dialog().file();
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog
}

async fn chosen_file(
    show: impl FnOnce(Box<dyn FnOnce(Option<tauri_plugin_dialog::FilePath>) + Send>),
) -> Option<PathBuf> {
    let (sender, receiver) = oneshot::channel();
    show(Box::new(move |path| {
        let _ = sender.send(path);
    }));
    receiver.await.ok().flatten()?.into_path().ok()
}

async fn copy_public_text<R: Runtime>(
    app: &AppHandle<R>,
    text: String,
) -> Result<(), CommandError> {
    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = oneshot::channel();
        app.run_on_main_thread(move || {
            let res = arboard::Clipboard::new()
                .and_then(|mut cb| cb.set_text(text))
                .map_err(|_| CommandError {
                    code: "clipboard_unavailable",
                    message: "clipboard is unavailable".into(),
                });
            let _ = tx.send(res);
        })
        .map_err(|_| CommandError {
            code: "clipboard_unavailable",
            message: "clipboard is unavailable".into(),
        })?;
        rx.await.map_err(|_| CommandError {
            code: "clipboard_unavailable",
            message: "clipboard is unavailable".into(),
        })?
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        let mut clipboard = arboard::Clipboard::new().map_err(|_| CommandError {
            code: "clipboard_unavailable",
            message: "clipboard is unavailable".into(),
        })?;
        clipboard.set_text(text).map_err(|_| CommandError {
            code: "clipboard_unavailable",
            message: "clipboard is unavailable".into(),
        })
    }
}

/// Returns current SSH Agent opt-in status, socket/pipe path, `~/.ssh/config`
/// snippet, and total unlocked SSH key count across all unlocked vaults.
#[tauri::command]
pub async fn ssh_agent_status(
    state: tauri::State<'_, AppState>,
) -> Result<SshAgentStatus, CommandError> {
    Ok(build_status(&state).await)
}

/// Enables or disables the opt-in Desktop SSH Agent listener. Requires at
/// least one unlocked vault to change this setting.
#[tauri::command]
pub async fn set_ssh_agent_enabled<R: Runtime>(
    enabled: bool,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<SshAgentStatus, CommandError> {
    settings::require_unlocked(&state).await?;
    settings::set_ssh_agent_enabled_at(&state.settings_anchor(), enabled)?;
    if enabled {
        start_listener(&app)?;
    } else {
        stop_listener(&app);
    }
    Ok(build_status(&state).await)
}

/// Returns the currently waiting SSH sign prompt, if any.
#[tauri::command]
pub fn ssh_sign_request(state: tauri::State<'_, AppState>) -> Option<SshSignAsked> {
    state.ssh_agent.current_asked()
}

/// Approves the waiting SSH sign request (once, or with an optional 10-minute
/// RAM grace window for that single key).
#[tauri::command]
pub fn approve_ssh_sign(
    request_id: String,
    allow_for_ten_minutes: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    state.ssh_agent.decide(
        &request_id,
        SignDecision::Approve {
            allow_for_ten_minutes,
        },
    )
}

/// Denies the waiting SSH sign request.
#[tauri::command]
pub fn deny_ssh_sign(
    request_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    state.ssh_agent.decide(&request_id, SignDecision::Deny)
}

/// Copies the `~/.ssh/config` `IdentityAgent` snippet to the clipboard.
#[tauri::command]
pub async fn copy_ssh_agent_config<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    copy_public_text(&app, state.ssh_agent.config_snippet()).await
}

/// Copies an unlocked item's OpenSSH `authorized_keys` public key line to the
/// clipboard (non-secret public key only).
#[tauri::command]
pub async fn copy_ssh_public_key<R: Runtime>(
    id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let public_key = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let item = vault.get(&id)?.item;
        let ssh_key = item.ssh_key.as_ref().ok_or_else(|| CommandError {
            code: "not_found",
            message: "this item does not have an SSH key".into(),
        })?;
        ssh_key.summary().public_key
    };
    copy_public_text(&app, public_key).await
}

/// Generates a fresh Ed25519 or ECDSA-P256 SSH key pair inside Rust and saves
/// it onto the active vault's item `id` at `expected_revision`.
#[tauri::command]
pub async fn generate_ssh_key<R: Runtime>(
    id: String,
    expected_revision: String,
    algorithm: String,
    comment: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<SshKeyUpdateResult, CommandError> {
    let alg = SshKeyAlgorithm::parse(&algorithm)?;
    let key = SshKey::generate(alg, &comment, unix_now())?;
    save_ssh_key_to_item(&state, &app, &id, &expected_revision, key).await
}

/// Opens a native file picker in Rust to import an OpenSSH (unencrypted or
/// passphrase-protected `bcrypt`) or unencrypted PKCS#8 private key onto item
/// `id` at `expected_revision`. File paths and private key bytes never cross to
/// the WebView.
#[tauri::command]
pub async fn import_ssh_key<R: Runtime>(
    id: String,
    expected_revision: String,
    comment: Option<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<SshKeyImportResult>, CommandError> {
    // Verify active vault is unlocked before opening the file picker.
    {
        let slot = state.active_slot();
        let vault = slot.vault.lock().await;
        if !vault
            .as_ref()
            .is_some_and(osm_vault_core::Vault::is_unlocked)
        {
            return Err(CommandError {
                code: "locked",
                message: "vault is locked".into(),
            });
        }
    }
    let Some(path) = chosen_file(|done| {
        file_dialog(&app)
            .set_title("Import SSH private key")
            .pick_file(done);
    })
    .await
    else {
        return Ok(None);
    };
    let result = import_ssh_key_from_path(
        &state,
        &app,
        &id,
        &expected_revision,
        &path,
        comment.as_deref(),
    )
    .await?;
    Ok(Some(result))
}

/// Decrypts the staged passphrase-protected OpenSSH private key in Rust RAM
/// using the write-only `passphrase` and saves it onto its target vault item.
#[tauri::command]
pub async fn complete_ssh_key_import<R: Runtime>(
    passphrase: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<SshKeyUpdateResult, CommandError> {
    let passphrase = Zeroizing::new(passphrase);
    let Some(pending) = state.ssh_agent.peek_pending_import() else {
        return Err(CommandError {
            code: "not_found",
            message: "no encrypted SSH key is waiting for a passphrase".into(),
        });
    };
    let active_slot = state.active_slot();
    if active_slot.slot_id != pending.slot_id {
        state.ssh_agent.clear_pending_import();
        return Err(CommandError {
            code: "locked",
            message: "the active vault changed; pick the key file again".into(),
        });
    }
    let pem = pending.pem.clone();
    let comment = pending.comment.clone();
    let now = unix_now();
    let key = tokio::task::spawn_blocking(move || {
        SshKey::import_private_key_pem_with_passphrase(
            &pem,
            Some(passphrase.as_str()),
            comment.as_deref(),
            now,
        )
    })
    .await
    .map_err(|_| CommandError {
        code: "vault_error",
        message: "SSH key decryption task did not finish".into(),
    })??;
    let saved = save_ssh_key_to_item(
        &state,
        &app,
        &pending.item_id,
        &pending.expected_revision,
        key,
    )
    .await?;
    state.ssh_agent.clear_pending_import();
    Ok(saved)
}

/// Drops and zeroizes any staged passphrase-protected SSH key import.
#[tauri::command]
pub fn cancel_ssh_key_import(state: tauri::State<'_, AppState>) {
    state.ssh_agent.clear_pending_import();
}

async fn import_ssh_key_from_path<R: Runtime>(
    state: &AppState,
    app: &AppHandle<R>,
    id: &str,
    expected_revision: &str,
    path: &Path,
    comment_override: Option<&str>,
) -> Result<SshKeyImportResult, CommandError> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| CommandError {
        code: "invalid_item",
        message: "could not read that key file".into(),
    })?;
    if !meta.file_type().is_file() {
        return Err(CommandError {
            code: "invalid_item",
            message: "only regular files can be imported as SSH keys".into(),
        });
    }
    if meta.len() > MAX_SSH_KEY_PEM_BYTES as u64 {
        return Err(CommandError {
            code: "invalid_item",
            message: "SSH private key file exceeds the 64 KiB limit".into(),
        });
    }
    let raw = Zeroizing::new(std::fs::read(path).map_err(|_| CommandError {
        code: "invalid_item",
        message: "could not read that key file".into(),
    })?);
    let pem = Zeroizing::new(
        std::str::from_utf8(&raw)
            .map_err(|_| CommandError {
                code: "invalid_item",
                message: "SSH private key file must be UTF-8 PEM text".into(),
            })?
            .to_owned(),
    );
    let comment_trimmed = comment_override
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if SshKey::private_key_pem_needs_passphrase(&pem)? {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("SSH key")
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect::<String>();
        let slot_id = state.active_slot().slot_id.clone();
        state.ssh_agent.set_pending_import(PendingSshImport {
            slot_id,
            item_id: id.to_owned(),
            expected_revision: expected_revision.to_owned(),
            comment: comment_trimmed.map(str::to_owned),
            pem,
        });
        return Ok(SshKeyImportResult::NeedsPassphrase { file_name });
    }
    state.ssh_agent.clear_pending_import();
    let key = SshKey::import_private_key_pem(&pem, comment_trimmed, unix_now())?;
    let saved = save_ssh_key_to_item(state, app, id, expected_revision, key).await?;
    Ok(SshKeyImportResult::Imported {
        ssh_key: saved.ssh_key,
        revision: saved.revision,
    })
}

async fn save_ssh_key_to_item<R: Runtime>(
    state: &AppState,
    app: &AppHandle<R>,
    id: &str,
    expected_revision: &str,
    key: SshKey,
) -> Result<SshKeyUpdateResult, CommandError> {
    let summary = key.summary();
    let slot = state.active_slot();
    let slot_id = slot.slot_id.clone();
    let revision = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let VaultItem { mut item, .. } = vault.get(id)?;
        item.ssh_key = Some(key);
        let updated = vault.update(item, expected_revision)?;
        slot.rows_seen.keep_up(vault);
        updated.revision
    };
    state.ssh_agent.clear_item(&slot_id, id);
    network::schedule_sync_slot(app, &slot);
    Ok(SshKeyUpdateResult {
        ssh_key: summary,
        revision,
    })
}

/// Removes an item's SSH key at `expected_revision` and clears any active
/// 10-minute grace grant for that item.
#[tauri::command]
pub async fn remove_ssh_key<R: Runtime>(
    id: String,
    expected_revision: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<String, CommandError> {
    let slot = state.active_slot();
    let slot_id = slot.slot_id.clone();
    let revision = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let VaultItem { mut item, .. } = vault.get(&id)?;
        if item.ssh_key.is_none() {
            return Err(CommandError {
                code: "not_found",
                message: "this item does not have an SSH key".into(),
            });
        }
        item.ssh_key = None;
        let updated = vault.update(item, &expected_revision)?;
        slot.rows_seen.keep_up(vault);
        updated.revision
    };
    state.ssh_agent.clear_item(&slot_id, &id);
    network::schedule_sync_slot(&app, &slot);
    Ok(revision)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use osm_vault_core::{
        ssh::{
            SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE,
            SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
        },
        Item, ItemKind, Vault,
    };

    async fn send_agent_frame(stream: &mut tokio::net::UnixStream, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply_len = [0u8; 4];
        stream.read_exact(&mut reply_len).await.unwrap();
        let n = u32::from_be_bytes(reply_len) as usize;
        let mut reply = vec![0u8; n];
        stream.read_exact(&mut reply).await.unwrap();
        reply
    }

    fn write_ssh_str(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    #[tokio::test]
    async fn ssh_agent_lists_unlocked_keys_requires_approval_honors_grace_and_clears_on_lock() {
        // Use a short /tmp path so Unix socket path length stays well under sun_path limit.
        let dir = tempfile::Builder::new()
            .prefix("osm-ssh")
            .tempdir_in("/tmp")
            .unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&vault_path, "ssh-agent-test-pass").unwrap();

        let key = SshKey::generate(SshKeyAlgorithm::Ed25519, "dev@local", 1_765_000_000).unwrap();
        let key_blob = key.public_key_wire_blob().unwrap();
        let mut item = Item::new("GitHub SSH");
        item.kind = ItemKind::SecureNote;
        item.ssh_key = Some(key.clone());
        vault.put(item).unwrap();

        let state = AppState::for_single_slot_test(
            Some(vault),
            vault_path.clone(),
            network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore)).unwrap(),
            crate::browser::Browser::open(&vault_path),
            crate::rows_seen::Checkpoint::new(
                Arc::new(crate::rows_seen::MemoryRowsSeen::default()),
            ),
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        );
        let app = tauri::test::mock_builder()
            .manage(state)
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let handle = app.handle().clone();

        // Starts disabled by default.
        let initial = ssh_agent_status(handle.state()).await.unwrap();
        assert!(!initial.enabled);
        assert!(!initial.running);
        assert_eq!(initial.unlocked_key_count, 1);

        // Enable SSH agent and verify live Unix socket accepts REQUEST_IDENTITIES.
        let enabled = set_ssh_agent_enabled(true, handle.state(), handle.clone())
            .await
            .unwrap();
        assert!(enabled.enabled);
        assert!(enabled.running);

        let sock_path = handle
            .state::<AppState>()
            .ssh_agent
            .socket_path()
            .to_owned();
        let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();

        let id_reply = send_agent_frame(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
        assert_eq!(id_reply[0], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes(id_reply[1..5].try_into().unwrap());
        assert_eq!(count, 1);

        // Build SSHSIG sign request ("git" namespace).
        let mut sshsig_payload = Vec::from(&b"SSHSIG"[..]);
        write_ssh_str(&mut sshsig_payload, b"git");
        write_ssh_str(&mut sshsig_payload, b"");
        write_ssh_str(&mut sshsig_payload, b"sha512");
        write_ssh_str(&mut sshsig_payload, &[0xCC; 64]);

        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_str(&mut sign_req, &key_blob);
        write_ssh_str(&mut sign_req, &sshsig_payload);
        sign_req.extend_from_slice(&0u32.to_be_bytes());

        // 1) Denied sign request returns SSH_AGENT_FAILURE.
        let req_bytes = sign_req.clone();
        let deny_client = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            send_agent_frame(&mut s, &req_bytes).await
        });
        let asked = loop {
            if let Some(asked) = ssh_sign_request(handle.state()) {
                break asked;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(asked.operation_kind, "sshsig");
        assert_eq!(asked.operation_detail, "git");
        assert_eq!(asked.item_title, "GitHub SSH");
        deny_ssh_sign(asked.request_id, handle.state()).unwrap();
        assert_eq!(deny_client.await.unwrap(), vec![SSH_AGENT_FAILURE]);

        // 2) Approve with 10-min grace grant -> valid signature + second sign auto-approves.
        let sock_path2 = handle
            .state::<AppState>()
            .ssh_agent
            .socket_path()
            .to_owned();
        let req_bytes2 = sign_req.clone();
        let approve_client = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&sock_path2).await.unwrap();
            send_agent_frame(&mut s, &req_bytes2).await
        });
        let asked2 = loop {
            if let Some(asked) = ssh_sign_request(handle.state()) {
                break asked;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        approve_ssh_sign(asked2.request_id, true, handle.state()).unwrap();
        let reply2 = approve_client.await.unwrap();
        assert_eq!(reply2[0], SSH_AGENT_SIGN_RESPONSE);
        let sig_len = u32::from_be_bytes(reply2[1..5].try_into().unwrap()) as usize;
        let sig_blob = &reply2[5..5 + sig_len];
        assert!(key.verify_ssh_wire(&sshsig_payload, sig_blob));

        // Second request uses grace grant immediately without blocking on a modal!
        let reply3 = send_agent_frame(&mut client, &sign_req).await;
        assert_eq!(reply3[0], SSH_AGENT_SIGN_RESPONSE);

        // 3) Locking vault immediately wipes grace grant and hides all keys (0 identities).
        crate::lock_vault(handle.state(), handle.clone())
            .await
            .unwrap();
        let locked_ids = send_agent_frame(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
        assert_eq!(locked_ids[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(u32::from_be_bytes(locked_ids[1..5].try_into().unwrap()), 0);
        let locked_sign = send_agent_frame(&mut client, &sign_req).await;
        assert_eq!(locked_sign, vec![SSH_AGENT_FAILURE]);

        // Clean shutdown removes socket.
        stop_listener(&handle);
        assert!(!handle.state::<AppState>().ssh_agent.socket_path().exists());
    }

    #[tokio::test]
    async fn passphrase_protected_openssh_import_stages_retries_completes_and_clears() {
        const ENCRYPTED_ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAABm\n\
JjcnlwdAAAABgAAAAQIV4xjAhdOgAAqTd6JmhofgAAAAQAAAABAAAAMwAAAAtzc2gtZWQy\n\
NTUxOQAAACD48kINd1/tyes0Ka1LJaymON3oYqRt7Bt/qNebq1HP4gAAALBum8GDa6ip2F\n\
mXL6bi/hzSGHkeRBS0d/ShRDqlF43gSGpmLDeX/Mf/mq1YMU0xXqFn2Q6CzZ3ODQ039549\n\
FJP6zrMMLk3YYvVm6RzlUiC9dNW1nhLgMaIbxNg8ZGpzuVOyDJd82A3BgVx5ABVEtDh+I6\n\
rB3zMkNhQqGzP+GQHKxx8pgpjkvUydev9oYEriyRQzQsrLoF0E7XAYfpOLlkjTXLIoOeYq\n\
lL+6AiSve2pp4ki2dhsp6EsC7tGGhgwtb90=\n\
-----END OPENSSH PRIVATE KEY-----\n";

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&vault_path, "pass-import-test").unwrap();
        let mut item = Item::new("Deploy Key");
        item.kind = ItemKind::SecureNote;
        let saved_item = vault.put(item).unwrap();

        let key_file = dir.path().join("id_ed25519_enc");
        std::fs::write(&key_file, ENCRYPTED_ED25519).unwrap();

        let state = AppState::for_single_slot_test(
            Some(vault),
            vault_path.clone(),
            network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore)).unwrap(),
            crate::browser::Browser::open(&vault_path),
            crate::rows_seen::Checkpoint::new(
                Arc::new(crate::rows_seen::MemoryRowsSeen::default()),
            ),
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        );
        let app = tauri::test::mock_builder()
            .manage(state)
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let handle = app.handle().clone();

        // 1) Importing encrypted key stages PEM in Rust RAM and asks for passphrase.
        let outcome = import_ssh_key_from_path(
            &handle.state::<AppState>(),
            &handle,
            &saved_item.item_id,
            &saved_item.revision,
            &key_file,
            None,
        )
        .await
        .unwrap();
        match outcome {
            SshKeyImportResult::NeedsPassphrase { file_name } => {
                assert_eq!(file_name, "id_ed25519_enc");
            }
            SshKeyImportResult::Imported { .. } => panic!("expected passphrase prompt"),
        }

        // 2) Wrong passphrase fails closed and keeps staged import for retry.
        assert!(
            complete_ssh_key_import("wrong-pass".into(), handle.state(), handle.clone())
                .await
                .is_err()
        );

        // 3) Correct passphrase decrypts, saves SSH key, and wipes staged PEM.
        let imported = complete_ssh_key_import(
            "correct-horse-battery".into(),
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            imported.ssh_key.fingerprint,
            "SHA256:rg1r5AmpnZh+3LuSAE0LPPxwYT6bTmTo8ik4+wY4dEs"
        );
        assert!(complete_ssh_key_import(
            "correct-horse-battery".into(),
            handle.state(),
            handle.clone(),
        )
        .await
        .is_err());
    }
}
