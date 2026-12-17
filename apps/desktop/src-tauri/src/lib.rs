#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

mod archive;
mod attachments;
mod away;
mod backup;
#[cfg(test)]
mod backup_tests;
mod biometric;
mod breach;
mod browser;
#[cfg(all(test, unix))]
mod browser_tests;
mod export;
#[cfg(test)]
mod export_tests;
mod history;
mod idle;
mod import;
#[cfg(test)]
mod import_tests;
mod keystore;
mod network;
#[cfg(test)]
mod network_tests;
mod qr;
mod rows_seen;
#[cfg(test)]
mod rows_seen_tests;
mod settings;
#[cfg(test)]
mod side_files_tests;
mod ssh_agent;
mod update;
mod workspaces;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use osm_vault_core::{
    card, identity, Item, ItemKind, ItemSummary, PasskeySummary, Vault, VaultItem,
};
use serde::{Deserialize, Serialize};
use tauri::Manager as _;
use zeroize::{Zeroize, Zeroizing};

/// Lock order, where more than one is needed: `workspaces` (`RwLock`, held only
/// briefly and NEVER across `.await`), then `slot.vault` (in canonical `slot_id`
/// order when locking two vaults), then `slot.archive` / `slot.import`, then the
/// network's invitation store, then its peer store. Network waits (handshakes,
/// the owner reading a pairing code) never hold any of them. The browser
/// session's own locks are taken last and never held across a wait.
struct AppState {
    /// Device-wide browser link shared across all unlocked vault slots.
    browser: browser::Browser,
    /// Opt-in device-wide SSH Agent shared across all unlocked vault slots (ADR-0006).
    ssh_agent: ssh_agent::SshAgent,
    /// Shared data directory (`<data_dir>`) holding `vaults.json`, `settings.json`,
    /// `browser-link`, and `vaults/`.
    data_dir: PathBuf,
    /// Keystore implementation used when opening additional vault slots.
    keystore: Arc<dyn osm_vault_peer::Keystore>,
    /// Rollback-checkpoint store used when opening additional vault slots.
    rows_seen_store: Arc<dyn rows_seen::RowsSeen>,
    /// Biometric backend template used when opening additional vault slots.
    biometric_template: biometric::BiometricUnlock,
    /// Configured multi-vault slots and active workspace selection (ADR-0005).
    workspaces: std::sync::RwLock<workspaces::Workspaces>,
}

impl AppState {
    pub(crate) fn active_slot(&self) -> Arc<workspaces::VaultSlot> {
        self.workspaces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active()
    }

    pub(crate) fn slot(&self, slot_id: &str) -> Result<Arc<workspaces::VaultSlot>, CommandError> {
        self.workspaces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(slot_id)
    }

    pub(crate) fn all_slots(
        &self,
    ) -> Vec<(osm_vault_core::VaultSlotMeta, Arc<workspaces::VaultSlot>)> {
        self.workspaces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .ordered()
    }

    pub(crate) fn active_slot_id(&self) -> String {
        self.workspaces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_slot_id
            .clone()
    }

    pub(crate) fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Anchor file path inside `<data_dir>` for device-wide files such as `settings.json`.
    pub(crate) fn settings_anchor(&self) -> PathBuf {
        self.data_dir.join(osm_vault_core::VAULT_FILE_NAME)
    }

    #[cfg(test)]
    pub(crate) fn for_single_slot_test(
        vault: Option<Vault>,
        path: PathBuf,
        network: network::Network,
        browser: browser::Browser,
        rows_seen: rows_seen::Checkpoint,
        biometric: biometric::BiometricUnlock,
    ) -> Self {
        let data_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let slot = Arc::new(workspaces::VaultSlot::from_parts(
            osm_vault_core::DEFAULT_SLOT_ID.to_owned(),
            vault,
            path,
            network,
            rows_seen,
            biometric.clone(),
        ));
        let ssh_agent = ssh_agent::SshAgent::open(&data_dir);
        Self {
            browser,
            ssh_agent,
            data_dir,
            keystore: Arc::new(osm_vault_peer::NoKeystore),
            rows_seen_store: Arc::new(rows_seen::MemoryRowsSeen::default()),
            biometric_template: biometric,
            workspaces: std::sync::RwLock::new(workspaces::Workspaces::single_for_test(slot)),
        }
    }
}

struct HealthCache {
    session: osm_vault_core::UnlockSession,
    revisions: Vec<(String, String)>,
    health: PasswordHealth,
}

/// Token bucket limiting how fast the window can query `password_health`, plus
/// a session-scoped cache keyed by the vault's unlock session and live login
/// revisions so unchanged reloads or non-login edits skip full vault rescans.
struct HealthBudget {
    tokens: u32,
    last_refill: std::time::Instant,
    cached: Option<HealthCache>,
}

impl HealthBudget {
    const CAPACITY: u32 = 10;
    const REFILL_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

    fn new() -> Self {
        Self {
            tokens: Self::CAPACITY,
            last_refill: std::time::Instant::now(),
            cached: None,
        }
    }

    fn clear_cache(&mut self) {
        self.cached = None;
    }

    fn cached_for(
        &self,
        session: osm_vault_core::UnlockSession,
        revisions: &[(String, String)],
    ) -> Option<PasswordHealth> {
        self.cached.as_ref().and_then(|entry| {
            (entry.session == session && entry.revisions.as_slice() == revisions)
                .then(|| entry.health.clone())
        })
    }

    fn store_cache(
        &mut self,
        session: osm_vault_core::UnlockSession,
        revisions: Vec<(String, String)>,
        health: PasswordHealth,
    ) {
        self.cached = Some(HealthCache {
            session,
            revisions,
            health,
        });
    }

    fn take_at(&mut self, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let step = Self::REFILL_EVERY.as_secs();
        let gained = elapsed.as_secs() / step;
        if gained > 0 {
            let added = gained.min(u64::from(Self::CAPACITY)) as u32;
            self.tokens = self.tokens.saturating_add(added).min(Self::CAPACITY);
            self.last_refill = if self.tokens == Self::CAPACITY {
                now
            } else {
                self.last_refill + std::time::Duration::from_secs(gained.saturating_mul(step))
            };
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    fn take(&mut self) -> bool {
        self.take_at(std::time::Instant::now())
    }
}

impl Default for HealthBudget {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize)]
struct CommandError {
    code: &'static str,
    message: String,
}

impl From<osm_vault_core::Error> for CommandError {
    fn from(error: osm_vault_core::Error) -> Self {
        let code = match error {
            osm_vault_core::Error::Locked => "locked",
            osm_vault_core::Error::InvalidCredentials => "invalid_credentials",
            osm_vault_core::Error::NotFound => "not_found",
            osm_vault_core::Error::Conflict { .. } => "conflict",
            osm_vault_core::Error::InvalidItem(_) => "invalid_item",
            osm_vault_core::Error::Unresolved => "unresolved",
            osm_vault_core::Error::MissingParent => "missing_parent",
            osm_vault_core::Error::InvalidRecoveryKey => "invalid_recovery_key",
            osm_vault_core::Error::RecoveryNotEnabled => "recovery_not_enabled",
            osm_vault_core::Error::UpgradeRequiresPassword => "upgrade_requires_password",
            osm_vault_core::Error::InvalidImport(_) => "invalid_import",
            _ => "vault_error",
        };
        Self {
            code,
            message: error.to_string(),
        }
    }
}

/// The fewest characters a device's new password may have, as on the phones.
const MIN_PASSWORD_CHARS: usize = 12;

/// Refuses a new password for this device that is shorter than
/// [`MIN_PASSWORD_CHARS`]. The window says so before it asks, and this holds
/// for whatever calls the command without it.
fn check_new_password(password: &str) -> Result<(), CommandError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CommandError {
            code: "invalid_item",
            message: format!(
                "use at least {MIN_PASSWORD_CHARS} characters for this device password"
            ),
        });
    }
    Ok(())
}

/// Makes `new_password` this device's password from now on, given the
/// current one, while the vault is unlocked. The vault's other devices keep
/// their own passwords; a wrong current password changes nothing.
#[tauri::command]
async fn change_password(
    current_password: String,
    new_password: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    let current_password = Zeroizing::new(current_password);
    let new_password = Zeroizing::new(new_password);
    check_new_password(&new_password)?;
    let slot = state.active_slot();
    let mut vault = slot.vault.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
        let vault = vault.as_mut().ok_or_else(|| CommandError {
            code: "vault_missing",
            message: "vault has not been configured".into(),
        })?;
        vault.change_password(&current_password, &new_password)?;
        Ok(())
    })
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })??;
    // The stored biometric password was for the old password and must be wiped.
    slot.biometric.disable(&slot.path);
    Ok(())
}

#[tauri::command]
async fn vault_status(state: tauri::State<'_, AppState>) -> Result<&'static str, CommandError> {
    let slot = state.active_slot();
    let status = match slot.vault.lock().await.as_ref().map(Vault::is_unlocked) {
        Some(true) => "unlocked",
        Some(false) => "locked",
        None => "missing",
    };
    Ok(status)
}

/// Creates `dir` (and parents) and restricts `dir` to owner-only (`0o700`) on Unix.
pub(crate) fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` via a random sibling file created with
/// `create_new(true)`, owner-only `0o600` permissions on Unix, `sync_all()`,
/// and `rename()`, preventing partial reads and symlink-following overwrites.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut suffix_bytes = [0_u8; 8];
    getrandom::fill(&mut suffix_bytes).map_err(|error| std::io::Error::other(error.to_string()))?;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    for byte in suffix_bytes {
        name.push(format!("{byte:02x}"));
    }
    name.push(".tmp");
    let temp = path.with_file_name(name);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    drop(file);
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

#[cfg(target_os = "macos")]
static MAIN_THREAD_APP: std::sync::Mutex<Option<tauri::AppHandle<tauri::Wry>>> =
    std::sync::Mutex::new(None);

#[cfg(target_os = "macos")]
fn register_main_thread_app(app: &tauri::AppHandle<tauri::Wry>) {
    *MAIN_THREAD_APP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(app.clone());
}

#[cfg(target_os = "macos")]
fn clear_main_thread_app() {
    *MAIN_THREAD_APP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// Clears the last secret copied by this process, routing onto the macOS main
/// thread via `app.run_on_main_thread` when called off-thread. When already on
/// the macOS main thread (such as inside Cocoa's away notification callback or
/// `RunEvent::Exit`), clears immediately without queueing.
pub(crate) fn clear_last_secret_on_main_thread<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    #[cfg(target_os = "macos")]
    {
        if osm_desktop_session::is_main_thread() {
            invoke_clear_last_secret(app);
        } else {
            let app_for_closure = app.clone();
            let _ = app.run_on_main_thread(move || {
                invoke_clear_last_secret(&app_for_closure);
            });
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        invoke_clear_last_secret(app);
    }
}

#[cfg(test)]
fn clear_last_secret_via_registered_app() {}

#[cfg(all(not(test), target_os = "macos"))]
fn clear_last_secret_via_registered_app() {
    if osm_desktop_session::is_main_thread() {
        osm_desktop_session::clear_last_secret();
        return;
    }
    let app = MAIN_THREAD_APP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(app) = app {
        let _ = app.run_on_main_thread(osm_desktop_session::clear_last_secret);
    }
}

#[cfg(all(not(test), not(target_os = "macos")))]
fn clear_last_secret_via_registered_app() {
    osm_desktop_session::clear_last_secret();
}

/// Locks the vault and closes an opened archived copy, which is unlocked
/// too. Clears any secret last copied to the clipboard and aborts/revokes any
/// pending pairing. Says whether either was open.
async fn lock_everything(state: &AppState) -> bool {
    clear_last_secret_via_registered_app();
    lock_everything_state(state).await
}

/// Same as [`lock_everything`], using `app` directly to route clipboard
/// clearing onto the macOS main thread when called off-thread.
pub(crate) async fn lock_everything_with_app<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    clear_last_secret_on_main_thread(app);
    lock_everything_state(&app.state::<AppState>()).await
}

async fn lock_everything_state(state: &AppState) -> bool {
    state.ssh_agent.clear_all();
    let mut any_open = false;
    for (_, slot) in state.all_slots() {
        if slot.lock_state().await {
            any_open = true;
        }
    }
    any_open
}

/// Why the vault file on this device cannot be opened, if one is here and
/// cannot be: damaged, written by a later version, or not a vault.
#[tauri::command]
async fn vault_problem(state: tauri::State<'_, AppState>) -> Result<Option<String>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    if vault.is_some() || slot.path.symlink_metadata().is_err() {
        return Ok(None);
    }
    Ok(Vault::open(&slot.path).err().map(|error| error.to_string()))
}

#[tauri::command]
async fn lock_vault<R: tauri::Runtime>(
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    lock_everything_with_app(&app).await;
    workspaces::emit_workspaces_changed(&app);
    let _ = state;
    Ok(())
}

#[tauri::command]
async fn list_entries(state: tauri::State<'_, AppState>) -> Result<Vec<ItemSummary>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    vault
        .as_ref()
        .ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?
        .list()
        .map_err(Into::into)
}

/// What the vault's logins say of their passwords: ids and reasons only,
/// cached only for the current unlock session and login revision snapshot,
/// and cleared on lock (see `osm_vault_core::health`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct PasswordHealth {
    weak: Vec<WeakPassword>,
    reused: Vec<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct WeakPassword {
    id: String,
    reasons: Vec<&'static str>,
}

fn login_revisions(vault: &Vault) -> Result<Vec<(String, String)>, osm_vault_core::Error> {
    let mut revisions: Vec<(String, String)> = vault
        .list()?
        .into_iter()
        .filter(|item| item.kind == ItemKind::Login)
        .map(|item| (item.id, item.revision))
        .collect();
    revisions.sort();
    Ok(revisions)
}

#[tauri::command]
async fn password_health(
    state: tauri::State<'_, AppState>,
) -> Result<PasswordHealth, CommandError> {
    use osm_vault_core::health::Weakness;
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    let Some(session) = vault.unlock_session() else {
        return Err(CommandError {
            code: "locked",
            message: "vault is locked".into(),
        });
    };
    let revisions = login_revisions(vault)?;
    if let Ok(budget) = slot.health_budget.lock() {
        if let Some(hit) = budget.cached_for(session, &revisions) {
            return Ok(hit);
        }
    }
    let allowed = slot
        .health_budget
        .lock()
        .map(|mut budget| budget.take())
        .unwrap_or(false);
    if !allowed {
        return Err(CommandError {
            code: "rate_limited",
            message: "too many password health checks; try again in a moment".into(),
        });
    }
    let health = vault.password_health()?;
    let result = PasswordHealth {
        weak: health
            .weak
            .into_iter()
            .map(|weak| WeakPassword {
                id: weak.id,
                reasons: weak
                    .reasons
                    .into_iter()
                    .map(|reason| match reason {
                        Weakness::TooShort => "too_short",
                        Weakness::OneKind => "one_kind",
                        Weakness::Common => "common",
                        Weakness::HoldsOwnName => "holds_own_name",
                    })
                    .collect(),
            })
            .collect(),
        reused: health.reused,
    };
    if let Ok(mut budget) = slot.health_budget.lock() {
        budget.store_cache(session, revisions, result.clone());
    }
    Ok(result)
}

/// A new password or passphrase as `choice` asks, which is the owner's choice
/// in the window, kept or not.
#[tauri::command]
fn generate_password(choice: settings::GeneratorChoice) -> Result<String, CommandError> {
    choice.generate().map_err(Into::into)
}

/// Copies a password the generator made, for 30 seconds, as an item's are.
/// Requires the active vault to be unlocked.
#[tauri::command]
async fn copy_generated<R: tauri::Runtime>(
    value: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let value = Zeroizing::new(value);
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(CommandError {
            code: "locked",
            message: "vault is locked".into(),
        });
    }
    copy_for_a_while(&app, value).await
}

/// Copies a one-time pairing invitation code via the OS secret-clipboard path
/// (excluded from clipboard history/cloud sync, auto-cleared in 30 seconds,
/// and cleared immediately on lock). Requires the active vault to be unlocked.
#[tauri::command]
async fn copy_invitation<R: tauri::Runtime>(
    code: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let code = Zeroizing::new(code);
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::is_unlocked)
    {
        return Err(CommandError {
            code: "locked",
            message: "vault is locked".into(),
        });
    }
    copy_for_a_while(&app, code).await
}

#[tauri::command]
async fn copy_totp<R: tauri::Runtime>(
    id: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let code = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let unix_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| CommandError {
                code: "clock",
                message: "system clock is before the Unix epoch".into(),
            })?
            .as_secs();
        Zeroizing::new(
            vault
                .item_totp_code(&id, unix_time)
                .map_err(CommandError::from)?,
        )
    };
    copy_for_a_while(&app, code).await
}

/// Returns the current short-lived TOTP code and countdown for an unlocked item.
/// The underlying Base32 secret never leaves Rust.
#[tauri::command]
async fn current_totp(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<osm_vault_core::TotpCode, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    let unix_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CommandError {
            code: "clock",
            message: "system clock is before the Unix epoch".into(),
        })?
        .as_secs();
    vault
        .item_totp_with_ttl(&id, unix_time)
        .map_err(CommandError::from)
}

/// Copies an item's password, for 30 seconds.
#[tauri::command]
async fn copy_password<R: tauri::Runtime>(
    id: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let password = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let mut item = vault.get(&id)?.item;
        if item.password.is_empty() {
            return Err(CommandError {
                code: "no_password",
                message: "the item has no password".into(),
            });
        }
        Zeroizing::new(std::mem::take(&mut item.password))
    };
    copy_for_a_while(&app, password).await
}

/// Copies the value of one of an item's other fields, for 30 seconds.
#[tauri::command]
async fn copy_field<R: tauri::Runtime>(
    id: String,
    name: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let value = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let mut item = vault.get(&id)?.item;
        let value = item
            .custom_fields
            .remove(&name)
            .ok_or_else(|| CommandError {
                code: "not_found",
                message: "the item has no such field".into(),
            })?;
        Zeroizing::new(value)
    };
    copy_for_a_while(&app, value).await
}

/// How long a copied secret stays on the clipboard before automatic clearing.
#[cfg(any(
    not(test),
    not(any(target_os = "macos", target_os = "linux", target_os = "windows"))
))]
const CLIPBOARD_CLEAR_DELAY: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(all(
    not(test),
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
type CopiedSecret = osm_desktop_session::Copied;

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
type CopiedSecret = isize;

#[cfg(test)]
struct TestClipboard {
    state: std::sync::Mutex<TestClipboardState>,
}

#[cfg(test)]
type CopyHook = Arc<dyn Fn(&str) + Send + Sync>;

#[cfg(test)]
struct TestClipboardState {
    copied: Vec<String>,
    cleared_tokens: Vec<isize>,
    clear_last_calls: usize,
    next_token: isize,
    unavailable: bool,
    clear_delay: Option<std::time::Duration>,
    on_copy: Option<CopyHook>,
}

#[cfg(test)]
impl Default for TestClipboard {
    fn default() -> Self {
        Self {
            state: std::sync::Mutex::new(TestClipboardState {
                copied: Vec::new(),
                cleared_tokens: Vec::new(),
                clear_last_calls: 0,
                next_token: 1,
                unavailable: false,
                clear_delay: None,
                on_copy: None,
            }),
        }
    }
}

#[cfg(test)]
impl TestClipboard {
    fn set_on_copy(&self, on_copy: impl Fn(&str) + Send + Sync + 'static) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .on_copy = Some(Arc::new(on_copy));
    }

    fn with_clear_delay(delay: std::time::Duration) -> Self {
        let clipboard = Self::default();
        clipboard
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_delay = Some(delay);
        clipboard
    }

    fn unavailable() -> Self {
        let clipboard = Self::default();
        clipboard
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unavailable = true;
        clipboard
    }

    fn copy(&self, secret: &str) -> Option<isize> {
        let hook = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .on_copy
            .clone();
        if let Some(hook) = hook {
            hook(secret);
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.unavailable {
            return None;
        }
        state.copied.push(secret.to_owned());
        let token = state.next_token;
        state.next_token += 1;
        Some(token)
    }

    fn clear_if_unchanged(&self, token: isize) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cleared_tokens
            .push(token);
    }

    fn clear_last(&self) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_last_calls += 1;
    }

    fn clear_delay(&self) -> Option<std::time::Duration> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_delay
    }

    fn copied(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .copied
            .clone()
    }

    fn cleared_tokens(&self) -> Vec<isize> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cleared_tokens
            .clone()
    }

    fn clear_last_calls(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_last_calls
    }
}

#[cfg(all(
    not(test),
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn invoke_copy_secret<R: tauri::Runtime>(
    _app: &tauri::AppHandle<R>,
    secret: &str,
) -> Option<CopiedSecret> {
    osm_desktop_session::copy_secret(secret)
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn invoke_copy_secret<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    secret: &str,
) -> Option<CopiedSecret> {
    if let Some(clipboard) = app.try_state::<TestClipboard>() {
        clipboard.copy(secret)
    } else {
        Some(1)
    }
}

#[cfg(all(
    not(test),
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn invoke_clear_if_unchanged<R: tauri::Runtime>(_app: &tauri::AppHandle<R>, copied: CopiedSecret) {
    osm_desktop_session::clear_if_unchanged(copied);
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn invoke_clear_if_unchanged<R: tauri::Runtime>(app: &tauri::AppHandle<R>, copied: CopiedSecret) {
    if let Some(clipboard) = app.try_state::<TestClipboard>() {
        clipboard.clear_if_unchanged(copied);
    }
}

#[cfg(not(test))]
fn invoke_clear_last_secret<R: tauri::Runtime>(_app: &tauri::AppHandle<R>) {
    osm_desktop_session::clear_last_secret();
}

#[cfg(test)]
fn invoke_clear_last_secret<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if let Some(clipboard) = app.try_state::<TestClipboard>() {
        clipboard.clear_last();
    }
}

#[cfg(all(
    not(test),
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn clipboard_clear_delay<R: tauri::Runtime>(
    _app: &tauri::AppHandle<R>,
) -> Option<std::time::Duration> {
    Some(CLIPBOARD_CLEAR_DELAY)
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
fn clipboard_clear_delay<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
) -> Option<std::time::Duration> {
    app.try_state::<TestClipboard>()
        .and_then(|clipboard| clipboard.clear_delay())
}

#[cfg(target_os = "macos")]
async fn copy_secret_platform<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    secret: Zeroizing<String>,
) -> Option<CopiedSecret> {
    if osm_desktop_session::is_main_thread() {
        return invoke_copy_secret(app, &secret);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let app_for_closure = app.clone();
    if app
        .run_on_main_thread(move || {
            let copied = invoke_copy_secret(&app_for_closure, &secret);
            let _ = tx.send(copied);
        })
        .is_err()
    {
        return None;
    }
    rx.await.ok().flatten()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn copy_secret_platform<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    secret: Zeroizing<String>,
) -> Option<CopiedSecret> {
    invoke_copy_secret(app, &secret)
}

#[cfg(target_os = "macos")]
fn clear_if_unchanged_on_main_thread<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    copied: CopiedSecret,
) {
    if osm_desktop_session::is_main_thread() {
        invoke_clear_if_unchanged(app, copied);
    } else {
        let app_for_closure = app.clone();
        let _ = app.run_on_main_thread(move || {
            invoke_clear_if_unchanged(&app_for_closure, copied);
        });
    }
}

#[cfg(target_os = "macos")]
fn schedule_clear_if_unchanged<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    copied: CopiedSecret,
    delay: std::time::Duration,
) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(delay).await;
        clear_if_unchanged_on_main_thread(&app, copied);
    });
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn schedule_clear_if_unchanged<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    copied: CopiedSecret,
    delay: std::time::Duration,
) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(delay).await;
        let _ = tauri::async_runtime::spawn_blocking(move || {
            invoke_clear_if_unchanged(&app, copied);
        })
        .await;
    });
}

/// Puts a secret on the clipboard and takes it off 30 seconds later, unless
/// something else was put there since. On macOS and Linux the entry asks
/// clipboard history apps to leave it out (on macOS it also stays on this
/// Mac and always dispatches onto the AppKit main thread), and locking takes
/// it off too.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) async fn copy_for_a_while<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    secret: Zeroizing<String>,
) -> Result<(), CommandError> {
    let unavailable = || CommandError {
        code: "clipboard",
        message: "operating-system clipboard is unavailable".into(),
    };
    let copied = copy_secret_platform(app, secret)
        .await
        .ok_or_else(unavailable)?;
    if let Some(delay) = clipboard_clear_delay(app) {
        schedule_clear_if_unchanged(app, copied, delay);
    }
    Ok(())
}

/// Puts a secret on the clipboard and takes it off 30 seconds later, unless
/// something else was put there since.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(crate) async fn copy_for_a_while<R: tauri::Runtime>(
    _app: &tauri::AppHandle<R>,
    secret: Zeroizing<String>,
) -> Result<(), CommandError> {
    let unavailable = || CommandError {
        code: "clipboard",
        message: "operating-system clipboard is unavailable".into(),
    };
    let mut clipboard = arboard::Clipboard::new().map_err(|_| unavailable())?;
    clipboard
        .set_text(secret.as_str())
        .map_err(|_| unavailable())?;
    let expected = secret;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR_DELAY);
        let Ok(mut clipboard) = arboard::Clipboard::new() else {
            return;
        };
        if clipboard.get_text().ok().as_deref() == Some(expected.as_str()) {
            let _ = clipboard.clear();
        }
    });
    Ok(())
}

/// Editable fields returned to the interface. The stored password and TOTP
/// secret never cross the bridge; the form only learns whether they are set.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntryDetail {
    id: String,
    title: String,
    kind: ItemKind,
    username: String,
    url: String,
    notes: String,
    favorite: bool,
    tags: Vec<String>,
    has_password: bool,
    has_totp: bool,
    /// The names of the item's other fields, beyond a card's or identity's
    /// structured fields; their values are copied, never sent to the window.
    fields: Vec<String>,
    card: Option<CardDetail>,
    identity: Option<IdentityDetail>,
    /// A login's passkeys, by site and account: never a key.
    passkeys: Vec<PasskeySummary>,
    /// Encrypted file attachment summaries (never keys or plaintext bytes).
    attachments: Vec<osm_vault_core::AttachmentSummary>,
    /// Non-secret SSH key summary (never private key material; ADR-0006).
    ssh_key: Option<osm_vault_core::SshKeySummary>,
    revision: String,
}

/// An identity's fields as the window shows them. Government ID numbers
/// (`Social security number`, `Passport number`, `License number`) never
/// cross the bridge: only whether each is set, copied through the shell.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityDetail {
    title_prefix: String,
    first_name: String,
    middle_name: String,
    last_name: String,
    company: String,
    email: String,
    phone: String,
    address1: String,
    address2: String,
    address3: String,
    city: String,
    state: String,
    postal_code: String,
    country: String,
    has_ssn: bool,
    has_passport_number: bool,
    has_license_number: bool,
}

impl IdentityDetail {
    fn of(item: &Item) -> Self {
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

/// A card's fields as the window shows them. Its number and security code
/// never cross the bridge: the window learns the number's last four digits
/// and whether each is set, and copies them through the shell.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CardDetail {
    cardholder: String,
    expiry_month: String,
    expiry_year: String,
    /// As stored; empty for none.
    brand: String,
    number_ending: Option<String>,
    has_number: bool,
    has_security_code: bool,
}

impl CardDetail {
    fn of(item: &Item) -> Self {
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

/// One extra custom field submitted from the form. `value: None` keeps the
/// stored value for `name`; `Some(v)` sets or replaces it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomFieldInput {
    name: String,
    value: Option<String>,
}

impl Drop for CustomFieldInput {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl std::fmt::Debug for CustomFieldInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomFieldInput")
            .field("name", &"[REDACTED]")
            .field("has_value", &self.value.is_some())
            .finish()
    }
}

/// Form input for create and edit. `password` and `totp_secret` are `None`
/// to keep the stored value; an empty `totp_secret` removes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryInput {
    title: String,
    kind: ItemKind,
    username: String,
    url: String,
    notes: String,
    favorite: bool,
    #[serde(default)]
    tags: Option<Vec<String>>,
    password: Option<String>,
    totp_secret: Option<String>,
    /// A card's fields, for a card only.
    #[serde(default)]
    card: Option<CardInput>,
    /// An identity's fields, for an identity only.
    #[serde(default)]
    identity: Option<IdentityInput>,
    /// Extra custom fields (excluding structured card/identity fields).
    /// `None` keeps existing custom fields untouched; `Some` replaces the
    /// extra field set while keeping values for entries with `value: None`.
    #[serde(default)]
    custom_fields: Option<Vec<CustomFieldInput>>,
    /// Opaque tokens for files picked inside the editor via `pick_pending_attachment`.
    #[serde(default)]
    pending_attachments: Vec<String>,
    /// Existing attachment IDs removed while editing this item.
    #[serde(default)]
    remove_attachments: Vec<String>,
}

impl Drop for EntryInput {
    fn drop(&mut self) {
        self.username.zeroize();
        self.notes.zeroize();
        self.password.zeroize();
        self.totp_secret.zeroize();
        // A card's or identity's change wipes its fields when it goes.
        drop(self.card.take().map(card::CardChange::from));
        drop(self.identity.take().map(identity::IdentityChange::from));
        drop(self.custom_fields.take());
    }
}

/// An identity's fields from the form. Government ID numbers of `None` keep
/// the stored value; an empty field removes what it names.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityInput {
    #[serde(default)]
    title_prefix: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    middle_name: String,
    #[serde(default)]
    last_name: String,
    #[serde(default)]
    company: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    address1: String,
    #[serde(default)]
    address2: String,
    #[serde(default)]
    address3: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
    ssn: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

impl From<IdentityInput> for identity::IdentityChange {
    fn from(input: IdentityInput) -> Self {
        let IdentityInput {
            title_prefix,
            first_name,
            middle_name,
            last_name,
            company,
            email,
            phone,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            ssn,
            passport_number,
            license_number,
        } = input;
        Self {
            title_prefix: Some(title_prefix),
            first_name: Some(first_name),
            middle_name: Some(middle_name),
            last_name: Some(last_name),
            company: Some(company),
            email: Some(email),
            phone: Some(phone),
            address1: Some(address1),
            address2: Some(address2),
            address3: Some(address3),
            city: Some(city),
            state: Some(state),
            postal_code: Some(postal_code),
            country: Some(country),
            ssn,
            passport_number,
            license_number,
        }
    }
}

/// A card's fields from the form. A number or security code of `None` keeps
/// the stored one, as a password does; an empty field removes what it
/// names. A brand of `None` is the one the number names, when a number is
/// given.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CardInput {
    cardholder: String,
    expiry_month: String,
    expiry_year: String,
    brand: Option<String>,
    number: Option<String>,
    security_code: Option<String>,
}

impl From<CardInput> for card::CardChange {
    fn from(input: CardInput) -> Self {
        // Moved, not copied: the change wipes them when it goes.
        let CardInput {
            cardholder,
            expiry_month,
            expiry_year,
            brand,
            number,
            security_code,
        } = input;
        Self {
            cardholder: Some(cardholder),
            number,
            expiry_month: Some(expiry_month),
            expiry_year: Some(expiry_year),
            security_code,
            brand,
        }
    }
}

/// Character bounds on metadata fields submitted across the bridge so an
/// untrusted WebView cannot pack megabytes of candidate words into `title` or
/// `username` to probe `password_health`.
const MAX_TITLE_CHARS: usize = 256;
const MAX_USERNAME_CHARS: usize = 512;
const MAX_URL_CHARS: usize = 2048;
const MAX_CUSTOM_FIELDS: usize = 64;
const MAX_CUSTOM_FIELD_NAME_CHARS: usize = 128;
const MAX_CUSTOM_FIELD_VALUE_CHARS: usize = 8192;

impl EntryInput {
    fn validate_bounds(&self) -> Result<(), CommandError> {
        if self.title.chars().count() > MAX_TITLE_CHARS {
            return Err(CommandError {
                code: "invalid_item",
                message: format!("title must be at most {MAX_TITLE_CHARS} characters"),
            });
        }
        if self.username.chars().count() > MAX_USERNAME_CHARS {
            return Err(CommandError {
                code: "invalid_item",
                message: format!("username must be at most {MAX_USERNAME_CHARS} characters"),
            });
        }
        if self.url.chars().count() > MAX_URL_CHARS {
            return Err(CommandError {
                code: "invalid_item",
                message: format!("website address must be at most {MAX_URL_CHARS} characters"),
            });
        }
        if let Some(tags) = self.tags.as_ref() {
            if tags.len() > osm_vault_core::MAX_TAGS {
                return Err(CommandError {
                    code: "invalid_item",
                    message: format!("at most {} tags are allowed", osm_vault_core::MAX_TAGS),
                });
            }
            if tags
                .iter()
                .any(|tag| tag.trim().chars().count() > osm_vault_core::MAX_TAG_CHARS)
            {
                return Err(CommandError {
                    code: "invalid_item",
                    message: format!(
                        "each tag must be at most {} characters",
                        osm_vault_core::MAX_TAG_CHARS
                    ),
                });
            }
        }
        if let Some(fields) = self.custom_fields.as_ref() {
            if fields.len() > MAX_CUSTOM_FIELDS {
                return Err(CommandError {
                    code: "invalid_item",
                    message: format!("at most {MAX_CUSTOM_FIELDS} custom fields are allowed"),
                });
            }
            let mut seen = std::collections::HashSet::with_capacity(fields.len());
            for field in fields {
                let name = field.name.trim();
                if name.is_empty() {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: "each custom field needs a name".into(),
                    });
                }
                if name.chars().count() > MAX_CUSTOM_FIELD_NAME_CHARS {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: format!(
                            "each custom field name must be at most {MAX_CUSTOM_FIELD_NAME_CHARS} characters"
                        ),
                    });
                }
                if !seen.insert(name) {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: "custom field names must be unique".into(),
                    });
                }
                if self.kind == ItemKind::Card && card::CARD_FIELDS.contains(&name) {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: "use the card section for that field".into(),
                    });
                }
                if self.kind == ItemKind::Identity && identity::IDENTITY_FIELDS.contains(&name) {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: "use the identity section for that field".into(),
                    });
                }
                if let Some(value) = field.value.as_ref() {
                    if value.chars().count() > MAX_CUSTOM_FIELD_VALUE_CHARS {
                        return Err(CommandError {
                            code: "invalid_item",
                            message: format!(
                                "each custom field value must be at most {MAX_CUSTOM_FIELD_VALUE_CHARS} characters"
                            ),
                        });
                    }
                }
            }
        }
        if self.pending_attachments.len() > osm_vault_core::attachment::MAX_ATTACHMENTS_PER_ITEM {
            return Err(CommandError {
                code: "invalid_item",
                message: format!(
                    "an item may have at most {} attachments",
                    osm_vault_core::attachment::MAX_ATTACHMENTS_PER_ITEM
                ),
            });
        }
        if self.remove_attachments.len() > osm_vault_core::attachment::MAX_ATTACHMENTS_PER_ITEM {
            return Err(CommandError {
                code: "invalid_item",
                message: "too many attachment removals".into(),
            });
        }
        Ok(())
    }

    /// Checks that every custom field left with `value: None` already exists
    /// on `item` so a brand-new field cannot be saved without a value.
    fn validate_for(&self, item: &Item) -> Result<(), CommandError> {
        if let Some(fields) = self.custom_fields.as_ref() {
            for field in fields {
                if field.value.is_none() && !item.custom_fields.contains_key(field.name.trim()) {
                    return Err(CommandError {
                        code: "invalid_item",
                        message: "each new custom field needs a value".into(),
                    });
                }
            }
        }
        Ok(())
    }

    fn apply_to(&mut self, item: &mut Item) {
        item.title = std::mem::take(&mut self.title);
        item.kind = self.kind;
        item.username = std::mem::take(&mut self.username);
        item.url = std::mem::take(&mut self.url);
        item.notes = std::mem::take(&mut self.notes);
        item.favorite = self.favorite;
        if let Some(tags) = self.tags.take() {
            item.tags = osm_vault_core::normalize_tags(tags);
        }
        // A password only where the item shows one: one the editor still
        // held for a login turned into a card or a note stays out.
        if let Some(password) = self.password.take() {
            if matches!(item.kind, ItemKind::Login | ItemKind::Identity) {
                item.password = password;
            }
        }
        if let Some(secret) = self.totp_secret.take() {
            let secret = Zeroizing::new(secret);
            item.totp_secret = (!secret.trim().is_empty()).then(|| secret.trim().to_owned());
        }
        if let Some(fields) = self.custom_fields.take() {
            let is_canonical = |name: &str| {
                (item.kind == ItemKind::Card && card::CARD_FIELDS.contains(&name))
                    || (item.kind == ItemKind::Identity
                        && identity::IDENTITY_FIELDS.contains(&name))
            };
            let mut canonical = std::collections::BTreeMap::new();
            let mut previous = std::collections::BTreeMap::new();
            for (name, value) in std::mem::take(&mut item.custom_fields) {
                if is_canonical(&name) {
                    canonical.insert(name, value);
                } else {
                    previous.insert(name, value);
                }
            }
            item.custom_fields = canonical;
            for mut field in fields {
                let name = field.name.trim().to_owned();
                if name.is_empty() || is_canonical(&name) {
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
        if let Some(change) = self.card.take().map(card::CardChange::from) {
            if item.kind == ItemKind::Card {
                change.apply_to(item);
            }
        }
        if let Some(change) = self.identity.take().map(identity::IdentityChange::from) {
            if item.kind == ItemKind::Identity {
                change.apply_to(item);
            }
        }
    }
}

#[tauri::command]
async fn get_entry(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<EntryDetail, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    let VaultItem { item, revision, .. } = vault.get(&id)?;
    Ok(EntryDetail {
        id: item.id.clone(),
        title: item.title.clone(),
        kind: item.kind,
        username: item.username.clone(),
        url: item.url.clone(),
        notes: item.notes.clone(),
        favorite: item.favorite,
        tags: item.tags.clone(),
        has_password: !item.password.is_empty(),
        has_totp: item.totp_secret.is_some(),
        fields: item
            .custom_fields
            .keys()
            .filter(|name| {
                (item.kind != ItemKind::Card || !card::CARD_FIELDS.contains(&name.as_str()))
                    && (item.kind != ItemKind::Identity
                        || !identity::IDENTITY_FIELDS.contains(&name.as_str()))
            })
            .cloned()
            .collect(),
        card: (item.kind == ItemKind::Card).then(|| CardDetail::of(&item)),
        identity: (item.kind == ItemKind::Identity).then(|| IdentityDetail::of(&item)),
        passkeys: item
            .passkeys
            .iter()
            .map(|passkey| passkey.summary())
            .collect(),
        attachments: vault.attachment_summaries(&id)?,
        ssh_key: item.ssh_key.as_ref().map(osm_vault_core::SshKey::summary),
        revision,
    })
}

#[tauri::command]
async fn create_entry<R: tauri::Runtime>(
    mut input: EntryInput,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<ItemSummary, CommandError> {
    input.validate_bounds()?;
    let slot = state.active_slot();
    let pending_tokens = std::mem::take(&mut input.pending_attachments);
    let pending = slot.pending_attachments.resolve(&pending_tokens)?;
    let summary = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        let mut item = Item::default();
        input.validate_for(&item)?;
        input.apply_to(&mut item);
        let id = item.id.clone();
        let files: Vec<osm_vault_core::PendingFileAttachment<'_>> = pending
            .iter()
            .map(|p| osm_vault_core::PendingFileAttachment {
                path: &p.path,
                filename: Some(p.filename.as_str()),
                mime_type: attachments::guess_mime_from_path(&p.path),
            })
            .collect();
        vault.put_with_attachments(item, &files)?;
        slot.rows_seen.keep_up(vault);
        vault.get(&id)?.into()
    };
    slot.pending_attachments.consume(&pending_tokens);
    network::schedule_sync_slot(&app, &slot);
    workspaces::emit_workspaces_changed(&app);
    Ok(summary)
}

#[tauri::command]
async fn update_entry<R: tauri::Runtime>(
    id: String,
    expected_revision: String,
    mut input: EntryInput,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<ItemSummary, CommandError> {
    input.validate_bounds()?;
    let slot = state.active_slot();
    let pending_tokens = std::mem::take(&mut input.pending_attachments);
    let remove_ids = std::mem::take(&mut input.remove_attachments);
    let pending = slot.pending_attachments.resolve(&pending_tokens)?;
    let summary = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
        // Start from the stored item so fields the form does not show (custom
        // fields, tags, attachments) are preserved.
        let VaultItem { mut item, .. } = vault.get(&id)?;
        input.validate_for(&item)?;
        input.apply_to(&mut item);
        if !remove_ids.is_empty() {
            item.attachments
                .retain(|d| !remove_ids.iter().any(|rid| rid == &d.id));
        }
        let files: Vec<osm_vault_core::PendingFileAttachment<'_>> = pending
            .iter()
            .map(|p| osm_vault_core::PendingFileAttachment {
                path: &p.path,
                filename: Some(p.filename.as_str()),
                mime_type: attachments::guess_mime_from_path(&p.path),
            })
            .collect();
        vault.update_with_attachments(item, &expected_revision, &files)?;
        slot.rows_seen.keep_up(vault);
        vault.get(&id)?.into()
    };
    slot.pending_attachments.consume(&pending_tokens);
    network::schedule_sync_slot(&app, &slot);
    Ok(summary)
}

/// Removes a login's passkey for `(rp_id, credential_id)` on every device, as
/// read at `expected_revision`. Its key stays in the login's earlier versions
/// and in backups.
#[tauri::command]
async fn remove_passkey<R: tauri::Runtime>(
    id: String,
    expected_revision: String,
    rp_id: String,
    credential_id: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<ItemSummary, CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    vault.remove_passkey_for_rp(&id, &expected_revision, &rp_id, &credential_id)?;
    slot.rows_seen.keep_up(vault);
    network::schedule_sync_slot(&app, &slot);
    Ok(vault.get(&id)?.into())
}

/// Deletes an item on every device, as read at `expected_revision`. Its
/// earlier versions stay in the vault's history and in backups.
#[tauri::command]
async fn delete_entry<R: tauri::Runtime>(
    id: String,
    expected_revision: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    vault.delete(&id, &expected_revision)?;
    network::schedule_sync_slot(&app, &slot);
    workspaces::emit_workspaces_changed(&app);
    Ok(())
}

/// One side of a conflict as shown to the owner. Secrets stay in Rust; the
/// kept version's password and TOTP secret are copied there on resolve.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionSummary {
    revision: String,
    deleted: bool,
    title: String,
    username: String,
    url: String,
    /// Short hex prefix of the author device ID.
    device: String,
    this_device: bool,
    /// The fields in which this version differs from the others, by name
    /// only: what the title, username, and website shown do not tell.
    differs: Vec<&'static str>,
    /// Attachment names and sizes on this version so conflict resolution
    /// never drops a file unknowingly (never keys or file bytes).
    attachments: Vec<osm_vault_core::AttachmentRef>,
}

/// The versions of an item in conflict, as the owner reviews them.
fn version_summaries(
    versions: Vec<osm_vault_core::ItemVersion>,
    this_device: Option<[u8; 16]>,
) -> Vec<VersionSummary> {
    let differs = |item: &Item| {
        let mut names = Vec::new();
        for other in versions.iter().filter_map(|other| other.item.as_ref()) {
            for name in item.changed_from(other) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        names
    };
    versions
        .iter()
        .map(|version| VersionSummary {
            deleted: version.item.is_none(),
            title: version
                .item
                .as_ref()
                .map(|item| item.title.clone())
                .unwrap_or_default(),
            username: version
                .item
                .as_ref()
                .map(|item| item.username.clone())
                .unwrap_or_default(),
            url: version
                .item
                .as_ref()
                .map(|item| item.url.clone())
                .unwrap_or_default(),
            device: history::short_device(&version.author_device_id),
            this_device: Some(version.author_device_id) == this_device,
            differs: version.item.as_ref().map(differs).unwrap_or_default(),
            attachments: version
                .item
                .as_ref()
                .map(|item| item.attachments.iter().map(|d| d.reference()).collect())
                .unwrap_or_default(),
            revision: version.revision.clone(),
        })
        .collect()
}

#[tauri::command]
async fn list_versions(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<VersionSummary>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    Ok(version_summaries(vault.versions(&id)?, vault.device_id()))
}

/// Resolves a conflict by keeping one of the versions the owner reviewed.
/// `heads` is the set that was shown, so a version that arrived since stays
/// visible instead of being silently discarded.
#[tauri::command]
async fn resolve_entry<R: tauri::Runtime>(
    id: String,
    keep_revision: String,
    heads: Vec<String>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    if !heads.contains(&keep_revision) {
        return Err(CommandError {
            code: "invalid_item",
            message: "the kept version must be one of the reviewed versions".into(),
        });
    }
    let kept = vault
        .versions(&id)?
        .into_iter()
        .find(|version| version.revision == keep_revision)
        .ok_or(osm_vault_core::Error::Conflict {
            expected: keep_revision,
            actual: "<superseded>".into(),
        })?;
    vault.resolve(&id, kept.item, &heads)?;
    network::schedule_sync_slot(&app, &slot);
    Ok(())
}

/// A change held for the owner's review: one written by a device that is
/// not, or is no longer, one of the vault's devices. Secrets stay in Rust;
/// the interface learns only whether they differ from what is here now.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeldChange {
    revision: String,
    /// Short hex prefix of the author device ID.
    device: String,
    /// The author is a device that was removed from the vault and the
    /// change verifies as its own. Otherwise this device does not know who
    /// wrote it.
    removed_device: bool,
    /// `new`, `edit`, `delete`, or `restore`: an edit of an item that is
    /// deleted here.
    change: &'static str,
    /// The held version's fields, or for a deletion the item's as it is
    /// here now.
    title: String,
    username: String,
    url: String,
    /// For an edit: what differs from the item as it is here now.
    changed: Vec<&'static str>,
}

fn changed_fields(held: &Item, current: &Item) -> Vec<&'static str> {
    let mut changed = Vec::new();
    let mut note = |differs: bool, name| {
        if differs {
            changed.push(name);
        }
    };
    note(held.title != current.title, "title");
    note(held.username != current.username, "username");
    note(held.password != current.password, "password");
    note(held.url != current.url, "website");
    note(held.totp_secret != current.totp_secret, "one-time code");
    note(held.notes != current.notes, "notes");
    note(held.passkeys != current.passkeys, "passkeys");
    note(
        held.kind != current.kind
            || held.favorite != current.favorite
            || held.custom_fields != current.custom_fields
            || held.tags != current.tags,
        "other details",
    );
    changed
}

#[tauri::command]
async fn list_held(state: tauri::State<'_, AppState>) -> Result<Vec<HeldChange>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    let mut changes = Vec::new();
    for held in vault.quarantined()? {
        let current = match vault.get(&held.item_id) {
            Ok(current) => Some(current.item),
            Err(osm_vault_core::Error::NotFound) => None,
            Err(error) => return Err(error.into()),
        };
        let change = match (&held.item, &current) {
            (None, _) => "delete",
            (Some(_), Some(_)) => "edit",
            (Some(_), None) if held.parents.is_empty() => "new",
            (Some(_), None) => "restore",
        };
        let shown = held.item.as_ref().or(current.as_ref());
        let field = |pick: fn(&Item) -> &String| shown.map(pick).cloned().unwrap_or_default();
        changes.push(HeldChange {
            device: held.author_device_id[..4]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            removed_device: held.known_author,
            change,
            title: field(|item| &item.title),
            username: field(|item| &item.username),
            url: field(|item| &item.url),
            changed: match (&held.item, &current) {
                (Some(held), Some(current)) => changed_fields(held, current),
                _ => Vec::new(),
            },
            revision: held.revision,
        });
    }
    Ok(changes)
}

/// Keeps a held change. It becomes part of the vault as a change made by
/// this device and reaches the other devices at the next sync. If the item
/// was edited since, it becomes a second version to review.
#[tauri::command]
async fn accept_held<R: tauri::Runtime>(
    revision: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    vault.accept_quarantined(&revision)?;
    network::schedule_sync_slot(&app, &slot);
    Ok(())
}

/// Rejects a held change: the item stays as it is on this device. For a
/// change by a removed device, the other devices follow at the next sync.
#[tauri::command]
async fn discard_held<R: tauri::Runtime>(
    revision: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    if vault.discard_quarantined(&revision)?.is_some() {
        network::schedule_sync_slot(&app, &slot);
    }
    Ok(())
}

#[tauri::command]
async fn create_vault<R: tauri::Runtime>(
    password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<String, CommandError> {
    // Wiped when dropped. The copies the bridge made on the way are beyond
    // reach.
    let password = Zeroizing::new(password);
    check_new_password(&password)?;
    let slot = state.active_slot();
    let recovery = {
        let mut vault = slot.vault.clone().lock_owned().await;
        if vault.is_some() {
            return Err(CommandError {
                code: "vault_exists",
                message: "vault is already configured".into(),
            });
        }
        let path = slot.path.clone();
        let (created, recovery) =
            tokio::task::spawn_blocking(move || -> Result<_, CommandError> {
                if let Some(parent) = path.parent() {
                    ensure_private_dir(parent).map_err(|error| CommandError {
                        code: "storage",
                        message: error.to_string(),
                    })?;
                }
                let (mut created, recovery) =
                    Vault::create(&path, &password).map_err(CommandError::from)?;
                // Kept in the vault until the owner confirms having stored it, in
                // case the app stops before the key has been shown.
                let _ = created.keep_recovery_key_until_confirmed(&recovery);
                Ok((created, recovery.to_string()))
            })
            .await
            .map_err(|error| CommandError {
                code: "storage",
                message: error.to_string(),
            })??;
        slot.rows_seen.keep_up(&created);
        slot.biometric.disable(&slot.path);
        *vault = Some(created);
        recovery
    };
    idle::arm_backstop(&app);
    network::after_create_slot(&app, &slot).await;
    workspaces::emit_workspaces_changed(&app);
    Ok(recovery)
}

#[tauri::command]
async fn unlock_vault<R: tauri::Runtime>(
    password: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let password = Zeroizing::new(password);
    let slot = state.active_slot();
    {
        let mut vault = slot.vault.clone().lock_owned().await;
        vault = tokio::task::spawn_blocking(move || -> Result<_, CommandError> {
            {
                let inner = vault.as_mut().ok_or_else(|| CommandError {
                    code: "vault_missing",
                    message: "vault has not been configured".into(),
                })?;
                inner.unlock(&password)?;
            }
            Ok(vault)
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??;
        // Check rollback state atomically inside the same unlock lock before
        // any concurrent sync or command can observe or append rows.
        if let Some(vault) = vault.as_mut().filter(|vault| vault.is_unlocked()) {
            slot.rows_seen.check(vault);
        }
    }
    idle::arm_backstop(&app);
    // The vault is brought in line with committed membership before
    // anything received while locked is verified; then this device catches
    // up with the others.
    network::after_unlock_slot(&app, &slot).await;
    workspaces::emit_workspaces_changed(&app);
    Ok(())
}

/// Whether this device can be unlocked with the recovery key. A device that
/// joined from another one starts without it.
#[tauri::command]
async fn recovery_status(state: tauri::State<'_, AppState>) -> Result<bool, CommandError> {
    let slot = state.active_slot();
    let enabled = slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(Vault::recovery_enabled);
    Ok(enabled)
}

/// The recovery key of a vault made on this device that the owner has not
/// yet confirmed storing. It is shown after each unlock until then.
#[tauri::command]
async fn pending_recovery_key(
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    Ok(vault
        .unconfirmed_recovery_key()?
        .map(|recovery| recovery.to_string()))
}

/// Whether the last unlock found records taken out of the vault's file,
/// or the file set back to an earlier copy, that the owner has not yet
/// been told of.
#[tauri::command]
async fn rows_changed(state: tauri::State<'_, AppState>) -> Result<bool, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    Ok(vault
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked() && vault.rows_changed()))
}

/// Whether the last unlock could not check the vault's file against what
/// this computer last saw it hold, as the keystore did not answer. Said at
/// every such unlock.
#[tauri::command]
async fn rows_unchecked(state: tauri::State<'_, AppState>) -> Result<bool, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    Ok(vault
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked() && slot.rows_seen.unchecked(vault)))
}

/// The owner has seen that records were taken out: stop saying so. What
/// the file holds now is what this computer takes it to hold from here on.
#[tauri::command]
async fn confirm_rows_changed(state: tauri::State<'_, AppState>) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    if let Some(vault) = vault.as_mut() {
        vault.confirm_rows_changed()?;
        slot.rows_seen.accept(vault);
    }
    Ok(())
}

/// The owner has stored the recovery key: the vault stops keeping it.
/// Requires the vault to be unlocked.
#[tauri::command]
async fn confirm_recovery_key(state: tauri::State<'_, AppState>) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault
        .as_mut()
        .filter(|vault| vault.is_unlocked())
        .ok_or_else(|| CommandError {
            code: "locked",
            message: "vault is locked".into(),
        })?;
    vault.confirm_recovery_key_stored()?;
    Ok(())
}

/// Turns on recovery for this device after checking the typed key against
/// the vault's recovery check.
#[tauri::command]
async fn enable_recovery(
    recovery_key: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), CommandError> {
    let recovery_key = Zeroizing::new(recovery_key);
    let recovery = osm_vault_core::RecoveryKey::parse(recovery_key.trim())?;
    let slot = state.active_slot();
    let mut vault = slot.vault.lock().await;
    let vault = vault.as_mut().ok_or_else(|| CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })?;
    vault.enable_recovery(&recovery).map_err(Into::into)
}

/// Why the app could not start on this computer's files, if it could not.
struct StartupProblem(Option<String>);

/// For the window, before anything else: why the app could not start, in
/// place of the vault, or nothing when it started.
#[tauri::command]
fn startup_problem(state: tauri::State<'_, StartupProblem>) -> Option<String> {
    state.0.clone()
}

/// The window alone, saying why the app cannot start on the files beside
/// the vault: nothing else runs, and nothing is written.
fn run_refused(context: tauri::Context<tauri::Wry>, vault_path: &Path, problem: String) {
    let folder = vault_path.parent().unwrap_or(Path::new("."));
    tauri::Builder::default()
        .manage(StartupProblem(Some(format!(
            "{problem}. The files are in {}.",
            folder.display()
        ))))
        .invoke_handler(tauri::generate_handler![startup_problem])
        .run(context)
        .expect("error while running Open Secret Manager");
}

pub fn run() {
    let context = tauri::generate_context!();
    let path = default_vault_path();
    let data_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let keystore: Arc<dyn osm_vault_peer::Keystore> = Arc::new(keystore::SystemKeystore);
    let rows_seen_store: Arc<dyn rows_seen::RowsSeen> =
        Arc::new(rows_seen::KeychainRowsSeen::default());
    let biometric_template = biometric::BiometricUnlock::system();
    let workspaces = match workspaces::Workspaces::load(
        &data_dir,
        keystore.clone(),
        rows_seen_store.clone(),
        &biometric_template,
    ) {
        Ok(ws) => ws,
        Err(problem) => return run_refused(context, &path, problem.message),
    };
    let browser = browser::Browser::open(&path);
    let ssh_agent = ssh_agent::SshAgent::open(&data_dir);
    tauri::Builder::default()
        .manage(StartupProblem(None))
        .manage(idle::IdleLock::default())
        .manage(update::StagedUpdateState::default())
        .manage(AppState {
            browser,
            ssh_agent,
            data_dir,
            keystore,
            rows_seen_store,
            biometric_template,
            workspaces: std::sync::RwLock::new(workspaces),
        })
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            #[cfg(target_os = "macos")]
            register_main_thread_app(app.handle());
            network::start(app.handle());
            browser::start(app.handle());
            ssh_agent::start_if_enabled(app.handle());
            away::start(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            startup_problem,
            workspaces::list_vault_slots,
            workspaces::select_vault_slot,
            workspaces::create_vault_slot,
            workspaces::rename_vault_slot,
            workspaces::remove_vault_slot,
            workspaces::lock_vault_slot,
            workspaces::lock_all_vaults,
            workspaces::copy_or_move_item_to_vault,
            vault_status,
            vault_problem,
            lock_vault,
            idle::lock_when_idle,
            list_entries,
            password_health,
            breach::check_breached_passwords,
            generate_password,
            copy_generated,
            copy_invitation,
            copy_totp,
            current_totp,
            copy_password,
            copy_field,
            create_vault,
            unlock_vault,
            biometric::biometric_unlock_status,
            biometric::enable_biometric_unlock,
            biometric::disable_biometric_unlock,
            biometric::unlock_with_biometrics,
            get_entry,
            create_entry,
            update_entry,
            remove_passkey,
            attachments::pick_pending_attachment,
            attachments::discard_pending_attachment,
            attachments::clear_pending_attachments,
            attachments::attach_file,
            attachments::save_attachment,
            attachments::copy_attachment_text,
            attachments::remove_attachment,
            attachments::attachment_storage_bytes,
            delete_entry,
            list_versions,
            resolve_entry,
            list_held,
            accept_held,
            discard_held,
            recovery_status,
            pending_recovery_key,
            confirm_recovery_key,
            rows_changed,
            rows_unchecked,
            confirm_rows_changed,
            enable_recovery,
            backup::save_backup,
            backup::verify_backup,
            backup::backup_age,
            backup::choose_backup,
            backup::restore_backup,
            backup::reset_password,
            export::export_fido_cxf,
            change_password,
            network::sync_status,
            network::sync_now,
            network::devices,
            network::set_relay,
            network::found_control_plane,
            network::remove_device,
            network::cancel_enrollment,
            network::rotate_vault_key,
            network::recover_vault,
            network::put_unreadable_away,
            network::reset_device,
            network::leave_vault,
            network::start_invite,
            network::confirm_invite,
            network::cancel_invite,
            network::join_start,
            network::join_finish,
            network::cancel_join,
            archive::list_archives,
            archive::open_archive,
            archive::copy_from_archive,
            archive::close_archive,
            archive::delete_archive,
            browser::fill_request,
            browser::approve_fill,
            browser::approve_fill_other,
            browser::approve_new_login,
            browser::approve_update_password,
            browser::approve_save_new,
            browser::approve_save_update,
            browser::approve_card,
            browser::approve_identity,
            browser::approve_passkey,
            browser::use_browser_passkey,
            browser::deny_fill,
            browser::browser_status,
            browser::connect_browser,
            browser::disconnect_browser,
            history::item_history,
            history::deleted_entries,
            history::restore_entry,
            history::dismiss_deleted_entry,
            history::empty_trash,
            import::choose_import,
            import::choose_kdbx_import,
            import::choose_kdbx_keyfile,
            import::clear_kdbx_keyfile,
            import::unlock_kdbx_import,
            import::confirm_import,
            import::cancel_import,
            settings::settings,
            settings::set_auto_lock,
            settings::set_generator,
            settings::set_copy_totp_on_fill,
            settings::set_check_updates_periodically,
            update::app_version,
            update::check_for_updates,
            update::download_and_verify_update,
            update::lock_and_open_verified_update,
            update::copy_release_url,
            update::copy_update_command,
            ssh_agent::ssh_agent_status,
            ssh_agent::set_ssh_agent_enabled,
            ssh_agent::ssh_sign_request,
            ssh_agent::approve_ssh_sign,
            ssh_agent::deny_ssh_sign,
            ssh_agent::copy_ssh_agent_config,
            ssh_agent::copy_ssh_public_key,
            ssh_agent::generate_ssh_key,
            ssh_agent::import_ssh_key,
            ssh_agent::complete_ssh_key_import,
            ssh_agent::cancel_ssh_key_import,
            ssh_agent::remove_ssh_key
        ])
        .build(context)
        .expect("error while building Open Secret Manager")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                ssh_agent::stop_listener(app);
                tauri::async_runtime::block_on(lock_everything_with_app(app));
                #[cfg(target_os = "macos")]
                clear_main_thread_app();
            }
        });
}

fn default_vault_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("OpenSecretManager")
        .join("vault.sqlite3")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(password: Option<&str>, totp_secret: Option<&str>) -> EntryInput {
        EntryInput {
            title: "GitHub".into(),
            kind: ItemKind::Login,
            username: "octo".into(),
            url: "https://github.com".into(),
            notes: String::new(),
            favorite: true,
            tags: None,
            password: password.map(Into::into),
            totp_secret: totp_secret.map(Into::into),
            card: None,
            identity: None,
            custom_fields: None,
            pending_attachments: Vec::new(),
            remove_attachments: Vec::new(),
        }
    }

    fn stored() -> Item {
        let mut item = Item::new("Old");
        item.password = "old-password".into();
        item.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        item.custom_fields.insert("pin".into(), "1234".into());
        item.tags.push("work".into());
        // A field of a later build's, which this one does not know.
        item.unknown_fields.insert(
            "passkey".into(),
            serde_json::json!({ "credential": "secret" }),
        );
        item
    }

    #[test]
    fn versions_in_conflict_say_in_which_fields_they_differ_by_name_only() {
        let here = stored();
        let mut there = stored();
        there.notes = "a note only there".into();
        there.password = "another password".into();
        let version = |item: Option<Item>, author: u8| osm_vault_core::ItemVersion {
            revision: format!("revision-{author}"),
            author_device_id: [author; 16],
            item,
        };
        let summaries = version_summaries(
            vec![
                version(Some(here), 1),
                version(Some(there), 2),
                version(None, 3),
            ],
            Some([1; 16]),
        );
        assert_eq!(summaries[0].differs, ["password", "notes"]);
        assert_eq!(summaries[1].differs, ["password", "notes"]);
        assert!(summaries[0].this_device && !summaries[1].this_device);
        // A deletion is said as such; nothing of it differs by field.
        assert!(summaries[2].deleted && summaries[2].differs.is_empty());
        // Names only: no value reaches the window.
        let sent = serde_json::to_string(&summaries).unwrap();
        assert!(!sent.contains("another password") && !sent.contains("a note only there"));
    }

    #[test]
    fn an_edit_keeps_a_logins_passkeys_and_a_held_change_names_them() {
        let request = osm_vault_core::passkey::Registering {
            rp_id: "example.test".into(),
            rp_name: "Example".into(),
            user_handle: vec![1; 16],
            user_name: "owner".into(),
            user_display_name: "Owner".into(),
            challenge: vec![2; 32],
            exclude: Vec::new(),
            user_verification: osm_vault_core::passkey::UserVerification::Preferred,
        };
        let passkey = request.create(false, 0).unwrap().passkey;
        let mut item = stored();
        item.passkeys.push(passkey.clone());
        input(None, None).apply_to(&mut item);
        assert_eq!(item.passkeys, [passkey]);
        let mut held = item.clone();
        held.passkeys.clear();
        assert_eq!(changed_fields(&held, &item), ["passkeys"]);
        // What the window is sent of one: never its key.
        let sent = serde_json::to_string(&item.passkeys[0].summary()).unwrap();
        assert!(!sent.contains(&item.passkeys[0].key));
        assert!(sent.contains(r#""rpId":"example.test""#));
    }

    #[test]
    fn omitted_secrets_keep_stored_values() {
        let mut item = stored();
        input(None, None).apply_to(&mut item);
        assert_eq!(item.title, "GitHub");
        assert!(item.favorite);
        assert_eq!(item.password, "old-password");
        assert_eq!(item.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            item.custom_fields.get("pin").map(String::as_str),
            Some("1234")
        );
        assert_eq!(item.tags, ["work"]);
        assert_eq!(item.unknown_fields, stored().unknown_fields);
    }

    #[test]
    fn provided_secrets_replace_and_blank_totp_removes() {
        let mut item = stored();
        input(Some("new-password"), Some("  ")).apply_to(&mut item);
        assert_eq!(item.password, "new-password");
        assert_eq!(item.totp_secret, None);

        input(None, Some(" GEZDGNBVGY3TQOJQ ")).apply_to(&mut item);
        assert_eq!(item.totp_secret.as_deref(), Some("GEZDGNBVGY3TQOJQ"));
    }

    #[test]
    fn input_deserializes_from_camel_case_bridge_payload() {
        let parsed: EntryInput = serde_json::from_str(
            r#"{"title":"Note","kind":"secure_note","username":"","url":"","notes":"x","favorite":false,"totpSecret":""}"#,
        )
        .unwrap();
        assert_eq!(parsed.kind, ItemKind::SecureNote);
        assert!(parsed.password.is_none());
        assert_eq!(parsed.totp_secret.as_deref(), Some(""));
    }

    /// A card's form as the window sends it.
    fn card_input(json: &str) -> EntryInput {
        serde_json::from_str(&format!(
            r#"{{"title":"Everyday card","kind":"card","username":"","url":"","notes":"","favorite":false,"card":{json}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn a_card_is_written_by_its_fields_and_shown_without_its_number_or_code() {
        let mut item = Item::new("Old");
        item.kind = ItemKind::Card;
        item.custom_fields
            .insert("Bank's phone".into(), "1588-0000".into());
        card_input(
            r#"{"cardholder":"Owner","expiryMonth":"7","expiryYear":"2031","number":"4111 1111 1111 1111","securityCode":"321"}"#,
        )
        .apply_to(&mut item);
        let detail = CardDetail::of(&item);
        assert_eq!(
            (
                detail.brand.as_str(),
                detail.number_ending.as_deref(),
                detail.expiry_month.as_str()
            ),
            ("Visa", Some("1111"), "07")
        );
        let sent = serde_json::to_string(&detail).unwrap();
        assert!(
            !sent.contains("4111111111111111") && !sent.contains("321"),
            "{sent}"
        );

        // The number and code left out keep what is stored; the rest is as given.
        card_input(r#"{"cardholder":"Owner Renamed","expiryMonth":"08","expiryYear":"2031","brand":"Visa"}"#)
            .apply_to(&mut item);
        assert_eq!(item.custom_fields[card::NUMBER], "4111111111111111");
        assert_eq!(item.custom_fields[card::SECURITY_CODE], "321");
        assert_eq!(item.custom_fields[card::CARDHOLDER], "Owner Renamed");
        assert_eq!(item.custom_fields["Bank's phone"], "1588-0000");

        // An empty code removes it.
        card_input(r#"{"cardholder":"Owner Renamed","expiryMonth":"08","expiryYear":"2031","brand":"Visa","securityCode":""}"#)
            .apply_to(&mut item);
        assert!(!item.custom_fields.contains_key(card::SECURITY_CODE));
    }

    #[test]
    fn a_card_form_sent_for_another_kind_changes_no_field() {
        let mut item = stored();
        let mut input = card_input(
            r#"{"cardholder":"Owner","expiryMonth":"","expiryYear":"","number":"4111111111111111"}"#,
        );
        input.kind = ItemKind::Login;
        input.apply_to(&mut item);
        assert!(!item.custom_fields.contains_key(card::NUMBER));
        assert!(!item.custom_fields.contains_key(card::CARDHOLDER));
    }

    #[test]
    fn identity_input_sets_keeps_removes_and_redacts_government_ids() {
        let mut item = Item::new("Passport");
        item.kind = ItemKind::Identity;
        item.custom_fields.insert("Extra".into(), "kept".into());

        let mut create: EntryInput = serde_json::from_str(
            r#"{
                "title": "Passport",
                "kind": "identity",
                "username": "",
                "url": "",
                "notes": "",
                "favorite": false,
                "identity": {
                    "titlePrefix": "Dr",
                    "firstName": "Ada",
                    "lastName": "Lovelace",
                    "email": "ada@example.test",
                    "ssn": "123-45-6789",
                    "passportNumber": "X1234567"
                }
            }"#,
        )
        .unwrap();
        create.apply_to(&mut item);

        let detail = IdentityDetail::of(&item);
        let serialized = serde_json::to_string(&detail).unwrap();
        assert_eq!(detail.first_name, "Ada");
        assert!(detail.has_ssn && detail.has_passport_number && !detail.has_license_number);
        assert!(!serialized.contains("123-45-6789"));
        assert!(!serialized.contains("X1234567"));

        // Omitting passportNumber keeps it; blank ssn removes it; extra field stays.
        let mut update: EntryInput = serde_json::from_str(
            r#"{
                "title": "Passport",
                "kind": "identity",
                "username": "",
                "url": "",
                "notes": "",
                "favorite": false,
                "identity": {
                    "firstName": "Augusta",
                    "ssn": "",
                    "licenseNumber": "DL-99"
                }
            }"#,
        )
        .unwrap();
        update.apply_to(&mut item);
        assert_eq!(
            item.custom_fields
                .get(identity::FIRST_NAME)
                .map(String::as_str),
            Some("Augusta")
        );
        assert!(!item.custom_fields.contains_key(identity::SSN));
        assert_eq!(
            item.custom_fields
                .get(identity::PASSPORT_NUMBER)
                .map(String::as_str),
            Some("X1234567")
        );
        assert_eq!(
            item.custom_fields
                .get(identity::LICENSE_NUMBER)
                .map(String::as_str),
            Some("DL-99")
        );
        assert_eq!(
            item.custom_fields.get("Extra").map(String::as_str),
            Some("kept")
        );
    }

    /// The editor opens a new item with a password made for it, which it
    /// still holds if the owner makes the item a card or a note instead.
    #[test]
    fn a_password_is_kept_only_for_a_login_or_an_identity() {
        for (kind, kept) in [
            ("login", true),
            ("identity", true),
            ("secure_note", false),
            ("card", false),
        ] {
            let mut input: EntryInput = serde_json::from_str(&format!(
                r#"{{"title":"New","kind":"{kind}","username":"","url":"","notes":"","favorite":false,"password":"made for it"}}"#
            ))
            .unwrap();
            let mut item = Item::new("New");
            input.apply_to(&mut item);
            assert_eq!(item.password == "made for it", kept, "{kind}");
        }
    }

    /// The window's preview makes passwords of the same characters as the
    /// shared code: `bridge.ts` holds each set as the core names it.
    #[test]
    fn the_preview_generator_has_the_cores_characters() {
        let bridge = include_str!("../../src/bridge.ts");
        for set in [
            osm_vault_core::PASSWORD_LOWERCASE,
            osm_vault_core::PASSWORD_UPPERCASE,
            osm_vault_core::PASSWORD_DIGITS,
            osm_vault_core::PASSWORD_SYMBOLS,
            osm_vault_core::PASSWORD_LOOK_ALIKES,
        ] {
            assert!(bridge.contains(&format!("\"{set}\"")), "{set}");
        }
    }

    #[test]
    fn entry_input_rejects_oversized_metadata_and_allows_normal_values() {
        let mut ok = input(None, None);
        ok.title = "a".repeat(MAX_TITLE_CHARS);
        ok.username = "u".repeat(MAX_USERNAME_CHARS);
        ok.url = format!("https://example.test/{}", "p".repeat(MAX_URL_CHARS - 21));
        ok.notes = "n".repeat(10_000);
        assert!(ok.validate_bounds().is_ok());

        let mut bad_title = input(None, None);
        bad_title.title = "a".repeat(MAX_TITLE_CHARS + 1);
        assert_eq!(
            bad_title.validate_bounds().unwrap_err().code,
            "invalid_item"
        );

        let mut bad_username = input(None, None);
        bad_username.username = "u".repeat(MAX_USERNAME_CHARS + 1);
        assert_eq!(
            bad_username.validate_bounds().unwrap_err().code,
            "invalid_item"
        );

        let mut bad_url = input(None, None);
        bad_url.url = "x".repeat(MAX_URL_CHARS + 1);
        assert_eq!(bad_url.validate_bounds().unwrap_err().code, "invalid_item");
    }

    #[test]
    fn health_budget_limits_burst_and_refills_over_time() {
        let mut budget = HealthBudget::new();
        let start = budget.last_refill;
        for _ in 0..HealthBudget::CAPACITY {
            assert!(budget.take_at(start));
        }
        assert!(!budget.take_at(start));
        assert!(!budget.take_at(start + std::time::Duration::from_secs(4)));
        assert!(budget.take_at(start + HealthBudget::REFILL_EVERY));
        assert!(!budget.take_at(start + HealthBudget::REFILL_EVERY));
    }

    #[test]
    fn health_cache_hits_on_unchanged_logins_and_clears_on_change_or_lock() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let (mut vault, _recovery) =
            Vault::create(&vault_path, "correct horse battery staple").unwrap();
        let mut login = Item::new("Shop");
        login.username = "me@shop.test".into();
        login.password = "password123!".into();
        login.url = "https://shop.test".into();
        let created_login = vault.put(login.clone()).unwrap();

        let session = vault.unlock_session().unwrap();
        let revs = login_revisions(&vault).unwrap();
        let mut budget = HealthBudget::new();
        let sample = PasswordHealth {
            weak: vec![WeakPassword {
                id: login.id.clone(),
                reasons: vec!["common"],
            }],
            reused: Vec::new(),
        };
        budget.store_cache(session, revs.clone(), sample.clone());
        assert_eq!(budget.cached_for(session, &revs), Some(sample.clone()));

        // Adding a non-login (secure note) leaves login revisions unchanged -> cache still hits!
        let mut note = Item::new("Note");
        note.kind = ItemKind::SecureNote;
        note.notes = "hello".into();
        vault.put(note).unwrap();
        let revs_after_note = login_revisions(&vault).unwrap();
        assert_eq!(budget.cached_for(session, &revs_after_note), Some(sample));

        // Editing the login changes its revision -> cache misses.
        login.password = "rT9#vLm2qXa!72".into();
        vault.update(login, &created_login.revision).unwrap();
        let revs_after_login = login_revisions(&vault).unwrap();
        assert_eq!(budget.cached_for(session, &revs_after_login), None);

        // Locking clears cache completely.
        budget.clear_cache();
        assert_eq!(budget.cached_for(session, &revs), None);
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_and_atomic_write_enforce_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        ensure_private_dir(&private).unwrap();
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let target = private.join("settings.json");
        atomic_write(&target, b"{\"autoLockMinutes\":5}").unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"autoLockMinutes\":5}");

        let vault_path = private.join("vault.sqlite3");
        Vault::create(&vault_path, "correct horse battery staple").unwrap();
        assert_eq!(
            std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn entry_input_tags_normalize_preserve_clear_and_validate_bounds() {
        let mut item = Item::new("Cloud");
        let mut first = input(None, None);
        first.tags = Some(vec![
            "  Work ".into(),
            "dev".into(),
            "WORK".into(),
            "".into(),
        ]);
        first.validate_bounds().unwrap();
        first.apply_to(&mut item);
        assert_eq!(item.tags, vec!["Work", "dev"]);

        // Omitting tags keeps stored tags untouched.
        let mut omitted = input(None, None);
        omitted.tags = None;
        omitted.apply_to(&mut item);
        assert_eq!(item.tags, vec!["Work", "dev"]);

        // Explicit empty list clears stored tags.
        let mut cleared = input(None, None);
        cleared.tags = Some(Vec::new());
        cleared.apply_to(&mut item);
        assert!(item.tags.is_empty());

        // Oversized tag count or tag length is rejected.
        let mut too_many = input(None, None);
        too_many.tags = Some(
            (0..=osm_vault_core::MAX_TAGS)
                .map(|i| format!("t{i}"))
                .collect(),
        );
        assert!(too_many.validate_bounds().is_err());

        let mut too_long = input(None, None);
        too_long.tags = Some(vec!["x".repeat(osm_vault_core::MAX_TAG_CHARS + 1)]);
        assert!(too_long.validate_bounds().is_err());
    }

    #[test]
    fn custom_fields_add_keep_replace_remove_and_protect_canonical_fields() {
        let mut item = Item::new("Bank");
        item.custom_fields
            .insert("PIN".into(), "original-pin".into());
        item.custom_fields
            .insert("Support".into(), "1588-0000".into());

        // Redacted Debug never prints field name or secret value.
        let debug_field = CustomFieldInput {
            name: "Recovery code".into(),
            value: Some("super-secret-value".into()),
        };
        let debug = format!("{debug_field:?}");
        assert!(!debug.contains("Recovery code") && !debug.contains("super-secret-value"));

        // Omitting custom_fields preserves everything untouched.
        let mut omitted = input(None, None);
        omitted.validate_bounds().unwrap();
        omitted.validate_for(&item).unwrap();
        omitted.apply_to(&mut item);
        assert_eq!(
            item.custom_fields.get("PIN").map(String::as_str),
            Some("original-pin")
        );
        assert_eq!(
            item.custom_fields.get("Support").map(String::as_str),
            Some("1588-0000")
        );

        // Keep PIN (None), replace Support (Some), add Account ID, and drop omitted fields.
        let mut edit = input(None, None);
        edit.custom_fields = Some(vec![
            CustomFieldInput {
                name: "PIN".into(),
                value: None,
            },
            CustomFieldInput {
                name: "Support".into(),
                value: Some("1588-9999".into()),
            },
            CustomFieldInput {
                name: " Account ID ".into(),
                value: Some("ACC-42".into()),
            },
        ]);
        edit.validate_bounds().unwrap();
        edit.validate_for(&item).unwrap();
        edit.apply_to(&mut item);
        assert_eq!(item.custom_fields.len(), 3);
        assert_eq!(
            item.custom_fields.get("PIN").map(String::as_str),
            Some("original-pin")
        );
        assert_eq!(
            item.custom_fields.get("Support").map(String::as_str),
            Some("1588-9999")
        );
        assert_eq!(
            item.custom_fields.get("Account ID").map(String::as_str),
            Some("ACC-42")
        );

        // Removing a field omits it from custom_fields.
        let mut remove = input(None, None);
        remove.custom_fields = Some(vec![CustomFieldInput {
            name: "PIN".into(),
            value: None,
        }]);
        remove.validate_bounds().unwrap();
        remove.validate_for(&item).unwrap();
        remove.apply_to(&mut item);
        assert_eq!(item.custom_fields.len(), 1);
        assert_eq!(
            item.custom_fields.get("PIN").map(String::as_str),
            Some("original-pin")
        );

        // Brand-new field without a value is rejected by validate_for.
        let mut missing_val = input(None, None);
        missing_val.custom_fields = Some(vec![CustomFieldInput {
            name: "BrandNew".into(),
            value: None,
        }]);
        missing_val.validate_bounds().unwrap();
        assert!(missing_val.validate_for(&item).is_err());

        // Blank, duplicate, and canonical Card/Identity collisions are rejected.
        let mut blank = input(None, None);
        blank.custom_fields = Some(vec![CustomFieldInput {
            name: "   ".into(),
            value: Some("x".into()),
        }]);
        assert!(blank.validate_bounds().is_err());

        let mut dup = input(None, None);
        dup.custom_fields = Some(vec![
            CustomFieldInput {
                name: "PIN".into(),
                value: Some("1".into()),
            },
            CustomFieldInput {
                name: " PIN ".into(),
                value: Some("2".into()),
            },
        ]);
        assert!(dup.validate_bounds().is_err());

        let mut card_collision = input(None, None);
        card_collision.kind = ItemKind::Card;
        card_collision.custom_fields = Some(vec![CustomFieldInput {
            name: card::NUMBER.into(),
            value: Some("4111".into()),
        }]);
        assert!(card_collision.validate_bounds().is_err());

        let mut id_collision = input(None, None);
        id_collision.kind = ItemKind::Identity;
        id_collision.custom_fields = Some(vec![CustomFieldInput {
            name: identity::SSN.into(),
            value: Some("000".into()),
        }]);
        assert!(id_collision.validate_bounds().is_err());

        // Editing extra custom fields on a Card preserves canonical card fields.
        let mut card_item = Item::new("Everyday card");
        card_item.kind = ItemKind::Card;
        card_item
            .custom_fields
            .insert(card::NUMBER.into(), "4111111111111111".into());
        card_item
            .custom_fields
            .insert("Bank phone".into(), "1588-0000".into());
        let mut card_edit = input(None, None);
        card_edit.kind = ItemKind::Card;
        card_edit.custom_fields = Some(vec![CustomFieldInput {
            name: "PIN".into(),
            value: Some("4321".into()),
        }]);
        card_edit.validate_bounds().unwrap();
        card_edit.validate_for(&card_item).unwrap();
        card_edit.apply_to(&mut card_item);
        assert_eq!(
            card_item
                .custom_fields
                .get(card::NUMBER)
                .map(String::as_str),
            Some("4111111111111111")
        );
        assert_eq!(
            card_item.custom_fields.get("PIN").map(String::as_str),
            Some("4321")
        );
        assert!(!card_item.custom_fields.contains_key("Bank phone"));
    }

    fn mock_copy_app(
        vault: Option<Vault>,
        path: PathBuf,
        clipboard: TestClipboard,
    ) -> tauri::App<tauri::test::MockRuntime> {
        let network =
            network::Network::open(&path, std::sync::Arc::new(osm_vault_peer::NoKeystore)).unwrap();
        let browser = browser::Browser::open(&path);
        tauri::test::mock_builder()
            .manage(clipboard)
            .manage(AppState::for_single_slot_test(
                vault,
                path,
                network,
                browser,
                rows_seen::Checkpoint::new(std::sync::Arc::new(
                    rows_seen::MemoryRowsSeen::default(),
                )),
                biometric::BiometricUnlock::disabled_for_tests(),
            ))
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap()
    }

    #[tokio::test]
    async fn copy_password_checks_lock_empty_and_drops_vault_lock_before_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&path, "correct horse battery staple").unwrap();

        let mut with_pw = Item::new("GitHub");
        with_pw.password = "s3cret-pw!".into();
        let with_pw_id = with_pw.id.clone();
        vault.put(with_pw).unwrap();

        let mut without_pw = Item::new("Note");
        without_pw.kind = ItemKind::SecureNote;
        let without_pw_id = without_pw.id.clone();
        vault.put(without_pw).unwrap();
        vault.lock();

        let app = mock_copy_app(Some(vault), path, TestClipboard::default());
        let vault_ref = app.state::<AppState>().active_slot().vault.clone();
        let dispatch_checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let checks = dispatch_checks.clone();
        app.state::<TestClipboard>().set_on_copy(move |_| {
            assert!(
                vault_ref.try_lock().is_ok(),
                "vault lock must not be held during clipboard dispatch"
            );
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        // Locked vault is refused without touching clipboard.
        let err = copy_password(
            with_pw_id.clone(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "locked");
        assert!(app.state::<TestClipboard>().copied().is_empty());

        // Unlock vault.
        app.state::<AppState>()
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock("correct horse battery staple")
            .unwrap();

        // Item with empty password returns `no_password`.
        let err = copy_password(without_pw_id, app.state::<AppState>(), app.handle().clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, "no_password");
        assert!(app.state::<TestClipboard>().copied().is_empty());

        // Unknown item returns `not_found`.
        let err = copy_password(
            "nonexistent-id".into(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "not_found");

        // Unlocked item with password succeeds without holding vault lock across dispatch.
        copy_password(with_pw_id, app.state::<AppState>(), app.handle().clone())
            .await
            .unwrap();
        assert_eq!(app.state::<TestClipboard>().copied(), vec!["s3cret-pw!"]);
        assert_eq!(dispatch_checks.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn copy_field_and_copy_totp_respect_lock_and_drop_vault_lock_before_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&path, "correct horse battery staple").unwrap();

        let mut item = Item::new("Bank");
        item.custom_fields.insert("PIN".into(), "9876".into());
        item.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        let item_id = item.id.clone();
        vault.put(item).unwrap();
        vault.lock();

        let app = mock_copy_app(Some(vault), path, TestClipboard::default());
        let vault_ref = app.state::<AppState>().active_slot().vault.clone();
        let dispatch_checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let checks = dispatch_checks.clone();
        app.state::<TestClipboard>().set_on_copy(move |_| {
            assert!(
                vault_ref.try_lock().is_ok(),
                "vault lock must not be held during clipboard dispatch"
            );
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        // Locked vault refuses both commands.
        assert_eq!(
            copy_field(
                item_id.clone(),
                "PIN".into(),
                app.state::<AppState>(),
                app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "locked"
        );
        assert_eq!(
            copy_totp(
                item_id.clone(),
                app.state::<AppState>(),
                app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "locked"
        );

        app.state::<AppState>()
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock("correct horse battery staple")
            .unwrap();

        // Missing field returns `not_found`.
        assert_eq!(
            copy_field(
                item_id.clone(),
                "Missing".into(),
                app.state::<AppState>(),
                app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "not_found"
        );

        // Existing field and TOTP succeed without holding vault lock across dispatch.
        copy_field(
            item_id.clone(),
            "PIN".into(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        copy_totp(item_id, app.state::<AppState>(), app.handle().clone())
            .await
            .unwrap();

        let copied = app.state::<TestClipboard>().copied();
        assert_eq!(copied.len(), 2);
        assert_eq!(copied[0], "9876");
        assert_eq!(copied[1].len(), 6);
        assert!(copied[1].bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(dispatch_checks.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn copy_generated_and_copy_invitation_require_unlock_and_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&path, "correct horse battery staple").unwrap();
        vault.lock();

        let app = mock_copy_app(Some(vault), path, TestClipboard::default());
        let vault_ref = app.state::<AppState>().active_slot().vault.clone();
        let dispatch_checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let checks = dispatch_checks.clone();
        app.state::<TestClipboard>().set_on_copy(move |_| {
            assert!(
                vault_ref.try_lock().is_ok(),
                "vault lock must not be held during clipboard dispatch"
            );
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        assert_eq!(
            copy_generated(
                "Gen#Pass!99".into(),
                app.state::<AppState>(),
                app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "locked"
        );
        assert_eq!(
            copy_invitation(
                "INVITE-CODE-42".into(),
                app.state::<AppState>(),
                app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "locked"
        );
        assert!(app.state::<TestClipboard>().copied().is_empty());

        app.state::<AppState>()
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock("correct horse battery staple")
            .unwrap();

        copy_generated(
            "Gen#Pass!99".into(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        copy_invitation(
            "INVITE-CODE-42".into(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap();

        assert_eq!(
            app.state::<TestClipboard>().copied(),
            vec!["Gen#Pass!99", "INVITE-CODE-42"]
        );
        assert_eq!(dispatch_checks.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn copy_for_a_while_handles_unavailable_auto_clears_and_away_clears_last_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (vault, _) = Vault::create(&path, "correct horse battery staple").unwrap();

        // Unavailable clipboard returns `clipboard` error.
        let unavailable_app =
            mock_copy_app(Some(vault), path.clone(), TestClipboard::unavailable());
        assert_eq!(
            copy_generated(
                "unwritable".into(),
                unavailable_app.state::<AppState>(),
                unavailable_app.handle().clone(),
            )
            .await
            .unwrap_err()
            .code,
            "clipboard"
        );

        // Auto-clear timer dispatches `clear_if_unchanged`, and `away::went_away`
        // dispatches `clear_last_secret`.
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock("correct horse battery staple").unwrap();
        let app = mock_copy_app(
            Some(vault),
            path,
            TestClipboard::with_clear_delay(std::time::Duration::from_millis(20)),
        );
        copy_generated(
            "ephemeral-secret".into(),
            app.state::<AppState>(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            app.state::<TestClipboard>().copied(),
            vec!["ephemeral-secret"]
        );

        for _ in 0..50 {
            if !app.state::<TestClipboard>().cleared_tokens().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(app.state::<TestClipboard>().cleared_tokens(), vec![1]);

        away::went_away(app.handle(), osm_desktop_session::Away::ScreenLocked).await;
        assert_eq!(app.state::<TestClipboard>().clear_last_calls(), 1);
        assert!(!app
            .state::<AppState>()
            .active_slot()
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .is_unlocked());
    }
}
