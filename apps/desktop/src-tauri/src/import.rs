// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Bringing in the logins another app exported: Bitwarden, Proton Pass,
//! FIDO CXF, 1Password, KeePassXC, Chrome, or Firefox.
//!
//! The owner picks the export in the system's dialog, which these commands
//! open; the file is read here and never reaches the window, which sees
//! only what the import would add and what was skipped. Nothing is written
//! until the owner confirms, and locking drops what was read.

use std::path::Path;

use osm_vault_core::{
    is_kdbx_bytes, preview_import, preview_kdbx_import, ImportFormat, ImportPreview, ItemKind,
    MAX_KEYFILE_BYTES,
};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{network, workspaces::VaultSlot, AppState, CommandError};

/// An export larger than this is no export of a person's logins; the
/// shared code refuses one past its own limit too.
const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Encrypted KeePass `.kdbx` database and optional keyfile staged exclusively
/// in Rust RAM while waiting for the owner's database password.
#[derive(Clone)]
pub(crate) struct PendingKdbx {
    pub(crate) file_name: String,
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    pub(crate) keyfile_name: Option<String>,
    pub(crate) keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
}

/// What an import would add, as the window shows it before the owner
/// confirms. No secret.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub(crate) file: String,
    pub(crate) items: usize,
    pub(crate) logins: usize,
    pub(crate) notes: usize,
    pub(crate) cards: usize,
    pub(crate) identities: usize,
    /// Number of decrypted attachments staged for import (e.g. from `.kdbx`).
    pub(crate) attachments: usize,
    /// True when the source file itself remained encrypted on disk (e.g. `.kdbx`).
    pub(crate) encrypted_source: bool,
    /// Items with the same kind, website, and username as one the vault
    /// has: they are added as items of their own all the same.
    pub(crate) already: usize,
    /// Entries of the file that were skipped, with why.
    pub(crate) warnings: Vec<Skipped>,
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub(crate) row: usize,
    pub(crate) message: String,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

fn format_of(name: &str) -> Result<(ImportFormat, &'static str, &'static str), CommandError> {
    match name {
        "bitwarden" => Ok((
            ImportFormat::BitwardenJson,
            "Bitwarden export (unencrypted JSON)",
            "json",
        )),
        "protonpass" => Ok((
            ImportFormat::ProtonPassJson,
            "Proton Pass export (unencrypted JSON)",
            "json",
        )),
        "protonpass-csv" => Ok((
            ImportFormat::ProtonPassCsv,
            "Proton Pass export (CSV)",
            "csv",
        )),
        "cxf" => Ok((
            ImportFormat::FidoCxfJson,
            "FIDO Credential Exchange (JSON)",
            "json",
        )),
        "chrome" => Ok((ImportFormat::ChromeCsv, "Chrome passwords (CSV)", "csv")),
        "firefox" => Ok((ImportFormat::FirefoxCsv, "Firefox logins (CSV)", "csv")),
        "keepassxc" => Ok((ImportFormat::KeePassXcCsv, "KeePassXC export (CSV)", "csv")),
        "1password" => Ok((
            ImportFormat::OnePasswordCsv,
            "1Password export (CSV)",
            "csv",
        )),
        _ => Err(CommandError {
            code: "invalid_import",
            message: "that is not a kind of export this app reads".into(),
        }),
    }
}

/// Asks for an export of `format`, reads it, and keeps what it would add
/// for [`confirm_import`]. `None` if the owner closed the dialog.
#[tauri::command]
pub async fn choose_import<R: Runtime>(
    format: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<ImportSummary>, CommandError> {
    let slot = state.active_slot();
    let (format, kind, extension) = format_of(&format)?;
    // The owner is not asked for a file that cannot be imported.
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked())
    {
        return Err(locked());
    }
    let mut ask = app
        .dialog()
        .file()
        .set_title("Choose an export to import")
        .add_filter(kind, &[extension]);
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.pick_file(move |path| {
        let _ = sender.send(path);
    });
    let Some(path) = receiver
        .await
        .ok()
        .flatten()
        .and_then(|path| path.into_path().ok())
    else {
        return Ok(None);
    };
    preview_file_in_slot(&slot, &path, format).await.map(Some)
}

/// Reads the export at `path` and keeps what it would add, replacing any
/// import not yet confirmed.
#[cfg(test)]
pub(crate) async fn preview_file(
    state: &AppState,
    path: &Path,
    format: ImportFormat,
) -> Result<ImportSummary, CommandError> {
    preview_file_in_slot(&state.active_slot(), path, format).await
}

pub(crate) async fn preview_file_in_slot(
    slot: &VaultSlot,
    path: &Path,
    format: ImportFormat,
) -> Result<ImportSummary, CommandError> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|error| CommandError {
        code: "invalid_import",
        message: format!("the file cannot be read: {error}"),
    })?;
    let meta = file.metadata().map_err(|error| CommandError {
        code: "invalid_import",
        message: format!("the file cannot be read: {error}"),
    })?;
    if !meta.is_file() {
        return Err(CommandError {
            code: "invalid_import",
            message: "the chosen path is not a regular file".into(),
        });
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(CommandError {
            code: "invalid_import",
            message: "the file is too large to be an export of logins".into(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| CommandError {
            code: "invalid_import",
            message: format!("the file cannot be read: {error}"),
        })?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(CommandError {
            code: "invalid_import",
            message: "the file is too large to be an export of logins".into(),
        });
    }
    let preview = preview_import(format, &bytes)?;
    let file_name = sanitized_basename(path);
    install_preview_in_slot(slot, file_name, preview, false).await
}

fn sanitized_basename(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn read_regular_bounded(
    path: &Path,
    max_bytes: u64,
    too_large_msg: &str,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|error| CommandError {
        code: "invalid_import",
        message: format!("the file cannot be read: {error}"),
    })?;
    let meta = file.metadata().map_err(|error| CommandError {
        code: "invalid_import",
        message: format!("the file cannot be read: {error}"),
    })?;
    if !meta.is_file() {
        return Err(CommandError {
            code: "invalid_import",
            message: "the chosen path is not a regular file".into(),
        });
    }
    if meta.len() > max_bytes {
        return Err(CommandError {
            code: "invalid_import",
            message: too_large_msg.into(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| CommandError {
            code: "invalid_import",
            message: format!("the file cannot be read: {error}"),
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(CommandError {
            code: "invalid_import",
            message: too_large_msg.into(),
        });
    }
    Ok(bytes)
}

async fn install_preview_in_slot(
    slot: &VaultSlot,
    file: String,
    preview: ImportPreview,
    encrypted_source: bool,
) -> Result<ImportSummary, CommandError> {
    let vault = slot.vault.lock().await;
    let existing = vault
        .as_ref()
        .filter(|vault| vault.is_unlocked())
        .ok_or_else(locked)?
        .list()?;
    let count = |kind: ItemKind| {
        preview
            .items()
            .iter()
            .filter(|item| item.kind == kind)
            .count()
    };
    let summary = ImportSummary {
        file,
        items: preview.valid_count(),
        logins: count(ItemKind::Login),
        notes: count(ItemKind::SecureNote),
        cards: count(ItemKind::Card),
        identities: count(ItemKind::Identity),
        attachments: preview.attachment_count(),
        encrypted_source,
        already: preview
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
        warnings: preview
            .warnings()
            .iter()
            .map(|warning| Skipped {
                row: warning.row,
                message: warning.message.clone(),
            })
            .collect(),
    };
    // Store while still holding `slot.vault` (respecting `vault -> import`
    // lock order) so a concurrent lock cannot clear `slot.import` before the
    // plaintext preview is installed.
    *slot.import.lock().await = Some(preview);
    *slot.pending_kdbx.lock().await = None;
    Ok(summary)
}

/// Opens a native file dialog to pick an encrypted KeePass `.kdbx` file and
/// stages its ciphertext in Rust RAM (never sending paths or raw bytes to the
/// WebView). Returns the sanitized filename or `None` if cancelled.
#[tauri::command]
pub async fn choose_kdbx_import<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<String>, CommandError> {
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked())
    {
        return Err(locked());
    }
    let mut ask = app
        .dialog()
        .file()
        .set_title("Choose a KeePass (.kdbx) database")
        .add_filter("KeePass database (.kdbx)", &["kdbx"]);
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.pick_file(move |path| {
        let _ = sender.send(path);
    });
    let Some(path) = receiver
        .await
        .ok()
        .flatten()
        .and_then(|path| path.into_path().ok())
    else {
        return Ok(None);
    };
    stage_kdbx_file_in_slot(&slot, &path).await.map(Some)
}

/// Opens a native file dialog to attach an optional KeePass keyfile (`<= 1 MiB`)
/// to the currently staged `.kdbx` import.
#[tauri::command]
pub async fn choose_kdbx_keyfile<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<String>, CommandError> {
    let slot = state.active_slot();
    if !slot
        .vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|vault| vault.is_unlocked())
    {
        return Err(locked());
    }
    if slot.pending_kdbx.lock().await.is_none() {
        return Err(CommandError {
            code: "no_import",
            message: "choose a KeePass database first".into(),
        });
    }
    let mut ask = app
        .dialog()
        .file()
        .set_title("Choose a KeePass key file (optional)");
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.pick_file(move |path| {
        let _ = sender.send(path);
    });
    let Some(path) = receiver
        .await
        .ok()
        .flatten()
        .and_then(|path| path.into_path().ok())
    else {
        return Ok(None);
    };
    stage_kdbx_keyfile_in_slot(&slot, &path).await.map(Some)
}

/// Removes any optional keyfile attached to the staged `.kdbx` import.
#[tauri::command]
pub async fn clear_kdbx_keyfile(state: tauri::State<'_, AppState>) -> Result<(), CommandError> {
    if let Some(pending) = state.active_slot().pending_kdbx.lock().await.as_mut() {
        pending.keyfile_name = None;
        pending.keyfile_bytes = None;
    }
    Ok(())
}

/// Decrypts the staged `.kdbx` database in Rust RAM using the write-only
/// `password` (and optional staged keyfile) and installs the resulting
/// [`ImportPreview`] without touching the vault until [`confirm_import`].
#[tauri::command]
pub async fn unlock_kdbx_import(
    password: String,
    state: tauri::State<'_, AppState>,
) -> Result<ImportSummary, CommandError> {
    let slot = state.active_slot();
    unlock_kdbx_in_slot(&slot, password).await
}

#[cfg(test)]
pub(crate) async fn stage_kdbx_file(state: &AppState, path: &Path) -> Result<String, CommandError> {
    stage_kdbx_file_in_slot(&state.active_slot(), path).await
}

#[cfg(test)]
pub(crate) async fn stage_kdbx_keyfile(
    state: &AppState,
    path: &Path,
) -> Result<String, CommandError> {
    stage_kdbx_keyfile_in_slot(&state.active_slot(), path).await
}

#[cfg(test)]
pub(crate) async fn unlock_kdbx(
    state: &AppState,
    password: String,
) -> Result<ImportSummary, CommandError> {
    unlock_kdbx_in_slot(&state.active_slot(), password).await
}

async fn stage_kdbx_file_in_slot(slot: &VaultSlot, path: &Path) -> Result<String, CommandError> {
    let bytes = read_regular_bounded(
        path,
        MAX_FILE_BYTES,
        "the KDBX file exceeds the 128 MiB limit",
    )?;
    if !is_kdbx_bytes(&bytes) {
        return Err(CommandError {
            code: "invalid_import",
            message: "that file does not look like a KeePass KDBX 3.1 or 4 database".into(),
        });
    }
    let file_name = sanitized_basename(path);
    let vault = slot.vault.lock().await;
    if !vault.as_ref().is_some_and(|vault| vault.is_unlocked()) {
        return Err(locked());
    }
    *slot.import.lock().await = None;
    *slot.pending_kdbx.lock().await = Some(PendingKdbx {
        file_name: file_name.clone(),
        bytes,
        keyfile_name: None,
        keyfile_bytes: None,
    });
    Ok(file_name)
}

async fn stage_kdbx_keyfile_in_slot(slot: &VaultSlot, path: &Path) -> Result<String, CommandError> {
    let bytes = read_regular_bounded(
        path,
        MAX_KEYFILE_BYTES as u64,
        "the key file exceeds the 1 MiB limit",
    )?;
    if bytes.is_empty() {
        return Err(CommandError {
            code: "invalid_import",
            message: "the chosen key file is empty".into(),
        });
    }
    let keyfile_name = sanitized_basename(path);
    let vault = slot.vault.lock().await;
    if !vault.as_ref().is_some_and(|vault| vault.is_unlocked()) {
        return Err(locked());
    }
    let mut pending = slot.pending_kdbx.lock().await;
    let staged = pending.as_mut().ok_or_else(|| CommandError {
        code: "no_import",
        message: "choose a KeePass database first".into(),
    })?;
    staged.keyfile_name = Some(keyfile_name.clone());
    staged.keyfile_bytes = Some(bytes);
    Ok(keyfile_name)
}

async fn unlock_kdbx_in_slot(
    slot: &VaultSlot,
    password: String,
) -> Result<ImportSummary, CommandError> {
    let password = Zeroizing::new(password);
    let staged = {
        let vault = slot.vault.lock().await;
        if !vault.as_ref().is_some_and(|vault| vault.is_unlocked()) {
            return Err(locked());
        }
        slot.pending_kdbx
            .lock()
            .await
            .clone()
            .ok_or_else(|| CommandError {
                code: "no_import",
                message: "choose a KeePass database first".into(),
            })?
    };

    let file_name = staged.file_name.clone();
    let preview = tokio::task::spawn_blocking(move || {
        preview_kdbx_import(
            &staged.bytes,
            &password,
            staged.keyfile_bytes.as_deref().map(Vec::as_slice),
        )
    })
    .await
    .map_err(|_| CommandError {
        code: "vault_error",
        message: "KDBX decryption task did not finish".into(),
    })??;

    install_preview_in_slot(slot, file_name, preview, true).await
}

/// Adds what the chosen export holds to the vault, as new items, and
/// returns how many. Online, they sync at once.
#[tauri::command]
pub async fn confirm_import<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<usize, CommandError> {
    let slot = state.active_slot();
    let added = confirm_in_slot(&slot).await?;
    network::schedule_sync_slot(&app, &slot);
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(added)
}

#[cfg(test)]
pub(crate) async fn confirm(state: &AppState) -> Result<usize, CommandError> {
    confirm_in_slot(&state.active_slot()).await
}

pub(crate) async fn confirm_in_slot(slot: &VaultSlot) -> Result<usize, CommandError> {
    let mut vault = slot.vault.lock().await;
    let vault = vault
        .as_mut()
        .filter(|vault| vault.is_unlocked())
        .ok_or_else(locked)?;
    let preview = slot
        .import
        .lock()
        .await
        .take()
        .ok_or_else(|| CommandError {
            code: "no_import",
            message: "choose an export first".into(),
        })?;
    let added = vault.confirm_import(preview)?.len();
    slot.rows_seen.keep_up(vault);
    Ok(added)
}

/// Drops the export or staged `.kdbx` file read for an import the owner did not confirm.
#[tauri::command]
pub async fn cancel_import(state: tauri::State<'_, AppState>) -> Result<(), CommandError> {
    let slot = state.active_slot();
    slot.import.lock().await.take();
    slot.pending_kdbx.lock().await.take();
    Ok(())
}
