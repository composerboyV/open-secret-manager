// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Exporting the unlocked vault as an unencrypted FIDO CXF 1.0 JSON file.
//!
//! Because FIDO CXF JSON is plaintext, the owner must confirm this device's
//! current vault password before the save dialog opens, and the serialized JSON
//! is written directly to disk from native code (`0600`, `create_new`) without
//! ever crossing into the WebView. Only the chosen path and non-secret item
//! counts are returned to the window.

use std::path::{Path, PathBuf};

use osm_vault_core::CxfExportOptions;
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{backup, workspaces::VaultSlot, AppState, CommandError};

const FILTER_KIND: &str = "FIDO Credential Exchange (JSON)";
const EXTENSION: &str = "json";

/// Non-secret summary returned to the desktop window after a FIDO CXF export.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedCxf {
    pub(crate) path: String,
    pub(crate) items: usize,
    pub(crate) logins: usize,
    pub(crate) notes: usize,
    pub(crate) cards: usize,
    pub(crate) identities: usize,
    pub(crate) passkeys: usize,
    pub(crate) skipped_passkeys: usize,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

async fn verify_unlocked_password_slot(
    slot: &VaultSlot,
    password: Zeroizing<String>,
) -> Result<(), CommandError> {
    let vault = slot.vault.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || -> Result<(), CommandError> {
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        vault.verify_password(&password)?;
        Ok(())
    })
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })?
}

async fn choose_save_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    let mut ask = app
        .dialog()
        .file()
        .add_filter(FILTER_KIND, &[EXTENSION])
        .set_title("Export vault (unencrypted FIDO CXF)")
        .set_file_name(format!(
            "Open Secret Manager {}.cxf.{EXTENSION}",
            backup::today()
        ));
    if let Some(window) = app.get_webview_window("main") {
        ask = ask.set_parent(&window);
    }
    if let Some(documents) = dirs::document_dir() {
        ask = ask.set_directory(documents);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    ask.save_file(move |path| {
        let _ = sender.send(path);
    });
    receiver.await.ok().flatten()?.into_path().ok()
}

/// Verifies this device's current password, opens the native save dialog, and
/// exports live vault items as FIDO CXF 1.0 JSON directly from Rust.
/// Returns `None` if the owner closed the save dialog.
#[tauri::command]
pub async fn export_fido_cxf<R: Runtime>(
    current_password: String,
    include_passkeys: bool,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<ExportedCxf>, CommandError> {
    let slot = state.active_slot();
    let current_password = Zeroizing::new(current_password);
    // Do not ask where to save if the vault is locked or the password is wrong.
    verify_unlocked_password_slot(&slot, Zeroizing::new((*current_password).clone())).await?;
    let Some(path) = choose_save_path(&app).await else {
        return Ok(None);
    };
    write_slot(&slot, current_password, &path, include_passkeys)
        .await
        .map(Some)
}

/// Verifies `current_password` and writes a FIDO CXF 1.0 JSON export directly
/// to `path`, refusing to overwrite an existing file.
#[cfg(test)]
pub(crate) async fn write(
    state: &AppState,
    current_password: Zeroizing<String>,
    path: &Path,
    include_passkeys: bool,
) -> Result<ExportedCxf, CommandError> {
    write_slot(
        &state.active_slot(),
        current_password,
        path,
        include_passkeys,
    )
    .await
}

pub(crate) async fn write_slot(
    slot: &VaultSlot,
    current_password: Zeroizing<String>,
    path: &Path,
    include_passkeys: bool,
) -> Result<ExportedCxf, CommandError> {
    let vault = slot.vault.clone().lock_owned().await;
    let path_owned = path.to_path_buf();
    let summary = tokio::task::spawn_blocking(move || -> Result<osm_vault_core::CxfExportSummary, CommandError> {
        let vault = vault
            .as_ref()
            .filter(|vault| vault.is_unlocked())
            .ok_or_else(locked)?;
        vault
            .export_fido_cxf(
                &current_password,
                &path_owned,
                CxfExportOptions { include_passkeys },
            )
            .map_err(|error| match error {
                osm_vault_core::Error::Io(io)
                    if io.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    CommandError {
                        code: "exists",
                        message: "a file of that name is already there, and an existing file is never replaced: choose another name".into(),
                    }
                }
                error => error.into(),
            })
    })
    .await
    .map_err(|error| CommandError {
        code: "storage",
        message: error.to_string(),
    })??;
    Ok(ExportedCxf {
        path: path.to_string_lossy().into_owned(),
        items: summary.items,
        logins: summary.logins,
        notes: summary.notes,
        cards: summary.cards,
        identities: summary.identities,
        passkeys: summary.passkeys,
        skipped_passkeys: summary.skipped_passkeys,
    })
}
