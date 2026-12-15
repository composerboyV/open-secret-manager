// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! An item's history and the items deleted, and bringing a version back:
//! an earlier version of an item, or an item as it was before it was
//! deleted. A restore is a new version, which syncs like any edit; the
//! version it replaces stays in the history.
//!
//! The window is told what each version held that it may show (title,
//! username, website) and which fields it changed, never a secret.

use osm_vault_core::{HistoryVersion, ItemKind, ItemSummary};
use serde::Serialize;
use tauri::{AppHandle, Runtime};

use crate::{network, AppState, CommandError};

/// One version of an item, as the history shows it. No secret.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub(crate) revision: String,
    /// It deleted the item.
    pub(crate) deleted: bool,
    /// It is one of the item's current versions.
    pub(crate) current: bool,
    /// It followed no version: the item was made.
    pub(crate) first: bool,
    /// It followed several versions: it settled a conflict.
    pub(crate) merged: bool,
    pub(crate) title: String,
    pub(crate) username: String,
    pub(crate) url: String,
    /// What it changed from the version it followed, by field name.
    pub(crate) changed: Vec<&'static str>,
    /// Short hex prefix of the device that made it.
    pub(crate) device: String,
    pub(crate) this_device: bool,
    /// When it was saved, by that device's clock, in seconds since 1970;
    /// none for a version that does not say.
    pub(crate) saved_at: Option<u64>,
}

/// An item deleted on every device that has it, as it was before. No secret.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedEntry {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) kind: ItemKind,
    pub(crate) username: String,
    pub(crate) url: String,
    /// The version before the deletion, which a restore brings back.
    pub(crate) last: String,
    /// The deletions, which a restore follows.
    pub(crate) heads: Vec<String>,
    /// Short hex prefix of the device that deleted it.
    pub(crate) device: String,
    pub(crate) this_device: bool,
    /// When, by that device's clock, in seconds since 1970, if it says.
    pub(crate) deleted_at: Option<u64>,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

pub(crate) fn short_device(id: &[u8; 16]) -> String {
    id[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn entries(
    history: &[HistoryVersion],
    this_device: Option<[u8; 16]>,
) -> Vec<HistoryEntry> {
    history
        .iter()
        .map(|version| {
            // What a deletion deleted: the version it followed.
            let before = version.parents.iter().find_map(|parent| {
                history
                    .iter()
                    .find(|other| &other.revision == parent)
                    .and_then(|other| other.item.as_ref())
            });
            let shown = version.item.as_ref().or(before);
            HistoryEntry {
                revision: version.revision.clone(),
                deleted: version.item.is_none(),
                current: version.current,
                first: version.parents.is_empty(),
                merged: version.parents.len() > 1,
                title: shown.map(|item| item.title.clone()).unwrap_or_default(),
                username: shown.map(|item| item.username.clone()).unwrap_or_default(),
                url: shown.map(|item| item.url.clone()).unwrap_or_default(),
                changed: version.changed.clone(),
                device: short_device(&version.author_device_id),
                this_device: Some(version.author_device_id) == this_device,
                saved_at: version.saved_at,
            }
        })
        .collect()
}

/// Every version of an item, newest first.
#[tauri::command]
pub async fn item_history(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<HistoryEntry>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(locked)?;
    let history = vault.history(&id)?;
    Ok(entries(&history, vault.device_id()))
}

/// The items deleted, most recently first.
#[tauri::command]
pub async fn deleted_entries(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<DeletedEntry>, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault.as_ref().ok_or_else(locked)?;
    let this_device = vault.device_id();
    Ok(vault
        .deleted_items()?
        .into_iter()
        .filter_map(|deleted| {
            let item = deleted.last.item.as_ref()?;
            Some(DeletedEntry {
                id: deleted.item_id.clone(),
                title: item.title.clone(),
                kind: item.kind,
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

/// Brings back what the version `revision` of an item held, following the
/// current versions `heads` the window was shown.
#[tauri::command]
pub async fn restore_entry<R: Runtime>(
    id: String,
    revision: String,
    heads: Vec<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<ItemSummary, CommandError> {
    let slot = state.active_slot();
    let summary = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(locked)?;
        vault.restore(&id, &revision, &heads)?;
        slot.rows_seen.keep_up(vault);
        vault.get(&id)?.into()
    };
    network::schedule_sync_slot(&app, &slot);
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(summary)
}

/// Removes a deleted item from "Recently deleted" across devices by writing a
/// signed purge tombstone on top of `heads`. Signed history stays encrypted in
/// the vault log and backups for sync integrity.
#[tauri::command]
pub async fn dismiss_deleted_entry<R: Runtime>(
    id: String,
    heads: Vec<String>,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(locked)?;
        vault.dismiss_deleted(&id, &heads)?;
        slot.rows_seen.keep_up(vault);
    }
    network::schedule_sync_slot(&app, &slot);
    Ok(())
}

/// Removes every item currently shown in "Recently deleted" across devices and
/// returns how many items were dismissed.
#[tauri::command]
pub async fn empty_trash<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<usize, CommandError> {
    let slot = state.active_slot();
    let dismissed = {
        let mut vault = slot.vault.lock().await;
        let vault = vault.as_mut().ok_or_else(locked)?;
        let count = vault.empty_trash()?;
        if count > 0 {
            slot.rows_seen.keep_up(vault);
        }
        count
    };
    if dismissed > 0 {
        network::schedule_sync_slot(&app, &slot);
    }
    Ok(dismissed)
}
