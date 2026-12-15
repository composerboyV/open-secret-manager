// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Encrypted file attachment commands for the desktop shell (ADR-0004).
//!
//! Security boundary:
//! - The WebView NEVER receives attachment keys, file paths on disk, or raw
//!   plaintext file bytes.
//! - Attaching and saving go exclusively through native `tauri-plugin-dialog`
//!   file pickers in Rust and stream 256 KiB chunks directly to/from `Vault`.
//! - Small valid UTF-8 text attachments (`<= 64 KiB`) are decrypted into a
//!   `Zeroizing<String>` and handed directly to `copy_for_a_while` (30-second
//!   concealed, main-thread clipboard copy) after dropping the vault mutex.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use osm_vault_core::{
    attachment::{sanitize_filename, MAX_ATTACHMENT_BYTES, MAX_VAULT_ATTACHMENT_BYTES},
    AttachmentSummary,
};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

use crate::{copy_for_a_while, network, workspaces::VaultSlot, AppState, CommandError};

const MAX_PENDING_ATTACHMENTS: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct PendingAttachment {
    pub path: PathBuf,
    pub filename: String,
}

/// Opaque server-side staging map for files picked inside the New/Edit Item
/// editor before the item is saved. Never exposes filesystem paths to the
/// WebView and is cleared unconditionally on lock or editor close.
#[derive(Debug, Default)]
pub(crate) struct PendingAttachments {
    inner: std::sync::Mutex<HashMap<String, PendingAttachment>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingAttachmentInfo {
    pub token: String,
    pub filename: String,
    pub size: u64,
}

impl PendingAttachments {
    pub(crate) fn stage_path(&self, path: &Path) -> Result<PendingAttachmentInfo, CommandError> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| CommandError {
            code: "invalid_item",
            message: "could not read that file".into(),
        })?;
        if !meta.file_type().is_file() {
            return Err(CommandError {
                code: "invalid_item",
                message: "only regular files can be attached".into(),
            });
        }
        let size = meta.len();
        if size > MAX_ATTACHMENT_BYTES {
            return Err(CommandError {
                code: "invalid_item",
                message: "attachment exceeds 10 MiB limit".into(),
            });
        }
        let raw_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("attachment");
        let filename = sanitize_filename(raw_name)?;
        let mut raw_token = [0u8; 16];
        getrandom::fill(&mut raw_token).map_err(|_| CommandError {
            code: "io",
            message: "randomness unavailable".into(),
        })?;
        let token: String = raw_token.iter().map(|b| format!("{b:02x}")).collect();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_PENDING_ATTACHMENTS {
            return Err(CommandError {
                code: "invalid_item",
                message: "too many staged files; save or cancel the editor first".into(),
            });
        }
        map.insert(
            token.clone(),
            PendingAttachment {
                path: path.to_path_buf(),
                filename: filename.clone(),
            },
        );
        Ok(PendingAttachmentInfo {
            token,
            filename,
            size,
        })
    }

    pub(crate) fn resolve(
        &self,
        tokens: &[String],
    ) -> Result<Vec<PendingAttachment>, CommandError> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = HashSet::with_capacity(tokens.len());
        let mut out = Vec::with_capacity(tokens.len());
        for token in tokens {
            if !seen.insert(token.as_str()) {
                return Err(CommandError {
                    code: "invalid_item",
                    message: "duplicate staged attachment token".into(),
                });
            }
            let Some(staged) = map.get(token) else {
                return Err(CommandError {
                    code: "invalid_item",
                    message: "a staged attachment is no longer available; pick it again".into(),
                });
            };
            out.push(staged.clone());
        }
        Ok(out)
    }

    pub(crate) fn consume(&self, tokens: &[String]) {
        if tokens.is_empty() {
            return;
        }
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for token in tokens {
            map.remove(token);
        }
    }

    pub(crate) fn discard(&self, token: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
    }

    pub(crate) fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachedResult {
    pub attachment: AttachmentSummary,
    pub revision: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAttachment {
    pub filename: String,
    pub bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentStorageInfo {
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub max_file_bytes: u64,
}

fn locked() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

fn dialog<R: Runtime>(app: &AppHandle<R>) -> FileDialogBuilder<R> {
    let mut dialog = app.dialog().file();
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog
}

async fn chosen(
    show: impl FnOnce(Box<dyn FnOnce(Option<tauri_plugin_dialog::FilePath>) + Send>),
) -> Option<PathBuf> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    show(Box::new(move |path| {
        let _ = sender.send(path);
    }));
    receiver.await.ok().flatten()?.into_path().ok()
}

/// Opens the native file picker and stages a regular file (`<= 10 MiB`) under
/// an opaque token so the New/Edit Item editor can commit it atomically on Save
/// without exposing filesystem paths to the WebView. Returns `None` if cancelled.
#[tauri::command]
pub async fn pick_pending_attachment<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<PendingAttachmentInfo>, CommandError> {
    let slot = state.active_slot();
    {
        let vault = slot.vault.lock().await;
        if !vault.as_ref().is_some_and(|v| v.is_unlocked()) {
            return Err(locked());
        }
    }
    let ask = dialog(&app).set_title("Attach a file (up to 10 MiB)");
    let Some(path) = chosen(|answer| ask.pick_file(answer)).await else {
        return Ok(None);
    };
    let info = slot.pending_attachments.stage_path(&path)?;
    Ok(Some(info))
}

/// Discards one staged editor attachment token.
#[tauri::command]
pub fn discard_pending_attachment(token: String, state: tauri::State<'_, AppState>) {
    state.active_slot().pending_attachments.discard(&token);
}

/// Clears all staged editor attachment tokens (e.g. when the editor closes).
#[tauri::command]
pub fn clear_pending_attachments(state: tauri::State<'_, AppState>) {
    state.active_slot().pending_attachments.clear();
}

/// Opens the native file picker and attaches the chosen file (`<= 10 MiB`) to
/// `item_id` at `expected_revision`. Returns `None` if the owner cancelled.
#[tauri::command]
pub async fn attach_file<R: Runtime>(
    item_id: String,
    expected_revision: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<AttachedResult>, CommandError> {
    let slot = state.active_slot();
    {
        let vault = slot.vault.lock().await;
        if !vault.as_ref().is_some_and(|v| v.is_unlocked()) {
            return Err(locked());
        }
    }
    let ask = dialog(&app).set_title("Attach a file (up to 10 MiB)");
    let Some(path) = chosen(|answer| ask.pick_file(answer)).await else {
        return Ok(None);
    };
    let attached = attach_from_path_in_slot(&slot, &item_id, &expected_revision, &path).await?;
    network::schedule_sync_slot(&app, &slot);
    Ok(Some(attached))
}

#[cfg(test)]
pub(crate) async fn attach_from_path(
    state: &AppState,
    item_id: &str,
    expected_revision: &str,
    source_path: &Path,
) -> Result<AttachedResult, CommandError> {
    attach_from_path_in_slot(
        &state.active_slot(),
        item_id,
        expected_revision,
        source_path,
    )
    .await
}

pub(crate) async fn attach_from_path_in_slot(
    slot: &VaultSlot,
    item_id: &str,
    expected_revision: &str,
    source_path: &Path,
) -> Result<AttachedResult, CommandError> {
    let mut vault = slot.vault.lock().await;
    let vault = vault
        .as_mut()
        .filter(|v| v.is_unlocked())
        .ok_or_else(locked)?;
    let mime = guess_mime_from_path(source_path);
    let (desc, info) = vault.attach_file(item_id, expected_revision, source_path, None, mime)?;
    slot.rows_seen.keep_up(vault);
    Ok(AttachedResult {
        attachment: desc.summary(true, false),
        revision: info.revision,
    })
}

/// Opens the native save dialog and streams a verified, decrypted copy of
/// `attachment_id` directly to the owner-chosen path (`0600`, never overwriting).
/// Returns `None` if cancelled.
#[tauri::command]
pub async fn save_attachment<R: Runtime>(
    item_id: String,
    attachment_id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<Option<SavedAttachment>, CommandError> {
    let slot = state.active_slot();
    let filename = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|v| v.is_unlocked())
            .ok_or_else(locked)?;
        let summaries = vault.attachment_summaries(&item_id)?;
        let found = summaries
            .into_iter()
            .find(|a| a.id == attachment_id)
            .ok_or_else(|| CommandError {
                code: "not_found",
                message: "attachment not found".into(),
            })?;
        if !found.available_locally {
            return Err(CommandError {
                code: "not_available",
                message: "this attachment is not stored on this device yet; sync with a device that holds it".into(),
            });
        }
        found.filename
    };
    let mut ask = dialog(&app)
        .set_title("Save an unencrypted copy")
        .set_file_name(&filename);
    if let Some(downloads) = dirs::download_dir().or_else(dirs::document_dir) {
        ask = ask.set_directory(downloads);
    }
    let Some(dest_path) = chosen(|answer| ask.save_file(answer)).await else {
        return Ok(None);
    };
    let saved =
        save_to_path_in_slot(&slot, &item_id, &attachment_id, &filename, &dest_path).await?;
    Ok(Some(saved))
}

#[cfg(test)]
pub(crate) async fn save_to_path(
    state: &AppState,
    item_id: &str,
    attachment_id: &str,
    filename: &str,
    dest_path: &Path,
) -> Result<SavedAttachment, CommandError> {
    save_to_path_in_slot(
        &state.active_slot(),
        item_id,
        attachment_id,
        filename,
        dest_path,
    )
    .await
}

pub(crate) async fn save_to_path_in_slot(
    slot: &VaultSlot,
    item_id: &str,
    attachment_id: &str,
    filename: &str,
    dest_path: &Path,
) -> Result<SavedAttachment, CommandError> {
    let vault = slot.vault.lock().await;
    let vault = vault
        .as_ref()
        .filter(|v| v.is_unlocked())
        .ok_or_else(locked)?;
    let bytes = vault
        .export_attachment_to_file(item_id, attachment_id, dest_path)
        .map_err(|error| match error {
            osm_vault_core::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                CommandError {
                    code: "exists",
                    message:
                        "a file of that name already exists; choose a new name to avoid overwriting"
                            .into(),
                }
            }
            other => other.into(),
        })?;
    Ok(SavedAttachment {
        filename: filename.to_owned(),
        bytes,
    })
}

/// Copies a small valid UTF-8 text attachment (`<= 64 KiB`) directly to the
/// concealed 30-second auto-clearing OS clipboard without returning plaintext
/// to the WebView.
#[tauri::command]
pub async fn copy_attachment_text<R: Runtime>(
    item_id: String,
    attachment_id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let text = {
        let vault = slot.vault.lock().await;
        let vault = vault
            .as_ref()
            .filter(|v| v.is_unlocked())
            .ok_or_else(locked)?;
        vault.read_attachment_text(&item_id, &attachment_id)?
    };
    copy_for_a_while(&app, text).await
}

/// Removes an attachment from `item_id`, runs local GC to reclaim disk quota,
/// schedules sync, and returns the new revision ID.
#[tauri::command]
pub async fn remove_attachment<R: Runtime>(
    item_id: String,
    expected_revision: String,
    attachment_id: String,
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<String, CommandError> {
    let slot = state.active_slot();
    let revision = {
        let mut vault = slot.vault.lock().await;
        let vault = vault
            .as_mut()
            .filter(|v| v.is_unlocked())
            .ok_or_else(locked)?;
        let info = vault.remove_attachment(&item_id, &expected_revision, &attachment_id)?;
        slot.rows_seen.keep_up(vault);
        info.revision
    };
    network::schedule_sync_slot(&app, &slot);
    Ok(revision)
}

/// Returns current encrypted attachment disk usage and configured limits.
#[tauri::command]
pub async fn attachment_storage_bytes(
    state: tauri::State<'_, AppState>,
) -> Result<AttachmentStorageInfo, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let vault = vault
        .as_ref()
        .filter(|v| v.is_unlocked())
        .ok_or_else(locked)?;
    Ok(AttachmentStorageInfo {
        used_bytes: vault.attachment_storage_bytes()?,
        max_bytes: MAX_VAULT_ATTACHMENT_BYTES,
        max_file_bytes: MAX_ATTACHMENT_BYTES,
    })
}

pub(crate) fn guess_mime_from_path(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => Some("application/pdf"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "txt" | "md" | "log" | "env" | "ini" | "cfg" | "conf" | "lic" | "ovpn" | "wg" => {
            Some("text/plain")
        }
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "yaml" | "yml" => Some("application/yaml"),
        "xml" => Some("application/xml"),
        "pem" | "crt" | "cer" | "csr" | "key" | "pub" => Some("application/x-pem-file"),
        "asc" | "gpg" => Some("application/pgp-keys"),
        "p12" | "pfx" => Some("application/x-pkcs12"),
        "zip" => Some("application/zip"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use osm_vault_core::{
        attachment::{MAX_ATTACHMENT_BYTES, MAX_VAULT_ATTACHMENT_BYTES},
        Item, ItemKind, Vault,
    };

    use super::*;
    use crate::{network_tests::PASSWORD, TestClipboard};

    fn mock_app_with_clipboard(
        vault: Vault,
        path: PathBuf,
    ) -> tauri::App<tauri::test::MockRuntime> {
        let network =
            crate::network::Network::open(&path, Arc::new(osm_vault_peer::NoKeystore)).unwrap();
        let browser = crate::browser::Browser::open(&path);
        let rows_seen = crate::rows_seen::Checkpoint::new(Arc::new(
            crate::rows_seen::MemoryRowsSeen::default(),
        ));
        tauri::test::mock_builder()
            .manage(TestClipboard::default())
            .manage(AppState::for_single_slot_test(
                Some(vault),
                path,
                network,
                browser,
                rows_seen,
                crate::biometric::BiometricUnlock::disabled_for_tests(),
            ))
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap()
    }

    #[tokio::test]
    async fn desktop_attachment_commands_enforce_lock_no_overwrite_clipboard_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (mut vault, _) = Vault::create(&path, PASSWORD).unwrap();

        let mut note = Item::new("Recovery kit");
        note.kind = ItemKind::SecureNote;
        let item_id = note.id.clone();
        let rev0 = vault.put(note).unwrap().revision;
        vault.lock();

        let src_dir = tempfile::tempdir().unwrap();
        let txt_path = src_dir.path().join("recovery-codes.txt");
        std::fs::write(&txt_path, b"alpha-1111\nbeta-2222\n").unwrap();
        let pdf_path = src_dir.path().join("passport.pdf");
        std::fs::write(&pdf_path, b"%PDF-1.7\n\x00\x01\x02binary-payload").unwrap();

        let app = mock_app_with_clipboard(vault, path);
        let state = app.state::<AppState>();

        // Vault mutex must be released before clipboard dispatch.
        let vault_ref = state.active_slot().vault.clone();
        let dispatches = Arc::new(AtomicUsize::new(0));
        let dispatches_clone = dispatches.clone();
        app.state::<TestClipboard>().set_on_copy(move |_| {
            assert!(
                vault_ref.try_lock().is_ok(),
                "vault lock must not be held during clipboard dispatch"
            );
            dispatches_clone.fetch_add(1, Ordering::SeqCst);
        });

        // Locked refusals.
        assert_eq!(
            attach_from_path(&state, &item_id, &rev0, &txt_path)
                .await
                .unwrap_err()
                .code,
            "locked"
        );
        assert_eq!(
            attachment_storage_bytes(state.clone())
                .await
                .unwrap_err()
                .code,
            "locked"
        );
        assert_eq!(
            copy_attachment_text(
                item_id.clone(),
                "missing".into(),
                state.clone(),
                app.handle().clone()
            )
            .await
            .unwrap_err()
            .code,
            "locked"
        );

        // Unlock.
        state
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock(PASSWORD)
            .unwrap();

        // Attach UTF-8 text file.
        let attached_txt = attach_from_path(&state, &item_id, &rev0, &txt_path)
            .await
            .unwrap();
        assert_eq!(attached_txt.attachment.filename, "recovery-codes.txt");
        assert_eq!(
            attached_txt.attachment.mime_type.as_deref(),
            Some("text/plain")
        );
        assert!(attached_txt.attachment.copyable_text);
        assert!(attached_txt.attachment.available_locally);

        // Attach binary PDF.
        let attached_pdf = attach_from_path(&state, &item_id, &attached_txt.revision, &pdf_path)
            .await
            .unwrap();
        assert_eq!(attached_pdf.attachment.filename, "passport.pdf");
        assert_eq!(
            attached_pdf.attachment.mime_type.as_deref(),
            Some("application/pdf")
        );
        assert!(!attached_pdf.attachment.copyable_text);

        let storage = attachment_storage_bytes(state.clone()).await.unwrap();
        assert!(storage.used_bytes > 0);
        assert_eq!(storage.max_bytes, MAX_VAULT_ATTACHMENT_BYTES);
        assert_eq!(storage.max_file_bytes, MAX_ATTACHMENT_BYTES);

        // Copy text attachment -> concealed clipboard with lock dropped.
        copy_attachment_text(
            item_id.clone(),
            attached_txt.attachment.id.clone(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
        assert_eq!(
            app.state::<TestClipboard>().copied(),
            vec!["alpha-1111\nbeta-2222\n"]
        );

        // Binary attachment refuses clipboard copy.
        let bin_err = copy_attachment_text(
            item_id.clone(),
            attached_pdf.attachment.id.clone(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(bin_err.code, "invalid_item");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);

        // Save copy writes exact bytes and refuses overwrite.
        let out_dir = tempfile::tempdir().unwrap();
        let saved_path = out_dir.path().join("passport-copy.pdf");
        let saved = save_to_path(
            &state,
            &item_id,
            &attached_pdf.attachment.id,
            &attached_pdf.attachment.filename,
            &saved_path,
        )
        .await
        .unwrap();
        assert_eq!(saved.filename, "passport.pdf");
        assert_eq!(
            std::fs::read(&saved_path).unwrap(),
            b"%PDF-1.7\n\x00\x01\x02binary-payload"
        );
        let overwrite_err = save_to_path(
            &state,
            &item_id,
            &attached_pdf.attachment.id,
            &attached_pdf.attachment.filename,
            &saved_path,
        )
        .await
        .unwrap_err();
        assert_eq!(overwrite_err.code, "exists");

        // Remove both attachments and verify GC frees storage.
        let rev_after_txt = remove_attachment(
            item_id.clone(),
            attached_pdf.revision.clone(),
            attached_txt.attachment.id.clone(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        let _rev_after_pdf = remove_attachment(
            item_id.clone(),
            rev_after_txt,
            attached_pdf.attachment.id.clone(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        let storage_after = attachment_storage_bytes(state.clone()).await.unwrap();
        assert_eq!(storage_after.used_bytes, 0);
    }

    #[tokio::test]
    async fn editor_pending_attachments_stage_commit_remove_and_clear_on_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        let (vault, _) = Vault::create(&path, PASSWORD).unwrap();
        let app = mock_app_with_clipboard(vault, path);
        let state = app.state::<AppState>();

        let src_dir = tempfile::tempdir().unwrap();
        let file_a = src_dir.path().join("ssh-key.pub");
        let file_b = src_dir.path().join("backup-codes.txt");
        let too_big = src_dir.path().join("huge.bin");
        std::fs::write(&file_a, b"ssh-ed25519 AAAAC3Nza test@local\n").unwrap();
        std::fs::write(&file_b, b"1111-2222\n3333-4444\n").unwrap();
        std::fs::write(&too_big, vec![0xCD; (MAX_ATTACHMENT_BYTES + 1) as usize]).unwrap();

        let slot = state.active_slot();

        // Oversized file is refused at pick time.
        assert_eq!(
            slot.pending_attachments
                .stage_path(&too_big)
                .unwrap_err()
                .code,
            "invalid_item"
        );

        #[cfg(unix)]
        {
            let sym = src_dir.path().join("link.txt");
            std::os::unix::fs::symlink(&file_a, &sym).unwrap();
            assert_eq!(
                slot.pending_attachments.stage_path(&sym).unwrap_err().code,
                "invalid_item"
            );
        }

        // Stage file_a and create a new item atomically with it.
        let staged_a = slot.pending_attachments.stage_path(&file_a).unwrap();
        assert_eq!(staged_a.filename, "ssh-key.pub");
        assert_eq!(slot.pending_attachments.len(), 1);

        let created = crate::create_entry(
            serde_json::from_value(serde_json::json!({
                "title": "SSH Keys",
                "kind": "secure_note",
                "username": "",
                "url": "",
                "notes": "Main laptop key",
                "favorite": false,
                "pendingAttachments": [staged_a.token],
            }))
            .unwrap(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        assert_eq!(created.attachments, 1);
        assert_eq!(slot.pending_attachments.len(), 0);

        let detail = crate::get_entry(created.id.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(detail.attachments.len(), 1);
        assert_eq!(detail.attachments[0].filename, "ssh-key.pub");
        let att_a_id = detail.attachments[0].id.clone();

        // Stage file_b and edit the item: remove att_a and attach file_b in one commit.
        let staged_b = slot.pending_attachments.stage_path(&file_b).unwrap();
        let updated = crate::update_entry(
            created.id.clone(),
            detail.revision.clone(),
            serde_json::from_value(serde_json::json!({
                "title": "SSH & Backup Codes",
                "kind": "secure_note",
                "username": "",
                "url": "",
                "notes": "Rotated",
                "favorite": true,
                "pendingAttachments": [staged_b.token],
                "removeAttachments": [att_a_id],
            }))
            .unwrap(),
            state.clone(),
            app.handle().clone(),
        )
        .await
        .unwrap();
        assert_eq!(updated.attachments, 1);
        assert_eq!(slot.pending_attachments.len(), 0);

        let detail2 = crate::get_entry(created.id.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(detail2.attachments.len(), 1);
        assert_eq!(detail2.attachments[0].filename, "backup-codes.txt");

        // Locking clears any leftover staged tokens.
        let _staged_leftover = slot.pending_attachments.stage_path(&file_a).unwrap();
        assert_eq!(slot.pending_attachments.len(), 1);
        crate::lock_everything_state(&state).await;
        assert_eq!(slot.pending_attachments.len(), 0);
    }
}
