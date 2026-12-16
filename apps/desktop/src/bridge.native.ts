// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Native-only Tauri IPC bridge bundled into production desktop builds
// (`OSM_NATIVE_ONLY=1` / `npm run build:native`). Contains no browser preview
// sample data, mock state, or URL query parameter switches (CWE-489).
import { invoke as tauriInvoke, isTauri, type InvokeArgs } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";
import type { ArchiveInfo, AttachedResult, AttachmentStorageInfo, BackupAge, BiometricUnlockStatus, BreachCheckResult, BrowserStatus, DeletedEntry, DesktopBridge, DevicesInfo, DownloadedUpdate, EntryDetail, ExportedCxf, FillAsked, HeldChange, HistoryEntry, ImportSummary, PasswordHealth, PendingAttachment, SavedAttachment, Settings, SshAgentStatus, SshKeyAlgorithm, SshKeyImportResult, SshKeyUpdateResult, SshSignAsked, SyncStatus, TotpCode, TransferItemResult, UpdateCheck, VaultEntry, VaultSlotSummary, VerifiedBackup, VersionSummary } from "./types";

type Invoke = (cmd: string, args?: unknown) => Promise<unknown>;
type Listen = (event: string, handler: (event: { payload: unknown }) => void) => Promise<() => void>;
type TauriGlobal = { __TAURI__?: { core?: { invoke?: Invoke }; event?: { listen?: Listen } } };

function native(): Invoke | undefined {
  if (isTauri()) return (cmd, args) => tauriInvoke(cmd, args as InvokeArgs);
  return (globalThis as TauriGlobal).__TAURI__?.core?.invoke;
}

async function call<T>(cmd: string, args?: unknown): Promise<T> {
  const invoke = native();
  if (!invoke) throw new Error("native_bridge_unavailable");
  return (await invoke(cmd, args)) as T;
}

export function hasNativeBridge(): boolean {
  return Boolean(native());
}

export function previewHasDevices(): boolean {
  return false;
}

export function previewHasBackup(): boolean {
  return false;
}

/** Strictly monotonic integer turn ordering out-of-order `lock_when_idle` IPC calls. */
let handOverTurn = 0;

export const bridge: DesktopBridge = {
  async status() {
    return String(await call("vault_status")) as "missing" | "locked" | "unlocked";
  },
  listEntries: () => call<VaultEntry[]>("list_entries"),
  passwordHealth: () => call<PasswordHealth>("password_health"),
  checkBreachedPasswords: () => call<BreachCheckResult>("check_breached_passwords"),
  async lock() {
    await call("lock_vault");
  },
  async lockWhenIdle(milliseconds) {
    handOverTurn += 1;
    await call("lock_when_idle", { milliseconds, turn: handOverTurn });
  },
  async unlock(password) {
    await call("unlock_vault", { password });
  },
  async createVault(password) {
    return String(await call("create_vault", { password }));
  },
  async generatePassword(choice) {
    return String(await call("generate_password", { choice }));
  },
  copyGenerated: (value) => call<void>("copy_generated", { value }),
  copyInvitation: (code) => call<void>("copy_invitation", { code }),
  copyTotp: (id) => call<void>("copy_totp", { id }),
  currentTotp: (id) => call<TotpCode>("current_totp", { id }),
  copyPassword: (id) => call<void>("copy_password", { id }),
  copyField: (id, name) => call<void>("copy_field", { id, name }),
  getEntry: (id) => call<EntryDetail>("get_entry", { id }),
  createEntry: (input) => call<VaultEntry>("create_entry", { input }),
  updateEntry: (id, expectedRevision, input) => call<VaultEntry>("update_entry", { id, expectedRevision, input }),
  removePasskey: (id, expectedRevision, rpId, credentialId) => call<VaultEntry>("remove_passkey", { id, expectedRevision, rpId, credentialId }),
  pickPendingAttachment: () => call<PendingAttachment | null>("pick_pending_attachment"),
  discardPendingAttachment: (token) => call<void>("discard_pending_attachment", { token }),
  clearPendingAttachments: () => call<void>("clear_pending_attachments"),
  attachFile: (itemId, expectedRevision) => call<AttachedResult | null>("attach_file", { itemId, expectedRevision }),
  saveAttachment: (itemId, attachmentId) => call<SavedAttachment | null>("save_attachment", { itemId, attachmentId }),
  copyAttachmentText: (itemId, attachmentId) => call<void>("copy_attachment_text", { itemId, attachmentId }),
  async removeAttachment(itemId, expectedRevision, attachmentId) {
    return String(await call("remove_attachment", { itemId, expectedRevision, attachmentId }));
  },
  attachmentStorageBytes: () => call<AttachmentStorageInfo>("attachment_storage_bytes"),
  deleteEntry: (id, expectedRevision) => call<void>("delete_entry", { id, expectedRevision }),
  listVersions: (id) => call<VersionSummary[]>("list_versions", { id }),
  listHeld: () => call<HeldChange[]>("list_held"),
  acceptHeld: (revision) => call<void>("accept_held", { revision }),
  discardHeld: (revision) => call<void>("discard_held", { revision }),
  syncStatus: () => call<SyncStatus>("sync_status"),
  devices: () => call<DevicesInfo>("devices"),
  setRelay: (code) => call<void>("set_relay", { code }),
  foundControlPlane: () => call("found_control_plane"),
  removeDevice: (device) => call<void>("remove_device", { device }),
  cancelEnrollment: () => call<void>("cancel_enrollment"),
  rotateVaultKey: () => call<number>("rotate_vault_key"),
  recoverVault: (password) => call("recover_vault", { password }),
  startupProblem: () => call<string | null>("startup_problem"),
  vaultProblem: () => call<string | null>("vault_problem"),
  putUnreadableAway: () => call<string>("put_unreadable_away"),
  saveBackup: () => call("save_backup"),
  verifyBackup: (recoveryKey) => call<VerifiedBackup | null>("verify_backup", { recoveryKey: recoveryKey ?? null }),
  exportFidoCxf: (currentPassword, includePasskeys) => call<ExportedCxf | null>("export_fido_cxf", { currentPassword, includePasskeys }),
  backupAge: () => call<BackupAge>("backup_age"),
  chooseBackup: () => call("choose_backup"),
  restoreBackup: (recoveryKey, password) => call("restore_backup", { recoveryKey, password }),
  resetPassword: (recoveryKey, newPassword) => call<void>("reset_password", { recoveryKey, newPassword }),
  changePassword: (currentPassword, newPassword) => call<void>("change_password", { currentPassword, newPassword }),
  resetDevice: () => call<string>("reset_device"),
  leaveVault: (password) => call<string>("leave_vault", { password }),
  async recoveryStatus() {
    return Boolean(await call("recovery_status"));
  },
  pendingRecoveryKey: () => call<string | null>("pending_recovery_key"),
  confirmRecoveryKey: () => call<void>("confirm_recovery_key"),
  async rowsChanged() {
    return Boolean(await call("rows_changed"));
  },
  async rowsUnchecked() {
    return Boolean(await call("rows_unchecked"));
  },
  confirmRowsChanged: () => call<void>("confirm_rows_changed"),
  enableRecovery: (recoveryKey) => call<void>("enable_recovery", { recoveryKey }),
  syncNow: () => call<void>("sync_now"),
  listArchives: () => call<ArchiveInfo[]>("list_archives"),
  openArchive: (name, password) => call("open_archive", { name, password }),
  copyFromArchive: (id) => call("copy_from_archive", { id }),
  closeArchive: () => call<void>("close_archive"),
  deleteArchive: (name) => call<void>("delete_archive", { name }),
  fillRequest: () => call<FillAsked | null>("fill_request"),
  async approveFill(requestId, itemId, session, slotId) {
    return Boolean(await call("approve_fill", { requestId, itemId, session, slotId: slotId ?? null }));
  },
  async approveFillOther(requestId, itemId, session, slotId) {
    return Boolean(await call("approve_fill_other", { requestId, itemId, session, slotId: slotId ?? null }));
  },
  approveNewLogin: (requestId, session, title, username, password, slotId) =>
    call<string>("approve_new_login", { requestId, session, title, username, password, slotId: slotId ?? null }),
  approveUpdatePassword: (requestId, itemId, session, password, slotId) =>
    call<void>("approve_update_password", { requestId, itemId, session, password, slotId: slotId ?? null }),
  approveSaveNew: (requestId, session, title, username, slotId) =>
    call<string>("approve_save_new", { requestId, session, title, username, slotId: slotId ?? null }),
  approveSaveUpdate: (requestId, itemId, session, slotId) =>
    call<void>("approve_save_update", { requestId, itemId, session, slotId: slotId ?? null }),
  approveCard: (requestId, itemId, session, slotId) =>
    call<void>("approve_card", { requestId, itemId, session, slotId: slotId ?? null }),
  approveIdentity: (requestId, itemId, session, slotId) =>
    call<void>("approve_identity", { requestId, itemId, session, slotId: slotId ?? null }),
  approvePasskey: (requestId, session, choice) =>
    call<void>("approve_passkey", {
      requestId,
      session: choice.session ?? session,
      into: choice.into ?? null,
      itemId: choice.itemId ?? null,
      credentialId: choice.credentialId ?? null,
      password: choice.password ?? null,
      ownerCheck: Boolean(choice.ownerCheck),
      slotId: choice.slotId ?? null,
    }),
  listVaultSlots: () => call<VaultSlotSummary[]>("list_vault_slots"),
  selectVaultSlot: (slotId) => call<VaultSlotSummary[]>("select_vault_slot", { slotId }),
  createVaultSlot: (name, badgeColor) => call<VaultSlotSummary>("create_vault_slot", { name, badgeColor: badgeColor ?? null }),
  renameVaultSlot: (slotId, name, badgeColor) => call<VaultSlotSummary>("rename_vault_slot", { slotId, name, badgeColor: badgeColor ?? null }),
  removeVaultSlot: (slotId, keepArchive) => call<VaultSlotSummary[]>("remove_vault_slot", { slotId, keepArchive }),
  lockVaultSlot: (slotId) => call<VaultSlotSummary[]>("lock_vault_slot", { slotId }),
  lockAllVaults: () => call<VaultSlotSummary[]>("lock_all_vaults"),
  copyOrMoveItemToVault: (sourceSlotId, destSlotId, itemId, expectedRevision, moveItem) =>
    call<TransferItemResult>("copy_or_move_item_to_vault", { sourceSlotId, destSlotId, itemId, expectedRevision, moveItem }),
  useBrowserPasskey: (requestId) => call<void>("use_browser_passkey", { requestId }),
  denyFill: (requestId) => call<void>("deny_fill", { requestId }),
  browserStatus: () => call<BrowserStatus>("browser_status"),
  connectBrowser: (browser) => call<BrowserStatus>("connect_browser", { browser }),
  disconnectBrowser: (browser) => call<BrowserStatus>("disconnect_browser", { browser }),
  startInvite: (votes, away) => call("start_invite", { votes, away: away ?? false }),
  confirmInvite: (accept) => call<void>("confirm_invite", { accept }),
  cancelInvite: () => call<void>("cancel_invite"),
  joinStart: (code) => call("join_start", { code }),
  joinFinish: (password) => call<void>("join_finish", { password: password ?? null }),
  cancelJoin: () => call<void>("cancel_join"),
  itemHistory: (id) => call<HistoryEntry[]>("item_history", { id }),
  deletedEntries: () => call<DeletedEntry[]>("deleted_entries"),
  restoreEntry: (id, revision, heads) => call<VaultEntry>("restore_entry", { id, revision, heads }),
  dismissDeletedEntry: (id, heads) => call<void>("dismiss_deleted_entry", { id, heads }),
  emptyTrash: () => call<number>("empty_trash"),
  chooseImport: (format) => call<ImportSummary | null>("choose_import", { format }),
  chooseKdbxImport: () => call<string | null>("choose_kdbx_import"),
  chooseKdbxKeyfile: () => call<string | null>("choose_kdbx_keyfile"),
  clearKdbxKeyfile: () => call<void>("clear_kdbx_keyfile"),
  unlockKdbxImport: (password) => call<ImportSummary>("unlock_kdbx_import", { password }),
  confirmImport: () => call<number>("confirm_import"),
  cancelImport: () => call<void>("cancel_import"),
  settings: () => call<Settings>("settings"),
  setAutoLock: (minutes) => call<Settings>("set_auto_lock", { minutes }),
  setGenerator: (choice) => call<Settings>("set_generator", { choice }),
  setCopyTotpOnFill: (enabled) => call<Settings>("set_copy_totp_on_fill", { enabled }),
  setCheckUpdatesPeriodically: (enabled) => call<Settings>("set_check_updates_periodically", { enabled }),
  biometricUnlockStatus: () => call<BiometricUnlockStatus>("biometric_unlock_status"),
  enableBiometricUnlock: (password) => call<BiometricUnlockStatus>("enable_biometric_unlock", { password }),
  disableBiometricUnlock: () => call<BiometricUnlockStatus>("disable_biometric_unlock"),
  unlockWithBiometrics: () => call<void>("unlock_with_biometrics"),
  async appVersion() {
    return String(await call("app_version"));
  },
  checkForUpdates: () => call<UpdateCheck>("check_for_updates"),
  downloadVerifiedUpdate: () => call<DownloadedUpdate>("download_and_verify_update"),
  openVerifiedUpdate: () => call<void>("lock_and_open_verified_update"),
  copyReleaseUrl: (url) => call<void>("copy_release_url", { url }),
  copyUpdateCommand: (kind) => call<void>("copy_update_command", { kind }),
  sshAgentStatus: () => call<SshAgentStatus>("ssh_agent_status"),
  setSshAgentEnabled: (enabled) => call<SshAgentStatus>("set_ssh_agent_enabled", { enabled }),
  sshSignRequest: () => call<SshSignAsked | null>("ssh_sign_request"),
  approveSshSign: (requestId, allowForTenMinutes) => call<void>("approve_ssh_sign", { requestId, allowForTenMinutes }),
  denySshSign: (requestId) => call<void>("deny_ssh_sign", { requestId }),
  copySshAgentConfig: () => call<void>("copy_ssh_agent_config"),
  copySshPublicKey: (id) => call<void>("copy_ssh_public_key", { id }),
  generateSshKey: (id, expectedRevision, algorithm: SshKeyAlgorithm, comment: string) =>
    call<SshKeyUpdateResult>("generate_ssh_key", { id, expectedRevision, algorithm, comment }),
  importSshKey: (id, expectedRevision, comment) =>
    call<SshKeyImportResult | null>("import_ssh_key", { id, expectedRevision, comment }),
  completeSshKeyImport: (passphrase) =>
    call<SshKeyUpdateResult>("complete_ssh_key_import", { passphrase }),
  cancelSshKeyImport: () => call<void>("cancel_ssh_key_import"),
  async removeSshKey(id, expectedRevision) {
    return String(await call("remove_ssh_key", { id, expectedRevision }));
  },
  async listen(event, handler) {
    if (isTauri()) return tauriListen(event, (message) => handler(message.payload as never));
    const listen = (globalThis as TauriGlobal).__TAURI__?.event?.listen;
    if (!listen) return () => {};
    return listen(event, (message) => handler(message.payload as never));
  },
  resolveEntry: (id, keepRevision, heads) => call<void>("resolve_entry", { id, keepRevision, heads }),
};
