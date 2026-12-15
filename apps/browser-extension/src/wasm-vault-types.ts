// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// TypeScript definitions matching the wasm-bindgen exports of
// `crates/wasm-vault/src/lib.rs` so the extension typechecks and tests even
// when `target/wasm-vault-pkg-web` has not been built.

export interface WasmVaultDisposable {
  free(): void;
}

export type ItemKind = "login" | "secure_note" | "identity" | "card";

export interface ItemSummaryDto {
  id: string;
  title: string;
  kind: ItemKind;
  username: string;
  url: string;
  favorite: boolean;
  tags: string[];
  revision: string;
  conflict: boolean;
  cardEnding: string | null;
  brand: string | null;
  passkeys: number;
  attachments?: number;
  hasSshKey?: boolean;
  hasTotp: boolean;
}

export interface CardDetailDto {
  cardholder: string;
  expiryMonth: string;
  expiryYear: string;
  brand: string | null;
  numberEnding: string | null;
  hasNumber: boolean;
  hasSecurityCode: boolean;
}

export interface IdentityDetailDto {
  titlePrefix: string;
  firstName: string;
  middleName: string;
  lastName: string;
  company: string;
  email: string;
  phone: string;
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  hasSsn: boolean;
  hasPassportNumber: boolean;
  hasLicenseNumber: boolean;
}

export interface PasskeySummaryDto {
  credentialId: string;
  rpId: string;
  userName: string;
  userDisplayName: string;
  createdAt: number;
}

/** Track 2 standalone browser vaults display attachment metadata only (never keys or file bytes). */
export interface AttachmentMetadataDto {
  id: string;
  filename: string;
  mimeType: string | null;
  plaintextSize: number;
  createdAt: number;
}

/** Non-secret SSH key metadata only (private key stays strictly in Rust; ADR-0006). */
export interface SshKeySummaryDto {
  algorithm: "ed25519" | "ecdsa_p256";
  keyType: string;
  publicKey: string;
  fingerprint: string;
  comment: string;
  createdAt: number;
}

export interface ItemDetailDto {
  id: string;
  revision: string;
  conflict: boolean;
  title: string;
  kind: ItemKind;
  username: string;
  url: string;
  notes: string;
  favorite: boolean;
  tags: string[];
  hasPassword: boolean;
  hasTotp: boolean;
  card: CardDetailDto | null;
  identity: IdentityDetailDto | null;
  customFieldNames: string[];
  passkeys: PasskeySummaryDto[];
  attachments?: AttachmentMetadataDto[];
  sshKey?: SshKeySummaryDto | null;
}

export interface WebAuthnPrfDescriptorDto {
  credentialId: string;
  salt: string;
}

export interface FillCredentialsDto {
  username: string;
  password: string;
}

export interface StandaloneCardFillDto {
  cardholder: string;
  number: string;
  expiryMonth: string;
  expiryYear: string;
  securityCode: string;
}

export interface StandaloneIdentityFillDto {
  fullName: string;
  titlePrefix: string;
  firstName: string;
  middleName: string;
  lastName: string;
  company: string;
  email: string;
  phone: string;
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
}

export interface TotpCodeDto {
  code: string;
  period: number;
  remainingSeconds: number;
}

export interface DeletedEntryDto {
  itemId: string;
  title: string;
  kind: ItemKind;
  username: string;
  url: string;
  restoreRevision: string;
  heads: string[];
  deletedAt: number | null;
}

export interface WeakItemDto {
  id: string;
  reasons: Array<"too_short" | "one_kind" | "common" | "holds_own_name">;
}

export interface HealthReportDto {
  weak: WeakItemDto[];
  reused: string[][];
}

export interface ImportWarningDto {
  row: number;
  message: string;
}

export interface ImportPreviewDto {
  itemCount: number;
  warnings: ImportWarningDto[];
}

export interface PasskeyCreateChoicesDto {
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  userVerificationRequired: boolean;
  alreadyExists: boolean;
  logins: ItemSummaryDto[];
}

export interface PasskeyOptionDto {
  itemId: string;
  title: string;
  credentialId: string;
  userName: string;
  userDisplayName: string;
}

export interface PasskeyGetChoicesDto {
  rpId: string;
  userVerificationRequired: boolean;
  passkeys: PasskeyOptionDto[];
}

export interface CxfExportOutDto {
  json: string;
  summary: {
    items: number;
    passkeys: number;
    skipped: number;
  };
}

export interface LearnerSyncOverviewDto {
  enrolled: boolean;
  removed: boolean;
  relayWsUrl: string | null;
  relayAddress: string | null;
  epoch: number;
  memberCount: number;
  peerCount: number;
  lastSyncedAt: number | null;
  deviceIdHex: string;
}

export interface JoinSessionStatusDto {
  stage:
    | "connecting_relay"
    | "dialing_inviter"
    | "pairing_handshake"
    | "awaiting_approval"
    | "enrolling"
    | "ready_to_finish"
    | "failed";
  sas: string | null;
  ownerConfirmed: boolean;
  grantReceived: boolean;
  enrolled: boolean;
  readyToFinish: boolean;
  epoch: number;
  memberCount: number;
  error: string | null;
}

export interface ReconcileReportDto {
  authorized: number;
  revoked: number;
  installed: number[];
  activated: number | null;
  released: number;
  awaitingKeys: number[];
  removed: boolean;
}

export interface StandaloneSyncReportDto {
  sent: number;
  received: number;
  duplicates: number;
  applied: number;
  quarantined: number;
  pending: number;
}

export interface LearnerSyncStatusDto {
  relayRegistered: boolean;
  controlHeartbeatReceived: boolean;
  peersDialed: boolean;
  peersTotal: number;
  peersSynced: number;
  peersUnreachable: number;
  peersRefused: number;
  activeSyncConns: number;
  done: boolean;
  removed: boolean;
  epoch: number;
  memberCount: number;
  reconcile: ReconcileReportDto;
  sync: StandaloneSyncReportDto;
  error: string | null;
}

export interface WasmActionBatchHandle extends WasmVaultDisposable {
  len(): number;
  is_empty(): boolean;
  kind(idx: number): string;
  socket_id(idx: number): number;
  bytes(idx: number): Uint8Array;
}

export interface WasmLearnerJoinSessionHandle extends WasmVaultDisposable {
  relay_ws_url(): string;
  take_initial_actions(): WasmActionBatchHandle;
  on_socket_bytes(socket_id: number, bytes: Uint8Array): WasmActionBatchHandle;
  on_socket_closed(socket_id: number): void;
  ping_relay(): WasmActionBatchHandle;
  confirm_sas(): void;
  status_json(): string;
  finish(password: string): WasmStandaloneVaultHandle;
  close_all(): WasmActionBatchHandle;
}

export interface WasmLearnerSyncSessionHandle extends WasmVaultDisposable {
  relay_ws_url(): string;
  take_initial_actions(): WasmActionBatchHandle;
  dial_peers(vault: WasmStandaloneVaultHandle): WasmActionBatchHandle;
  on_socket_bytes(vault: WasmStandaloneVaultHandle, socket_id: number, bytes: Uint8Array): WasmActionBatchHandle;
  on_socket_closed(socket_id: number): void;
  status_json(): string;
  save_state(vault: WasmStandaloneVaultHandle): void;
  close_all(): WasmActionBatchHandle;
}

export interface WasmVaultCreatedHandle extends WasmVaultDisposable {
  take_vault(): WasmStandaloneVaultHandle;
  recovery_key(): string;
  snapshot(): Uint8Array;
}

export interface WasmStandaloneVaultHandle extends WasmVaultDisposable {
  is_unlocked(): boolean;
  has_prf(): boolean;
  prf_descriptor_json(): string | undefined;
  unlock_with_password(password: string): void;
  unlock_with_recovery(recovery_key: string): void;
  unlock_with_prf(prf_output: Uint8Array): void;
  lock(): void;
  enable_prf(credential_id: string, salt: Uint8Array, prf_output: Uint8Array): void;
  disable_prf(): void;
  change_password(current_password: string, new_password: string): void;
  reset_password(recovery_key: string, new_password: string): void;
  unconfirmed_recovery_key(): string | undefined;
  confirm_recovery_key_stored(): void;
  export_snapshot(): Uint8Array;
  list_items_json(): string;
  search_items_json(query: string): string;
  get_item_detail_json(item_id: string): string;
  reveal_secret(item_id: string, field: string): string;
  put_item_json(draft_json: string): string;
  delete_item(item_id: string, expected_revision: string): string;
  history_json(item_id: string): string;
  deleted_items_json(): string;
  restore_version(item_id: string, revision_id: string, expected_heads_json: string): string;
  dismiss_deleted(item_id: string, heads_json: string): string;
  empty_trash(): number;
  totp_with_ttl_json(item_id: string): string;
  password_health_json(): string;
  logins_for_origin_json(origin: string): string;
  fill_login_json(item_id: string, origin: string, allow_mismatch: boolean): string;
  save_and_fill_login_json(title: string, username: string, password: string, origin: string): string;
  update_and_fill_password_json(item_id: string, new_password: string, origin: string): string;
  cards_json(): string;
  fill_card_json(item_id: string): string;
  identities_json(): string;
  fill_identity_json(item_id: string): string;
  inspect_passkey_create_json(origin: string, options_json: string): string;
  approve_passkey_create_json(origin: string, options_json: string, into_item_id: string | undefined, verified: boolean): string;
  inspect_passkey_get_json(origin: string, options_json: string): string;
  approve_passkey_get_json(origin: string, options_json: string, item_id: string, credential_id: string, verified: boolean): string;
  export_backup(): Uint8Array;
  export_fido_cxf(password: string, include_passkeys: boolean): string;
  preview_import_json(format: string, bytes: Uint8Array): string;
  confirm_import(): number;
  cancel_import(): void;
  learner_sync_overview_json(): string;
  set_learner_relay_ws_url(relay_ws_url: string): void;
}

export interface WasmVault {
  readonly WasmStandaloneVault: {
    create(password: string): WasmVaultCreatedHandle;
    from_snapshot(bytes: Uint8Array): WasmStandaloneVaultHandle;
    restore_backup(backup_bytes: Uint8Array, recovery_key: string, new_password: string): WasmStandaloneVaultHandle;
  };
  readonly WasmLearnerJoinSession: {
    start(invitation_code: string, relay_ws_url: string): WasmLearnerJoinSessionHandle;
  };
  readonly WasmLearnerSyncSession: {
    start(vault: WasmStandaloneVaultHandle): WasmLearnerSyncSessionHandle;
  };
  generate_password_json(policy_json: string): string;
  generate_passphrase_json(policy_json: string): string;
  random_bytes(len: number): Uint8Array;
  wasm_linear_memory_bytes(): bigint;
}

export interface WasmVaultModule extends WasmVault {
  readonly WASM_VAULT_AVAILABLE: boolean;
  default(module_or_path?: { module_or_path: RequestInfo | URL | Response | BufferSource | WebAssembly.Module }): Promise<unknown>;
}
