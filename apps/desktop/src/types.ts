// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
/** Why a password is called weak (`osm_vault_core::health::Weakness`). */
export type WeakReason = "too_short" | "one_kind" | "common" | "holds_own_name";
/** Which logins hold a weak password or share one: ids and reasons, never a password. */
export type PasswordHealth = { weak: { id: string; reasons: WeakReason[] }[]; reused: string[][] };

/** Opt-in HIBP k-Anonymity breach check result (ephemeral, memory-only; never passwords or hashes). */
export type BreachedLogin = { id: string; count: number };
export type BreachCheckResult = { breached: BreachedLogin[]; checkedLogins: number; truncated: boolean };

export type EntryKind = "login" | "secure_note" | "identity" | "card";

/** Ephemeral current TOTP code and countdown; the Base32 secret never leaves Rust. */
export type TotpCode = {
  code: string;
  period: number;
  remainingSeconds: number;
};

export type VaultEntry = {
  id: string;
  title: string;
  kind: EntryKind;
  username?: string;
  url?: string;
  favorite?: boolean;
  conflict?: boolean;
  revision?: string;
  /** For a card, the last four digits of its number: nothing else of it is sent here. */
  cardEnding?: string | null;
  /** For a card, its brand as stored, or else as its number names it. */
  brand?: string | null;
  /** How many passkeys a login holds. */
  passkeys?: number;
  /** How many encrypted file attachments this item holds. */
  attachments?: number;
  /** Whether this item holds an SSH key for the native SSH Agent (ADR-0006). */
  hasSshKey?: boolean;
  /** Owner-assigned tags for grouping and filtering. */
  tags?: string[];
};

/** Supported native SSH key algorithms (ADR-0006). */
export type SshKeyAlgorithm = "ed25519" | "ecdsa_p256";

/** Non-secret SSH key metadata; private key bytes never cross the bridge. */
export type SshKeySummary = {
  algorithm: SshKeyAlgorithm;
  keyType: string;
  publicKey: string;
  fingerprint: string;
  comment: string;
  createdAt: number;
};

/** Returned after generating or importing an SSH key onto an item. */
export type SshKeyUpdateResult = {
  sshKey: SshKeySummary;
  revision: string;
};

/** Returned by `importSshKey`: either saved immediately or staged in Rust RAM awaiting a passphrase. */
export type SshKeyImportResult =
  | ({ status: "imported" } & SshKeyUpdateResult)
  | { status: "needsPassphrase"; fileName: string };

/** Opt-in Desktop SSH Agent status for Settings (ADR-0006). */
export type SshAgentStatus = {
  enabled: boolean;
  running: boolean;
  socketPath: string;
  configSnippet: string;
  unlockedKeyCount: number;
  error: string | null;
};

/** Non-secret prompt shown in the Desktop modal on `SSH_AGENTC_SIGN_REQUEST`. */
export type SshSignAsked = {
  requestId: string;
  slotId: string;
  vaultName: string;
  vaultColor: string;
  itemId: string;
  itemTitle: string;
  algorithm: string;
  fingerprint: string;
  comment: string;
  operationKind: "userauth" | "sshsig" | "unknown";
  operationDetail: string;
  secondsLeft: number;
};

/** Non-secret metadata for an encrypted file attachment (never keys or file bytes). */
export type AttachmentSummary = {
  id: string;
  filename: string;
  mimeType: string | null;
  plaintextSize: number;
  createdAt: number;
  availableLocally: boolean;
  pruned: boolean;
  copyableText: boolean;
};

/** Non-secret attachment identity and size for conflict resolution display. */
export type AttachmentRef = {
  id: string;
  filename: string;
  plaintextSize: number;
};

export type AttachedResult = {
  attachment: AttachmentSummary;
  revision: string;
};

/** Opaque file reference staged in Rust while creating or editing an item (never a filesystem path). */
export type PendingAttachment = {
  token: string;
  filename: string;
  size: number;
};

export type SavedAttachment = {
  filename: string;
  bytes: number;
};

export type AttachmentStorageInfo = {
  usedBytes: number;
  maxBytes: number;
  maxFileBytes: number;
};

/** A login's passkey, by site and account: its key is never sent here. */
export type PasskeySummary = {
  credentialId: string;
  rpId: string;
  userName: string;
  userDisplayName: string;
  /** In seconds since 1970; 0 when not known. */
  createdAt: number;
};

/** Editable fields; the stored password and TOTP secret are never returned. */
export type EntryDetail = {
  id: string;
  title: string;
  kind: EntryKind;
  username: string;
  url: string;
  notes: string;
  favorite: boolean;
  hasPassword: boolean;
  hasTotp: boolean;
  /** The names of the item's other fields, beyond a card's or identity's structured fields; their values are copied, never sent here. */
  fields: string[];
  card?: CardDetail | null;
  identity?: IdentityDetail | null;
  passkeys?: PasskeySummary[];
  attachments?: AttachmentSummary[];
  sshKey?: SshKeySummary | null;
  tags: string[];
  revision: string;
};

/** An identity's fields. Sensitive government ID numbers are never sent here: only whether each is set. */
export type IdentityDetail = {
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
};

/** An identity's fields from the form. Government ID numbers omitted keep the stored values, and an empty one removes it. */
export type IdentityInput = {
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
  ssn?: string;
  passportNumber?: string;
  licenseNumber?: string;
};

/** A card's fields. Its number and security code are never sent here: only the number's last four digits, and whether each is set. */
export type CardDetail = {
  cardholder: string;
  expiryMonth: string;
  expiryYear: string;
  /** As stored; empty for none. */
  brand: string;
  numberEnding: string | null;
  hasNumber: boolean;
  hasSecurityCode: boolean;
};

/** A card's fields from the form. `number` and `securityCode` omitted keep the stored values, and an empty one removes it; `brand` omitted is the one the number names. */
export type CardInput = {
  cardholder: string;
  expiryMonth: string;
  expiryYear: string;
  brand?: string;
  number?: string;
  securityCode?: string;
};

/** One version of an item, as its history shows it. No secret. */
export type HistoryEntry = {
  revision: string;
  /** It deleted the item. */
  deleted: boolean;
  /** It is one of the item's current versions. */
  current: boolean;
  /** It made the item. */
  first: boolean;
  /** It settled a conflict between versions. */
  merged: boolean;
  title: string;
  username: string;
  url: string;
  /** The fields it changed from the version it followed. */
  changed: string[];
  device: string;
  thisDevice: boolean;
  /** When it was saved, by that device's clock, in seconds since 1970; null for a version that does not say. */
  savedAt: number | null;
};

/** An item deleted on every device, as it was before. No secret. */
export type DeletedEntry = {
  id: string;
  title: string;
  kind: EntryKind;
  username: string;
  url: string;
  /** The version before the deletion, which a restore brings back. */
  last: string;
  /** The deletions, which a restore follows. */
  heads: string[];
  device: string;
  thisDevice: boolean;
  /** When, by that device's clock, in seconds since 1970; null if its deletion does not say. */
  deletedAt: number | null;
};

/** The exports the app imports. */
export type ImportFormat =
  | "kdbx"
  | "bitwarden"
  | "protonpass"
  | "protonpass-csv"
  | "cxf"
  | "chrome"
  | "firefox"
  | "keepassxc"
  | "1password";

/** What an import would add, shown before the owner confirms. No secret. */
export type ImportSummary = {
  file: string;
  items: number;
  logins: number;
  notes: number;
  cards: number;
  identities: number;
  /** Number of decrypted attachments staged for import (e.g. from `.kdbx`). */
  attachments?: number;
  /** True when the source file itself remained encrypted on disk (e.g. `.kdbx`). */
  encryptedSource?: boolean;
  /** Items with the same kind, website, and username as one the vault has; added as items of their own all the same. */
  already: number;
  /** Entries of the file that were skipped, with why. */
  warnings: { row: number; message: string }[];
};

/** How long this device's vault has gone without a backup from this device. */
export type BackupAge = {
  /** Whole days since the latest backup of the vault, from this device or, as the vault noted it, from another; `null` if there is none. */
  days: number | null;
  /** Whether to remind: 30 days or more since that backup, or a day since this device began counting for a vault never backed up. Never on a device without recovery, which cannot save one. */
  due: boolean;
  /** The device that saved the latest backup, when another than this one. */
  device: string | null;
};

/** Local installation source detected strictly from read-only OS/runtime paths. */
export type InstallSource =
  | "homebrew_cask"
  | "flatpak"
  | "app_image"
  | "system_deb"
  | "winget"
  | "standalone";

/** Which Rust-derived update command to copy to the clipboard. */
export type UpdateCommandKind = "package_manager" | "staged_install";

/** Result of a check for a newer desktop release on GitHub (ADR-0003). */
export type UpdateCheck = {
  current: string;
  latest: string;
  available: boolean;
  releaseUrl: string;
  publishedAt: string | null;
  verified2of2: boolean;
  artifactName: string | null;
  artifactSha256: string | null;
  artifactSize: number | null;
  manifestKeyId: string | null;
  rekorLogIndex: number | null;
  verificationNote: string | null;
  installSource: InstallSource;
  packageManagerCommand: string | null;
};

/** Result of downloading and 2-of-2 verifying a desktop installer on disk. */
export type DownloadedUpdate = {
  version: string;
  artifactName: string;
  artifactSha256: string;
  artifactSize: number;
  filePath: string;
  manifestKeyId: string;
  rekorLogIndex: number;
  handoffKind: "open_dmg" | "run_installer" | "reveal_deb" | "reveal_appimage";
  installCommand: string | null;
};

/** Status of Touch ID / Face ID / Windows Hello vault unlock on this computer. */
export type BiometricUnlockStatus = {
  available: boolean;
  enabled: boolean;
  label: string | null;
};

/** What the owner sets on this device. */
export type Settings = {
  /** Minutes without activity before the window locks the vault: 1, 5, 15, 60, or 240. */
  autoLockMinutes: number;
  generator: GeneratorChoice;
  /** Copy a login's current one-time (TOTP) code to the clipboard for 30s right after filling it in a browser. */
  copyTotpOnFill: boolean;
  /** Opt-in periodic update check once every 24 hours (default false). Never downloads or installs automatically. */
  checkUpdatesPeriodically: boolean;
  /** Opt-in local SSH Agent socket/pipe listener (default false; ADR-0006). */
  sshAgentEnabled?: boolean;
};

/** What the generator makes: random characters (8–64) or a multi-word passphrase (3–12 words). */
export type GeneratorChoice = {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  /** Leaves out l, I, 1, O, and 0, from letters, and from digits when letters are chosen too. */
  avoidLookAlike: boolean;
  /** When true, generate a multi-word passphrase instead of random characters. */
  passphrase: boolean;
  /** Word count for passphrase mode (3 to 12). */
  words: number;
  /** Word separator for passphrase mode (`-`, `.`, `_`, ` `, or `""`). */
  separator: string;
  /** Capitalize each word in passphrase mode. */
  capitalize: boolean;
  /** Append a random digit to one word in passphrase mode. */
  includeNumber: boolean;
};

/** One extra custom field from the form. Omitting `value` keeps the stored value for `name`. */
export type CustomFieldInput = {
  name: string;
  value?: string;
};

/** `password` and `totpSecret` are omitted to keep the stored value; an empty `totpSecret` removes it. */
export type EntryInput = {
  title: string;
  kind: EntryKind;
  username: string;
  url: string;
  notes: string;
  favorite: boolean;
  password?: string;
  totpSecret?: string;
  /** For a card only. */
  card?: CardInput;
  /** For an identity only. */
  identity?: IdentityInput;
  /** Owner-assigned tags; omitted keeps the stored tags. */
  tags?: string[];
  /** Extra custom fields (excluding structured card/identity fields); omitted keeps stored fields. */
  customFields?: CustomFieldInput[];
  /** Opaque tokens for files staged via `pickPendingAttachment` in the editor. */
  pendingAttachments?: string[];
  /** Existing attachment IDs removed while editing this item. */
  removeAttachments?: string[];
};

/** One side of a conflict. Secrets are never included. */
export type VersionSummary = {
  revision: string;
  deleted: boolean;
  title: string;
  username: string;
  url: string;
  device: string;
  thisDevice: boolean;
  /** The fields in which this version differs from the others, by name only. */
  differs: string[];
  /** Non-secret attachment names and sizes on this version. */
  attachments?: AttachmentRef[];
};

/** A change held for review: written by a device that is not, or is no longer, one of the vault's devices. Secrets are never included. */
export type HeldChange = {
  revision: string;
  /** Short hex prefix of the author device ID. */
  device: string;
  /** The author was removed from the vault and the change verifies as its own; otherwise this device does not know who wrote it. */
  removedDevice: boolean;
  /** `restore` is an edit of an item that is deleted here. */
  change: "new" | "edit" | "delete" | "restore";
  /** The held version's fields, or for a deletion the item's as it is here now. */
  title: string;
  username: string;
  url: string;
  /** For an edit: which fields differ from the item as it is here now. */
  changed: string[];
};

/** A copy of a vault that was put away on this device, in a folder beside the vault. */
export type ArchiveInfo = {
  /** The folder's name; the other archive calls take it. */
  name: string;
  /** When it was put away, in seconds since the Unix epoch. */
  archivedAt: number;
  path: string;
  /** Whether the folder holds a vault file. */
  hasVault: boolean;
};

/** An item of an opened archived copy. Secrets are never included. */
export type ArchivedItem = {
  id: string;
  title: string;
  kind: EntryKind;
  username: string;
  url: string;
  /** The archived copy holds conflicting versions of this item. */
  conflict: boolean;
  /** How it relates to the vault here now; absent from the payload when there is no unlocked vault to compare with. */
  relation?: "same" | "differs" | "absent" | null;
  /** For `differs`: which fields differ. */
  changed: string[];
};

export type SyncState = "connected" | "received" | "offline";

/** Allowed semantic vault badge color identifiers (matches `osm_vault_core::VAULT_BADGE_COLORS`). */
export type VaultBadgeColor = "cobalt" | "amber" | "emerald" | "rose" | "violet" | "teal" | "coral" | "slate";

/** Non-secret summary of one cryptographically isolated vault slot on this device (ADR-0005). */
export type VaultSlotSummary = {
  slotId: string;
  name: string;
  badgeColor: VaultBadgeColor | string;
  order: number;
  status: "missing" | "locked" | "unlocked";
  active: boolean;
  /** Live item count while unlocked; null while locked or missing. */
  itemCount: number | null;
  sync: SyncStatus;
};

/** Outcome of copying or moving an item directly between two unlocked vaults in Rust. */
export type TransferItemResult = {
  destSlotId: string;
  destItemId: string;
  moved: boolean;
};

/** An unlocked vault eligible to receive a newly saved browser login or passkey. */
export type UnlockedVaultChoice = {
  slotId: string;
  name: string;
  badgeColor: string;
  session: string;
};

/** Mirrors the desktop shell's sync status; secrets never appear here. */
export type SyncStatus = {
  /** `local` means there is no other device to sync with. */
  state: "local" | "idle" | "syncing" | "synced" | "received" | "error" | "removed";
  lastSyncedAt?: number;
  message?: string;
  /** How many other devices this one syncs with. */
  devices: number;
  /** Revisions received while locked, verified at the next unlock. */
  pending: number;
  /** Members, as hex device IDs, at whose address something answered as a different device. This device refuses that; it is what a device sees when another one started over as a new vault. */
  replaced: string[];
};

export type MemberInfo = {
  /** Device ID in hex. */
  id: string;
  thisDevice: boolean;
  /** Where this device tries it first. */
  address?: string;
  /** Every address this device would try it at, best first; for this device, the addresses it tells the others it has. */
  addresses: string[];
  leader: boolean;
  /** Counts toward the majority a change needs. A member without a vote, such as a phone, holds the keys and syncs. */
  votes: boolean;
  /** Its signed enrollment stands, but a membership change no device signed took it out of the membership: it is no member, so it cannot be removed, and its revisions are still taken as an author's. One without a vote is put back by a leader of this build once no change is pending. */
  cutOff: boolean;
  /** Whether this device has registered a signed ML-KEM-768 recipient key in the control plane (`OSK2` hybrid envelopes). */
  pqReady?: boolean;
};

/** A membership change the vault's devices have accepted but not finished. */
export type PendingChange = {
  kind: "enroll" | "remove";
  device: string;
  /** Whether the device being enrolled or removed votes. */
  votes: boolean;
  cancelled: boolean;
};

/** An invitation as a QR code: the side of its square in modules, its light border included, and SVG path data filling the dark ones. */
export type InviteQr = { side: number; path: string };

/** The vault's devices as its committed membership records them. */
export type DevicesInfo = {
  setup: "none" | "unmanaged" | "paired-before" | "joining" | "ready" | "removed" | "keystore_unavailable" | "keystore_lost" | "control_missing";
  thisDevice?: string;
  members: MemberInfo[];
  pending?: PendingChange;
  epoch: number;
  /** How the current epoch's key envelopes are sealed: `hybrid` (`OSK2`, ML-KEM-768 + X25519), `classical` (contains `OSK1`), `local` (no envelopes stored yet), or `none`. */
  epochPq?: "none" | "local" | "hybrid" | "classical";
  /** How many of the devices that vote must be reachable for any change. */
  quorum: number;
  /** Set on a device without a vault whose copy of one was put away: the folder it was moved to. */
  resetArchive?: string;
  /** Why: `removed` by the vault's devices, or `left` at the owner's request on this device. */
  resetReason?: "removed" | "left";
  /** How this device's network key is kept: `sealed` by the system's keystore, or `in_file` where none sealed it. */
  networkKey?: "sealed" | "in_file";
  /** The relay this device reaches the others through, if the owner set one up. */
  relay?: { address: string; connected: boolean } | null;
};

/** What starting over as a new vault produced. */
export type Recovered = {
  /** The new vault's recovery key, shown once. */
  recoveryKey: string;
  items: number;
  /** Items carried with more than one version, still to be resolved. */
  conflicts: number;
  /** Revisions that were held for review and stay in the old vault. */
  heldLeftBehind: number;
  /** Folder the old vault and its files were moved to. */
  archive: string;
};

/** A backup just saved, as read back from its file. */
export type SavedBackup = {
  path: string;
  /** Items in it, deleted ones included. */
  items: number;
  /** Versions of those items, kept as history. */
  revisions: number;
  /** Changes held for review. */
  held: number;
  /** Encrypted attachment blobs included in a v5 backup. */
  attachments?: number;
};

/** Result of cryptographically verifying an existing `.osmbackup` file (v4 or v5). */
export type VerifiedBackup = {
  filename: string;
  formatVersion: number;
  items: number;
  revisions: number;
  held: number;
  attachments: number;
  matchesActiveVault: boolean;
};

/** Non-secret summary of a FIDO CXF 1.0 portable export written to disk. */
export type ExportedCxf = {
  path: string;
  items: number;
  logins: number;
  notes: number;
  cards: number;
  identities: number;
  passkeys: number;
  skippedPasskeys: number;
};

/** What restoring a backup as a new vault produced. */
export type Restored = {
  /** The new vault's recovery key, shown once. */
  recoveryKey: string;
  items: number;
  /** Items carried with more than one version, still to be resolved. */
  conflicts: number;
  /** Changes held for review in the backup, which stay in the copy restored as it was. */
  heldLeftBehind: number;
  /** Folder holding the backup restored as it was, with its history; the new password opens it from the Archive. */
  archive: string;
};

/** A login the owner may choose for a browser fill. Its password is never included. */
export type FillLogin = {
  id: string;
  title: string;
  username: string;
  url: string;
  /** The item has conflicting versions; the one the vault shows is sent. */
  conflict: boolean;
  /** Whether the login has a configured one-time (TOTP) code. */
  hasTotp?: boolean;
  /** Vault slot attribution for multi-vault autofill (ADR-0005). */
  slotId?: string;
  vaultName?: string;
  vaultColor?: string;
  session?: string;
};

/** A login that is not offered although its address names the same host. */
export type FillNotOffered = {
  title: string;
  url: string;
  /** The address lacks `https://`, or is an `http://` address. */
  reason: "no_scheme" | "not_https";
  slotId?: string;
  vaultName?: string;
  vaultColor?: string;
};

/** What a field of a card form asks for, as the extension names it. */
export type CardFieldName = "number" | "cardholder" | "expiry" | "expiry_month" | "expiry_year" | "security_code";

/** A card the owner may choose for a browser fill: of its number only the last four digits are included. */
export type FillCardChoice = {
  id: string;
  title: string;
  brand: string | null;
  ending: string | null;
  slotId?: string;
  vaultName?: string;
  vaultColor?: string;
  session?: string;
};

/** A document of the page that a card's fields would go to: the page itself, or a frame in it. */
export type FillCardDocument = { origin: string; page: boolean; fields: CardFieldName[] };

/** What a non-secret field of an identity form asks for, as the extension names it. */
export type IdentityFieldName = "full_name" | "title_prefix" | "first_name" | "middle_name" | "last_name" | "company" | "email" | "phone" | "address1" | "address2" | "address3" | "city" | "state" | "postal_code" | "country";

/** An identity the owner may choose for a browser fill. */
export type FillIdentityChoice = {
  id: string;
  title: string;
  slotId?: string;
  vaultName?: string;
  vaultColor?: string;
  session?: string;
};

/** A passkey the owner may sign in with, and the login it is on: its key is not here. */
export type FillPasskey = {
  itemId: string;
  title: string;
  credentialId: string;
  userName: string;
  userDisplayName: string;
  slotId?: string;
  vaultName?: string;
  vaultColor?: string;
  session?: string;
};

/** What a page's request for a passkey asks. */
export type PasskeyAsked = {
  /** `create` for a new passkey, `get` to sign in. */
  ceremony: "create" | "get";
  rpId: string;
  /** For a new passkey: the site's name for itself, as it gave it, and the account. */
  rpName: string;
  userName: string;
  userDisplayName: string;
  /** Whether the site asks the owner to be verified. */
  verification: "required" | "preferred" | "discouraged";
  /** To sign in: the passkeys the vault holds for the site. */
  passkeys: FillPasskey[];
  /** For a new passkey: the logins of the site it may go on instead of a new login. */
  logins: FillLogin[];
  /** This computer can check the owner itself (macOS Touch ID/password or Windows Hello). */
  ownerCheck: boolean;
};

/** How the owner answers a page's request for a passkey. */
export type PasskeyChoice = {
  /** For a new passkey: the login it goes on, or none for a new login. */
  into?: string | null;
  /** To sign in: the passkey chosen. */
  itemId?: string;
  credentialId?: string;
  /** This device's password, when the owner is verified by it. */
  password?: string;
  /** The system's check of the owner instead (macOS Touch ID/password or Windows Hello). */
  ownerCheck?: boolean;
  /** Target vault slot and unlock session for multi-vault passkey ceremonies. */
  slotId?: string;
  session?: string;
};

/** A login whose stored address does not match the page's exact origin, offered on explicit choice with a warning. */
export type FillOtherLogin = FillLogin & {
  /** Shares the page's registrable domain (e.g. `www.example.com` vs `auth.example.com`). */
  sameSite: boolean;
};

/** Hints from a browser sign-up or change-password form. */
export type SignUpAsked = {
  /** Smallest positive `maxlength` declared by the new-password fields (0 = unset). */
  maxLength: number;
  /** True when the form also has a current-password field. */
  hasCurrentPassword: boolean;
};

/** A request from a browser extension that waits for the owner. */
/** Non-secret summary of a captured browser login waiting to be saved. */
export type SaveAsked = {
  username: string;
  passwordLen: number;
};

export type FillAsked = {
  requestId: string;
  /** The origin of the page that would be filled. */
  origin: string;
  /** The kind of browser the request came from. */
  browser: string;
  secondsLeft: number;
  /** Names the default target unlock session; null while every vault is locked or missing. */
  session: string | null;
  /** The logins stored for exactly that origin across all unlocked vaults. */
  logins: FillLogin[];
  /** Other logins across unlocked vaults, same-site first, for explicit cross-origin fill after a warning. */
  otherLogins: FillOtherLogin[];
  notOffered: FillNotOffered[];
  /** For a card form: where each of the card's fields would go, and every card. */
  card?: { documents: FillCardDocument[]; cards: FillCardChoice[] } | null;
  /** For an identity contact/address form: which non-secret fields it asks for, and every identity. */
  identity?: { fields: IdentityFieldName[]; identities: FillIdentityChoice[] } | null;
  /** For a page's request for a passkey. */
  passkey?: PasskeyAsked | null;
  /** For a sign-up or change-password form. */
  signUp?: SignUpAsked | null;
  /** Present for a captured browser login waiting to be saved or updated (`save_request` v3). */
  save?: SaveAsked | null;
  /** Number of configured vaults on this device that are currently locked and not searched. */
  lockedVaultCount?: number;
  /** Unlocked vaults available as destinations when saving a login or creating a passkey. */
  unlockedVaults?: UnlockedVaultChoice[];
  /** Preferred destination slot when saving or creating. */
  defaultTargetSlotId?: string | null;
};

export type BrowserInfo = {
  id: string;
  name: string;
  /** `other`: the browser is set up to start a program under this app's name that is not this app's. */
  state: "connected" | "not_connected" | "other";
  /** The file that tells the browser where the program is. */
  manifest: string;
  pointsTo: string | null;
};

export type BrowserStatus = {
  /** Whether this system can serve a browser at all. */
  supported: boolean;
  /** Whether the app is listening for the browser's requests. */
  listening: boolean;
  problem: string | null;
  /** The program a browser starts to reach this app, if it was found. */
  host: string | null;
  /** The app runs from a place that is gone when it quits, so no browser can be pointed at it. */
  temporaryPlace: boolean;
  /** The browsers found on this account. */
  browsers: BrowserInfo[];
};

export type DesktopBridge = {
  status: () => Promise<"missing" | "locked" | "unlocked">;
  listEntries: () => Promise<VaultEntry[]>;
  /** Which logins hold a weak password or share one, judged now in the shell. */
  passwordHealth: () => Promise<PasswordHealth>;
  /** Opt-in manual HIBP k-Anonymity check of unlocked login passwords (never sends passwords or full hashes). */
  checkBreachedPasswords: () => Promise<BreachCheckResult>;
  unlock: (password: string) => Promise<void>;
  createVault: (password: string) => Promise<string>;
  lock: () => Promise<void>;
  /** Hands the rest of the time without activity to the native side while the window is hidden; null takes it back. */
  lockWhenIdle: (milliseconds: number | null) => Promise<void>;
  generatePassword: (choice: GeneratorChoice) => Promise<string>;
  /** Copies a password the generator made, for 30 seconds. */
  copyGenerated: (value: string) => Promise<void>;
  /** Copies a one-time pairing invitation code via the OS secret clipboard, for 30 seconds. */
  copyInvitation: (code: string) => Promise<void>;
  copyTotp: (id: string) => Promise<void>;
  /** Returns the current short-lived TOTP code and remaining lifetime for an item. */
  currentTotp: (id: string) => Promise<TotpCode>;
  /** Copies an item's password for 30 seconds; the password never reaches the window. */
  copyPassword: (id: string) => Promise<void>;
  /** Copies the value of one of an item's other fields for 30 seconds. */
  copyField: (id: string, name: string) => Promise<void>;
  getEntry: (id: string) => Promise<EntryDetail>;
  createEntry: (input: EntryInput) => Promise<VaultEntry>;
  updateEntry: (id: string, expectedRevision: string, input: EntryInput) => Promise<VaultEntry>;
  deleteEntry: (id: string, expectedRevision: string) => Promise<void>;
  /** Removes a login's passkey for `(rpId, credentialId)` on every device; its key stays in the item's history and in backups. */
  removePasskey: (id: string, expectedRevision: string, rpId: string, credentialId: string) => Promise<VaultEntry>;
  /** Opens a native file picker and stages a file (`<= 10 MiB`) under an opaque token for the item editor; `null` if cancelled. */
  pickPendingAttachment: () => Promise<PendingAttachment | null>;
  /** Discards a single staged editor attachment token. */
  discardPendingAttachment: (token: string) => Promise<void>;
  /** Clears all staged editor attachment tokens. */
  clearPendingAttachments: () => Promise<void>;
  /** Opens a native file picker and attaches an encrypted file (`<= 10 MiB`) directly in Rust; `null` if cancelled. */
  attachFile: (itemId: string, expectedRevision: string) => Promise<AttachedResult | null>;
  /** Opens a native save dialog and writes an unencrypted copy directly from Rust (`0600`, no overwrite); `null` if cancelled. */
  saveAttachment: (itemId: string, attachmentId: string) => Promise<SavedAttachment | null>;
  /** Copies a small valid UTF-8 text attachment (`<= 64 KiB`) directly to the concealed 30-second clipboard in Rust. */
  copyAttachmentText: (itemId: string, attachmentId: string) => Promise<void>;
  /** Removes an attachment from `itemId`, runs local GC, and returns the new revision ID. */
  removeAttachment: (itemId: string, expectedRevision: string, attachmentId: string) => Promise<string>;
  /** Returns encrypted attachment disk usage and configured bounds. */
  attachmentStorageBytes: () => Promise<AttachmentStorageInfo>;
  listVersions: (id: string) => Promise<VersionSummary[]>;
  resolveEntry: (id: string, keepRevision: string, heads: string[]) => Promise<void>;
  /** Changes held for the owner's review; needs the vault unlocked. */
  listHeld: () => Promise<HeldChange[]>;
  /** Keeps a held change as a change made by this device. */
  acceptHeld: (revision: string) => Promise<void>;
  /** Rejects a held change; the item stays as it is here. */
  discardHeld: (revision: string) => Promise<void>;
  recoveryStatus: () => Promise<boolean>;
  /** The recovery key of a vault made on this device that the owner has not confirmed storing; needs the vault unlocked. */
  pendingRecoveryKey: () => Promise<string | null>;
  /** The owner stored the recovery key; the vault stops keeping it. */
  confirmRecoveryKey: () => Promise<void>;
  /** Whether the last unlock found records taken out of the vault's file, which the owner has not yet confirmed seeing. */
  rowsChanged: () => Promise<boolean>;
  /** The last unlock could not check the vault's file against what this computer last saw it hold: the keystore did not answer. */
  rowsUnchecked: () => Promise<boolean>;
  confirmRowsChanged: () => Promise<void>;
  enableRecovery: (recoveryKey: string) => Promise<void>;
  syncStatus: () => Promise<SyncStatus>;
  syncNow: () => Promise<void>;
  devices: () => Promise<DevicesInfo>;
  /** Sets the relay the vault's devices use, from the code the relay printed, or with `null` stops using one. */
  setRelay: (code: string | null) => Promise<void>;
  /** For a pair set up by an older build: makes this device the first member. */
  foundControlPlane: () => Promise<void>;
  removeDevice: (device: string) => Promise<void>;
  cancelEnrollment: () => Promise<void>;
  /** Rotates the vault to a fresh key epoch without removing any device, returning the new epoch number. */
  rotateVaultKey: () => Promise<number>;
  /** Why the app could not start on this computer's files, or `null` when it started; asked before anything else. */
  startupProblem: () => Promise<string | null>;
  /** Why the vault file on this device cannot be opened, or `null` if there is none or it opens. */
  vaultProblem: () => Promise<string | null>;
  /** Moves a vault file that cannot be opened to an archive folder; resolves to that folder. */
  putUnreadableAway: () => Promise<string>;
  /** Asks where to save a backup and saves it; `null` if the owner closed the dialog. */
  saveBackup: () => Promise<SavedBackup | null>;
  /** Picks an existing `.osmbackup` (v4 or v5) and verifies its integrity without mutating vault state; `null` if cancelled. */
  verifyBackup: (recoveryKey?: string) => Promise<VerifiedBackup | null>;
  /** Confirms this device's current password, asks where to export, and writes unencrypted FIDO CXF 1.0 JSON directly from native code; `null` if cancelled. */
  exportFidoCxf: (currentPassword: string, includePasskeys: boolean) => Promise<ExportedCxf | null>;
  /** How long the unlocked vault has gone without a backup from this device. */
  backupAge: () => Promise<BackupAge>;
  /** Asks for a backup to restore; resolves to its file name, or `null`. The path stays with the shell. */
  chooseBackup: () => Promise<string | null>;
  /** Restores the chosen backup as a new vault on this device, which has none. */
  restoreBackup: (recoveryKey: string, password: string) => Promise<Restored>;
  /** For a forgotten password: unlocks with the recovery key and sets a new password on this device. */
  resetPassword: (recoveryKey: string, newPassword: string) => Promise<void>;
  /** Makes `newPassword` this device's password, given the current one, while the vault is unlocked. */
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  /** Starts over from this device as a new vault; `password` is the vault password. */
  recoverVault: (password: string) => Promise<Recovered>;
  /** For a removed device: puts its copy in an archive folder so it can join again. Resolves to that folder. */
  resetDevice: () => Promise<string>;
  /** For a device whose vault was replaced by a new one started on another device: puts its copy in an archive folder so it can join that one. `password` is this device's. Resolves to the folder. */
  leaveVault: (password: string) => Promise<string>;
  /** Copies of a vault put away on this device, newest first. */
  listArchives: () => Promise<ArchiveInfo[]>;
  /** Opens one with the password it had; resolves to its items. It stays open until closed or the vault locks. */
  openArchive: (name: string, password: string) => Promise<ArchivedItem[]>;
  /** Copies an item of the opened copy into the vault as a new item; resolves to the copy's items again. */
  copyFromArchive: (id: string) => Promise<ArchivedItem[]>;
  closeArchive: () => Promise<void>;
  /** Deletes the folder and everything in it. */
  deleteArchive: (name: string) => Promise<void>;
  /** Invites a device; `votes` says whether it will count toward the majority a change needs. */
  /** `away`: the new device is on none of this one's networks, so the invitation carries the relay's key. */
  startInvite: (votes: boolean, away?: boolean) => Promise<{ code: string; expiresAt: number; qr: InviteQr }>;
  confirmInvite: (accept: boolean) => Promise<void>;
  cancelInvite: () => Promise<void>;
  joinStart: (code: string) => Promise<{ sas: string; keepsVault: boolean }>;
  /** `password` is the new device password; omitted when this device keeps its vault. */
  joinFinish: (password?: string) => Promise<void>;
  cancelJoin: () => Promise<void>;
  /** The request from a browser that waits for the owner, if any. */
  fillRequest: () => Promise<FillAsked | null>;
  /** Sends the chosen login's user name and password to the page that asked. Resolves true if its TOTP code was copied. */
  approveFill: (requestId: string, itemId: string, session: string, slotId?: string) => Promise<boolean>;
  /** Sends an explicitly chosen login whose address differs from the page's exact origin, after a warning. Resolves true if its TOTP code was copied. */
  approveFillOther: (requestId: string, itemId: string, session: string, slotId?: string) => Promise<boolean>;
  /** Saves a brand-new login for the waiting page's exact origin and sends its credentials to the page. */
  approveNewLogin: (requestId: string, session: string, title: string, username: string, password: string, slotId?: string) => Promise<string>;
  /** Updates the password of an existing login saved for the waiting page's exact origin and sends it to the page. */
  approveUpdatePassword: (requestId: string, itemId: string, session: string, password: string, slotId?: string) => Promise<void>;
  /** Saves a captured browser login (`save_request` v3) as a brand-new login for that exact origin. */
  approveSaveNew: (requestId: string, session: string, title: string, username: string, slotId?: string) => Promise<string>;
  /** Updates an existing login for that exact origin with the captured password from a `save_request` v3. */
  approveSaveUpdate: (requestId: string, itemId: string, session: string, slotId?: string) => Promise<void>;
  approveCard: (requestId: string, itemId: string, session: string, slotId?: string) => Promise<void>;
  approveIdentity: (requestId: string, itemId: string, session: string, slotId?: string) => Promise<void>;
  /** Makes or uses the passkey a page asked for, as the owner chose; the owner is verified on the way when the site asks. */
  approvePasskey: (requestId: string, session: string, choice: PasskeyChoice) => Promise<void>;
  /** Multi-vault workspace management (ADR-0005). */
  listVaultSlots: () => Promise<VaultSlotSummary[]>;
  selectVaultSlot: (slotId: string) => Promise<VaultSlotSummary[]>;
  createVaultSlot: (name: string, badgeColor?: string) => Promise<VaultSlotSummary>;
  renameVaultSlot: (slotId: string, name: string, badgeColor?: string) => Promise<VaultSlotSummary>;
  removeVaultSlot: (slotId: string, keepArchive: boolean) => Promise<VaultSlotSummary[]>;
  lockVaultSlot: (slotId: string) => Promise<VaultSlotSummary[]>;
  lockAllVaults: () => Promise<VaultSlotSummary[]>;
  copyOrMoveItemToVault: (sourceSlotId: string, destSlotId: string, itemId: string, expectedRevision: string, moveItem: boolean) => Promise<TransferItemResult>;
  /** Leaves a page's request for a passkey to the browser's own passkeys. */
  useBrowserPasskey: (requestId: string) => Promise<void>;
  denyFill: (requestId: string) => Promise<void>;
  browserStatus: () => Promise<BrowserStatus>;
  /** Tells a browser where to find this app; resolves to the new status. */
  connectBrowser: (browser: string) => Promise<BrowserStatus>;
  disconnectBrowser: (browser: string) => Promise<BrowserStatus>;
  /** Every version of an item, newest first. */
  itemHistory: (id: string) => Promise<HistoryEntry[]>;
  /** The items deleted, most recently first. */
  deletedEntries: () => Promise<DeletedEntry[]>;
  /** Brings back what version `revision` of an item held, following its current versions `heads`; resolves to the item. */
  restoreEntry: (id: string, revision: string, heads: string[]) => Promise<VaultEntry>;
  /** Removes a deleted item from Recently deleted across devices; signed history remains encrypted in the vault log and backups. */
  dismissDeletedEntry: (id: string, heads: string[]) => Promise<void>;
  /** Removes every item currently in Recently deleted across devices; resolves to how many were removed. */
  emptyTrash: () => Promise<number>;
  /** Asks for an export of `format` and reads it; resolves to what it would add, or `null` if the owner closed the dialog. The file stays with the shell. */
  chooseImport: (format: ImportFormat) => Promise<ImportSummary | null>;
  /** Picks an encrypted KeePass `.kdbx` file and stages it in Rust RAM; resolves to its filename or `null`. */
  chooseKdbxImport: () => Promise<string | null>;
  /** Picks an optional KeePass key file (`<= 1 MiB`) for the staged `.kdbx` import; resolves to its filename or `null`. */
  chooseKdbxKeyfile: () => Promise<string | null>;
  /** Clears any optional KeePass key file attached to the staged `.kdbx` import. */
  clearKdbxKeyfile: () => Promise<void>;
  /** Decrypts the staged `.kdbx` database using the write-only `password` (and optional key file) into an import preview. */
  unlockKdbxImport: (password: string) => Promise<ImportSummary>;
  /** Adds what the chosen export holds as new items; resolves to how many. */
  confirmImport: () => Promise<number>;
  /** Drops the export read for an import not confirmed. */
  cancelImport: () => Promise<void>;
  settings: () => Promise<Settings>;
  setAutoLock: (minutes: number) => Promise<Settings>;
  setGenerator: (choice: GeneratorChoice) => Promise<Settings>;
  setCopyTotpOnFill: (enabled: boolean) => Promise<Settings>;
  setCheckUpdatesPeriodically: (enabled: boolean) => Promise<Settings>;
  /** Whether Touch ID / Face ID / Windows Hello vault unlock is available and enabled for this vault. */
  biometricUnlockStatus: () => Promise<BiometricUnlockStatus>;
  /** Verifies `password` and prompts OS biometrics to enable biometric vault unlock. */
  enableBiometricUnlock: (password: string) => Promise<BiometricUnlockStatus>;
  /** Removes the stored biometric unlock record and OS keystore key. */
  disableBiometricUnlock: () => Promise<BiometricUnlockStatus>;
  /** Prompts OS biometrics and unlocks the vault using the sealed password. */
  unlockWithBiometrics: () => Promise<void>;
  /** This build's own desktop version (`X.Y.Z`), without touching the network. */
  appVersion: () => Promise<string>;
  /** Contacts GitHub once to check for a newer desktop release and verify 2-of-2 proofs when present. */
  checkForUpdates: () => Promise<UpdateCheck>;
  /** Downloads and 2-of-2 verifies the latest desktop installer into a private staging folder. */
  downloadVerifiedUpdate: () => Promise<DownloadedUpdate>;
  /** Re-hashes the staged installer, locks the vault, and opens or launches the verified installer. */
  openVerifiedUpdate: () => Promise<void>;
  /** Copies a validated desktop release URL to the clipboard. */
  copyReleaseUrl: (url: string) => Promise<void>;
  /** Copies a Rust-derived package-manager or staged install command to the clipboard. */
  copyUpdateCommand: (kind: UpdateCommandKind) => Promise<void>;
  /** Opt-in Desktop SSH Agent status, configuration, and signing approval (ADR-0006). */
  sshAgentStatus: () => Promise<SshAgentStatus>;
  setSshAgentEnabled: (enabled: boolean) => Promise<SshAgentStatus>;
  sshSignRequest: () => Promise<SshSignAsked | null>;
  approveSshSign: (requestId: string, allowForTenMinutes: boolean) => Promise<void>;
  denySshSign: (requestId: string) => Promise<void>;
  copySshAgentConfig: () => Promise<void>;
  copySshPublicKey: (id: string) => Promise<void>;
  generateSshKey: (id: string, expectedRevision: string, algorithm: SshKeyAlgorithm, comment: string) => Promise<SshKeyUpdateResult>;
  importSshKey: (id: string, expectedRevision: string, comment?: string) => Promise<SshKeyImportResult | null>;
  completeSshKeyImport: (passphrase: string) => Promise<SshKeyUpdateResult>;
  cancelSshKeyImport: () => Promise<void>;
  removeSshKey: (id: string, expectedRevision: string) => Promise<string>;
  /** Subscribes to a shell event; resolves to an unsubscribe function. */
  listen: <T>(event: string, handler: (payload: T) => void) => Promise<() => void>;
};
