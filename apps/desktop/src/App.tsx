// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Archive, ArrowDownToLine, ArrowRightLeft, ArrowUpFromLine, ChevronRight, CircleAlert, Clock3, Copy, CreditCard, Dices, Eraser, Eye, EyeOff, FileText, Fingerprint, Globe, HardDriveDownload, Keyboard, KeyRound, Laptop, Layers, LockKeyhole, Moon, MoreHorizontal, Paperclip, Pencil, Plus, RefreshCw, Search, Settings as SettingsIcon, ShieldCheck, SlidersHorizontal, Smartphone, Star, Sun, Terminal, Trash2, X } from "lucide-react";
import { bridge, hasNativeBridge, previewHasBackup, previewHasDevices } from "./bridge";
import { BrandMark } from "./BrandMark";
import { ClayButton } from "./ClayButton";
import { ClayKeySculpture } from "./ClayKeySculpture";
import { cardBrand, cardDigits, passesCardCheck } from "./card";
import { getActiveLocale, tStatic, useI18n, type LocalePreference } from "./i18n";
import { ModalDialog } from "./ModalDialog";
import { useTheme, type ThemePreference } from "./theme";
import { InlineEditorPanel, WorkspacePanel } from "./WorkspacePanel";
import type { MessageKey } from "./locales/ko";
import type { ArchivedItem, ArchiveInfo, AttachmentStorageInfo, AttachmentSummary, BackupAge, BiometricUnlockStatus, BreachCheckResult, BrowserInfo, BrowserStatus, CardFieldName, DeletedEntry, DevicesInfo, DownloadedUpdate, EntryDetail, EntryInput, EntryKind, ExportedCxf, FillAsked, FillCardChoice, FillIdentityChoice, FillLogin, GeneratorChoice, HeldChange, HistoryEntry, IdentityFieldName, ImportFormat, ImportSummary, InviteQr, MemberInfo, PasskeyAsked, PasskeyChoice, PasskeySummary, PasswordHealth, PendingAttachment, Restored, SavedBackup, SshAgentStatus, SshKeyAlgorithm, SshKeySummary, SshSignAsked, SyncState, SyncStatus, TotpCode, UpdateCheck, VaultBadgeColor, VaultEntry, VaultSlotSummary, VerifiedBackup, VersionSummary, WeakReason } from "./types";

const VAULT_COLORS: readonly VaultBadgeColor[] = ["cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate"];
const MAX_VAULT_SLOTS = 8;
const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
const MOD_LABEL = IS_MAC ? "⌘" : "Ctrl";

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable;
}

function VaultBadge({ name, color }: { name: string; color?: string }) {
  return (
    <span className={`vault-badge vault-color-${color || "cobalt"}`}>
      <span className="vault-badge-dot" aria-hidden="true" />
      {name}
    </span>
  );
}

function LockedVaultHint({ count }: { count?: number }) {
  const { t } = useI18n();
  if (!count || count <= 0) return null;
  return (
    <p className="locked-vault-hint" role="status">
      <LockKeyhole size={13} aria-hidden="true" />
      {count === 1 ? t("1 locked vault not searched") : t("{count} locked vaults not searched", { count })}
    </p>
  );
}

const filters = ["All items", "Favorites", "Logins", "Cards", "Secure notes", "SSH keys", "Needs attention"] as const;
/** The sign before each filter in the sidebar. */
const FILTER_ICONS = {
  "All items": <Layers size={15} aria-hidden="true" />,
  Favorites: <Star size={15} aria-hidden="true" />,
  Logins: <KeyRound size={15} aria-hidden="true" />,
  Cards: <CreditCard size={15} aria-hidden="true" />,
  "Secure notes": <FileText size={15} aria-hidden="true" />,
  "SSH keys": <Terminal size={15} aria-hidden="true" />,
  "Needs attention": <CircleAlert size={15} aria-hidden="true" />,
} as const;
/** How long without input in the window locks the vault, as the owner may set it. */
const AUTO_LOCK_CHOICES = [1, 5, 15, 60, 240];
function minutesText(minutes: number): string {
  return minutes === 1 ? tStatic("a minute") : minutes === 60 ? tStatic("an hour") : minutes % 60 === 0 ? tStatic("{hours} hours", { hours: minutes / 60 }) : tStatic("{minutes} minutes", { minutes });
}
/** What an item of a kind is called where it has no username to show. */
function kindLabel(kind: EntryKind): string {
  return kind === "secure_note" ? tStatic("Secure note") : kind === "identity" ? tStatic("Identity") : kind === "card" ? tStatic("Card") : tStatic("Login");
}
/** Human-readable binary file size for attachment metadata. */
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(bytes < 10 * 1024 * 1024 ? 1 : 0)} MiB`;
}
/** The line under an item's title in the list: a card's brand and the last four digits of its number, or else the username, passkeys, and file attachments. */
function subtitle(entry: VaultEntry): string {
  const files = !entry.attachments ? "" : entry.attachments === 1 ? tStatic("{count} file", { count: 1 }) : tStatic("{count} files", { count: entry.attachments });
  if (entry.kind === "card") {
    const base = [entry.brand || tStatic("Card"), entry.cardEnding ? `•••• ${entry.cardEnding}` : ""].filter(Boolean).join(" ");
    return [base, files].filter(Boolean).join(" · ");
  }
  const passkeys = !entry.passkeys ? "" : entry.passkeys === 1 ? tStatic("passkey") : tStatic("{count} passkeys", { count: entry.passkeys });
  const ssh = entry.hasSshKey ? tStatic("SSH key") : "";
  return [entry.username || kindLabel(entry.kind), passkeys, ssh, files].filter(Boolean).join(" · ");
}
/** Why the system said the owner's session went away from the app. */
const AWAY: Record<string, MessageKey> = {
  sleep: "the computer went to sleep",
  screens_sleep: "the displays went to sleep",
  screen_locked: "the screen locked",
  screen_saver: "the screen saver started",
  switched_out: "another user took the screen",
};
type Filter = (typeof filters)[number];
/** What a weak password is told as. */
const WEAK_TEXT: Record<WeakReason, MessageKey> = {
  too_short: "is short",
  one_kind: "uses one kind of character",
  common: "is a common one",
  holds_own_name: "holds this item's own name",
};
/** What each login needing attention is told, by id: breach findings (opt-in), weak reasons, and reuse. Made from what the shell says, which names no password. */
function attentionOf(health: PasswordHealth | null, breach: BreachCheckResult | null): Map<string, string[]> {
  const told = new Map<string, string[]>();
  const locale = getActiveLocale() === "ko" ? "ko-KR" : undefined;
  for (const hit of breach?.breached ?? []) {
    const line = hit.count === 1
      ? tStatic("Found in 1 known data breach.")
      : tStatic("Found in {count} known data breaches.", { count: hit.count.toLocaleString(locale) });
    told.set(hit.id, [...(told.get(hit.id) ?? []), line]);
  }
  if (!health) return told;
  const joiner = getActiveLocale() === "ko" ? ", " : " and ";
  for (const weak of health.weak) {
    const line = tStatic("The password {reasons}.", { reasons: weak.reasons.map((reason) => tStatic(WEAK_TEXT[reason])).join(joiner) });
    told.set(weak.id, [...(told.get(weak.id) ?? []), line]);
  }
  for (const group of health.reused) for (const id of group) told.set(id, [...(told.get(id) ?? []), tStatic("The password is also used by another login.")]);
  return told;
}
function inFilter(entry: VaultEntry, filter: Filter, attention: ReadonlyMap<string, string[]>): boolean {
  switch (filter) {
    case "All items": return true;
    case "Favorites": return Boolean(entry.favorite);
    case "Logins": return entry.kind === "login";
    case "Cards": return entry.kind === "card";
    case "Secure notes": return entry.kind === "secure_note";
    case "SSH keys": return Boolean(entry.hasSshKey);
    case "Needs attention": return attention.has(entry.id);
  }
}
type EditorState = { mode: "create" } | { mode: "edit"; detail: EntryDetail };
type WorkspaceView = "settings" | "devices" | "deleted" | "backup" | "archives" | "browser" | "import" | "export";
type ReviewState = { id: string; title: string; versions: VersionSummary[] };
/** An invitation waiting for the other device, for one that votes or not. */
type InviteState = { code: string; votes: boolean; away?: boolean; qr: InviteQr; sas?: string };

/** Topbar wording and colour for each sync state. */
function syncLabel(status: SyncStatus): { tone: SyncState; text: string } {
  if (status.replaced.length > 0 && status.state !== "syncing") return { tone: "offline", text: tStatic("A device changed · see Devices") };
  switch (status.state) {
    case "synced": return { tone: "connected", text: tStatic("Synced") };
    case "idle": return { tone: "connected", text: tStatic("Devices linked") };
    case "syncing": return { tone: "received", text: tStatic("Syncing…") };
    case "received": return { tone: "received", text: tStatic("Received · unlock to apply") };
    case "error": return { tone: "offline", text: tStatic("Sync failed") };
    case "removed": return { tone: "offline", text: tStatic("Removed from vault") };
    default: return { tone: "offline", text: tStatic("Local only") };
  }
}

/** How often, at most, input in the window in view starts the native idle backstop again. */
const ACTIVITY_REPORTED_EVERY_MS = 10_000;

function App() {
  const { locale, preference, setPreference, t } = useI18n();
  const { theme, preference: themePreference, setPreference: setThemePreference, toggleTheme } = useTheme();
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [locked, setLocked] = useState(false);
  const [vaultStatus, setVaultStatus] = useState<"missing" | "locked" | "unlocked">("unlocked");
  const [unlockPassword, setUnlockPassword] = useState("");
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  // Whether the last unlock found records taken out of the vault's file.
  const [rowsChanged, setRowsChanged] = useState(false);
  // The keystore did not answer at this unlock, so the file could not be checked against an earlier copy.
  const [rowsUnchecked, setRowsUnchecked] = useState(false);
  const [backupAge, setBackupAge] = useState<BackupAge | null>(null);
  const [previewMode] = useState(() => !hasNativeBridge());
  // The preview has devices to show only when its address asks.
  const devicesUnavailable = previewMode && !previewHasDevices();
  const [selected, setSelected] = useState("1");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("All items");
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [health, setHealth] = useState<PasswordHealth | null>(null);
  const [breachReport, setBreachReport] = useState<BreachCheckResult | null>(null);
  const [breachChecking, setBreachChecking] = useState(false);
  const [breachConfirmOpen, setBreachConfirmOpen] = useState(false);
  const [sync, setSync] = useState<SyncStatus>({ state: "local", devices: 0, pending: 0, replaced: [] });
  const [devices, setDevices] = useState<DevicesInfo>({ setup: "none", members: [], epoch: 0, quorum: 0 });
  const [activeView, setActiveView] = useState<WorkspaceView | null>(null);
  const [invite, setInvite] = useState<InviteState | null>(null);
  const [joining, setJoining] = useState(false);
  // The empty-vault screen restores a backup; the lock screen sets a new
  // password with the recovery key.
  const [restoring, setRestoring] = useState(false);
  const [resetting, setResetting] = useState(false);
  // Why the vault file here cannot be opened, when one is here and cannot.
  const [vaultProblem, setVaultProblem] = useState<string | null>(null);
  const [recoveryOn, setRecoveryOn] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [review, setReview] = useState<ReviewState | null>(null);
  const [held, setHeld] = useState<HeldChange[]>([]);
  const [heldOpen, setHeldOpen] = useState(false);
  // An item's history, while it is open.
  const [history, setHistory] = useState<{ id: string; title: string; versions: HistoryEntry[] } | null>(null);
  // The items deleted, while that list is open.
  const [deleted, setDeleted] = useState<DeletedEntry[] | null>(null);
  // The owner's auto-lock setting, in minutes.
  const [autoLockMinutes, setAutoLockMinutes] = useState(5);
  /** The generator's choice kept on this device, once read. */
  const [generator, setGenerator] = useState<GeneratorChoice | null>(null);
  /** Copy a login's current TOTP code for 30s right after filling it in a browser. */
  const [copyTotpOnFill, setCopyTotpOnFill] = useState(true);
  const [checkUpdatesPeriodically, setCheckUpdatesPeriodically] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateCheck | null>(null);
  /** Availability and state of Touch ID / Face ID / Windows Hello vault unlock. */
  const [biometric, setBiometric] = useState<BiometricUnlockStatus>({ available: false, enabled: false, label: null });
  const [biometricWorking, setBiometricWorking] = useState(false);
  const [unlockingVisual, setUnlockingVisual] = useState(false);
  const [vaultSlots, setVaultSlots] = useState<VaultSlotSummary[]>([]);
  const [addVaultOpen, setAddVaultOpen] = useState(false);
  const [manageSlot, setManageSlot] = useState<VaultSlotSummary | null>(null);
  const [transferOpen, setTransferOpen] = useState(false);
  const autoLockRef = useRef(autoLockMinutes);
  const unlocking = useRef(false);
  const unlockInputRef = useRef<HTMLInputElement>(null);
  // When the vault locks for want of activity. Tracks both monotonic
  // `performance.now()` (blocks backward wall-clock jumps) and `Date.now()`
  // (catches sleep/throttle jumps), taking whichever elapsed more.
  const lockDue = useRef(Infinity);
  const lastActivePerf = useRef(performance.now());
  const lastActiveWall = useRef(Date.now());
  const idleWaitMs = useRef(autoLockMinutes * 60 * 1000);
  // The open item's details: its notes and which secrets it has.
  const [shown, setShown] = useState<EntryDetail | null>(null);
  // A request from a browser extension that waits for a decision here.
  const [fill, setFill] = useState<FillAsked | null>(null);
  // A signing request from the opt-in local SSH Agent waiting for owner approval.
  const [sshSign, setSshSign] = useState<SshSignAsked | null>(null);
  const [sshKeyModalOpen, setSshKeyModalOpen] = useState(false);
  // The request last seen waiting, and the one decided in this window, so
  // that one which ends on its own can be told apart.
  const fillSeen = useRef<string | null>(null);
  const fillDecided = useRef<string | null>(null);
  // A device joining with the vault it has must stay unlocked to finish.
  const [rejoining, setRejoining] = useState(false);
  // Pairing sends the owner to another device or window, for no longer
  // than the time without activity: the lock then ends it.
  const pairing = Boolean(invite) || rejoining;
  const pairingRef = useRef(pairing);
  const searchRef = useRef<HTMLInputElement>(null);
  const importBtnRef = useRef<HTMLButtonElement>(null);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const pendingFocusRef = useRef<"import" | "export" | null>(null);

  const loadWorkspaces = () => { void bridge.listVaultSlots().then(setVaultSlots).catch(() => {}); };

  async function reloadActiveWorkspace() {
    setEditor(null);
    setReview(null);
    setHistory(null);
    setDeleted(null);
    setHeldOpen(false);
    setTransferOpen(false);
    setPaletteOpen(false);
    setJoining(false);
    setRestoring(false);
    setResetting(false);
    setUnlockPassword("");
    setQuery("");
    setSelectedTag(null);
    setShown(null);
    setRecoveryKey(null);
    setHealth(null);
    setBreachReport(null);
    setBreachConfirmOpen(false);
    setSelected("");
    void bridge.vaultProblem().then(setVaultProblem).catch(() => setVaultProblem(null));
    void bridge.syncStatus().then(setSync).catch(() => {});
    void bridge.devices().then(setDevices).catch(() => {});
    void bridge.biometricUnlockStatus().then(setBiometric).catch(() => {});
    try {
      const status = await bridge.status();
      setVaultStatus(status);
      const isLocked = status !== "unlocked";
      setLocked(isLocked);
      if (!isLocked) {
        const listed = await bridge.listEntries();
        setEntries(listed);
        setSelected(listed[0]?.id ?? "");
        void bridge.backupAge().then(setBackupAge).catch(() => {});
        void bridge.rowsChanged().then(setRowsChanged).catch(() => {});
        void bridge.rowsUnchecked().then(setRowsUnchecked).catch(() => {});
        const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
        if (unconfirmed) setRecoveryKey(unconfirmed);
      } else {
        setEntries([]);
        setBackupAge(null);
        setRowsChanged(false);
        setRowsUnchecked(false);
      }
    } catch {
      setVaultStatus("missing");
      setLocked(true);
      setEntries([]);
    }
    loadFill();
  }

  useEffect(() => {
    loadWorkspaces();
    void bridge.vaultProblem().then(setVaultProblem).catch(() => {});
    void bridge.status().then(async (status) => {
      setVaultStatus(status);
      setLocked(status !== "unlocked");
      if (status === "unlocked") setEntries(await bridge.listEntries());
    }).catch(() => { setVaultStatus("missing"); setLocked(true); });
  }, []);
  // Each unlock checks the vault's file; what it found is said here, however it was unlocked.
  useEffect(() => {
    if (locked) { setRowsChanged(false); setRowsUnchecked(false); return; }
    void bridge.rowsChanged().then(setRowsChanged).catch(() => {});
    void bridge.rowsUnchecked().then(setRowsUnchecked).catch(() => {});
  }, [locked]);
  // How long since this computer last saved a backup: read at each unlock and after each backup.
  const loadBackupAge = () => { void bridge.backupAge().then(setBackupAge).catch(() => {}); };
  const loadBiometric = () => { void bridge.biometricUnlockStatus().then(setBiometric).catch(() => {}); };
  useEffect(() => {
    if (locked) { setBackupAge(null); return; }
    loadBackupAge();
  }, [locked]);
  useEffect(() => {
    loadBiometric();
  }, [locked, vaultStatus]);
  useEffect(() => {
    void bridge.syncStatus().then(setSync).catch(() => {});
    const loadDevices = () => { void bridge.devices().then(setDevices).catch(() => {}); };
    loadDevices();
    loadFill();
    const subscriptions = [
      // A request arrived from a browser, or the one waiting ended.
      bridge.listen("fill-request", () => {
        const locking = lockIfDue();
        if (locking) void locking.then(loadFill, loadFill); else loadFill();
      }),
      bridge.listen<SshSignAsked | null>("ssh-sign-request", (asked) => {
        const locking = lockIfDue();
        if (locking) void locking.then(() => setSshSign(null), () => setSshSign(null));
        else setSshSign(asked);
      }),
      bridge.listen<SyncStatus>("sync-status", setSync),
      bridge.listen("devices-changed", loadDevices),
      bridge.listen("workspaces-changed", () => { loadWorkspaces(); loadFill(); }),
      // This device's copy of the vault was put away, because it learned
      // that it was removed or because the owner asked for it here: it is a
      // device without a vault again.
      bridge.listen<string>("device-reset", () => {
        showLocked();
        setVaultStatus("missing");
        setInvite(null); setRejoining(false); setJoining(false);
        void bridge.devices().then((info) => {
          setDevices(info);
          setNotice(info.resetReason === "left"
            ? tStatic("This device's copy was moved to an archive folder · join the new vault with an invitation")
            : tStatic("This device was removed from the vault · its copy was moved to an archive folder"));
        }).catch(() => {});
      }),
      // A sync merged revisions: reload the list if the vault is readable.
      bridge.listen("vault-changed", () => {
        void bridge.status().then(async (status) => { if (status === "unlocked") setEntries(await bridge.listEntries()); });
      }),
      // The system said the owner's session went away, and the app locked.
      // A pairing needs the owner here, so it ends too.
      bridge.listen<string>("vault-locked", (reason) => {
        loadWorkspaces();
        if (reason === "idle") { showIdleLocked(); return; }
        showLocked();
        if (!reason) return;
        const cancelled = endPairing();
        const why = tStatic(AWAY[reason] ?? "the session went away");
        setNotice(cancelled
          ? tStatic("Vault locked because {reason} · the pairing was cancelled", { reason: why })
          : tStatic("Vault locked because {reason}", { reason: why }));
      }),
      bridge.listen<string>("pairing-code", (sas) => setInvite((current) => current && { ...current, sas })),
      bridge.listen<{ paired: boolean; code?: string; message?: string }>("pairing-finished", (result) => {
        setInvite(null);
        loadDevices();
        setNotice(result.paired ? tStatic("Device accepted · it joins once it has caught up") : commandMessage(result, tStatic("Pairing was not completed")));
      }),
    ];
    return () => { for (const subscription of subscriptions) void subscription.then((unlisten) => unlisten()); };
  }, []);
  function loadFill() { void bridge.fillRequest().then(setFill).catch(() => {}); }
  function loadSshSign() { void bridge.sshSignRequest().then(setSshSign).catch(() => {}); }
  // The logins for a waiting request are listed only while the vault is
  // unlocked, so locking and unlocking both change what is shown.
  useEffect(loadFill, [locked]);
  useEffect(loadSshSign, [locked]);
  useEffect(() => {
    const before = fillSeen.current;
    const now = fill?.requestId ?? null;
    fillSeen.current = now;
    if (before && before !== now && fillDecided.current !== before) setNotice(tStatic("The browser stopped waiting · nothing was sent"));
  }, [fill]);
  /** A locked vault cannot finish a pairing, so locking ends one in progress. */
  function endPairing() {
    if (!pairingRef.current) return false;
    void bridge.cancelInvite().catch(() => {});
    void bridge.cancelJoin().catch(() => {});
    setInvite(null);
    setRejoining(false);
    return true;
  }
  function switchView(next: WorkspaceView | null, restoreTo?: "import" | "export") {
    pendingFocusRef.current = next === null ? (restoreTo ?? null) : null;
    setActiveView((current) => {
      if (current === "archives" && next !== "archives") void bridge.closeArchive().catch(() => {});
      if (current === "import" && next !== "import") void bridge.cancelImport().catch(() => {});
      if (current === "deleted" && next !== "deleted") setDeleted(null);
      return next;
    });
  }
  function showLocked() {
    switchView(null);
    setEntries([]); setLocked(true); setRecoveryKey(null); setEditor(null); setReview(null); setHeldOpen(false);
    setShown(null); setHistory(null); setDeleted(null);
    setGeneratorOpen(false); setPaletteOpen(false); setBreachReport(null); setBreachConfirmOpen(false); setSshSign(null); setSshKeyModalOpen(false); setQuery(""); setSelectedTag(null); setHealth(null); setSelected("");
  }
  /** A lock for want of activity, which says nothing unless it ends a pairing. */
  function showIdleLocked() {
    lockDue.current = Infinity;
    showLocked();
    if (endPairing()) setNotice(tStatic("Vault locked after {duration} without activity · the pairing was cancelled", { duration: minutesText(autoLockRef.current) }));
  }
  function lockQuietly() {
    const locking = bridge.lock();
    showIdleLocked();
    return locking;
  }
  function remainingIdleMs(): number {
    if (!Number.isFinite(lockDue.current)) return Infinity;
    const perfElapsed = Math.max(0, performance.now() - lastActivePerf.current);
    const wallElapsed = Math.max(0, Date.now() - lastActiveWall.current);
    return Math.max(0, idleWaitMs.current - Math.max(perfElapsed, wallElapsed));
  }
  /** Locks if the time without activity has run out, as the timer, late, would have. */
  function lockIfDue() {
    return remainingIdleMs() <= 0 ? lockQuietly() : null;
  }
  useEffect(() => {
    void bridge.settings().then((settings) => {
      setAutoLockMinutes(settings.autoLockMinutes);
      setGenerator(settings.generator);
      setCopyTotpOnFill(settings.copyTotpOnFill);
      setCheckUpdatesPeriodically(settings.checkUpdatesPeriodically);
    }).catch(() => {});
  }, []);
  useEffect(() => {
    if (!checkUpdatesPeriodically || locked) return;
    const STORAGE_KEY = "osm-last-update-check-ms";
    const INTERVAL_MS = 24 * 60 * 60 * 1000;
    const now = Date.now();
    const last = Number(window.localStorage?.getItem(STORAGE_KEY) ?? "0");
    if (Number.isFinite(last) && last > 0 && now - last < INTERVAL_MS) return;
    let active = true;
    window.localStorage?.setItem(STORAGE_KEY, String(now));
    void bridge.checkForUpdates().then((check) => {
      if (active && check.available) setAvailableUpdate(check);
    }).catch(() => {});
    return () => { active = false; };
  }, [checkUpdatesPeriodically, locked]);
  useEffect(() => {
    autoLockRef.current = autoLockMinutes;
    const wait = autoLockMinutes * 60 * 1000;
    let timer = 0;
    // When input last started the native side's time again while in view.
    let reported = -Infinity;
    const reset = () => {
      window.clearTimeout(timer);
      lastActivePerf.current = performance.now();
      lastActiveWall.current = Date.now();
      idleWaitMs.current = wait;
      lockDue.current = lastActiveWall.current + wait;
      timer = window.setTimeout(lockQuietly, wait);
      // Input while hidden, should a system give it: the native side's time starts again too.
      if (document.visibilityState === "hidden") void bridge.lockWhenIdle(wait).catch(() => void lockQuietly());
      // In view, input starts the native backstop again, every 10 seconds at most, so that it locks a window gone that long without reported input: up to 10 seconds before this window's own timer.
      else if (performance.now() - reported >= ACTIVITY_REPORTED_EVERY_MS) {
        reported = performance.now();
        void bridge.lockWhenIdle(null).catch(() => {});
      }
    };
    // Only input counts as activity: not the window being shown again, which
    // a browser's request does too.
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        const left = remainingIdleMs();
        // Whole milliseconds, rounded up; a hand-over the native side did not take locks now, as it could otherwise be late.
        if (Number.isFinite(left)) void bridge.lockWhenIdle(Math.ceil(left)).catch(() => void lockQuietly());
        return;
      }
      void bridge.lockWhenIdle(null).catch(() => {});
      lockIfDue();
    };
    reset();
    for (const event of ["pointerdown", "keydown", "touchstart"]) window.addEventListener(event, reset, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);
    return () => { window.clearTimeout(timer); for (const event of ["pointerdown", "keydown", "touchstart"]) window.removeEventListener(event, reset); document.removeEventListener("visibilitychange", onVisibility); };
  }, [autoLockMinutes]);
  useEffect(() => { pairingRef.current = pairing; }, [pairing]);
  const onGlobalKeyRef = useRef<(event: KeyboardEvent) => void>(() => {});
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => onGlobalKeyRef.current(event);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (activeView !== null) return;
    const target = pendingFocusRef.current;
    if (!target) return;
    pendingFocusRef.current = null;
    if (target === "import") importBtnRef.current?.focus({ preventScroll: true });
    else if (target === "export") exportBtnRef.current?.focus({ preventScroll: true });
  }, [activeView]);
  useEffect(() => {
    if (activeView !== "devices" && activeView !== "backup") return;
    void bridge.recoveryStatus().then(setRecoveryOn).catch(() => {});
    if (activeView === "devices") void bridge.devices().then(setDevices).catch(() => {});
  }, [activeView, locked]);
  // Held changes are read with the vault. A sync can add to them, and a
  // decision made on another device settles them here; both reload the list.
  // The preview has some only when its address asks.
  useEffect(() => {
    if (locked) { setHeld([]); return; }
    void bridge.listHeld().then(setHeld).catch(() => setHeld([]));
  }, [locked, entries]);
  // Something else answers where one of the vault's devices used to: most
  // likely that device started over as a new vault and this one was left
  // behind. The owner is told once; the Devices panel says what to do.
  const deviceReplaced = sync.replaced.length > 0;
  useEffect(() => {
    if (deviceReplaced) setNotice(tStatic("One of your devices answers as a different device · open Devices"));
  }, [deviceReplaced]);
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 3200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  // Asked for again only when live login revisions change, and dropped at a lock: which logins share a password is not kept.
  const loginRevisionKey = useMemo(
    () => entries.filter((entry) => entry.kind === "login").map((entry) => `${entry.id}:${entry.revision ?? ""}`).sort().join("|"),
    [entries],
  );
  useEffect(() => {
    setBreachReport(null);
    if (locked || !loginRevisionKey) { setHealth(null); return; }
    let current = true;
    void bridge.passwordHealth().then((found) => { if (current) setHealth(found); }).catch(() => { if (current) setHealth(null); });
    return () => { current = false; };
  }, [loginRevisionKey, locked]);
  const attention = useMemo(() => attentionOf(health, breachReport), [health, breachReport, locale]);

  async function runBreachCheck() {
    if (locked || breachChecking) return;
    setBreachChecking(true);
    try {
      const found = await bridge.checkBreachedPasswords();
      setBreachReport(found);
      setBreachConfirmOpen(false);
      if (found.checkedLogins === 0) {
        setNotice(t("No login passwords to check"));
      } else if (found.breached.length === 0) {
        setNotice(t("No breached passwords found ({checked} checked)", { checked: found.checkedLogins }));
      } else if (found.breached.length === 1) {
        setNotice(t("Checked {checked} logins · 1 breached", { checked: found.checkedLogins }));
      } else {
        setNotice(t("Checked {checked} logins · {count} breached", { checked: found.checkedLogins, count: found.breached.length }));
      }
    } catch (error) {
      setBreachConfirmOpen(false);
      setNotice(commandMessage(error, t("Could not complete breached password check")));
    } finally {
      setBreachChecking(false);
    }
  }
  const allTags = useMemo(() => {
    const seen = new Map<string, string>();
    for (const entry of entries) {
      for (const tag of entry.tags ?? []) {
        const key = tag.toLowerCase();
        if (!seen.has(key)) seen.set(key, tag);
      }
    }
    return [...seen.values()].sort((a, b) => a.localeCompare(b));
  }, [entries]);
  useEffect(() => {
    if (selectedTag && !allTags.some((tag) => tag.toLowerCase() === selectedTag.toLowerCase())) {
      setSelectedTag(null);
    }
  }, [allTags, selectedTag]);
  const visible = useMemo(() => entries.filter((entry) => {
    const matchesQuery = `${entry.title} ${entry.username ?? ""} ${entry.url ?? ""} ${entry.brand ?? ""} ${(entry.tags ?? []).join(" ")}`.toLowerCase().includes(query.toLowerCase());
    const matchesTag = !selectedTag || (entry.tags ?? []).some((tag) => tag.toLowerCase() === selectedTag.toLowerCase());
    return matchesQuery && matchesTag && inFilter(entry, filter, attention);
  }), [entries, filter, query, selectedTag, attention]);
  const active = entries.find((entry) => entry.id === selected) ?? visible[0];
  // The open item's details, read again when it changes.
  useEffect(() => {
    if (!active || locked) { setShown(null); return; }
    let current = true;
    void bridge.getEntry(active.id).then((detail) => { if (current) setShown(detail); }).catch(() => { if (current) setShown(null); });
    return () => { current = false; };
  }, [active?.id, active?.revision, locked]);

  /** Copies a secret of the open item through the shell, which clears it after 30 seconds. */
  async function copySecret(what: "password" | "code" | "field", name = "", label?: string) {
    if (!active) return;
    if (previewMode) {
      setNotice(t("Copying is not available in the browser preview"));
      return;
    }
    try {
      if (what === "password") await bridge.copyPassword(active.id);
      else if (what === "code") await bridge.copyTotp(active.id);
      else await bridge.copyField(active.id, name);
      const shownLabel = what === "password" ? t("Password") : what === "code" ? t("One-time code") : (label ?? name);
      setNotice(t("{label} copied · cleared in 30 seconds", { label: shownLabel }));
    } catch (error) {
      setNotice(commandMessage(error, t("Nothing was copied")));
    }
  }

  async function openHistory() {
    if (!active) return;
    try {
      setHistory({ id: active.id, title: active.title, versions: await bridge.itemHistory(active.id) });
    } catch (error) {
      setNotice(commandMessage(error, t("The history could not be read")));
    }
  }

  async function openDeleted() {
    try {
      setDeleted(await bridge.deletedEntries());
      switchView("deleted");
    } catch (error) {
      setNotice(commandMessage(error, t("The deleted items could not be read")));
    }
  }

  /** Brings back a version of an item; `heads` are the current versions the owner was shown. */
  async function restore(id: string, revision: string, heads: string[], what: string) {
    try {
      const restored = await bridge.restoreEntry(id, revision, heads);
      setEntries(await bridge.listEntries());
      setSelected(restored.id);
      setHistory(null);
      setDeleted(null);
      switchView(null);
      setNotice(t("{what} · on all your devices at the next sync", { what }));
    } catch (error) {
      setNotice(commandMessage(error, t("It could not be restored")));
    }
  }

  async function dismissDeleted(item: DeletedEntry) {
    try {
      await bridge.dismissDeletedEntry(item.id, item.heads);
      setDeleted(await bridge.deletedEntries());
      setNotice(t("{title} removed from Recently deleted · on all your devices at the next sync", { title: item.title }));
    } catch (error) {
      setNotice(commandMessage(error, t("It could not be removed")));
    }
  }

  async function emptyTrash() {
    try {
      const removed = await bridge.emptyTrash();
      setDeleted(await bridge.deletedEntries());
      setNotice(removed === 0
        ? t("Recently deleted is already empty")
        : removed === 1
          ? t("{count} item removed from Recently deleted · on all your devices at the next sync", { count: removed })
          : t("{count} items removed from Recently deleted · on all your devices at the next sync", { count: removed }));
    } catch (error) {
      setNotice(commandMessage(error, t("Recently deleted could not be emptied")));
    }
  }

  async function changeGenerator(choice: GeneratorChoice) {
    setGenerator(choice);
    try {
      setGenerator((await bridge.setGenerator(choice)).generator);
    } catch (error) {
      setNotice(commandMessage(error, t("The generator's choice was not saved")));
    }
  }

  async function changeCopyTotpOnFill(enabled: boolean) {
    setCopyTotpOnFill(enabled);
    try {
      setCopyTotpOnFill((await bridge.setCopyTotpOnFill(enabled)).copyTotpOnFill);
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function changeCheckUpdatesPeriodically(enabled: boolean) {
    setCheckUpdatesPeriodically(enabled);
    if (!enabled) setAvailableUpdate(null);
    try {
      setCheckUpdatesPeriodically((await bridge.setCheckUpdatesPeriodically(enabled)).checkUpdatesPeriodically);
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function copyGenerated(value: string) {
    if (previewMode) {
      setNotice(t("Copying is not available in the browser preview"));
      return;
    }
    try {
      await bridge.copyGenerated(value);
      setNotice(t("Generated password copied · cleared in 30 seconds"));
    } catch (error) {
      setNotice(commandMessage(error, t("Nothing was copied")));
    }
  }

  async function changeAutoLock(minutes: number) {
    try {
      const settings = await bridge.setAutoLock(minutes);
      setAutoLockMinutes(settings.autoLockMinutes);
      setNotice(t("The vault locks after {duration} without activity", { duration: minutesText(settings.autoLockMinutes) }));
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function imported(added: number) {
    setActiveView(null);
    setEntries(await bridge.listEntries().catch(() => entries));
    setNotice(added === 1 ? t("{count} item imported", { count: added }) : t("{count} items imported", { count: added }));
  }

  function closeImport() {
    switchView(null, "import");
  }

  async function openReview() {
    if (!active) return;
    try {
      setReview({ id: active.id, title: active.title, versions: await bridge.listVersions(active.id) });
    } catch (error) {
      setNotice(commandMessage(error, t("The conflicting versions could not be loaded")));
    }
  }

  async function keepVersion(revision: string) {
    if (!review) return;
    try {
      // Name exactly the versions that were shown; one that arrived since
      // stays visible rather than being discarded unseen.
      await bridge.resolveEntry(review.id, revision, review.versions.map((version) => version.revision));
      setEntries(await bridge.listEntries());
      setReview(null);
      setNotice(t("Conflict resolved"));
    } catch (error) {
      setNotice(commandMessage(error, t("The conflict could not be resolved")));
    }
  }

  async function decideHeld(change: HeldChange, keep: boolean) {
    try {
      if (keep) await bridge.acceptHeld(change.revision);
      else await bridge.discardHeld(change.revision);
      // Reloading the items reloads what is still held.
      setEntries(await bridge.listEntries());
      const follows = change.removedDevice && sync.devices > 0 ? t(" · your other devices follow at the next sync") : "";
      setNotice(keep ? t("Change kept{follows}", { follows }) : t("Change rejected{follows}", { follows }));
    } catch (error) {
      // Settled meanwhile, here or by a decision made on another device.
      const settled = (error as { code?: string } | null)?.code === "not_found";
      if (settled) setEntries(await bridge.listEntries().catch(() => entries));
      setNotice(settled ? t("That change was already settled") : commandMessage(error, t("That change could not be settled")));
    }
  }

  async function openEditor() {
    if (!active) return;
    if (active.conflict) { await openReview(); return; }
    try {
      setEditor({ mode: "edit", detail: await bridge.getEntry(active.id) });
    } catch (error) {
      setNotice(commandMessage(error, t("This item could not be opened")));
    }
  }

  async function saveEntry(input: EntryInput) {
    try {
      const saved = editor?.mode === "edit"
        ? await bridge.updateEntry(editor.detail.id, editor.detail.revision, input)
        : await bridge.createEntry(input);
      setEntries(await bridge.listEntries());
      setSelected(saved.id);
      setEditor(null);
      loadWorkspaces();
      setNotice(editor?.mode === "edit" ? t("Changes saved") : t("Item created"));
    } catch (error) {
      setNotice(commandMessage(error, t("The item could not be saved")));
    }
  }

  async function removePasskey(rpId: string, credentialId: string) {
    if (!shown) return;
    try {
      await bridge.removePasskey(shown.id, shown.revision, rpId, credentialId);
      setEntries(await bridge.listEntries());
      setNotice(t("Passkey removed"));
    } catch (error) {
      setNotice(commandMessage(error, t("The passkey could not be removed")));
    }
  }

  async function attachFile() {
    if (!shown) return;
    try {
      const result = await bridge.attachFile(shown.id, shown.revision);
      if (!result) return;
      setEntries(await bridge.listEntries());
      setNotice(t("{filename} attached", { filename: result.attachment.filename }));
    } catch (error) {
      setNotice(commandMessage(error, t("The file could not be attached")));
    }
  }

  async function saveAttachment(attachment: AttachmentSummary) {
    if (!shown) return;
    try {
      const saved = await bridge.saveAttachment(shown.id, attachment.id);
      if (!saved) return;
      setNotice(t("Saved unencrypted copy of {filename} · delete it when you are done", { filename: saved.filename }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "exists") setNotice(t("A file of that name is already there · choose a new name to avoid overwriting"));
      else if (code === "not_available") setNotice(t("This attachment is not on this device yet · sync with a device that holds it"));
      else setNotice(commandMessage(error, t("The attachment could not be saved")));
    }
  }

  async function copyAttachmentText(attachment: AttachmentSummary) {
    if (!shown) return;
    try {
      await bridge.copyAttachmentText(shown.id, attachment.id);
      setNotice(t("{filename} copied · cleared in 30 seconds", { filename: attachment.filename }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "not_available") setNotice(t("This attachment is not on this device yet · sync with a device that holds it"));
      else setNotice(commandMessage(error, t("The attachment could not be copied")));
    }
  }

  async function removeAttachment(attachmentId: string) {
    if (!shown) return;
    try {
      await bridge.removeAttachment(shown.id, shown.revision, attachmentId);
      setEntries(await bridge.listEntries());
      setNotice(t("Attachment removed"));
    } catch (error) {
      setNotice(commandMessage(error, t("The attachment could not be removed")));
    }
  }

  async function generateSshKey(algorithm: SshKeyAlgorithm, comment: string) {
    if (!shown) return;
    try {
      await bridge.generateSshKey(shown.id, shown.revision, algorithm, comment);
      setEntries(await bridge.listEntries());
      setShown(await bridge.getEntry(shown.id));
      setSshKeyModalOpen(false);
      setNotice(t("SSH key generated and saved"));
    } catch (error) {
      setNotice(commandMessage(error, t("Could not generate SSH key")));
    }
  }

  function closeSshKeyModal() {
    setSshKeyModalOpen(false);
    void bridge.cancelSshKeyImport().catch(() => {});
  }

  async function importSshKey(comment: string): Promise<string | null> {
    if (!shown) return null;
    try {
      const result = await bridge.importSshKey(shown.id, shown.revision, comment.trim() || undefined);
      if (!result) return null;
      if (result.status === "needsPassphrase") {
        return result.fileName;
      }
      setEntries(await bridge.listEntries());
      setShown(await bridge.getEntry(shown.id));
      setSshKeyModalOpen(false);
      setNotice(t("SSH key imported and saved"));
      return null;
    } catch (error) {
      setNotice(commandMessage(error, t("Could not import SSH key")));
      return null;
    }
  }

  async function completeSshKeyImport(passphrase: string): Promise<string | null> {
    if (!shown) return t("Could not import SSH key");
    try {
      await bridge.completeSshKeyImport(passphrase);
      setEntries(await bridge.listEntries());
      setShown(await bridge.getEntry(shown.id));
      setSshKeyModalOpen(false);
      setNotice(t("SSH key imported and saved"));
      return null;
    } catch (error) {
      return commandMessage(error, t("Could not import SSH key"));
    }
  }

  async function removeSshKey() {
    if (!shown) return;
    try {
      await bridge.removeSshKey(shown.id, shown.revision);
      setEntries(await bridge.listEntries());
      setShown(await bridge.getEntry(shown.id));
      setNotice(t("SSH key removed"));
    } catch (error) {
      setNotice(commandMessage(error, t("The SSH key could not be removed")));
    }
  }

  async function copySshPublicKey() {
    if (!shown) return;
    try {
      await bridge.copySshPublicKey(shown.id);
      setNotice(t("SSH public key copied"));
    } catch (error) {
      setNotice(commandMessage(error, t("Could not copy SSH public key")));
    }
  }

  async function decideSshSign(approve: boolean, allowForTenMinutes = false) {
    if (!sshSign) return;
    const requestId = sshSign.requestId;
    try {
      if (approve) {
        await bridge.approveSshSign(requestId, allowForTenMinutes);
        setNotice(allowForTenMinutes ? t("SSH signature approved · allowed for 10 minutes") : t("SSH signature approved"));
      } else {
        await bridge.denySshSign(requestId);
        setNotice(t("SSH signature request denied"));
      }
      setSshSign(null);
    } catch (error) {
      setNotice(commandMessage(error, t("Could not answer SSH signing request")));
      setSshSign(null);
    }
  }

  async function deleteEntry() {
    if (editor?.mode !== "edit") return;
    try {
      await bridge.deleteEntry(editor.detail.id, editor.detail.revision);
      setEntries(await bridge.listEntries());
      setSelected("");
      setEditor(null);
      loadWorkspaces();
      setNotice(t("Item deleted"));
    } catch (error) {
      setNotice(commandMessage(error, t("The item could not be deleted")));
    }
  }

  async function startInvite(votes: boolean, away = false) {
    try {
      const created = await bridge.startInvite(votes, away);
      setInvite({ code: created.code, votes, away, qr: created.qr });
    } catch (error) {
      setNotice(commandMessage(error, t("An invitation could not be created")));
    }
  }

  async function answerInvite(accept: boolean) {
    try {
      await bridge.confirmInvite(accept);
      if (!accept) setInvite(null);
    } catch (error) {
      setNotice(commandMessage(error, t("That pairing is no longer waiting")));
    }
  }

  async function cancelInvite() {
    await bridge.cancelInvite().catch(() => {});
    setInvite(null);
  }

  async function enableRecovery(recoveryKey: string) {
    try {
      await bridge.enableRecovery(recoveryKey);
      setRecoveryOn(true);
      setNotice(t("Recovery is on for this device"));
    } catch (error) {
      setNotice(commandMessage(error, t("Recovery could not be turned on")));
    }
  }

  async function syncNow() {
    try {
      await bridge.syncNow();
    } catch (error) {
      setNotice(commandMessage(error, t("Sync could not start")));
    }
  }

  async function foundControlPlane() {
    try {
      await bridge.foundControlPlane();
      setDevices(await bridge.devices());
      setNotice(t("Device management is set up · invite your other device from here"));
    } catch (error) {
      setNotice(commandMessage(error, t("Device management could not be set up")));
    }
  }

  async function removeDevice(device: string) {
    try {
      await bridge.removeDevice(device);
      setDevices(await bridge.devices());
      setNotice(t("Removal accepted · the other devices are moving to a new key"));
    } catch (error) {
      setNotice(commandMessage(error, t("The device could not be removed")));
    }
  }

  async function cancelEnrollment() {
    try {
      await bridge.cancelEnrollment();
      setDevices(await bridge.devices());
      setNotice(t("Enrollment cancelled · that device received no key"));
    } catch (error) {
      setNotice(commandMessage(error, t("The enrollment could not be cancelled")));
    }
  }

  async function rotateVaultKey() {
    try {
      const epoch = await bridge.rotateVaultKey();
      setDevices(await bridge.devices());
      setNotice(t("Vault moved to key epoch {epoch}", { epoch }));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault key could not be rotated")));
    }
  }

  async function recovered(recoveryKey: string, summary: string) {
    setDevices(await bridge.devices());
    setEntries(await bridge.listEntries());
    setLocked(false);
    setVaultStatus("unlocked");
    switchView(null);
    setRecoveryKey(recoveryKey);
    setNotice(summary);
  }

  async function restored(result: Restored) {
    setRestoring(false);
    const carried = result.items === 1 ? t("{count} item", { count: result.items }) : t("{count} items", { count: result.items });
    const conflicts = result.conflicts > 0 ? t(" · {count} still need your decision", { count: result.conflicts }) : "";
    const held = result.heldLeftBehind > 0 ? t(" · {count} held for review stayed in the archived copy", { count: result.heldLeftBehind }) : "";
    await recovered(result.recoveryKey, t("Backup restored as a new vault · {carried}{conflicts}{held} · the backup with its history is in the Archive", { carried, conflicts, held }));
  }

  async function putUnreadableAway() {
    try {
      const archive = await bridge.putUnreadableAway();
      setVaultProblem(null);
      setNotice(t("The vault file was moved to {archive} · nothing was deleted", { archive }));
    } catch (error) {
      if ((error as { code?: string } | null)?.code === "opened") {
        setVaultProblem(null);
        setVaultStatus("locked");
        setNotice(t("The vault file opens now · unlock it"));
      } else {
        setNotice(commandMessage(error, t("The vault file could not be moved")));
      }
    }
  }

  async function passwordReset() {
    setResetting(false);
    setEntries(await bridge.listEntries());
    setLocked(false);
    setVaultStatus("unlocked");
    const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
    if (unconfirmed) setRecoveryKey(unconfirmed);
    setNotice(t("New password set · the vault is unlocked"));
  }

  async function resetDevice() {
    try {
      await bridge.resetDevice();
      setEntries([]);
      setLocked(true);
      setVaultStatus("missing");
      setJoining(true);
      switchView(null);
      setDevices(await bridge.devices());
      setNotice(t("This device was reset · its old copy is in an archive folder · join again with an invitation"));
    } catch (error) {
      setNotice(commandMessage(error, t("This device could not be reset")));
    }
  }

  async function rejoined() {
    setDevices(await bridge.devices());
    setEntries(await bridge.listEntries());
    setNotice(t("Joined · this device kept its vault"));
  }

  async function joined() {
    setVaultStatus("unlocked");
    setLocked(false);
    setEntries(await bridge.listEntries());
    setNotice(t("Joined · copying the vault from the other device"));
  }

  async function sendFill(login: FillLogin, other = false) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      const totpCopied = other
        ? await bridge.approveFillOther(fill.requestId, login.id, session, login.slotId)
        : await bridge.approveFill(fill.requestId, login.id, session, login.slotId);
      setFill(null);
      setNotice(
        totpCopied
          ? t("{title} was sent to the page · one-time code copied for 30 seconds", { title: login.title })
          : t("{title} was sent to the page · the form was not submitted", { title: login.title }),
      );
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_for_this_page" ? t("That item is not a login for this page · nothing was sent")
        : commandMessage(error, t("The login could not be sent")));
      loadFill();
    }
  }

  async function sendNewLogin(draft: { title: string; username: string; password: string; slotId?: string; session?: string }) {
    const session = draft.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveNewLogin(fill.requestId, session, draft.title, draft.username, draft.password, draft.slotId);
      setFill(null);
      if (!locked) setEntries(await bridge.listEntries().catch(() => entries));
      loadWorkspaces();
      setNotice(t("{title} was saved and sent to the page · the form was not submitted", { title: draft.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved or sent")
        : commandMessage(error, t("The new login could not be saved")));
      loadFill();
    }
  }

  async function sendUpdatedPassword(login: FillLogin, password: string) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveUpdatePassword(fill.requestId, login.id, session, password, login.slotId);
      setFill(null);
      if (!locked) setEntries(await bridge.listEntries().catch(() => entries));
      loadWorkspaces();
      setNotice(t("Updated {title} and sent the new password · the form was not submitted", { title: login.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the password was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved or sent")
        : code === "not_for_this_page" ? t("That item cannot be updated for this page · nothing was saved or sent")
        : commandMessage(error, t("The password could not be updated")));
      loadFill();
    }
  }

  async function sendSaveNew(draft: { title: string; username: string; slotId?: string; session?: string }) {
    const session = draft.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveSaveNew(fill.requestId, session, draft.title, draft.username, draft.slotId);
      setFill(null);
      if (!locked) setEntries(await bridge.listEntries().catch(() => entries));
      loadWorkspaces();
      setNotice(t("{title} was saved to your vault", { title: draft.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved")
        : commandMessage(error, t("The new login could not be saved")));
      loadFill();
    }
  }

  async function sendSaveUpdate(login: FillLogin) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveSaveUpdate(fill.requestId, login.id, session, login.slotId);
      setFill(null);
      if (!locked) setEntries(await bridge.listEntries().catch(() => entries));
      loadWorkspaces();
      setNotice(t("Updated {title} with the captured password", { title: login.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the password was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved")
        : code === "not_for_this_page" ? t("That item cannot be updated for this page · nothing was saved")
        : commandMessage(error, t("The password could not be updated")));
      loadFill();
    }
  }

  async function sendCard(card: FillCardChoice) {
    const session = card.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveCard(fill.requestId, card.id, session, card.slotId);
      setFill(null);
      setNotice(t("{title} was sent to the page · the form was not submitted", { title: card.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the card was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_a_card" ? t("That card cannot be filled · nothing was sent")
        : commandMessage(error, t("The card could not be sent")));
      loadFill();
    }
  }

  async function sendIdentity(identity: FillIdentityChoice) {
    const session = identity.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveIdentity(fill.requestId, identity.id, session, identity.slotId);
      setFill(null);
      setNotice(t("{title} was sent to the page · the form was not submitted", { title: identity.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the identity was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_an_identity" ? t("That identity cannot be filled · nothing was sent")
        : commandMessage(error, t("The identity could not be sent")));
      loadFill();
    }
  }

  async function sendPasskey(choice: PasskeyChoice) {
    const session = choice.session ?? fill?.session;
    if (!fill || !session || !fill.passkey) return;
    const asked = fill.passkey;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approvePasskey(fill.requestId, session, choice);
      setFill(null);
      if (asked.ceremony === "create") {
        if (!locked) setEntries(await bridge.listEntries().catch(() => entries));
        loadWorkspaces();
      }
      setNotice(asked.ceremony === "create"
        ? t("A passkey for {rpId} was saved and sent to the page", { rpId: asked.rpId })
        : t("You were signed in to {rpId} with your passkey", { rpId: asked.rpId }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      if (code === "passkey_exists") { fillDecided.current = fill.requestId; setFill(null); }
      setNotice(code === "locked" ? t("The vault locked before the passkey was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_verified" ? t("You were not verified · nothing was sent")
        : code === "wrong_password" ? t("That is not this device's password · nothing was sent")
        : code === "passkey_exists" ? t("{rpId} already has a passkey of yours for this account · nothing new was made", { rpId: asked.rpId })
        : code === "not_for_this_page" ? t("That is not for this site · nothing was sent")
        : commandMessage(error, t("The passkey could not be sent")));
      if (code !== "passkey_exists") loadFill();
    }
  }

  async function useBrowserPasskey() {
    if (!fill) return;
    fillDecided.current = fill.requestId;
    await bridge.useBrowserPasskey(fill.requestId).catch(() => {});
    setFill(null);
    setNotice(t("The browser's own passkeys answer the page instead"));
  }

  async function denyFill() {
    if (!fill) return;
    fillDecided.current = fill.requestId;
    await bridge.denyFill(fill.requestId).catch(() => {});
    setFill(null);
    setNotice(t("Request denied · nothing was sent"));
  }

  const activeSlot = vaultSlots.find((slot) => slot.active) ?? vaultSlots[0] ?? null;
  const unlockedSlotCount = vaultSlots.filter((slot) => slot.status === "unlocked").length;
  const activeVaultLabel = !activeSlot || (vaultSlots.length <= 1 && activeSlot.slotId === "default" && activeSlot.name === "Personal")
    ? t("Personal vault")
    : activeSlot.name;

  async function selectSlot(slotId: string) {
    if (activeSlot?.slotId === slotId) return;
    try {
      const slots = await bridge.selectVaultSlot(slotId);
      setVaultSlots(slots);
      switchView(null);
      await reloadActiveWorkspace();
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function createSlot(name: string, badgeColor: string) {
    try {
      const created = await bridge.createVaultSlot(name, badgeColor);
      setAddVaultOpen(false);
      switchView(null);
      loadWorkspaces();
      await reloadActiveWorkspace();
      setNotice(t("Vault “{name}” added", { name: created.name }));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault slot could not be added")));
    }
  }

  async function renameSlot(slotId: string, name: string, badgeColor: string) {
    try {
      await bridge.renameVaultSlot(slotId, name, badgeColor);
      setManageSlot(null);
      loadWorkspaces();
      setNotice(t("Vault updated"));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function removeSlot(slotId: string, keepArchive: boolean) {
    try {
      const slots = await bridge.removeVaultSlot(slotId, keepArchive);
      setManageSlot(null);
      setVaultSlots(slots);
      switchView(null);
      await reloadActiveWorkspace();
      setNotice(keepArchive ? t("Vault removed · an archived copy was kept on this device") : t("Vault removed from this device"));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be removed")));
    }
  }

  async function lockSingleSlot(slotId: string) {
    try {
      const slots = await bridge.lockVaultSlot(slotId);
      setVaultSlots(slots);
      setManageSlot(null);
      if (activeSlot?.slotId === slotId) {
        showLocked();
        setVaultStatus("locked");
      }
      loadFill();
      if (endPairing()) setNotice(t("Vault locked · the pairing was cancelled"));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function lockAll() {
    const slots = await bridge.lockAllVaults();
    setVaultSlots(slots);
    showLocked();
    if (vaultStatus === "unlocked") setVaultStatus("locked");
    loadFill();
    if (endPairing()) setNotice(t("Vault locked · the pairing was cancelled"));
  }

  async function transferActiveItem(destSlotId: string, moveItem: boolean) {
    if (!activeSlot || !shown) return;
    try {
      await bridge.copyOrMoveItemToVault(activeSlot.slotId, destSlotId, shown.id, shown.revision, moveItem);
      const destName = vaultSlots.find((s) => s.slotId === destSlotId)?.name ?? destSlotId;
      setTransferOpen(false);
      setEntries(await bridge.listEntries());
      if (moveItem) setSelected("");
      loadWorkspaces();
      setNotice(moveItem
        ? t("Moved “{title}” to {vault}", { title: shown.title, vault: destName })
        : t("Copied “{title}” to {vault}", { title: shown.title, vault: destName }));
    } catch (error) {
      setNotice(commandMessage(error, t("The item could not be transferred")));
    }
  }

  async function lock() {
    if (vaultSlots.length > 1 && activeSlot) {
      await lockSingleSlot(activeSlot.slotId);
      return;
    }
    await bridge.lock();
    showLocked();
    if (vaultStatus === "unlocked") setVaultStatus("locked");
    loadWorkspaces();
    if (endPairing()) setNotice(t("Vault locked · the pairing was cancelled"));
  }

  async function finishUnlock() {
    setUnlockPassword("");
    // Unlocked, the window leaves the locked view even if the items cannot
    // all be read, so that it says what an unlock found in the file.
    const listed = await bridge.listEntries().then(
      (entries) => ({ entries, problem: null as string | null }),
      (error) => ({ entries: [] as VaultEntry[], problem: (error as { message?: string } | null)?.message ?? t("something went wrong") }),
    );
    setEntries(listed.entries);
    setLocked(false);
    setVaultStatus("unlocked");
    loadWorkspaces();
    // A recovery key the owner never confirmed storing is shown again.
    const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
    if (unconfirmed) setRecoveryKey(unconfirmed);
    setNotice(listed.problem !== null ? t("Vault unlocked · its items could not be read · {problem}", { problem: listed.problem })
      : unconfirmed ? t("Vault unlocked · store the recovery key shown here") : t("Vault unlocked"));
  }

  async function unlock() {
    // A second press while the first is still unlocking would only be told
    // the vault is unlocked already.
    if (!unlockPassword || unlocking.current) return;
    unlocking.current = true;
    setUnlockingVisual(true);
    try {
      await bridge.unlock(unlockPassword);
    } catch (error) {
      // Only a wrong password is said to be one: a file that did not pass
      // the unlock's checks is not put right by typing the password again.
      const failure = error as { code?: string; message?: string } | null;
      setNotice(failure?.code === "invalid_credentials"
        ? t("That unlock password was rejected")
        : t("The vault was not unlocked · {problem}", { problem: failure?.message ?? t("something went wrong") }));
      return;
    } finally {
      unlocking.current = false;
      setUnlockingVisual(false);
    }
    await finishUnlock();
  }

  async function unlockWithBiometrics() {
    if (unlocking.current || biometricWorking) return;
    unlocking.current = true;
    setBiometricWorking(true);
    setUnlockingVisual(true);
    try {
      await bridge.unlockWithBiometrics();
    } catch (error) {
      const failure = error as { code?: string; message?: string } | null;
      if (failure?.code === "biometric_invalidated" || failure?.code === "biometric_disabled" || failure?.code === "biometric_unavailable") {
        loadBiometric();
      }
      setNotice(commandMessage(error, t("{label} unlock did not complete", { label: biometric.label ?? t("Biometric") })));
      return;
    } finally {
      unlocking.current = false;
      setBiometricWorking(false);
      setUnlockingVisual(false);
    }
    await finishUnlock();
  }

  async function createVault() {
    if (unlockPassword.length < 12) { setNotice(t("Use at least 12 characters for this device password")); return; }
    setUnlockingVisual(true);
    try {
      const recovery = await bridge.createVault(unlockPassword);
      if (recovery) setRecoveryKey(recovery);
      setUnlockPassword("");
      setVaultStatus("unlocked");
      setLocked(false);
      setEntries(await bridge.listEntries().catch(() => []));
      loadWorkspaces();
      setNotice(t("Vault created · store the recovery key offline"));
    } catch {
      setNotice(t("The vault could not be created at this location"));
    } finally {
      setUnlockingVisual(false);
    }
  }

  const filterLabel = t(filter);
  const effectiveView: WorkspaceView | null = activeView && (!locked || activeView === "settings" || activeView === "devices" || activeView === "archives" || activeView === "browser")
    ? activeView
    : null;
  const breadcrumbLabel = effectiveView === "settings"
    ? t("Settings")
    : effectiveView === "devices"
      ? t("Devices and sync")
      : effectiveView === "deleted"
        ? t("Recently deleted")
        : effectiveView === "backup"
          ? t("Back up")
          : effectiveView === "archives"
            ? t("Archive")
            : effectiveView === "browser"
              ? t("Browser")
              : effectiveView === "import"
                ? t("Import")
                : effectiveView === "export"
                  ? t("Export")
                  : filterLabel;
  const themeToggleLabel = theme === "dark" ? t("Switch to light theme") : t("Switch to dark theme");
  const hasBlockingModal = Boolean(fill || review || heldOpen || history || addVaultOpen || manageSlot || transferOpen || generatorOpen || breachConfirmOpen);

  onGlobalKeyRef.current = (event: KeyboardEvent) => {
    const mod = event.metaKey || event.ctrlKey;
    const key = event.key.toLowerCase();
    if (mod && !event.altKey) {
      if (key === "k" && !locked && !fill) {
        event.preventDefault();
        setShortcutsOpen(false);
        setPaletteOpen((open) => !open);
        return;
      }
      if (key === "n" && !event.shiftKey && !locked && !fill) {
        event.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen(false);
        switchView(null);
        setEditor({ mode: "create" });
        return;
      }
      if (key === "l" && !locked && !fill) {
        event.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen(false);
        if (event.shiftKey && unlockedSlotCount > 1) void lockAll();
        else void lock();
        return;
      }
      if (!event.shiftKey && /^[1-8]$/.test(event.key) && vaultSlots.length > 1 && !editor && !hasBlockingModal) {
        const slot = vaultSlots[Number(event.key) - 1];
        if (slot) {
          event.preventDefault();
          setPaletteOpen(false);
          setShortcutsOpen(false);
          void selectSlot(slot.slotId);
        }
        return;
      }
      if (event.shiftKey && !locked && !editor && !hasBlockingModal && !paletteOpen && !shortcutsOpen && !effectiveView && !isTypingTarget(event.target)) {
        if (key === "c" && shown?.hasPassword) {
          event.preventDefault();
          void copySecret("password");
          return;
        }
        if (key === "t" && shown?.hasTotp) {
          event.preventDefault();
          void copySecret("code");
          return;
        }
      }
      return;
    }
    if (!event.altKey && !isTypingTarget(event.target)) {
      if (event.key === "/" && !locked && !editor && !hasBlockingModal && !paletteOpen && !shortcutsOpen) {
        event.preventDefault();
        if (effectiveView === null && searchRef.current) {
          searchRef.current.focus();
        } else {
          switchView(null);
          window.requestAnimationFrame(() => searchRef.current?.focus());
        }
        return;
      }
      if (event.key === "?" && !fill && !hasBlockingModal && !paletteOpen) {
        event.preventDefault();
        setShortcutsOpen((open) => !open);
      }
    }
  };

  function onEntryKeyDown(event: ReactKeyboardEvent<HTMLButtonElement>, index: number) {
    let next = -1;
    if (event.key === "ArrowDown") next = Math.min(visible.length - 1, index + 1);
    else if (event.key === "ArrowUp") next = Math.max(0, index - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = visible.length - 1;
    if (next === -1 || next === index) return;
    event.preventDefault();
    setEditor(null);
    setSelected(visible[next].id);
    const list = event.currentTarget.parentElement;
    const buttons = list?.querySelectorAll<HTMLButtonElement>(".entry-row");
    buttons?.[next]?.focus();
  }

  const onLockStage = locked && !effectiveView;

  const lockStageContent = vaultStatus === "missing" && vaultProblem ? (
    <UnreadablePanel problem={vaultProblem} onPutAway={() => void putUnreadableAway()} />
  ) : vaultStatus === "missing" && joining ? (
    <JoinPanel onCancel={() => setJoining(false)} onJoined={() => void joined()} onNotice={setNotice} />
  ) : vaultStatus === "missing" && restoring ? (
    <RestorePanel onCancel={() => setRestoring(false)} onRestored={(result) => void restored(result)} onNotice={setNotice} />
  ) : vaultStatus === "locked" && resetting ? (
    <ResetPasswordPanel onCancel={() => setResetting(false)} onReset={() => void passwordReset()} onNotice={setNotice} />
  ) : (
    <div className="empty-detail unlock-hero">
      {fill && <div className="conflict-banner fill-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{fill.passkey ? t("{origin} asks for a passkey in {browser}", { origin: fill.origin, browser: fill.browser }) : fill.save ? t("{browser} asks to save a login for {origin}", { browser: fill.browser, origin: fill.origin }) : t("{browser} asks to fill {what} into {origin}", { browser: fill.browser, what: fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login"), origin: fill.origin })}</strong><span>{vaultStatus === "missing" ? t("This device has no vault to fill from.") : fill.save ? t("Unlock to save or update this login. Nothing is saved until you confirm.") : t("Unlock to choose {what}. Nothing is sent until you choose.", { what: fill.passkey ? t("how to answer") : fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login") })}</span></div><button className="conflict-action" onClick={() => void denyFill()}>{t("Deny")}</button></div>}
      {vaultStatus === "missing" ? devices.resetArchive ? devices.resetReason === "left" ? (
        <><CircleAlert size={25} aria-hidden="true" /><h2>{t("This device's copy was put away")}</h2><span>{t("You had it moved to {archive}. Nothing was deleted. Join the new vault with an invitation from the device that started it, or create a new vault here.", { archive: devices.resetArchive })}</span></>
      ) : (
        <><CircleAlert size={25} aria-hidden="true" /><h2>{t("This device was removed from its vault")}</h2><span>{t("Your other devices removed it, so its copy was moved to {archive}. Nothing was deleted. Join again with an invitation from one of your other devices, or create a new vault here.", { archive: devices.resetArchive })}</span></>
      ) : (
        <><ClayKeySculpture theme={theme} unlocking={unlockingVisual} onPress={() => unlockInputRef.current?.focus()} /><h2>{t("Create your encrypted vault")}</h2><span>{t("This device keeps its own vault. Choose a strong local password.")}</span></>
      ) : (
        <><ClayKeySculpture theme={theme} unlocking={unlockingVisual} onPress={() => { if (unlockPassword) void unlock(); else if (biometric.available && biometric.enabled && !biometricWorking) void unlockWithBiometrics(); else unlockInputRef.current?.focus(); }} /><h2>{activeSlot && vaultSlots.length > 1 ? t("{name} locked", { name: activeSlot.name }) : t("Vault locked")}</h2><span>{sync.pending > 0 ? (sync.pending === 1 ? t("{count} received change is waiting to be verified when you unlock.", { count: sync.pending }) : t("{count} received changes are waiting to be verified when you unlock.", { count: sync.pending })) : (activeSlot && vaultSlots.length > 1 ? t("Enter your password to unlock {name}.", { name: activeSlot.name }) : t("Enter your password to unlock this vault."))}</span></>
      )}
      <div className="unlock-form">
        <input ref={unlockInputRef} aria-label={t("Vault password")} type="password" placeholder={vaultStatus === "missing" ? t("New device password") : t("Vault password")} value={unlockPassword} onChange={(event) => setUnlockPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") void (vaultStatus === "missing" ? createVault() : unlock()); }} />
        <ClayButton theme={theme} onClick={() => void (vaultStatus === "missing" ? createVault() : unlock())}>{vaultStatus === "missing" ? <><Plus size={15} aria-hidden="true" /> {t("Create")}</> : <><KeyRound size={15} aria-hidden="true" /> {t("Unlock")}</>}</ClayButton>
      </div>
      {vaultStatus !== "missing" && biometric.available && biometric.enabled && <button className="biometric-unlock-button" disabled={biometricWorking} onClick={() => void unlockWithBiometrics()}><Fingerprint size={15} aria-hidden="true" /> {biometricWorking ? t("Waiting for {label}…", { label: biometric.label ?? t("biometrics") }) : t("Unlock with {label}", { label: biometric.label ?? t("biometrics") })}</button>}
      <div className="unlock-links">
        {vaultStatus === "missing" && !previewMode && <button className="link-button" onClick={() => setJoining(true)}>{t("Join a vault from another device instead")}</button>}
        {vaultStatus === "missing" && !previewMode && <button className="link-button" onClick={() => setRestoring(true)}>{t("Restore from a backup instead")}</button>}
        {vaultStatus === "locked" && !previewMode && <button className="link-button" onClick={() => setResetting(true)}>{t("Forgot the password? Use the recovery key")}</button>}
        {vaultStatus === "missing" && devices.resetArchive && <button className="link-button" onClick={() => switchView("archives")}>{t("Look into the copy that was put away")}</button>}
      </div>
    </div>
  );

  return (
    <div className={`app-shell ${onLockStage ? "is-locked" : ""}`}>
      <a href="#main-content" className="skip-link" onClick={(event) => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>{t("Skip to main content")}</a>
      {!onLockStage && (
      <aside className="sidebar" aria-label={t("Vault navigation")}>
        <div className="sidebar-scroll">
          <div className="brand"><div className="brand-mark" aria-hidden="true"><BrandMark size={26} /></div><span>Open Secret</span></div>
          <div className="vault-switcher" aria-label={t("Vault workspaces")}>
            {vaultSlots.length <= 1 ? (
              <div className="vault-slot-wrap active">
                <div className="vault-slot-row active">
                  <span className={`vault-dot vault-color-${activeSlot?.badgeColor ?? "cobalt"}`} aria-hidden="true" />
                  <span className="vault-slot-name">{activeVaultLabel}</span>
                </div>
                {activeSlot && <button type="button" className="vault-manage-btn" title={t("Manage {name}", { name: activeSlot.name })} aria-label={t("Manage {name}", { name: activeSlot.name })} onClick={() => setManageSlot(activeSlot)}><MoreHorizontal size={14} aria-hidden="true" /></button>}
                {vaultSlots.length < MAX_VAULT_SLOTS && <button type="button" className="vault-manage-btn" title={t("Add vault")} aria-label={t("Add vault")} onClick={() => setAddVaultOpen(true)}><Plus size={14} aria-hidden="true" /></button>}
              </div>
            ) : (
              <>
                <div className="vault-switcher-head">
                  <span>{t("Vaults")}</span>
                  {vaultSlots.length < MAX_VAULT_SLOTS && <button type="button" className="add-vault-inline" onClick={() => setAddVaultOpen(true)}><Plus size={12} aria-hidden="true" /> {t("Add vault")}</button>}
                </div>
                <div className="vault-slot-list" role="navigation" aria-label={t("Vault workspaces")}>
                  {vaultSlots.map((slot) => (
                    <div key={slot.slotId} className={`vault-slot-wrap ${slot.active ? "active" : ""}`}>
                      <button
                        type="button"
                        className={`vault-slot-row ${slot.active ? "active" : ""}`}
                        aria-current={slot.active ? "true" : undefined}
                        onClick={() => void selectSlot(slot.slotId)}
                      >
                        <span className={`vault-dot vault-color-${slot.badgeColor}`} aria-hidden="true" />
                        <span className="vault-slot-name">{slot.name}</span>
                      </button>
                      {slot.active && <button type="button" className="vault-manage-btn" title={t("Manage {name}", { name: slot.name })} aria-label={t("Manage {name}", { name: slot.name })} onClick={() => setManageSlot(slot)}><MoreHorizontal size={14} aria-hidden="true" /></button>}
                      <span className="vault-slot-meta">
                        {slot.status === "unlocked"
                          ? (slot.itemCount ?? 0)
                          : slot.status === "locked"
                            ? <LockKeyhole size={11} aria-label={t("Locked")} />
                            : t("Setup")}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
          <nav className="nav-list" aria-label={t("Vault filters")}>
            <p className="nav-caption">{t("Your vault")}</p>
            {filters.map((item) => <button key={item} className={`nav-item ${!effectiveView && filter === item ? "active" : ""}`} aria-current={!effectiveView && filter === item ? "page" : undefined} onClick={() => { switchView(null); setEditor(null); setFilter(item); }}><span className={`nav-icon ${item === "Favorites" ? "star" : ""}`} aria-hidden="true">{FILTER_ICONS[item]}</span>{t(item)}<span className="nav-count">{entries.filter((entry) => inFilter(entry, item, attention)).length}</span></button>)}
          </nav>
          <div className="sidebar-bottom">
            <button className="utility" onClick={() => setGeneratorOpen(true)}><Dices size={15} aria-hidden="true" /> {t("Generator")}</button>
            <button className={`utility ${effectiveView === "archives" ? "active" : ""}`} aria-current={effectiveView === "archives" ? "page" : undefined} onClick={() => switchView("archives")} disabled={previewMode}><Archive size={15} aria-hidden="true" /> {t("Archive")}</button>
            <button className={`utility ${effectiveView === "backup" ? "active" : ""}`} aria-current={effectiveView === "backup" ? "page" : undefined} onClick={() => switchView("backup")} disabled={(previewMode && !previewHasBackup()) || locked}><HardDriveDownload size={15} aria-hidden="true" /> {t("Back up")}</button>
            <button className={`utility ${effectiveView === "browser" ? "active" : ""}`} aria-current={effectiveView === "browser" ? "page" : undefined} onClick={() => switchView("browser")} disabled={previewMode}><Globe size={15} aria-hidden="true" /> {t("Browser")}</button>
            <button className={`utility ${effectiveView === "deleted" ? "active" : ""}`} aria-current={effectiveView === "deleted" ? "page" : undefined} onClick={() => void openDeleted()} disabled={locked}><Trash2 size={15} aria-hidden="true" /> {t("Recently deleted")}</button>
            <button className={`utility ${effectiveView === "settings" ? "active" : ""}`} aria-current={effectiveView === "settings" ? "page" : undefined} onClick={() => switchView("settings")}><SettingsIcon size={15} aria-hidden="true" /> {t("Settings")}</button>
          </div>
        </div>
        <button className={`device-card ${effectiveView === "devices" ? "active" : ""}`} aria-current={effectiveView === "devices" ? "page" : undefined} onClick={() => switchView("devices")} disabled={devicesUnavailable}><div className="device-icon" aria-hidden="true"><Fingerprint size={16} /></div><div><strong>{t("Devices")}</strong><span>{previewMode ? t("Preview data only") : sync.state === "removed" ? t("Removed · tap for details") : sync.devices > 0 ? (sync.devices === 1 ? t("Syncs with {count} other device", { count: sync.devices }) : t("Syncs with {count} other devices", { count: sync.devices })) : t("Only device · tap to add one")}</span></div></button>
      </aside>
      )}

      <main id="main-content" className={`content-pane ${onLockStage ? "lock-stage-pane" : ""}`} tabIndex={-1}>
        {onLockStage ? (
          <>
            <header className="topbar lock-stage-bar">
              <div className="lock-stage-brand"><div className="brand-mark" aria-hidden="true"><BrandMark size={26} /></div><span>Open Secret</span></div>
              {vaultSlots.length > 1 && (
                <div className="vault-switcher lock-stage-vaults" role="navigation" aria-label={t("Vault workspaces")}>
                  {vaultSlots.map((slot) => (
                    <div key={slot.slotId} className={`vault-slot-wrap ${slot.active ? "active" : ""}`}>
                      <button
                        type="button"
                        className={`vault-slot-row ${slot.active ? "active" : ""}`}
                        aria-current={slot.active ? "true" : undefined}
                        onClick={() => void selectSlot(slot.slotId)}
                      >
                        <span className={`vault-dot vault-color-${slot.badgeColor}`} aria-hidden="true" />
                        <span className="vault-slot-name">{slot.name}</span>
                        <span className="vault-slot-meta">
                          {slot.status === "unlocked"
                            ? (slot.itemCount ?? 0)
                            : slot.status === "locked"
                              ? <LockKeyhole size={11} aria-label={t("Locked")} />
                              : t("Setup")}
                        </span>
                      </button>
                      {slot.active && <button type="button" className="vault-manage-btn" title={t("Manage {name}", { name: slot.name })} aria-label={t("Manage {name}", { name: slot.name })} onClick={() => setManageSlot(slot)}><MoreHorizontal size={13} aria-hidden="true" /></button>}
                    </div>
                  ))}
                  {vaultSlots.length < MAX_VAULT_SLOTS && <button type="button" className="icon-button" title={t("Add vault")} aria-label={t("Add vault")} onClick={() => setAddVaultOpen(true)}><Plus size={15} aria-hidden="true" /></button>}
                </div>
              )}
              <div className="top-actions">
                <button className={`sync-status ${syncLabel(sync).tone}`} onClick={() => devicesUnavailable ? setNotice(t("Sync is unavailable in the browser preview")) : switchView("devices")} disabled={devicesUnavailable} title={sync.message ?? undefined}><span className="status-dot" aria-hidden="true" />{syncLabel(sync).text}</button>
                {unlockedSlotCount > 0 && <button className="lock-all-btn" title={t("Lock all vaults")} onClick={() => void lockAll()}>{t("Lock all")}</button>}
                <button className="icon-button" title={t("Settings")} aria-label={t("Settings")} onClick={() => switchView("settings")}><SettingsIcon size={17} aria-hidden="true" /></button>
                <button className="icon-button" title={themeToggleLabel} aria-label={themeToggleLabel} onClick={toggleTheme}>{theme === "dark" ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}</button>
              </div>
            </header>
            <div className="lock-stage-body">{lockStageContent}</div>
          </>
        ) : (
        <>
        <header className="topbar">
          <nav className="breadcrumbs" aria-label={t("Breadcrumb")}>{effectiveView === "settings" ? <strong>{breadcrumbLabel}</strong> : <><span className="breadcrumb-vault">{activeSlot && vaultSlots.length > 1 && <span className={`vault-dot vault-color-${activeSlot.badgeColor}`} aria-hidden="true" />}{activeVaultLabel}</span><ChevronRight size={14} aria-hidden="true" /><strong>{breadcrumbLabel}</strong></>}</nav>
          <div className="top-actions">
            <button className={`sync-status ${syncLabel(sync).tone}`} onClick={() => switchView("devices")} disabled={devicesUnavailable} title={sync.message ?? undefined}><span className="status-dot" aria-hidden="true" />{syncLabel(sync).text}</button>
            <button className="icon-button" title={themeToggleLabel} aria-label={themeToggleLabel} onClick={toggleTheme}>{theme === "dark" ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}</button>
            {unlockedSlotCount > 1 && <button className="lock-all-btn" title={t("Lock all vaults")} onClick={() => void lockAll()}>{t("Lock all")}</button>}
            {!locked && <button className="lock-vault-btn" title={t("Lock vault")} aria-label={t("Lock vault")} onClick={lock}><LockKeyhole size={14} aria-hidden="true" /> {t("Lock")}</button>}
          </div>
        </header>
        {effectiveView === "settings" ? (
          <WorkspacePanel key="settings" view="settings" eyebrow={t("SETTINGS")} title={t("On this computer")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <SettingsPanel activeVaultName={vaultSlots.length > 1 ? activeVaultLabel : null} localePreference={preference} onLocaleChange={setPreference} themePreference={themePreference} onThemeChange={setThemePreference} minutes={autoLockMinutes} copyTotpOnFill={copyTotpOnFill} checkUpdatesPeriodically={checkUpdatesPeriodically} biometric={biometric} locked={locked} storageRefreshKey={`${activeSlot?.slotId ?? "default"}:${entries.length}:${entries.reduce((sum, entry) => sum + (entry.attachments ?? 0), 0)}`} breachReport={breachReport} breachChecking={breachChecking} onChange={(minutes) => void changeAutoLock(minutes)} onCopyTotpOnFill={(enabled) => void changeCopyTotpOnFill(enabled)} onCheckUpdatesPeriodically={(enabled) => void changeCheckUpdatesPeriodically(enabled)} onBiometricChange={setBiometric} onPasswordChanged={loadBiometric} onVaultLocked={() => { setLocked(true); setActiveView(null); }} onOpenShortcuts={() => setShortcutsOpen(true)} onOpenBreachCheck={() => setBreachConfirmOpen(true)} onNotice={setNotice} />
          </WorkspacePanel>
        ) : effectiveView === "devices" ? (
          <WorkspacePanel key="devices" view="devices" eyebrow={t("DEVICES")} title={t("Devices and sync")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            {!locked && !recoveryOn && devices.setup === "ready" && <RecoveryPrompt onEnable={(key) => void enableRecovery(key)} />}
            <DevicesPanel sync={sync} devices={devices} invite={invite} locked={locked} onInvite={(votes, away) => void startInvite(votes, away)} onAnswer={(accept) => void answerInvite(accept)} onCancelInvite={() => void cancelInvite()} onSync={() => void syncNow()} onFound={() => void foundControlPlane()} onRemove={(device) => void removeDevice(device)} onCancelEnrollment={() => void cancelEnrollment()} onRotateKey={() => void rotateVaultKey()} onRejoined={() => void rejoined()} onRecovered={(key, summary) => void recovered(key, summary)} onUnlock={() => { switchView(null); setNotice(t("Enter the vault password to unlock")); }} rejoining={rejoining} onRejoining={setRejoining} onReset={() => void resetDevice()} onNotice={setNotice} onCopy={(text) => { void bridge.copyInvitation(text).then(() => setNotice(t("Invitation copied · it works once · cleared in 30 seconds")), (error) => setNotice(commandMessage(error, t("Nothing was copied")))); }} onRelayChanged={() => { void bridge.devices().then(setDevices).catch(() => {}); }} />
          </WorkspacePanel>
        ) : effectiveView === "deleted" && deleted && !locked ? (
          <WorkspacePanel key="deleted" view="deleted" eyebrow={t("DELETED")} title={t("Recently deleted")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <DeletedPanel items={deleted} onRestore={(item) => void restore(item.id, item.last, item.heads, t("{title} restored", { title: item.title }))} onDismiss={(item) => void dismissDeleted(item)} onEmpty={() => void emptyTrash()} />
          </WorkspacePanel>
        ) : effectiveView === "backup" && !locked ? (
          <WorkspacePanel key="backup" view="backup" eyebrow={t("BACKUP")} title={t("Back up this vault")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <BackupPanel recoveryOn={recoveryOn} onOpenDevices={() => switchView("devices")} onSaved={loadBackupAge} onNotice={setNotice} />
          </WorkspacePanel>
        ) : effectiveView === "archives" ? (
          <WorkspacePanel key="archives" view="archives" eyebrow={t("ARCHIVE")} title={t("Copies put away on this device")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <ArchivesPanel canCopy={!locked} onCopied={() => { void bridge.listEntries().then(setEntries).catch(() => {}); }} onNotice={setNotice} />
          </WorkspacePanel>
        ) : effectiveView === "browser" ? (
          <WorkspacePanel key="browser" view="browser" eyebrow={t("BROWSER")} title={t("Filling into a browser")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <BrowserPanel locked={locked} onNotice={setNotice} />
          </WorkspacePanel>
        ) : effectiveView === "import" && !locked ? (
          <WorkspacePanel key="import" view="import" eyebrow={t("IMPORT")} title={t("Bring in logins from another app")} closeLabel={t("Close")} onClose={closeImport}>
            <ImportPanel onImported={(added) => void imported(added)} onNotice={setNotice} />
          </WorkspacePanel>
        ) : effectiveView === "export" && !locked ? (
          <WorkspacePanel key="export" view="export" eyebrow={t("EXPORT")} title={t("Export as FIDO CXF")} closeLabel={t("Close")} onClose={() => switchView(null, "export")}>
            <ExportPanel onOpenBackup={previewMode ? undefined : () => switchView("backup")} onNotice={setNotice} />
          </WorkspacePanel>
        ) : (
        <div className="workspace">
          <div className="list-column">
            <div className="list-heading">
              <h1>{visible.length} <span>{t("items")}</span></h1>
              <div className="list-heading-actions">
                <button ref={importBtnRef} className="icon-button" title={t("Import")} aria-label={t("Import")} onClick={() => switchView("import")} disabled={locked}><ArrowDownToLine size={16} aria-hidden="true" /></button>
                <button ref={exportBtnRef} className="icon-button" title={t("Export")} aria-label={t("Export")} onClick={() => switchView("export")} disabled={locked}><ArrowUpFromLine size={16} aria-hidden="true" /></button>
                <button className="new-item-btn" title={`${t("New item")} (${MOD_LABEL} N)`} onClick={() => { if (!locked) { switchView(null); setEditor({ mode: "create" }); } }} disabled={locked}><Plus size={15} aria-hidden="true" /> {t("New item")}</button>
              </div>
            </div>
            {!locked && availableUpdate?.available && <div className="backup-reminder" role="status"><ShieldCheck size={13} aria-hidden="true" /><span>{t("Desktop {latest} is available", { latest: availableUpdate.latest })}</span><button onClick={() => switchView("settings")}>{t("Review")}</button></div>}
            {!locked && backupAge?.due && <div className="backup-reminder" role="status"><HardDriveDownload size={13} aria-hidden="true" /><span>{backupAge.days === null ? t("No backup of this vault yet") : t("Last backup {days} days ago, from {where}", { days: backupAge.days, where: backupAge.device ? t("device {device}", { device: backupAge.device }) : t("this computer") })}</span><button onClick={() => switchView("backup")} disabled={previewMode}>{t("Back up")}</button></div>}
            {!locked && held.length > 0 && <div className="conflict-banner held-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{held.length === 1 ? t("{count} change is held for review", { count: held.length }) : t("{count} changes are held for review", { count: held.length })}</strong><span>{t("Written by a device that is not one of this vault's devices. Not part of your vault until you decide.")}</span></div><button className="conflict-action" onClick={() => setHeldOpen(true)}>{t("Review")}</button></div>}
            {!locked && filter === "Needs attention" && <div className="backup-reminder" role="status" data-testid="breach-reminder"><ShieldCheck size={13} aria-hidden="true" /><span>{breachReport ? (breachReport.checkedLogins === 0 ? t("No login passwords to check") : breachReport.breached.length === 0 ? t("No breached passwords found ({checked} checked)", { checked: breachReport.checkedLogins }) : breachReport.breached.length === 1 ? t("Checked {checked} logins · 1 breached", { checked: breachReport.checkedLogins }) : t("Checked {checked} logins · {count} breached", { checked: breachReport.checkedLogins, count: breachReport.breached.length })) : t("Check against known breaches (opt-in)")}</span><button disabled={breachChecking} onClick={() => setBreachConfirmOpen(true)}>{breachChecking ? t("Checking…") : breachReport ? t("Check again…") : t("Check…")}</button></div>}
            <label className="search-box"><Search size={16} aria-hidden="true" /><input ref={searchRef} aria-label={t("Search vault")} value={query} onChange={(event) => setQuery(event.target.value)} placeholder={t("Search your vault")} /><kbd aria-hidden="true">⌘ K</kbd></label>
            {!locked && allTags.length > 0 && <div className="tag-bar" role="group" aria-label={t("Filter by tag")}>{allTags.map((tag) => {
              const on = selectedTag?.toLowerCase() === tag.toLowerCase();
              return <button key={tag} type="button" className={`tag-chip ${on ? "active" : ""}`} aria-pressed={on} onClick={() => setSelectedTag(on ? null : tag)}>#{tag}</button>;
            })}</div>}
            <div className="entry-list" role="region" aria-label={t("Vault items")}>{visible.map((entry, index) => <button key={entry.id} className={`entry-row ${active?.id === entry.id ? "selected" : ""}`} aria-current={active?.id === entry.id ? "true" : undefined} onClick={() => { setEditor(null); setSelected(entry.id); }} onKeyDown={(event) => onEntryKeyDown(event, index)}><div className={`entry-logo logo-${entry.kind}`} aria-hidden="true">{entry.kind === "secure_note" ? <FileText size={16} /> : entry.title.slice(0, 1)}</div><div className="entry-copy"><strong>{entry.title}</strong><span>{subtitle(entry)}</span></div><div className="entry-meta">{attention.has(entry.id) && <span className="attention" title={attention.get(entry.id)?.join(" ")} aria-label={t("Needs attention")}>!</span>}<span className="favorite-slot">{entry.favorite && <span className="favorite" aria-label={t("Favorite")}><Star size={13} fill="currentColor" aria-hidden="true" /></span>}</span></div></button>)}{visible.length === 0 && <div className="empty-list"><Search size={22} aria-hidden="true" /><strong>{t("No matching items")}</strong><span>{t("Try a different search or filter.")}</span></div>}</div>
          </div>
          <div className="detail-column">{editor ? <InlineEditorPanel key={editor.mode === "edit" ? editor.detail.id : "create"} eyebrow={editor.mode === "edit" ? t("EDIT ITEM") : t("NEW ITEM")} title={editor.mode === "edit" ? editor.detail.title : t("Create an item")} closeLabel={t("Close")} onClose={() => setEditor(null)}><EntryEditor detail={editor.mode === "edit" ? editor.detail : undefined} generator={generator} onGeneratorChoice={(choice) => void changeGenerator(choice)} onCancel={() => setEditor(null)} onSave={saveEntry} onDelete={editor.mode === "edit" ? deleteEntry : undefined} onNotice={setNotice} /></InlineEditorPanel> : active ? <div className="detail-inner">
            <div className="detail-head">
              <div className={`detail-logo logo-${active.kind}`} aria-hidden="true">{active.kind === "secure_note" ? <FileText size={21} /> : active.title.slice(0, 1)}</div>
              <div className="detail-title"><div><h2>{active.title}</h2>{active.url && <span>{active.url}</span>}</div></div>
              <div className="detail-head-actions">
                {shown?.hasPassword && <button className="detail-copy-btn" onClick={() => void copySecret("password")}><Copy size={13} aria-hidden="true" /> {t("Copy password")}</button>}
                <button className="detail-edit-btn" onClick={() => void openEditor()}><Pencil size={13} aria-hidden="true" /> {t("Edit")}</button>
              </div>
            </div>
            {active.conflict && <div className="conflict-banner detail-top-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("Needs your decision")}</strong><span>{t("Two signed revisions changed this item concurrently. Autofill is paused.")}</span></div><button className="conflict-action" onClick={() => void openReview()}>{t("Review versions")}</button></div>}
            {attention.has(active.id) && <div className="conflict-banner attention-note detail-top-banner" role="status"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("Worth changing this password")}</strong><span>{attention.get(active.id)?.join(" ")}</span></div></div>}
            <ItemRecord entry={active} detail={shown?.id === active.id ? shown : null} onCopyUsername={() => { void navigator.clipboard?.writeText(active.username ?? ""); setNotice(t("Username copied")); }} onCopyUrl={() => { void navigator.clipboard?.writeText(active.url ?? ""); setNotice(t("Website copied")); }} onCopy={(what, name, label) => void copySecret(what, name, label)} onRemovePasskey={(rpId, credentialId) => void removePasskey(rpId, credentialId)} onSaveAttachment={(attachment) => void saveAttachment(attachment)} onCopyAttachmentText={(attachment) => void copyAttachmentText(attachment)} onRemoveAttachment={(attachmentId) => void removeAttachment(attachmentId)} onCopySshPublicKey={() => void copySshPublicKey()} onRemoveSshKey={() => void removeSshKey()} onSelectTag={(tag) => setSelectedTag((current) => current?.toLowerCase() === tag.toLowerCase() ? null : tag)} />
            <div className="detail-tools-strip">
              <div className="detail-tools-left">
                {shown && !active.conflict && (shown.attachments?.length ?? 0) < 16 && <button className="detail-tool-btn" onClick={() => void attachFile()}><Paperclip size={13} aria-hidden="true" /> {t("Attach file")}</button>}
                {shown && !active.conflict && !shown.sshKey && (active.kind === "secure_note" || active.kind === "login") && <button className="detail-tool-btn" onClick={() => setSshKeyModalOpen(true)}><Terminal size={13} aria-hidden="true" /> {t("Add SSH key")}</button>}
                {vaultSlots.length > 1 && shown && !active.conflict && <button className="detail-tool-btn" onClick={() => setTransferOpen(true)}><ArrowRightLeft size={13} aria-hidden="true" /> {t("Move / Copy")}</button>}
              </div>
              <button className="detail-tool-btn detail-history-btn" onClick={() => void openHistory()}><Clock3 size={13} aria-hidden="true" /> {t("History")} <ChevronRight size={13} aria-hidden="true" /></button>
            </div>
          </div> : <div className="empty-detail"><KeyRound size={24} aria-hidden="true" /><h2>{t("Select an item")}</h2><span>{t("Your encrypted record will appear here after selection.")}</span></div>}</div>
        </div>
        )}
        {rowsChanged && !locked ? <div className="recovery-overlay" role="alert"><div className="recovery-card rows-changed-card"><strong>{t("Something in this vault's file was taken out, changed, or set back")}</strong><span>{t("Since this computer last wrote to it, something outside Open Secret Manager removed or changed records in the vault's file, or put an earlier copy of the file in its place: an item, an edit, or a device's keys may be missing. Your other devices send back what they have at the next sync. If this is your only device, restore a backup to get it back. If you did not put back an earlier copy yourself, check this computer for software you do not trust.")}</span><button onClick={() => { setRowsChanged(false); void bridge.confirmRowsChanged().catch(() => {}); }}>{t("I understand")}</button></div></div> : rowsUnchecked && !locked ? <div className="recovery-overlay" role="alert"><div className="recovery-card rows-unchecked-card"><strong>{t("The vault's file could not be checked against an earlier copy")}</strong><span>{t("This computer's keystore did not answer, so this unlock could not tell whether an earlier copy of the vault's file was put in its place. Nothing was found changed. Allow Open Secret Manager in the keystore (the Keychain on macOS, the keyring on Linux) to have it checked again at the next unlock.")}</span><button onClick={() => setRowsUnchecked(false)}>{t("I understand")}</button></div></div> : recoveryKey && !locked && <div className="recovery-overlay" role="region" aria-label={t("Recovery key · store this offline")}><div className="recovery-card"><strong>{t("Recovery key · store this offline")}</strong><code>{recoveryKey}</code><span>{t("It is shown after every unlock until you confirm here that you stored it.")}</span><button onClick={() => { setRecoveryKey(null); void bridge.confirmRecoveryKey().catch(() => {}); }}>{t("I stored it")}</button></div></div>}
        </>
        )}
      </main>
      {generatorOpen && <ModalDialog className="generator-modal" title={t("Password generator")} closeLabel={t("Close")} onClose={() => setGeneratorOpen(false)}>{generator && <Generator choice={generator} onChoice={(choice) => void changeGenerator(choice)} onCopy={(value) => void copyGenerated(value)} />}</ModalDialog>}
      {paletteOpen && !locked && <ModalDialog className="generator-modal palette-modal" title={t("Quick search and commands")} closeLabel={t("Close")} onClose={() => setPaletteOpen(false)}><CommandPalettePanel entries={entries} slots={vaultSlots} activeSlotId={activeSlot?.slotId ?? null} unlockedSlotCount={unlockedSlotCount} canCopyPassword={Boolean(shown?.hasPassword)} canCopyTotp={Boolean(shown?.hasTotp)} devicesUnavailable={devicesUnavailable} onClose={() => setPaletteOpen(false)} onSelectEntry={(id) => { switchView(null); setEditor(null); setFilter("All items"); setSelectedTag(null); setSelected(id); }} onSelectSlot={(slotId) => void selectSlot(slotId)} onNewItem={() => { switchView(null); setEditor({ mode: "create" }); }} onCopyPassword={() => void copySecret("password")} onCopyTotp={() => void copySecret("code")} onOpenGenerator={() => setGeneratorOpen(true)} onOpenSettings={() => switchView("settings")} onOpenDevices={() => switchView("devices")} onLock={() => void lock()} onLockAll={() => void lockAll()} onOpenShortcuts={() => setShortcutsOpen(true)} /></ModalDialog>}
      {shortcutsOpen && <ModalDialog className="generator-modal" title={t("Keyboard shortcuts")} closeLabel={t("Close")} onClose={() => setShortcutsOpen(false)}><KeyboardShortcutsPanel /></ModalDialog>}
      {breachConfirmOpen && !locked && <ModalDialog className="generator-modal" title={t("Check for breached passwords")} closeLabel={t("Close")} onClose={() => { if (!breachChecking) setBreachConfirmOpen(false); }}>
        <div className="device-panel">
          <p className="review-hint">{t("Sends only the first 5 characters of each login password's SHA-1 hash (k-Anonymity with padding) to api.pwnedpasswords.com in randomized order.")}</p>
          <p className="review-hint">{t("Plaintext passwords, full hashes, usernames, and websites never leave this device. Results stay in memory only until the vault locks.")}</p>
          <div className="form-actions">
            <button type="button" className="secondary" disabled={breachChecking} onClick={() => setBreachConfirmOpen(false)}>{t("Cancel")}</button>
            <button type="button" className="generate-button" disabled={breachChecking} onClick={() => void runBreachCheck()}>{breachChecking ? t("Checking…") : t("Check now")}</button>
          </div>
        </div>
      </ModalDialog>}
      {review && <ModalDialog className="generator-modal modal-wide" title={review.title} closeLabel={t("Close")} onClose={() => setReview(null)}><p className="review-hint">{t("These versions were changed independently. Keep one; it replaces all of them.")}{review.versions.some((version) => version.differs.includes("passkeys")) && t(" The passkeys of every version are kept, whichever you keep; remove one afterwards if you mean to.")}</p><div className="version-list">{review.versions.map((version) => <div key={version.revision} className="version-card"><div className="version-meta"><strong>{version.thisDevice ? t("This device") : t("Device {device}", { device: version.device })}</strong><code>{version.revision.slice(0, 10)}</code></div>{version.deleted ? <span className="version-deleted">{t("Deleted this item")}</span> : <dl><dt>{t("Title")}</dt><dd>{version.title}</dd><dt>{t("Username")}</dt><dd>{version.username || "—"}</dd><dt>{t("Website")}</dt><dd>{version.url || "—"}</dd>{review.versions.some((candidate) => (candidate.attachments?.length ?? 0) > 0) && <><dt>{t("Attachments")}</dt><dd>{version.attachments && version.attachments.length > 0 ? version.attachments.map((attachment) => `${attachment.filename} (${formatBytes(attachment.plaintextSize)})`).join(", ") : t("None")}</dd></>}{version.differs.length > 0 && <><dt>{t("Differs in")}</dt><dd>{version.differs.join(", ")}</dd></>}</dl>}<button className="generate-button" onClick={() => void keepVersion(version.revision)}>{version.deleted ? t("Keep deletion") : t("Keep this version")}</button></div>)}</div></ModalDialog>}
      {heldOpen && !locked && held.length > 0 && <ModalDialog className="generator-modal modal-wide" title={t("Changes from outside this vault")} closeLabel={t("Close")} onClose={() => setHeldOpen(false)}><HeldPanel held={held} otherDevices={sync.devices > 0} onDecide={(change, keep) => void decideHeld(change, keep)} /></ModalDialog>}
      {history && !locked && <ModalDialog className="generator-modal modal-wide" title={history.title} closeLabel={t("Close")} onClose={() => setHistory(null)}><HistoryPanel versions={history.versions} onRestore={(revision) => void restore(history.id, revision, history.versions.filter((version) => version.current).map((version) => version.revision), t("Version restored"))} /></ModalDialog>}
      {addVaultOpen && <ModalDialog className="generator-modal" title={t("Add vault")} closeLabel={t("Close")} onClose={() => setAddVaultOpen(false)}><AddVaultPanel existingCount={vaultSlots.length} onCancel={() => setAddVaultOpen(false)} onCreate={(name, color) => void createSlot(name, color)} /></ModalDialog>}
      {manageSlot && <ModalDialog className="generator-modal" title={t("Manage vault")} closeLabel={t("Close")} onClose={() => setManageSlot(null)}><ManageVaultPanel slot={manageSlot} canRemove={vaultSlots.length > 1} onCancel={() => setManageSlot(null)} onSave={(name, color) => void renameSlot(manageSlot.slotId, name, color)} onLock={() => void lockSingleSlot(manageSlot.slotId)} onRemove={(keepArchive) => void removeSlot(manageSlot.slotId, keepArchive)} /></ModalDialog>}
      {transferOpen && !locked && activeSlot && shown && <ModalDialog className="generator-modal" title={t("Copy or move “{title}”", { title: shown.title })} closeLabel={t("Close")} onClose={() => setTransferOpen(false)}><TransferItemPanel sourceSlotId={activeSlot.slotId} slots={vaultSlots} onCancel={() => setTransferOpen(false)} onConfirm={(destSlotId, moveItem) => void transferActiveItem(destSlotId, moveItem)} /></ModalDialog>}
      {sshKeyModalOpen && !locked && shown && <ModalDialog className="generator-modal" title={t("Add an SSH key")} closeLabel={t("Close")} onClose={closeSshKeyModal}><AddSshKeyPanel onCancel={closeSshKeyModal} onGenerate={(algorithm, comment) => generateSshKey(algorithm, comment)} onImport={(comment) => importSshKey(comment)} onCompletePassphrase={(passphrase) => completeSshKeyImport(passphrase)} onCancelPassphrase={() => void bridge.cancelSshKeyImport().catch(() => {})} /></ModalDialog>}
      {sshSign && <ModalDialog className="generator-modal modal-wide" title={sshSign.operationKind === "userauth" ? t("SSH login as {user}", { user: sshSign.operationDetail }) : sshSign.operationKind === "sshsig" ? t("Git / SSH signature ({namespace})", { namespace: sshSign.operationDetail }) : t("SSH signature request")} closeLabel={t("Close")} onClose={() => void decideSshSign(false)}><SshSignApprovalPanel asked={sshSign} onApprove={(allowForTenMinutes) => void decideSshSign(true, allowForTenMinutes)} onDeny={() => void decideSshSign(false)} /></ModalDialog>}
      {fill && (!locked || Boolean(fill.session)) && <ModalDialog className="generator-modal modal-wide" eyebrow={t("ASKED BY {browser}", { browser: fill.browser.toUpperCase() })} title={fill.passkey ? fill.passkey.ceremony === "create" ? t("Save a passkey for {rpId}", { rpId: fill.passkey.rpId }) : t("Sign in to {rpId} with a passkey", { rpId: fill.passkey.rpId }) : fill.save ? t("Save a login for {origin}", { origin: fill.origin }) : fill.signUp && !fill.signUp.hasCurrentPassword && fill.logins.length === 0 ? t("Make a strong password for {origin}", { origin: fill.origin }) : t("Fill {what} into {origin}", { what: fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login"), origin: fill.origin })} titleClassName="fill-origin" ariaLabel={fill.passkey ? t("A passkey") : fill.save ? t("Save a login") : fill.card ? t("Fill a card") : fill.identity ? t("Fill an identity") : t("Fill a login")}>{fill.passkey ? <PasskeyPanel key={`${fill.requestId} ${fill.session}`} asked={fill} passkey={fill.passkey} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onSend={sendPasskey} onUseBrowser={() => void useBrowserPasskey()} onDeny={() => void denyFill()} /> : fill.save ? <SavePanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onSaveNew={sendSaveNew} onUpdateExisting={sendSaveUpdate} onDeny={() => void denyFill()} /> : fill.card ? <CardFillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(card) => void sendCard(card)} onDeny={() => void denyFill()} /> : fill.identity ? <IdentityFillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(identity) => void sendIdentity(identity)} onDeny={() => void denyFill()} /> : <FillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} generator={generator} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(login, other) => void sendFill(login, other)} onCreateNew={sendNewLogin} onUpdatePassword={sendUpdatedPassword} onDeny={() => void denyFill()} />}</ModalDialog>}
      {notice && <div className={recoveryKey && !locked ? "toast toast-raised" : "toast"} role="status" aria-live="polite" aria-atomic="true"><ShieldCheck size={15} aria-hidden="true" />{notice}</div>}
    </div>
  );
}

function syncDetail(status: SyncStatus): string {
  if (status.state === "removed") return tStatic("This device was removed from the vault");
  if (status.replaced.length > 0 && status.state !== "syncing") return tStatic("Device {device} answers as a different device", { device: shortDevice(status.replaced[0]) });
  if (status.state === "local") return tStatic("Only device");
  if (status.state === "error") return status.message ?? tStatic("Sync failed");
  if (status.state === "syncing") return tStatic("Syncing with your devices");
  if (status.lastSyncedAt) return tStatic("Last synced {time}", { time: new Date(status.lastSyncedAt * 1000).toLocaleTimeString(getActiveLocale() === "ko" ? "ko-KR" : undefined) });
  return tStatic("Not synced yet");
}

/** The first eight hex digits are enough to tell a handful of devices apart. */
function shortDevice(id: string): string {
  return id.slice(0, 8);
}

type DevicesPanelProps = {
  sync: SyncStatus;
  devices: DevicesInfo;
  invite: InviteState | null;
  locked: boolean;
  onInvite: (votes: boolean, away?: boolean) => void;
  onAnswer: (accept: boolean) => void;
  onCancelInvite: () => void;
  onSync: () => void;
  onFound: () => void;
  onRemove: (device: string) => void;
  onCancelEnrollment: () => void;
  onRotateKey: () => void;
  onRejoined: () => void;
  onRecovered: (recoveryKey: string, summary: string) => void;
  /** Takes the owner to the unlock form, which this dialog covers. */
  onUnlock: () => void;
  /** Whether this device is joining with the vault it already has. */
  rejoining: boolean;
  onRejoining: (active: boolean) => void;
  /** Puts a removed device's copy away so that it can join again. */
  onReset: () => void;
  onNotice: (text: string) => void;
  onCopy: (text: string) => void;
  /** The relay was set or taken away here. */
  onRelayChanged: () => void;
};

/** The relay the vault's devices reach each other through when they are on
 * different networks, which the owner runs and sets up here once. */
function RelaySection({ relay, locked, onChanged, onNotice }: { relay: DevicesInfo["relay"]; locked: boolean; onChanged: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [editing, setEditing] = useState(false);
  const [code, setCode] = useState("");
  const [stopping, setStopping] = useState(false);
  async function save(value: string | null) {
    try {
      await bridge.setRelay(value);
      setEditing(false); setCode(""); setStopping(false);
      onNotice(value === null ? t("Relay no longer used · your other devices stop using it once they sync") : t("Relay set · your other devices use it once they sync"));
      onChanged();
    } catch (error) {
      onNotice(commandMessage(error, t("The relay could not be set")));
    }
  }
  if (editing) {
    return <div className="relay-edit-panel">
      <p className="review-hint">{t("A relay passes your devices' encrypted connections along when they are on different networks, such as a phone on mobile data and this computer at home. It cannot read them or pass for a device. Run ")}<code>osm-relay</code>{t(" on a machine they can all reach, and paste the code it prints.")}</p>
      <textarea className="join-code" aria-label={t("Relay code")} rows={3} value={code} onChange={(event) => setCode(event.target.value)} placeholder="OSM-RELAY1-…" />
      <div className="form-actions"><button className="secondary" onClick={() => { setEditing(false); setCode(""); }}>{t("Cancel")}</button><button className="generate-button" disabled={!code.trim()} onClick={() => void save(code)}>{t("Use this relay")}</button></div>
    </div>;
  }
  if (!relay) {
    return <div className="pref-row relay-setup-row">
      <div className="pref-copy">
        <strong>{t("Relay")}</strong>
        <span>{t("On different networks? Reach your devices through a relay you run.")}</span>
      </div>
      <div className="pref-control">
        <button type="button" className="secondary" disabled={locked} aria-label={t("On different networks? Reach your devices through a relay you run.")} onClick={() => setEditing(true)}>{t("Set up…")}</button>
      </div>
    </div>;
  }
  return <div className="peer-row relay-row">
    <div className="device-icon"><Globe size={17} /></div>
    <div><strong>{t("Relay")}</strong><span>{relay.address} · {relay.connected ? t("connected") : t("not connected")}</span></div>
    {stopping
      ? <div className="form-actions"><button className="secondary" onClick={() => setStopping(false)}>{t("Keep it")}</button><button className="generate-button" onClick={() => void save(null)}>{t("Stop using it")}</button></div>
      : <div className="form-actions"><button className="secondary" disabled={locked} onClick={() => setEditing(true)}>{t("Change…")}</button><button className="secondary" disabled={locked} onClick={() => setStopping(true)}>{t("Stop using it…")}</button></div>}
  </div>;
}

/** A phone's invitation as a QR code, dark on light with its border, as scanners expect whatever the window's colours. */
function InvitationQr({ qr }: { qr: InviteQr }) {
  const { t } = useI18n();
  return <svg className="invite-qr" viewBox={`0 0 ${qr.side} ${qr.side}`} shapeRendering="crispEdges" role="img" aria-label={t("QR code of the invitation")}><rect width={qr.side} height={qr.side} fill="#fff" /><path d={qr.path} fill="#000" /></svg>;
}

function DevicesPanel({ sync, devices, invite, locked, onInvite, onAnswer, onCancelInvite, onSync, onFound, onRemove, onCancelEnrollment, onRotateKey, onRejoined, onRecovered, onUnlock, rejoining, onRejoining: setRejoining, onReset, onNotice, onCopy, onRelayChanged }: DevicesPanelProps) {
  const { t } = useI18n();
  const [removing, setRemoving] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [away, setAway] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [leaving, setLeaving] = useState(false);

  if (recovering) return <RecoverPanel onCancel={() => setRecovering(false)} onRecovered={onRecovered} onNotice={onNotice} />;
  if (leaving && devices.setup === "ready") return <LeavePanel onCancel={() => setLeaving(false)} onNotice={onNotice} />;
  if (devices.setup === "removed") {
    return <div className="device-panel">
      <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This device was removed from the vault")}</strong><span>{t("Your other devices moved to a new key that this device never received. It gets no further changes, and nothing it writes is accepted by them. What it already held stays readable here.")}</span></div></div>
      <p className="review-hint">{t("A removed device is normally reset on its own. That did not finish here. Resetting moves this device's copy to an archive folder on this computer; it is not deleted. Afterwards, join again with an invitation from one of your other devices.")}</p>
      {resetting
        ? <div className="form-actions"><button className="secondary" onClick={() => setResetting(false)}>{t("Keep it as it is")}</button><button className="generate-button" onClick={() => { setResetting(false); onReset(); }}>{t("Reset this device")}</button></div>
        : <button className="generate-button" onClick={() => setResetting(true)}>{t("Reset this device to join again…")}</button>}
    </div>;
  }
  if (invite?.sas) {
    return <div className="device-panel">
      <p className="review-hint">{t("Compare this code with the one on the other device. Confirm only if they are identical.")}</p>
      <div className="sas-code">{invite.sas}</div>
      <div className="form-actions"><button className="secondary" onClick={() => onAnswer(false)}>{t("They differ")}</button><button className="generate-button" onClick={() => onAnswer(true)}>{t("Codes match")}</button></div>
    </div>;
  }
  if (invite) {
    return <div className="device-panel">
      <p className="review-hint">{t("For {kind}. {how} It works once and expires in 15 minutes.", {
        kind: invite.votes ? t("a computer that is usually on: it will vote") : t("a phone, or a computer often off: it will not vote"),
        how: invite.votes ? t("On the other device, choose “Join a vault from another device” and paste this invitation.") : t("On a phone, choose Scan the QR code and point it here; on a computer, choose “Join a vault from another device” and paste this invitation."),
      })}</p>
      {invite.away && <p className="review-hint">{t("This invitation also holds your relay's key, so show it only to the device you are adding. That device reaches this one through the relay.")}</p>}
      {!invite.votes && <InvitationQr qr={invite.qr} />}
      <div className="generated-value"><code>{invite.code}</code><button onClick={() => onCopy(invite.code)} title={t("Copy invitation")}><Copy size={16} /></button></div>
      <p className="review-hint">{t("Waiting for the other device… The vault stays unlocked here meanwhile for the time without activity set in Settings; locking it ends the pairing.")}</p>
      <div className="form-actions"><button className="secondary" onClick={onCancelInvite}>{t("Cancel")}</button></div>
    </div>;
  }
  if (devices.setup === "paired-before") {
    if (rejoining) return <JoinPanel keepsVault onCancel={() => setRejoining(false)} onJoined={() => { setRejoining(false); onRejoined(); }} onNotice={onNotice} />;
    return <div className="device-panel">
      <p className="review-hint">{t("This device was paired by an earlier version. Your devices now agree together on which devices belong to the vault, so that a lost one can be removed. Set that up on one of the two devices only, then invite the other from it. Both keep their vaults.")}</p>
      {locked
        ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to continue")}</button>
        : <><button className="generate-button" onClick={onFound}>{t("Set it up on this device")}</button>
          <button className="secondary" onClick={() => setRejoining(true)}>{t("I set it up on the other device · join with an invitation")}</button></>}
    </div>;
  }
  if (devices.setup === "joining") {
    return <div className="device-panel"><p className="review-hint">{t("This device is joining a vault. It becomes a member once the vault's devices have enrolled it.")}</p></div>;
  }
  if (devices.setup === "control_missing") {
    return <div className="device-panel control-missing">
      <p className="review-hint">{t("This device holds no record of which devices belong to the vault, though the vault has other devices. It takes in nothing your other devices send, and cannot set that record up on its own: a device removed meanwhile could be taken for one of yours. Your vault works here as before. Start over from this device's copy to make a new vault of what it holds, then invite your other devices to it, and remove this device on one of them.")}</p>
      {locked
        ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to continue")}</button>
        : <button className="generate-button" onClick={() => setRecovering(true)}>{t("Start over from this device's copy")}</button>}
    </div>;
  }
  if (devices.setup === "keystore_unavailable" || devices.setup === "keystore_lost") {
    return <div className="device-panel keystore-refused"><p className="review-hint">{devices.setup === "keystore_lost" ? t(KEYSTORE_LOST) : t(KEYSTORE_UNAVAILABLE)}</p>{locked && <button className="generate-button" onClick={onUnlock}>{t("Unlock")}</button>}</div>;
  }
  if (devices.setup !== "ready") {
    return <div className="device-panel"><p className="review-hint">{locked ? t("Unlock the vault to set up its devices.") : t("Devices are being set up…")}</p>{locked && <button className="generate-button" onClick={onUnlock}>{t("Unlock")}</button>}</div>;
  }

  if (choosing && !invite) {
    return <div className="device-panel">
      <p className="review-hint">{t("What kind of device are you adding? The devices that vote decide together which devices belong to the vault: adding or removing one needs most of them online. A device that does not vote holds the keys and syncs like the others, and being off never holds anything up.")}</p>
      {devices.relay?.connected && <label className="check-row"><input type="checkbox" checked={away} onChange={(event) => setAway(event.target.checked)} /> <span>{t("The new device is away from your networks, and reaches this one through your relay. The invitation then holds your relay's key: show it only to that device.")}</span></label>}
      <button className="generate-button" onClick={() => { setChoosing(false); setAway(false); onInvite(true, away && !!devices.relay?.connected); }}>{t("A computer that is usually on · it votes")}</button>
      <button className="secondary" onClick={() => { setChoosing(false); setAway(false); onInvite(false, away && !!devices.relay?.connected); }}>{t("A phone, or a computer often off · it does not vote")}</button>
      <div className="form-actions"><button className="secondary" onClick={() => { setChoosing(false); setAway(false); }}>{t("Cancel")}</button></div>
    </div>;
  }

  const others = devices.members.filter((member) => !member.thisDevice);
  // This device first, then the others in the shell's order.
  const members = [...devices.members.filter((member) => member.thisDevice), ...others];
  const pending = devices.pending;
  const replaced = sync.replaced.filter((id) => others.some((member) => member.id === id));
  // The vault's only device that votes cannot be removed: no change could
  // complete without it.
  const onlyVoter = devices.members.filter((member) => member.votes && !member.cutOff).length === 1;
  const activeMembers = devices.members.filter((member) => !member.cutOff);
  const pendingPqCount = activeMembers.filter((member) => member.pqReady === false).length;
  const pqSummary = pendingPqCount > 0
    ? (pendingPqCount === 1
      ? t("Waiting for {count} device to register a post-quantum key (ML-KEM-768)", { count: pendingPqCount })
      : t("Waiting for {count} devices to register a post-quantum key (ML-KEM-768)", { count: pendingPqCount }))
    : devices.epochPq === "hybrid"
      ? t("Post-quantum hybrid (ML-KEM-768 + X25519) · transport and key envelopes")
      : devices.epochPq === "local"
        ? t("Post-quantum hybrid ready (ML-KEM-768 + X25519) · local epoch key")
        : t("Current key was sealed classically · all devices are ready to rotate to ML-KEM-768 + X25519");
  return <div className="device-panel">
    {devices.networkKey === "in_file" && <p className="review-hint">{t("No keystore on this computer sealed this device's network key, so it is kept in a file only your account can read. It is sealed the next time the app starts with a keystore that answers.")}</p>}
    {replaced.length > 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Device {device} answers as a different device", { device: shortDevice(replaced[0]) })}</strong><span>{t("Something else now answers at its address, so this device refuses it and cannot sync with it. If you started over as a new vault on that device, this copy was left behind: put it away to join the new vault. If you did not, change nothing here.")}</span></div><button className="conflict-action" onClick={() => setLeaving(true)}>{t("Put this copy away…")}</button></div>}
    <div className="devices-hero-bar">
      <div className="devices-hero-copy">
        <strong>{syncDetail(sync)}{sync.pending > 0 ? t(" · {count} waiting for unlock", { count: sync.pending }) : ""}</strong>
        {locked && <span>{t("The vault is locked. This device still syncs and takes part in decisions, but adding or removing a device needs it unlocked.")}</span>}
      </div>
      <div className="form-actions">
        {others.some((member) => !member.cutOff) && <button className="secondary" onClick={onSync} disabled={sync.state === "syncing"}>{t("Sync now")}</button>}
        {locked
          ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to invite a device")}</button>
          : <button className="generate-button" onClick={() => setChoosing(true)} disabled={Boolean(pending)}>{t("Invite a device")}</button>}
      </div>
    </div>
    {pending && pending.kind === "enroll" && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{pending.cancelled ? t("Cancelling an enrollment") : t("Device {device} is joining", { device: shortDevice(pending.device) })}</strong><span>{pending.cancelled ? t("Your devices are undoing it.") : t("It becomes a member{suffix} once it has caught up. Until then no other device can be added or removed. If it never finishes, cancel it; it has received no key.", { suffix: pending.votes ? "" : t(" without a vote") })}</span></div>{!pending.cancelled && <button className="conflict-action" disabled={locked} onClick={onCancelEnrollment}>{t("Cancel enrollment")}</button>}</div>}
    {pending && pending.kind === "remove" && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Removing device {device}", { device: shortDevice(pending.device) })}</strong><span>{t("Waiting for the remaining devices. The new key takes effect only when they have all agreed; bring them online to finish.")}</span></div></div>}
    <div className="settings-section">
      <h3 className="section-label">{t("Linked devices")}</h3>
      <div className="pref-group">
        {members.map((member) => <div key={member.id} className="peer-row">
          <div className="device-icon">{member.votes ? <Laptop size={17} aria-hidden="true" /> : <Smartphone size={17} aria-hidden="true" />}</div>
          <div>
            <div className="peer-title-row">
              <strong>{member.thisDevice ? t("This device") : t("Device {device}", { device: shortDevice(member.id) })}</strong>
              {member.votes && <span className="peer-role-pill votes">{t("Votes")}</span>}
            </div>
            <span className="peer-subline">{member.thisDevice ? <code className="peer-code">{shortDevice(member.id)}</code> : sync.replaced.includes(member.id) ? renderWithMonoCode(t("{address} · answers as a different device", { address: member.address ?? t("Its address") }), member.address ?? "") : member.address ? <code className="peer-code">{member.address}</code> : t("Address not known yet")}{member.votes ? (onlyVoter && !member.thisDevice && !member.cutOff ? t(" · the only device that votes") : "") : t(" · does not vote")}{member.pqReady === false ? t(" · classical key only") : ""}</span>
            {renderAddressLine(member) && <span className="peer-addresses">{renderAddressLine(member)}</span>}
            {member.cutOff && <span className="peer-addresses cut-off-note">{member.thisDevice ? t("Cut off: a change no device signed took this device out of your devices, so it no longer takes part in their decisions.") : member.votes ? t("Cut off: a change no device signed took it out of your devices, so it cannot be removed, and what it signs is still trusted. To be rid of it, start over as a new vault.") : t("Cut off: a change no device signed took it out of your devices. The device that leads puts it back, if it has this version of the app; then it can be removed.")}</span>}
          </div>
          {!member.thisDevice && !member.cutOff && !pending && !(member.votes && onlyVoter) && (removing === member.id
            ? <div className="form-actions"><button className="secondary" onClick={() => setRemoving(null)}>{t("Keep")}</button><button className="generate-button" onClick={() => { setRemoving(null); onRemove(member.id); }}>{t("Remove")}</button></div>
            : <button className="secondary secondary-danger" disabled={locked} onClick={() => setRemoving(member.id)}>{t("Remove…")}</button>)}
        </div>)}
      </div>
      <p className="review-hint">{quorumHint(devices)}</p>
      {removing && <p className="review-hint">{t("Removing a device moves the others to a new key that it never receives. It keeps what it already had, so change any passwords it could have seen. This cannot be undone.")}</p>}
    </div>
    <div className="settings-section">
      <h3 className="section-label">{t("Encryption & network")}</h3>
      <div className="pref-group">
        <div className="pq-row pq-card">
          <div className="pq-head">
            <div>
              <strong>{t("Key epoch {epoch}", { epoch: devices.epoch })}</strong>
              <span className="pq-status">{pqSummary}</span>
            </div>
            {!rotating && <button className="secondary" disabled={locked || Boolean(pending)} onClick={() => setRotating(true)}>{t("Rotate key…")}</button>}
          </div>
          {rotating && <>
            <p className="review-hint">{t("Moves your vault to a new key epoch without removing any device. New changes use the new key, sealed with ML-KEM-768 + X25519 for every ready device. Earlier epochs stay readable.")}</p>
            <div className="form-actions">
              <button className="secondary" onClick={() => setRotating(false)}>{t("Cancel")}</button>
              <button className="generate-button" disabled={locked || Boolean(pending)} onClick={() => { setRotating(false); onRotateKey(); }}>{t("Rotate key")}</button>
            </div>
          </>}
        </div>
        <RelaySection relay={devices.relay} locked={locked} onChanged={onRelayChanged} onNotice={onNotice} />
      </div>
    </div>
    {others.length > 0 && (
      <div className="settings-section">
        <h3 className="section-label">{t("Recovery")}</h3>
        <div className="pref-group">
          <div className="pref-row">
            <div className="pref-copy">
              <strong>{t("Start over as a new vault")}</strong>
              <span>{t("Lost devices and cannot remove them?")}</span>
            </div>
            <div className="pref-control">
              <button type="button" className="secondary secondary-danger" aria-label={t("Lost devices and cannot remove them? Start over as a new vault…")} onClick={() => setRecovering(true)}>{t("Start over…")}</button>
            </div>
          </div>
          <div className="pref-row">
            <div className="pref-copy">
              <strong>{t("Put this copy away")}</strong>
              <span>{t("Another device started over?")}</span>
            </div>
            <div className="pref-control">
              <button type="button" className="secondary secondary-danger" aria-label={t("Another device started over? Put this copy away to join it…")} onClick={() => setLeaving(true)}>{t("Put away…")}</button>
            </div>
          </div>
        </div>
      </div>
    )}
  </div>;
}

/** Formats a translated sentence so only the embedded device ID or IP:port span renders in monospace. */
function renderWithMonoCode(text: string, token: string) {
  const index = token ? text.indexOf(token) : -1;
  if (index < 0) return text;
  return <>{text.slice(0, index)}<code className="peer-code">{token}</code>{text.slice(index + token.length)}</>;
}

/** The addresses of a device after the one shown first: for this device,
 * where it tells the others it can be reached, which they learn as they
 * connect; for another, where else it is tried. */
function renderAddressLine(member: MemberInfo) {
  if (member.thisDevice) {
    if (member.addresses.length === 0) return null;
    const joined = member.addresses.join(", ");
    return renderWithMonoCode(tStatic("Tells your other devices it is at {addresses}", { addresses: joined }), joined);
  }
  const rest = member.addresses.filter((address) => address !== member.address);
  if (rest.length === 0) return null;
  const joined = rest.join(", ");
  return renderWithMonoCode(tStatic("Also at {addresses}", { addresses: joined }), joined);
}

const MIN_GENERATED_PASSWORD_LENGTH = 8;

/** A request from a browser extension, for the owner to decide: which
 * login, if any, goes to the page that asked. Logins stored for exactly
 * the page's origin are offered first; the owner can also explicitly choose
 * another login (same-site or searched) after a mismatch warning, update an
 * existing same-origin login's password on a change-password form, or save a
 * brand-new login with a strong generated password and fill it immediately. */
function FillPanel({
  asked,
  generator,
  showVaultBadges,
  onFill,
  onCreateNew,
  onUpdatePassword,
  onDeny,
}: {
  asked: FillAsked;
  generator: GeneratorChoice | null;
  showVaultBadges: boolean;
  onFill: (login: FillLogin, other: boolean) => void;
  onCreateNew: (draft: { title: string; username: string; password: string; slotId?: string; session?: string }) => Promise<void>;
  onUpdatePassword: (login: FillLogin, password: string) => Promise<void>;
  onDeny: () => void;
}) {
  const { t } = useI18n();
  const otherLogins = asked.otherLogins ?? [];
  const signUp = asked.signUp ?? null;
  const unlockedVaults = asked.unlockedVaults ?? [];
  const maxLength = signUp?.maxLength ?? 0;
  const fieldTooShort = maxLength > 0 && maxLength < MIN_GENERATED_PASSWORD_LENGTH;
  const startCreating = Boolean(signUp && !signUp.hasCurrentPassword && asked.logins.length === 0);
  const candidateKey = (candidate: FillLogin) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(asked.logins.length === 1 ? candidateKey(asked.logins[0]) : null);
  const [chosenIsOther, setChosenIsOther] = useState(false);
  const [showOther, setShowOther] = useState(asked.logins.length === 0 && otherLogins.length > 0);
  const [otherQuery, setOtherQuery] = useState("");
  const [creating, setCreating] = useState(startCreating);
  const defaultTitle = (() => { try { return new URL(asked.origin).hostname; } catch { return asked.origin; } })();
  const [newTitle, setNewTitle] = useState(defaultTitle);
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [passwordCapped, setPasswordCapped] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(startCreating);
  const [showGenOptions, setShowGenOptions] = useState(false);
  const [localGen, setLocalGen] = useState<GeneratorChoice | null>(generator);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    if (generator && !localGen) setLocalGen(generator);
  }, [generator, localGen]);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);

  async function generateForCreate(choice: GeneratorChoice | null) {
    const activeChoice = choice ?? localGen ?? generator;
    if (!activeChoice || fieldTooShort) return;
    try {
      const kinds = [activeChoice.lowercase, activeChoice.uppercase, activeChoice.digits, activeChoice.symbols].filter(Boolean).length;
      const cappedChoice: GeneratorChoice = maxLength >= MIN_GENERATED_PASSWORD_LENGTH && activeChoice.length > maxLength
        ? { ...activeChoice, passphrase: false, length: Math.max(maxLength, Math.max(kinds, 1)) }
        : { ...activeChoice, passphrase: false };
      if (activeChoice.passphrase) {
        const phrase = await bridge.generatePassword({ ...activeChoice, passphrase: true });
        if (maxLength < MIN_GENERATED_PASSWORD_LENGTH || phrase.length <= maxLength) {
          setNewPassword(phrase);
          setPasswordCapped(false);
          return;
        }
        const fallback = await bridge.generatePassword(cappedChoice);
        setNewPassword(fallback);
        setPasswordCapped(true);
        return;
      }
      const generated = await bridge.generatePassword(cappedChoice);
      setNewPassword(generated);
      setPasswordCapped(maxLength >= MIN_GENERATED_PASSWORD_LENGTH && cappedChoice.length < activeChoice.length);
    } catch { /* keep current */ }
  }

  useEffect(() => {
    if (startCreating && !newPassword && (localGen ?? generator) && !fieldTooShort) {
      void generateForCreate(localGen ?? generator);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [startCreating, generator, fieldTooShort]);

  async function openCreate() {
    setCreating(true);
    if (!newPassword && (localGen ?? generator) && !fieldTooShort) {
      await generateForCreate(localGen ?? generator);
    }
  }

  function updateLocalGen(patch: Partial<GeneratorChoice>) {
    const base = localGen ?? generator;
    if (!base) return;
    const next = { ...base, ...patch };
    setLocalGen(next);
    void generateForCreate(next);
  }

  const exactLogin = !chosenIsOther ? asked.logins.find((candidate) => candidateKey(candidate) === chosen) ?? null : null;
  const otherLogin = chosenIsOther ? otherLogins.find((candidate) => candidateKey(candidate) === chosen) ?? null : null;
  const selected = exactLogin ?? otherLogin;
  const selectedTargetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const needle = otherQuery.trim().toLowerCase();
  const filteredOther = otherLogins.filter((candidate) =>
    !needle
    || candidate.title.toLowerCase().includes(needle)
    || candidate.username.toLowerCase().includes(needle)
    || candidate.url.toLowerCase().includes(needle),
  );
  const sameSite = filteredOther.filter((candidate) => candidate.sameSite);
  const differentSite = filteredOther.filter((candidate) => !candidate.sameSite);

  if (creating) {
    const activeGen = localGen ?? generator;
    const updatable = asked.logins.filter((candidate) => !candidate.conflict);
    const canUpdate = Boolean(newPassword && !sending && !cooling);
    const canSave = Boolean(newTitle.trim() && newPassword && !sending && !cooling);
    return <div className="device-panel">
      <p className="review-hint">{signUp ? <>{t("Make a strong password for ")}<strong>{asked.origin}</strong>{t(", save it in your vault, and fill the page's new-password fields. The form is not submitted for you.")}</> : <>{t("Save a new login for ")}<strong>{asked.origin}</strong>{t(" and fill it into this page. The form is not submitted for you.")}</>}</p>
      {fieldTooShort && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This field takes at most {max} characters", { max: maxLength })}</strong><span>{t("Open Secret Manager will not generate a password shorter than {min} characters because it would be too weak to protect this account.", { min: MIN_GENERATED_PASSWORD_LENGTH })}</span></div></div>}
      <div className="passkey-verify">
        <label className="field-label">{t("Password")}
          <div className="password-row">
            <input aria-label={t("Password")} type={showNewPassword ? "text" : "password"} value={newPassword} autoComplete="off" onChange={(event) => { setNewPassword(event.target.value); setPasswordCapped(false); }} />
            <button type="button" className="secondary" onClick={() => setShowNewPassword((shown) => !shown)}>{showNewPassword ? t("Hide") : t("Show")}</button>
            {activeGen && !fieldTooShort && <button type="button" className="secondary" onClick={() => void generateForCreate(activeGen)}>{t("Generate")}</button>}
          </div>
        </label>
        {passwordCapped && <p className="review-hint">{t("This field takes at most {max} characters, so the password has {length}.", { max: maxLength, length: newPassword.length })}</p>}
        {activeGen && !fieldTooShort && <div className="form-actions" role="group" aria-label={t("New login password mode")}>
          <button type="button" className={activeGen.passphrase ? "secondary" : "generate-button"} aria-pressed={!activeGen.passphrase} onClick={() => updateLocalGen({ passphrase: false })}>{t("Password")}</button>
          <button type="button" className={activeGen.passphrase ? "generate-button" : "secondary"} aria-pressed={activeGen.passphrase} onClick={() => updateLocalGen({ passphrase: true })}>{t("Passphrase")}</button>
          <button type="button" className="secondary" aria-expanded={showGenOptions} onClick={() => setShowGenOptions((open) => !open)}>{showGenOptions ? t("Hide options") : t("Customize generator")}</button>
        </div>}
        {activeGen && !fieldTooShort && showGenOptions && <div className="generator" aria-label={t("Generator options")}>
          {activeGen.passphrase ? <>
            <div className="range-label" aria-hidden="true">{t("Words")} <strong>{activeGen.words}</strong></div>
            <input type="range" aria-label={t("Words")} min="3" max="10" value={activeGen.words} onChange={(event) => updateLocalGen({ words: Number(event.target.value) })} />
            <label>{t("Separator")}
              <select aria-label={t("Separator")} value={activeGen.separator} onChange={(event) => updateLocalGen({ separator: event.target.value })}>
                {([["-", "Hyphen (-)"], [".", "Period (.)"], ["_", "Underscore (_)"], [" ", "Space"], ["", "None"]] as const).map(([sep, label]) => <option key={label} value={sep}>{t(label)}</option>)}
              </select>
            </label>
            <div className="generator-options">
              <label className="check-row"><input type="checkbox" checked={activeGen.capitalize} onChange={(event) => updateLocalGen({ capitalize: event.target.checked })} /> {t("Capitalize")}</label>
              <label className="check-row"><input type="checkbox" checked={activeGen.includeNumber} onChange={(event) => updateLocalGen({ includeNumber: event.target.checked })} /> {t("Include a number")}</label>
            </div>
          </> : <>
            <div className="range-label" aria-hidden="true">{t("Length")} <strong>{activeGen.length}</strong></div>
            <input type="range" aria-label={t("Length")} min="8" max={maxLength >= MIN_GENERATED_PASSWORD_LENGTH ? Math.min(64, maxLength) : 64} value={Math.min(activeGen.length, maxLength >= MIN_GENERATED_PASSWORD_LENGTH ? Math.min(64, maxLength) : 64)} onChange={(event) => updateLocalGen({ length: Number(event.target.value) })} />
            <div className="generator-options">
              {([["uppercase", "A–Z"], ["lowercase", "a–z"], ["digits", "0–9"], ["symbols", "!@#$"]] as const).map(([kind, label]) => {
                const chosenKinds = (["uppercase", "lowercase", "digits", "symbols"] as const).filter((k) => activeGen[k]).length;
                return <label key={kind} className="check-row"><input type="checkbox" checked={activeGen[kind]} disabled={activeGen[kind] && chosenKinds === 1} onChange={(event) => updateLocalGen({ [kind]: event.target.checked })} /> {label}</label>;
              })}
            </div>
            <label className="check-row generator-look-alike"><input type="checkbox" checked={activeGen.avoidLookAlike} onChange={(event) => updateLocalGen({ avoidLookAlike: event.target.checked })} /> {t("Avoid look-alikes")} <code>l I 1 O 0</code></label>
          </>}
        </div>}
        {updatable.length > 0 && <>
          <p className="review-hint">{t("Update an existing login for {origin} (its earlier password stays in History)", { origin: asked.origin })}</p>
          {updatable.map((candidate) => <button key={candidateKey(candidate)} type="button" className="secondary" disabled={!canUpdate} onClick={() => {
            if (!canUpdate) return;
            setSending(true);
            void onUpdatePassword(candidate, newPassword).finally(() => setSending(false));
          }}>{t("Update password of {title}{user} & fill", { title: candidate.title, user: candidate.username ? ` (${candidate.username})` : "" })}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</button>)}
        </>}
        {unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
          <select aria-label={t("Save to vault")} value={selectedTargetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
            {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
          </select>
        </label>}
        <label className="field-label">{t("Title")}<input aria-label={t("Title")} type="text" value={newTitle} autoComplete="off" onChange={(event) => setNewTitle(event.target.value)} /></label>
        <label className="field-label">{t("User name")}<input aria-label={t("User name")} type="text" placeholder={t("Optional")} value={newUsername} autoComplete="off" onChange={(event) => setNewUsername(event.target.value)} /></label>
      </div>
      <LockedVaultHint count={asked.lockedVaultCount} />
      <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
      <div className="form-actions">
        <button className="secondary" disabled={sending} onClick={() => setCreating(false)}>{signUp ? t("Choose a login instead") : t("Back")}</button>
        <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
        <button className="generate-button" disabled={!canSave} onClick={() => {
          if (!canSave) return;
          setSending(true);
          void onCreateNew({
            title: newTitle.trim(),
            username: newUsername,
            password: newPassword,
            slotId: selectedTargetVault?.slotId,
            session: selectedTargetVault?.session,
          }).finally(() => setSending(false));
        }}>{t("Save & fill")}</button>
      </div>
    </div>;
  }

  const renderOtherRow = (candidate: typeof otherLogins[number]) => {
    const key = candidateKey(candidate);
    return (
      <button
        key={key}
        className={`peer-row fill-choice ${chosenIsOther && chosen === key ? "selected" : ""}`}
        aria-pressed={chosenIsOther && chosen === key}
        onClick={() => { setChosen(key); setChosenIsOther(true); }}
      >
        <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
        <div>
          <strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong>
          <span>{[candidate.username || t("No user name"), candidate.url || t("No website"), candidate.hasTotp ? t("2FA code") : ""].filter(Boolean).join(" · ")}</span>
        </div>
      </button>
    );
  };

  return <div className="device-panel">
    <p className="review-hint">{signUp?.hasCurrentPassword ? t("This page looks like a password change form. Fill your existing login into the current password field, or make a strong new password below.") : t("You asked for this in the browser. Choose a login, and its user name and password go to that page. The form is not submitted for you.")}</p>
    {signUp && <button type="button" className="generate-button" onClick={() => void openCreate()}>{t("Make a strong password for {origin}", { origin: asked.origin })}</button>}
    {asked.logins.map((candidate) => {
      const key = candidateKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${!chosenIsOther && chosen === key ? "selected" : ""}`} aria-pressed={!chosenIsOther && chosen === key} onClick={() => { setChosen(key); setChosenIsOther(false); }}>
        <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{[candidate.username || t("No user name"), candidate.hasTotp ? t("2FA code") : "", candidate.conflict ? t("has conflicting versions · the one your vault shows is sent") : ""].filter(Boolean).join(" · ")}</span></div>
      </button>;
    })}
    {asked.logins.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No login is stored for this exact address")}</strong><span>{t("No login is saved for {origin}. You can choose another login below after checking its address, or create a new one for this page.", { origin: asked.origin })}</span></div></div>}
    {asked.notOffered.map((other) => <p key={`${other.slotId ?? "default"} ${other.title} ${other.url}`} className="review-hint">{other.reason === "no_scheme" ? t("“{title}” has the address {url}. Put https:// in front of that address for it to be offered here.", { title: other.title, url: other.url }) : t("“{title}” has the address {url}. That is an http address, and a login is only sent to an https page.", { title: other.title, url: other.url })}</p>)}
    {otherLogins.length > 0 && !showOther && <button type="button" className="link-button" onClick={() => setShowOther(true)}>{t("Choose a login for another address…")}</button>}
    {showOther && otherLogins.length > 0 && <div className="passkey-verify">
      <input aria-label={t("Search other logins")} type="search" placeholder={t("Search other logins…")} value={otherQuery} autoComplete="off" onChange={(event) => setOtherQuery(event.target.value)} />
      {sameSite.length > 0 && <>
        <p className="review-hint">{t("Same site, different address")}</p>
        {sameSite.map(renderOtherRow)}
      </>}
      {differentSite.length > 0 && (needle || sameSite.length === 0 || asked.logins.length === 0) && <>
        <p className="review-hint">{sameSite.length > 0 ? t("Other sites") : t("Other logins in your vault")}</p>
        {differentSite.slice(0, needle ? 50 : 8).map(renderOtherRow)}
        {!needle && differentSite.length > 8 && <p className="review-hint">{t("Type above to search {count} more logins.", { count: differentSite.length - 8 })}</p>}
      </>}
      {filteredOther.length === 0 && <p className="review-hint">{t("No other login matches “{query}”.", { query: otherQuery })}</p>}
    </div>}
    {otherLogin && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Different address")}</strong><span>{t("“{title}” is saved for {url}, not {origin}. Only fill if you trust this page.", { title: otherLogin.title, url: otherLogin.url || t("no website"), origin: asked.origin })}</span></div></div>}
    {!signUp && <button type="button" className="link-button" onClick={() => void openCreate()}>{t("+ Create a new login for {origin}", { origin: asked.origin })}</button>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!selected || sending || cooling} onClick={() => { if (selected && !cooling) { setSending(true); onFill(selected, chosenIsOther); } }}>{selected ? (chosenIsOther ? t("Fill {title} anyway", { title: selected.title }) : t("Fill {title}", { title: selected.title })) : t("Choose a login")}</button></div>
  </div>;
}

/** A captured browser login (`save_request` v3) waiting to be saved as a new
 * item or to update an existing login for that exact origin. The captured
 * password stays strictly inside Rust memory and never enters the window. */
function SavePanel({
  asked,
  showVaultBadges,
  onSaveNew,
  onUpdateExisting,
  onDeny,
}: {
  asked: FillAsked;
  showVaultBadges: boolean;
  onSaveNew: (draft: { title: string; username: string; slotId?: string; session?: string }) => Promise<void>;
  onUpdateExisting: (login: FillLogin) => Promise<void>;
  onDeny: () => void;
}) {
  const { t } = useI18n();
  const save = asked.save!;
  const unlockedVaults = asked.unlockedVaults ?? [];
  const defaultTitle = (() => { try { return new URL(asked.origin).hostname; } catch { return asked.origin; } })();
  const [title, setTitle] = useState(defaultTitle);
  const [username, setUsername] = useState(save.username);
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);

  const updatable = asked.logins.filter((candidate) => !candidate.conflict);
  const selectedTargetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const canSave = Boolean(title.trim() && !sending && !cooling);

  return <div className="device-panel">
    <p className="review-hint">{t("Save this login captured on ")}<strong>{asked.origin}</strong>{t(" into your vault, or update an existing login below.")}</p>
    <div className="passkey-verify">
      {unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
        <select aria-label={t("Save to vault")} value={selectedTargetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
          {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
        </select>
      </label>}
      <label className="field-label">{t("Title")}<input aria-label={t("Title")} type="text" value={title} autoComplete="off" onChange={(event) => setTitle(event.target.value)} /></label>
      <label className="field-label">{t("User name")}<input aria-label={t("User name")} type="text" placeholder={t("Optional")} value={username} autoComplete="off" onChange={(event) => setUsername(event.target.value)} /></label>
      <div className="field-label">
        <span>{t("Captured password")}</span>
        <p className="captured-secret-hint">•••••••• · {t("{count} characters · kept inside the vault process", { count: save.passwordLen })}</p>
      </div>
      {updatable.length > 0 && <>
        <p className="review-hint">{t("Update existing login for {origin} (previous password stays in History)", { origin: asked.origin })}</p>
        {updatable.map((candidate) => <button key={`${candidate.slotId ?? "default"}:${candidate.id}`} type="button" className={candidate.username && candidate.username.toLowerCase() === save.username.trim().toLowerCase() ? "generate-button" : "secondary"} disabled={sending || cooling} onClick={() => {
          if (sending || cooling) return;
          setSending(true);
          void onUpdateExisting(candidate).finally(() => setSending(false));
        }}>{t("Update password of {title}{user}", { title: candidate.title, user: candidate.username ? ` (${candidate.username})` : "" })}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</button>)}
      </>}
    </div>
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions">
      <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
      <button className="generate-button" disabled={!canSave} onClick={() => {
        if (!canSave) return;
        setSending(true);
        void onSaveNew({
          title: title.trim(),
          username,
          slotId: selectedTargetVault?.slotId,
          session: selectedTargetVault?.session,
        }).finally(() => setSending(false));
      }}>{t("Save as new login")}</button>
    </div>
  </div>;
}

/** How a card form's fields are named to the owner. */
const CARD_FIELD_NAMES: Record<CardFieldName, MessageKey> = {
  number: "the number", cardholder: "the cardholder's name", expiry: "the expiry", expiry_month: "the expiry month", expiry_year: "the expiry year", security_code: "the security code",
};

const IDENTITY_FIELD_NAMES: Record<IdentityFieldName, MessageKey> = {
  full_name: "full name",
  title_prefix: "prefix",
  first_name: "first name",
  middle_name: "middle name",
  last_name: "last name",
  company: "company",
  email: "email",
  phone: "phone",
  address1: "address line 1",
  address2: "address line 2",
  address3: "address line 3",
  city: "city",
  state: "state",
  postal_code: "postal code",
  country: "country",
};

/** "a, b, and c", as a sentence names several things. */
function listed(names: string[]): string {
  if (getActiveLocale() === "ko") return names.join(", ");
  return names.length <= 2 ? names.join(" and ") : `${names.slice(0, -1).join(", ")}, and ${names[names.length - 1]}`;
}

/** A request from a browser extension for a card: where each of its fields would go, and the card the owner chooses. A card belongs to no site, so every card is offered. */
function CardFillPanel({ asked, showVaultBadges, onFill, onDeny }: { asked: FillAsked; showVaultBadges: boolean; onFill: (card: FillCardChoice) => void; onDeny: () => void }) {
  const { locale, t } = useI18n();
  const cards = asked.card?.cards ?? [];
  const cardKey = (candidate: FillCardChoice) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(cards.length === 1 ? cardKey(cards[0]) : null);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const card = cards.find((candidate) => cardKey(candidate) === chosen);

  return <div className="device-panel">
    <p className="review-hint">{t("You asked for this in the browser. A card belongs to no site, so any page can ask for one: choose a card only if this is where you mean to pay. The form is not submitted for you.")}</p>
    {(asked.card?.documents ?? []).map((document) => {
      const joined = listed(document.fields.map((field) => t(CARD_FIELD_NAMES[field])));
      const fields = locale === "en" ? joined.replace(/^./, (first) => first.toUpperCase()) : joined;
      return <p key={`${document.origin} ${document.page}`} className="review-hint card-document">{document.fields.length === 1 ? t("{fields} goes to ", { fields }) : t("{fields} go to ", { fields })}<strong>{document.origin}</strong>{document.page ? t(", the page itself.") : t(", a frame in the page.")}</p>;
    })}
    {cards.map((candidate) => {
      const key = cardKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
        <div className="entry-logo logo-card">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{[candidate.brand || t("Card"), candidate.ending ? `•••• ${candidate.ending}` : ""].filter(Boolean).join(" ")}</span></div>
      </button>;
    })}
    {cards.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No card is stored")}</strong><span>{t("Add a card in this app first. A card two devices changed at once is filled only once you settle which version to keep.")}</span></div></div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!card || sending || cooling} onClick={() => { if (card && !cooling) { setSending(true); onFill(card); } }}>{card ? t("Fill {title}", { title: card.title }) : cards.length === 0 ? t("Nothing to fill") : t("Choose a card")}</button></div>
  </div>;
}

/** A request from a browser extension for an identity's non-secret contact and address fields. */
function IdentityFillPanel({ asked, showVaultBadges, onFill, onDeny }: { asked: FillAsked; showVaultBadges: boolean; onFill: (identity: FillIdentityChoice) => void; onDeny: () => void }) {
  const { locale, t } = useI18n();
  const identities = asked.identity?.identities ?? [];
  const fields = asked.identity?.fields ?? [];
  const identityKey = (candidate: FillIdentityChoice) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(identities.length === 1 ? identityKey(identities[0]) : null);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const identity = identities.find((candidate) => identityKey(candidate) === chosen);
  const listedFields = listed(fields.map((field) => t(IDENTITY_FIELD_NAMES[field])));
  const shownFields = locale === "en" ? listedFields.replace(/^./, (first) => first.toUpperCase()) : listedFields;

  return <div className="device-panel">
    <p className="review-hint">{t("You asked for this in the browser. Only contact and address fields are sent; government ID numbers (SSN, passport, license) are never autofilled. The form is not submitted for you.")}</p>
    {fields.length > 0 && <p className="review-hint card-document">{fields.length === 1 ? t("{fields} goes to ", { fields: shownFields }) : t("{fields} go to ", { fields: shownFields })}<strong>{asked.origin}</strong>.</p>}
    {identities.map((candidate) => {
      const key = identityKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
        <div className="entry-logo logo-identity">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{t("Identity")}</span></div>
      </button>;
    })}
    {identities.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No identity is stored")}</strong><span>{t("Add an identity in this app first. An identity two devices changed at once is filled only once you settle which version to keep.")}</span></div></div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!identity || sending || cooling} onClick={() => { if (identity && !cooling) { setSending(true); onFill(identity); } }}>{identity ? t("Fill {title}", { title: identity.title }) : identities.length === 0 ? t("Nothing to fill") : t("Choose an identity")}</button></div>
  </div>;
}

/**
 * A page's request for a passkey: for a new one, where it goes; to sign in,
 * which passkey. When the site asks to verify the owner, the owner is
 * verified here each time: by the system's check (Touch ID or the Mac's
 * password) or this device's password. The browser's own passkeys can
 * answer instead.
 */
function PasskeyPanel({ asked, passkey, showVaultBadges, onSend, onUseBrowser, onDeny }: { asked: FillAsked; passkey: PasskeyAsked; showVaultBadges: boolean; onSend: (choice: PasskeyChoice) => Promise<void>; onUseBrowser: () => void; onDeny: () => void }) {
  const { t } = useI18n();
  const creating = passkey.ceremony === "create";
  const unlockedVaults = asked.unlockedVaults ?? [];
  const loginKey = (login: FillLogin) => `${login.slotId ?? "default"}:${login.id}`;
  const passkeyKey = (candidate: PasskeyAsked["passkeys"][number]) => `${candidate.slotId ?? "default"}:${candidate.itemId}:${candidate.credentialId}`;
  const [into, setInto] = useState<string | null>(null);
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [chosen, setChosen] = useState<string | null>(passkey.passkeys.length === 1 ? passkeyKey(passkey.passkeys[0]) : null);
  const [password, setPassword] = useState("");
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const verifying = passkey.verification !== "discouraged";
  const intoLogin = into ? passkey.logins.find((candidate) => loginKey(candidate) === into) ?? null : null;
  const targetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const signIn = passkey.passkeys.find((candidate) => passkeyKey(candidate) === chosen);
  const account = (name: string, shown: string) => shown && shown !== name ? `${name} (${shown})` : name || t("No account name");
  const ready = !cooling && (creating || signIn) && (!verifying || password.length > 0 || passkey.ownerCheck);
  const send = () => {
    if (!ready) return;
    setSending(true);
    // A refused choice leaves the panel for the owner to choose again.
    void onSend({
      into: creating ? (intoLogin?.id ?? null) : undefined,
      itemId: signIn?.itemId,
      credentialId: signIn?.credentialId,
      password: verifying && password ? password : undefined,
      ownerCheck: verifying && !password && passkey.ownerCheck,
      slotId: creating ? (intoLogin?.slotId ?? targetVault?.slotId) : signIn?.slotId,
      session: creating ? (intoLogin?.session ?? targetVault?.session) : signIn?.session,
    }).finally(() => setSending(false));
  };

  return <div className="device-panel">
    <p className="review-hint">{creating
      ? <>{t("The page ")}<strong>{asked.origin}</strong>{t(" asks to make a passkey for ")}<strong>{passkey.rpId}</strong>{t(", for the account {account}. It goes into your vault, on all your devices; the page gets only what lets the site check a sign-in.", { account: account(passkey.userName, passkey.userDisplayName) })}</>
      : <>{t("The page ")}<strong>{asked.origin}</strong>{t(" asks you to sign in to ")}<strong>{passkey.rpId}</strong>{t(" with a passkey. Choose one, and only the site's sign-in, signed with it, goes to the page.")}</>}</p>
    {creating ? <>
      {into === null && unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
        <select aria-label={t("Save to vault")} value={targetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
          {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
        </select>
      </label>}
      <button className={`peer-row fill-choice ${into === null ? "selected" : ""}`} aria-pressed={into === null} onClick={() => setInto(null)}>
        <div className="entry-logo logo-login">+</div>
        <div><strong>{t("A new login for {rpId}", { rpId: passkey.rpId })}</strong><span>{passkey.userName || t("No account name")}</span></div>
      </button>
      {passkey.logins.map((login) => {
        const key = loginKey(login);
        return <button key={key} className={`peer-row fill-choice ${into === key ? "selected" : ""}`} aria-pressed={into === key} onClick={() => setInto(key)}>
          <div className="entry-logo logo-login">{login.title.slice(0, 1)}</div>
          <div><strong>{t("Add to {title}", { title: login.title })}{showVaultBadges && login.vaultName && <VaultBadge name={login.vaultName} color={login.vaultColor} />}</strong><span>{login.username || t("No user name")}</span></div>
        </button>;
      })}
    </> : <>
      {passkey.passkeys.map((candidate) => {
        const key = passkeyKey(candidate);
        return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
          <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
          <div><strong>{account(candidate.userName, candidate.userDisplayName)}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{t("On {title}", { title: candidate.title })}</span></div>
        </button>;
      })}
      {passkey.passkeys.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No passkey for {rpId} is in your vault", { rpId: passkey.rpId })}</strong><span>{t("Use the browser's own passkeys, or deny.")}</span></div></div>}
    </>}
    {verifying && <div className="passkey-verify">
      <p className="review-hint">{t("The site asks to verify it is you. ")}{passkey.ownerCheck ? (navigator.userAgent.includes("Windows") ? t("Windows Hello checks it when you go on, or type this device's password here instead.") : t("This Mac checks it with Touch ID or its password when you go on, or type this device's password here instead.")) : t("Type this device's password.")}</p>
      <input aria-label={t("This device's password")} type="password" placeholder={t("This device's password")} value={password} autoComplete="off" onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") send(); }} />
    </div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions">
      <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
      <button className="secondary" disabled={sending} onClick={onUseBrowser}>{t("Use the browser's passkeys")}</button>
      <button className="generate-button" disabled={!ready || sending} onClick={send}>{creating ? t("Save passkey") : signIn ? t("Sign in") : t("Choose a passkey")}</button>
    </div>
  </div>;
}

/** Which browsers can reach this app, and the switch for each. */
function BrowserPanel({ locked, onNotice }: { locked: boolean; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<BrowserStatus | null>(null);
  useEffect(() => { void bridge.browserStatus().then(setStatus).catch(() => {}); }, []);

  async function change(browser: BrowserInfo, connect: boolean) {
    try {
      setStatus(await (connect ? bridge.connectBrowser(browser.id) : bridge.disconnectBrowser(browser.id)));
      onNotice(connect ? t("{name} can now reach this app", { name: browser.name }) : t("{name} can no longer reach this app", { name: browser.name }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "host_missing" ? t("The program that browsers start was not found beside this app")
        : code === "temporary_place" ? t("This app is running from a place that is gone when it quits")
        : code === "no_browser" ? t("{name} was not found on this device", { name: browser.name })
        : commandMessage(error, connect ? t("{name} could not be connected", { name: browser.name }) : t("{name} could not be disconnected", { name: browser.name })));
    }
  }

  if (!status) return <div className="device-panel"><p className="review-hint">{t("Looking…")}</p></div>;
  if (!status.supported) return <div className="device-panel"><p className="review-hint">{t("Filling into a browser is not available on this system.")}</p></div>;
  return <div className="device-panel">
    <p className="review-hint">{t("A browser extension can ask this app to fill a login into the page you are on. Each time, this window comes forward and you choose the login here; only its user name and password go to that page. The extension never sees what your vault holds.")}</p>
    {!status.listening && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This app is not listening for the browser")}</strong><span>{status.problem ?? t("It could not start listening.")}</span></div></div>}
    {locked && <p className="review-hint">{t("Unlock the vault to connect or disconnect browsers.")}</p>}
    {status.browsers.length === 0 && <p className="review-hint">{t("No browser this app can connect was found on this account.")}</p>}
    {status.browsers.map((browser) => <div key={browser.id} className="peer-row">
      <div className="device-icon"><Globe size={18} /></div>
      <div><strong>{browser.name}</strong><span>{browser.state === "connected" ? t("Connected") : browser.state === "other" ? browser.pointsTo ? t("Set up to start another program: {target}", { target: browser.pointsTo }) : t("Set up for something other than this app") : t("Not connected")}</span></div>
      {browser.state === "connected"
        ? <button className="secondary" disabled={locked} onClick={() => void change(browser, false)}>{t("Disconnect")}</button>
        : <button className="secondary" disabled={locked || !status.host || status.temporaryPlace} onClick={() => void change(browser, true)}>{browser.state === "other" ? t("Repair") : t("Connect")}</button>}
    </div>)}
    {!status.host && <p className="review-hint">{t("The program that browsers start to reach this app was not found beside it, so no browser can be connected.")}</p>}
    {status.temporaryPlace && <p className="review-hint">{t("This app is running from a place that is gone when it quits, so no browser can be pointed at it. Install the app first (on a Mac, move it into Applications and open it from there), then connect the browser.")}</p>}
    <p className="review-hint">{t("Connecting writes one small file into the browser's own folder. It says where that program is and which one extension may start it. Disconnecting removes the file.")}</p>
    <p className="review-hint">{t("Install the extension from the Chrome Web Store or Firefox's add-ons site, then connect that browser here. Connecting changes nothing you would notice until the extension is installed.")}</p>
  </div>;
}

/** How an archived item relates to the vault here now. */
function relationLabel(item: ArchivedItem): string {
  switch (item.relation) {
    case "same": return tStatic("Already in your vault");
    case "differs": return tStatic("Differs from your vault in {fields}", { fields: item.changed.join(", ") });
    case "absent": return tStatic("Not in your vault");
    default: return "";
  }
}

/** Copies of a vault that were put away on this device: when it was removed,
 * when it left a vault that was replaced, or when it started over. One can
 * be opened with the password it had, an item copied into the vault here,
 * and the copy deleted. */
function ArchivesPanel({ canCopy, onCopied, onNotice }: { canCopy: boolean; onCopied: () => void; onNotice: (text: string) => void }) {
  const { locale, t } = useI18n();
  const [archives, setArchives] = useState<ArchiveInfo[] | null>(null);
  const [unlocking, setUnlocking] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);
  const [opened, setOpened] = useState<{ archive: ArchiveInfo; items: ArchivedItem[] } | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);

  const load = () => { void bridge.listArchives().then(setArchives).catch(() => setArchives([])); };
  useEffect(load, []);
  const when = (archive: ArchiveInfo) => new Date(archive.archivedAt * 1000).toLocaleString(locale === "ko" ? "ko-KR" : undefined);

  async function open(archive: ArchiveInfo) {
    setWorking(true);
    try {
      setOpened({ archive, items: await bridge.openArchive(archive.name, password) });
      setPassword("");
      setUnlocking(null);
    } catch (error) {
      onNotice((error as { code?: string } | null)?.code === "invalid_credentials" ? t("That is not the password this copy had") : commandMessage(error, t("That copy could not be opened")));
    }
    setWorking(false);
  }

  async function copy(item: ArchivedItem) {
    if (!opened) return;
    try {
      setOpened({ archive: opened.archive, items: await bridge.copyFromArchive(item.id) });
      onCopied();
      onNotice(item.relation === "differs" ? t("Copied as “{title} (archived copy)”", { title: item.title }) : t("{title} copied into your vault", { title: item.title }));
    } catch (error) {
      onNotice(commandMessage(error, t("That item could not be copied")));
    }
  }

  async function close() {
    await bridge.closeArchive().catch(() => {});
    setOpened(null);
  }

  async function remove(archive: ArchiveInfo) {
    try {
      await bridge.deleteArchive(archive.name);
      setDeleting(null);
      load();
      onNotice(t("That copy was deleted"));
    } catch (error) {
      onNotice(commandMessage(error, t("That copy could not be deleted")));
    }
  }

  if (opened) {
    return <div className="device-panel">
      <p className="review-hint">{t("The copy put away on {when}. ", { when: when(opened.archive) })}{canCopy ? t("Copying an item adds it to your vault as a new item; nothing here is changed.") : t("Unlock, join, or create a vault to copy items into it.")}{t(" Passwords are not shown here.")}</p>
      {opened.items.length === 0 && <p className="review-hint">{t("This copy holds no items.")}</p>}
      {opened.items.map((item) => <div key={item.id} className="peer-row">
        <div className={`entry-logo logo-${item.kind}`} aria-hidden="true">{item.kind === "secure_note" ? <FileText size={16} /> : item.title.slice(0, 1)}</div>
        <div><strong>{item.title}</strong><span>{[item.username || item.url, relationLabel(item), item.conflict ? t("had conflicting versions") : ""].filter(Boolean).join(" · ") || "—"}</span></div>
        {canCopy && item.relation !== "same" && <button className="secondary" onClick={() => void copy(item)}>{t("Copy into vault")}</button>}
      </div>)}
      <div className="form-actions"><button className="secondary" onClick={() => void close()}>{t("Back")}</button></div>
    </div>;
  }
  if (archives === null) return <div className="device-panel"><p className="review-hint">{t("Looking…")}</p></div>;
  return <div className="device-panel">
    <p className="review-hint">{archives.length === 0 ? t("No copy of a vault has been put away on this device.") : t("A copy is put away when this device is removed from its vault, leaves a vault that was replaced, or starts over as a new vault. It may hold changes that never reached another device. Open one with the password it had.")}</p>
    {archives.map((archive) => <div key={archive.name} className="peer-row archive-row">
      <div className="device-icon"><Archive size={18} /></div>
      <div><strong>{t("Put away {when}", { when: when(archive) })}</strong><span>{archive.path}</span></div>
      {deleting === archive.name
        ? <div className="form-actions"><button className="secondary" onClick={() => setDeleting(null)}>{t("Keep")}</button><button className="generate-button" onClick={() => void remove(archive)}>{t("Delete for good")}</button></div>
        : unlocking === archive.name
          ? null
          : <div className="form-actions">{archive.hasVault && <button className="secondary" onClick={() => { setUnlocking(archive.name); setPassword(""); setDeleting(null); }}>{t("Open…")}</button>}<button className="secondary" onClick={() => { setDeleting(archive.name); setUnlocking(null); }}>{t("Delete…")}</button></div>}
      {unlocking === archive.name && <div className="unlock-form archive-unlock"><input aria-label={t("Password of that copy")} type="password" autoFocus placeholder={t("The password this copy had")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password) void open(archive); }} /><button disabled={working || !password} onClick={() => void open(archive)}>{working ? t("Opening…") : t("Open")}</button><button className="archive-cancel" disabled={working} onClick={() => setUnlocking(null)}>{t("Cancel")}</button></div>}
    </div>)}
    {deleting && <p className="review-hint">{t("Deleting removes the folder and everything in it from this computer. If the copy holds anything that is not in your vault, open it and copy that first. This cannot be undone.")}</p>}
  </div>;
}

/** What a held change would do, in the owner's terms. */
function heldHeading(change: HeldChange): string {
  switch (change.change) {
    case "new": return tStatic("New item · {title}", { title: change.title });
    case "delete": return change.title ? tStatic("Deletes {title}", { title: change.title }) : tStatic("Deletes an item that is already gone here");
    case "restore": return tStatic("Brings back {title}, which is deleted here", { title: change.title });
    default: return tStatic("Changes {title}", { title: change.title });
  }
}

/** Changes written by a device outside the vault's devices, for the owner
 * to keep or reject. No secret is shown: a changed password is only named. */
function HeldPanel({ held, otherDevices, onDecide }: { held: HeldChange[]; otherDevices: boolean; onDecide: (change: HeldChange, keep: boolean) => void }) {
  const { t } = useI18n();
  return <>
    <p className="review-hint">{t("These changes were written by a device that is not one of this vault's devices, usually one you removed. They are not part of your vault until you decide. Passwords are not shown here; a changed one is only named.")}</p>
    <div className="version-list">{held.map((change) => {
      const deletion = change.change === "delete";
      return <div key={change.revision} className="version-card">
        <div className="version-meta"><strong>{heldHeading(change)}</strong><code>{change.revision.slice(0, 10)}</code></div>
        <span className="held-author">{change.removedDevice ? t("From device {device}, which was removed from this vault.{extra}", { device: change.device, extra: otherDevices ? t(" Your decision reaches your other devices at the next sync.") : "" }) : t("From device {device}, which this device does not know. If you have just added a device, sync first: its changes are accepted on their own once this device knows it.", { device: change.device })}</span>
        {!deletion && <dl><dt>{t("Title")}</dt><dd>{change.title}</dd><dt>{t("Username")}</dt><dd>{change.username || "—"}</dd><dt>{t("Website")}</dt><dd>{change.url || "—"}</dd>{change.change === "edit" && <><dt>{t("Differs in")}</dt><dd>{change.changed.join(", ") || t("nothing you would see")}</dd></>}</dl>}
        {deletion
          // Deleting on the word of a device outside the vault is not the emphasized answer.
          ? <div className="form-actions"><button className="secondary" onClick={() => onDecide(change, true)}>{t("Delete the item")}</button><button className="generate-button" onClick={() => onDecide(change, false)}>{t("Keep the item")}</button></div>
          : <div className="form-actions"><button className="secondary" onClick={() => onDecide(change, false)}>{t("Reject")}</button><button className="generate-button" onClick={() => onDecide(change, true)}>{t("Keep this change")}</button></div>}
      </div>;
    })}</div>
  </>;
}

/** Saves a backup, which the recovery key opens, and says what it holds as
 * read back from the file. */
function BackupPanel({ recoveryOn, onOpenDevices, onSaved, onNotice }: { recoveryOn: boolean; onOpenDevices: () => void; onSaved: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<SavedBackup | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verified, setVerified] = useState<VerifiedBackup | null>(null);
  const [useOfflineKey, setUseOfflineKey] = useState(false);
  const [offlineKey, setOfflineKey] = useState("");

  async function save() {
    setSaving(true);
    try {
      const result = await bridge.saveBackup();
      if (result) { setSaved(result); onSaved(); }
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "exists" ? t("A file of that name is already there · an older backup is never replaced, so choose another name") : commandMessage(error, t("The backup could not be saved")));
    } finally {
      setSaving(false);
    }
  }

  async function verifyExisting() {
    setVerifying(true);
    try {
      const result = await bridge.verifyBackup(useOfflineKey ? offlineKey : undefined);
      if (result) {
        setVerified(result);
        setOfflineKey("");
      }
    } catch (error) {
      setVerified(null);
      onNotice(commandMessage(error, t("The backup could not be verified")));
    } finally {
      setVerifying(false);
    }
  }

  const canVerify = !verifying && (useOfflineKey ? offlineKey.trim().length > 0 : recoveryOn);

  return <div className="device-panel">
    <p className="review-hint">{t("A backup is one encrypted file with every item and its history. It opens with the vault's recovery key, not with a password. Keep the file and the key apart: the file wherever you like, the key offline.")}</p>
    <p className="review-hint">{t("If every device of this vault is lost, a new computer restores the backup with the recovery key, as a new vault that your other devices join again. Changes made after the backup are not in it.")}</p>
    {!recoveryOn && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Recovery is off on this device")}</strong><span>{t("A backup needs it. Turn it on with the recovery key in Devices, or back up from another of your devices.")}</span></div><button className="conflict-action" onClick={onOpenDevices}>{t("Open Devices")}</button></div>}
    {saved && <div className="conflict-banner saved-banner"><ShieldCheck size={16} /><div><strong>{t("Saved and read back")}</strong><span>{saved.path}</span><span>{t("{items} with {revisions}{attachments}{held}", {
      items: saved.items === 1 ? t("{count} item", { count: saved.items }) : t("{count} items", { count: saved.items }),
      revisions: saved.revisions === 1 ? t("{count} version", { count: saved.revisions }) : t("{count} versions", { count: saved.revisions }),
      attachments: saved.attachments && saved.attachments > 0 ? (saved.attachments === 1 ? t(" · {count} attachment", { count: saved.attachments }) : t(" · {count} attachments", { count: saved.attachments })) : "",
      held: saved.held > 0 ? t(" · {count} held for review", { count: saved.held }) : "",
    })}</span></div></div>}
    <div className="form-actions"><button className="generate-button" disabled={saving || !recoveryOn} onClick={() => void save()}>{saving ? t("Saving…") : saved ? t("Save another backup") : t("Choose where to save")}</button></div>

    <div className="settings-section">
      <h3 className="section-label">{t("Verify an existing backup")}</h3>
      <div className="storage-card" data-testid="backup-verify-card">
        <p className="review-hint">{t("Reads a backup file (v4 or v5) and checks its encryption, signatures, and every attachment chunk without changing this vault.")}</p>
      <label className="check-row"><input type="checkbox" checked={useOfflineKey} disabled={verifying} onChange={(event) => { setUseOfflineKey(event.target.checked); if (!event.target.checked) setOfflineKey(""); }} /> {t("Test a printed or offline recovery key")}</label>
      {useOfflineKey && (
        <label>{t("Recovery key")}<input type="password" aria-label={t("Recovery key (OSM-RK1-…)")} placeholder="OSM-RK1-…" value={offlineKey} disabled={verifying} onChange={(event) => setOfflineKey(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && canVerify) void verifyExisting(); }} /></label>
      )}
      {verified && <div className="conflict-banner saved-banner" data-testid="backup-verified-banner"><ShieldCheck size={16} /><div><strong>{t("Backup verified")}</strong><span>{verified.filename}</span><span>{t("Backup v{version} · {items} with {revisions}{attachments}{held}", {
        version: verified.formatVersion,
        items: verified.items === 1 ? t("{count} item", { count: verified.items }) : t("{count} items", { count: verified.items }),
        revisions: verified.revisions === 1 ? t("{count} version", { count: verified.revisions }) : t("{count} versions", { count: verified.revisions }),
        attachments: verified.attachments > 0 ? (verified.attachments === 1 ? t(" · {count} attachment", { count: verified.attachments }) : t(" · {count} attachments", { count: verified.attachments })) : "",
        held: verified.held > 0 ? t(" · {count} held for review", { count: verified.held }) : "",
      })}</span><span>{verified.matchesActiveVault ? t("Matches this vault") : t("Belongs to another vault (valid with the recovery key provided)")}</span></div></div>}
      <div className="form-actions"><button type="button" className="secondary" disabled={!canVerify} onClick={() => void verifyExisting()}>{verifying ? t("Verifying…") : t("Verify a backup file…")}</button></div>
      </div>
    </div>
  </div>;
}

/** On a device without a vault: makes a new vault from a backup, for when
 * no device of the vault is left to join from. */
function RestorePanel({ onCancel, onRestored, onNotice }: { onCancel: () => void; onRestored: (result: Restored) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [file, setFile] = useState<string | null>(null);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function choose() {
    try {
      const name = await bridge.chooseBackup();
      if (name) setFile(name);
    } catch (error) {
      onNotice(commandMessage(error, t("The backup could not be chosen")));
    }
  }

  async function restore() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    setWorking(true);
    try {
      const result = await bridge.restoreBackup(recoveryKey, password);
      setRecoveryKey("");
      setPassword("");
      onRestored(result);
    } catch (error) {
      setWorking(false);
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") onNotice(t("That recovery key does not open this backup · nothing was changed"));
      else if (code === "invalid_recovery_key") onNotice(t("That is not a recovery key · check it for typos"));
      else if (code === "vault_exists") onNotice(t("This device already has a vault · only a device without one restores"));
      else onNotice(commandMessage(error, t("The backup could not be restored · {problem}", { problem: (error as { message?: string } | null)?.message ?? t("unknown error") })));
    }
  }

  return <div className="empty-detail">
    <HardDriveDownload size={25} /><h2>{t("Restore from a backup")}</h2>
    <span>{t("Use this only when no device of the vault is left. If one is, join from it instead. A restored vault is a new vault with a new recovery key, and your other devices join it again.")}</span>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={() => void choose()}>{file ? t("{file} · choose another", { file }) : t("Choose the backup file")}</button></div>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder={t("Recovery key, OSM-RK1-…")} value={recoveryKey} disabled={working} onChange={(event) => setRecoveryKey(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !file || !recoveryKey.trim() || !password} onClick={() => void restore()}>{working ? t("Restoring…") : t("Restore")}</button></div>
  </div>;
}

/** A vault file is on this device that cannot be opened. Nothing can be
 * made over it, so the owner has it put away first. */
/** In place of the whole window when the app could not start on this
 * computer's files: what it found, and nothing to do here but read it. */
export function StartupProblem({ problem }: { problem: string }) {
  const { t } = useI18n();
  return <main className="app-shell">
    <div className="empty-detail startup-problem">
      <CircleAlert size={25} /><h2>{t("Open Secret Manager cannot start on this computer's files")}</h2>
      <span>{problem}</span>
      <span>{t("If a later version of this app wrote them, install that version again. Nothing was changed, and nothing runs until then.")}</span>
    </div>
  </main>;
}

function UnreadablePanel({ problem, onPutAway }: { problem: string; onPutAway: () => void }) {
  const { t } = useI18n();
  return <div className="empty-detail">
    <CircleAlert size={25} /><h2>{t("This device's vault cannot be opened")}</h2>
    <span>{problem}</span>
    <span>{t("If it was written by a newer version of this app, install that version instead. Otherwise put it away: it moves, untouched, to an archive folder on this computer, and nothing is deleted. Then join from another of your devices, restore a backup, or create a new vault.")}</span>
    <div className="form-actions join-actions"><button className="generate-button" onClick={onPutAway}>{t("Put it away")}</button></div>
  </div>;
}

/** For a forgotten password: the recovery key unlocks this device and a new
 * password replaces the old one here. */
function ResetPasswordPanel({ onCancel, onReset, onNotice }: { onCancel: () => void; onReset: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [recoveryKey, setRecoveryKey] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [working, setWorking] = useState(false);

  async function reset() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    if (password !== again) { onNotice(t("The two passwords differ")); return; }
    setWorking(true);
    try {
      await bridge.resetPassword(recoveryKey, password);
      setRecoveryKey("");
      setPassword("");
      setAgain("");
      onReset();
    } catch (error) {
      setWorking(false);
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") onNotice(t("That recovery key does not open this vault · nothing was changed"));
      else if (code === "invalid_recovery_key") onNotice(t("That is not a recovery key · check it for typos"));
      else if (code === "recovery_not_enabled") onNotice(t("Recovery is off on this device · ask another of your devices to remove this one, then join again"));
      else onNotice(commandMessage(error, t("The password could not be replaced")));
    }
  }

  return <div className="empty-detail">
    <KeyRound size={25} /><h2>{t("Set a new password")}</h2>
    <span>{t("The recovery key unlocks this device, and the new password replaces the old one here. Your other devices keep their own passwords.")}</span>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder={t("Recovery key, OSM-RK1-…")} value={recoveryKey} disabled={working} onChange={(event) => setRecoveryKey(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password again")} type="password" placeholder={t("The new password again")} value={again} disabled={working} onChange={(event) => setAgain(event.target.value)} /></div>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !recoveryKey.trim() || !password || !again} onClick={() => void reset()}>{working ? t("Unlocking…") : t("Set the new password")}</button></div>
  </div>;
}

/** The last resort when too many devices are lost for the rest to remove
 * them: this device starts a new vault from what it holds. */
function RecoverPanel({ onCancel, onRecovered, onNotice }: { onCancel: () => void; onRecovered: (recoveryKey: string, summary: string) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function recover() {
    setWorking(true);
    try {
      const result = await bridge.recoverVault(password);
      setPassword("");
      const carried = result.items === 1 ? t("{count} item carried over", { count: result.items }) : t("{count} items carried over", { count: result.items });
      const conflicts = result.conflicts > 0 ? t(" · {count} still need your decision", { count: result.conflicts }) : "";
      const held = result.heldLeftBehind > 0 ? t(" · {count} held for review stayed in the old vault", { count: result.heldLeftBehind }) : "";
      onRecovered(result.recoveryKey, t("New vault started · {carried}{conflicts}{held}", { carried, conflicts, held }));
    } catch (error) {
      setWorking(false);
      onNotice(commandMessage(error, t("The new vault could not be started")));
    }
  }

  return <div className="device-panel">
    <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Start over as a new vault")}</strong><span>{t("Use this only when you cannot reach enough of your devices to remove the lost ones. If they can be reached, remove the lost device instead.")}</span></div></div>
    <p className="review-hint">{t("This device makes a new vault from what it holds now: the current version of every item, without earlier history. The new vault has new keys and a new recovery key, which you will be shown once.")}</p>
    <p className="review-hint">{t("Your other devices are not part of the new vault and can no longer sync with this one. On each device you still have, join again with an invitation from here. A lost device keeps what it already had, so change any passwords it could have seen.")}</p>
    <p className="review-hint">{t("The old vault is not deleted. It is moved, untouched, to an archive folder next to the new one.")}</p>
    <div className="unlock-form"><input aria-label={t("Vault password")} type="password" placeholder={t("Vault password, to confirm")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !password} onClick={() => void recover()}>{working ? t("Starting the new vault…") : t("Start over as a new vault")}</button></div>
  </div>;
}

/** For a device left behind when another one started over as a new vault:
 * nothing removed it, so the owner says so here. Its copy goes to an archive
 * folder and the device can then join the new vault. */
function LeavePanel({ onCancel, onNotice }: { onCancel: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function leave() {
    setWorking(true);
    try {
      // On success the shell reports the reset, which closes this dialog.
      await bridge.leaveVault(password);
      setPassword("");
    } catch (error) {
      setWorking(false);
      onNotice(commandMessage(error, t("This device's copy could not be put away")));
    }
  }

  return <div className="device-panel">
    <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Put this device's copy away")}</strong><span>{t("Use this only if this vault was replaced: another of your devices started over as a new vault, and this one was left behind.")}</span></div></div>
    <p className="review-hint">{t("This device's copy of the vault is moved, untouched, to an archive folder on this computer. Nothing is deleted. Afterwards this device has no vault, and joins the new one with an invitation from the device that started it. Anything changed here that never reached that device stays in the archived copy only.")}</p>
    <p className="review-hint">{t("If your other devices still use this vault, do not do this; remove this device from one of them instead. Put away like this, it would still count as one of the vault's devices and never answer, which can leave the others unable to add or remove a device.")}</p>
    <div className="unlock-form"><input aria-label={t("Device password")} type="password" placeholder={t("This device's password, to confirm")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !password} onClick={() => void leave()}>{working ? t("Putting it away…") : t("Put this copy away")}</button></div>
  </div>;
}

/** Says how many devices a change needs, in terms the owner can act on. */
function quorumHint(devices: DevicesInfo): string {
  const listed = devices.members.filter((member) => !member.cutOff);
  const count = listed.length;
  if (count <= 1) return tStatic("Each device keeps a full encrypted copy and they sync directly, with no server. You will compare a six-digit code on both screens.");
  const voting = listed.filter((member) => member.votes).length;
  const others = voting < count ? tStatic(" Devices that do not vote never count toward this.") : "";
  if (voting === 1) return tStatic("Adding or removing a device needs only the device that votes to be online. It cannot itself be removed while it is the only one: invite a computer that votes first.{others}", { others });
  if (voting === 2) return tStatic("Adding or removing a device needs both devices that vote online. With three that vote, one can be away or lost and still be removed.{others}", { others });
  return tStatic("Adding or removing a device needs {quorum} of the {voting} devices that vote online. A locked device still counts while its app is open.{others}", { quorum: devices.quorum, voting, others });
}

/** A device that joined from another one has its own root key, so the
 * recovery key must be entered once before it can unlock this device. */
function RecoveryPrompt({ onEnable }: { onEnable: (recoveryKey: string) => void }) {
  const { t } = useI18n();
  const [recoveryKey, setRecoveryKey] = useState("");
  return <div className="device-panel recovery-prompt">
    <p className="review-hint">{t("Recovery is off on this device. Enter the vault's recovery key once so a forgotten password can be recovered here too. It is checked before it is accepted.")}</p>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder="OSM-RK1-…" value={recoveryKey} onChange={(event) => setRecoveryKey(event.target.value)} /><button disabled={!recoveryKey.trim()} onClick={() => { onEnable(recoveryKey); setRecoveryKey(""); }}>{t("Turn on")}</button></div>
  </div>;
}

/** Joins a vault from an invitation. With `keepsVault`, this device already
 * holds the vault and only joins its devices, so no new password is asked. */
function JoinPanel({ keepsVault, onCancel, onJoined, onNotice }: { keepsVault?: boolean; onCancel: () => void; onJoined: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [code, setCode] = useState("");
  const [sas, setSas] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [waiting, setWaiting] = useState(false);

  async function connect() {
    try {
      setSas((await bridge.joinStart(code.trim())).sas);
    } catch (error) {
      onNotice(commandMessage(error, t("Could not reach the inviting device")));
    }
  }

  async function finish() {
    if (!keepsVault && password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    setWaiting(true);
    try {
      // Resolves once the owner also confirms on the inviting device and
      // the vault's devices have enrolled this one.
      await bridge.joinFinish(keepsVault ? undefined : password);
      setPassword("");
      onJoined();
    } catch (error) {
      setWaiting(false);
      setSas(null);
      onNotice(commandMessage(error, t("Joining did not complete")));
    }
  }

  async function cancel() {
    await bridge.cancelJoin().catch(() => {});
    onCancel();
  }

  if (!sas) {
    return <div className="empty-detail">
      <Fingerprint size={25} /><h2>{keepsVault ? t("Join your other device") : t("Join an existing vault")}</h2>
      <span>{t("On your other device, open Devices and choose Invite a device. Paste the invitation here.")}</span>
      <textarea className="join-code" aria-label={t("Invitation")} rows={4} value={code} onChange={(event) => setCode(event.target.value)} placeholder="OSM-PAIR1-…" />
      <div className="form-actions join-actions"><button className="secondary" onClick={() => void cancel()}>{t("Cancel")}</button><button className="generate-button" disabled={!code.trim()} onClick={() => void connect()}>{t("Continue")}</button></div>
    </div>;
  }
  return <div className="empty-detail">
    <ShieldCheck size={25} /><h2>{t("Compare the codes")}</h2>
    <span>{t("The other device shows a code too. Continue only if they are identical.")}</span>
    <div className="sas-code">{sas}</div>
    {!keepsVault && <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={waiting} onChange={(event) => setPassword(event.target.value)} /></div>}
    <div className="form-actions join-actions"><button className="secondary" disabled={waiting} onClick={() => void cancel()}>{t("They differ")}</button><button className="generate-button" disabled={waiting || (!keepsVault && !password)} onClick={() => void finish()}>{waiting ? t("Waiting for your other devices…") : t("Codes match · join")}</button></div>
  </div>;
}

/**
 * What an item holds, as the item's page shows it: its username and website,
 * that it has a password, its other fields by name, and its notes. A secret
 * is copied by the shell and never shown here.
 */
function ItemRecord({ entry, detail, onCopyUsername, onCopyUrl, onCopy, onRemovePasskey, onSaveAttachment, onCopyAttachmentText, onRemoveAttachment, onCopySshPublicKey, onRemoveSshKey, onSelectTag }: { entry: VaultEntry; detail: EntryDetail | null; onCopyUsername: () => void; onCopyUrl: () => void; onCopy: (what: "password" | "code" | "field", name?: string, label?: string) => void; onRemovePasskey: (rpId: string, credentialId: string) => void; onSaveAttachment: (attachment: AttachmentSummary) => void; onCopyAttachmentText: (attachment: AttachmentSummary) => void; onRemoveAttachment: (attachmentId: string) => void; onCopySshPublicKey: () => void; onRemoveSshKey: () => void; onSelectTag: (tag: string) => void }) {
  const { t } = useI18n();
  const card = detail?.card;
  const identity = detail?.identity;
  const identityName = identity ? [identity.titlePrefix, identity.firstName, identity.middleName, identity.lastName].filter(Boolean).join(" ") : "";
  const identityAddress = identity ? [identity.address1, identity.address2, identity.address3, [identity.city, identity.state, identity.postalCode].filter(Boolean).join(", "), identity.country].filter(Boolean).join(" · ") : "";
  const tags = detail?.tags ?? entry.tags ?? [];
  const fields = [
    ...(card ? [
      card.cardholder ? <RecordField key="cardholder" label={t("Cardholder name")} value={card.cardholder} onCopy={() => onCopy("field", "Cardholder name", t("Cardholder name"))} /> : null,
      card.hasNumber ? <RecordField key="number" label={t("Number")} value={card.numberEnding ? `•••• ${card.numberEnding}` : "••••••••"} masked onCopy={() => onCopy("field", "Number", t("Number"))} /> : null,
      card.expiryMonth || card.expiryYear ? <RecordField key="expiry" label={t("Expires")} value={`${card.expiryMonth || "--"} / ${card.expiryYear || "----"}`} /> : null,
      card.hasSecurityCode ? <RecordField key="code" label={t("Security code")} value="•••" masked onCopy={() => onCopy("field", "Security code", t("Security code"))} /> : null,
      card.brand ? <RecordField key="brand" label={t("Brand")} value={card.brand} /> : null,
    ] : []),
    ...(identity ? [
      identityName ? <RecordField key="id-name" label={t("Name")} value={identityName} onCopy={() => onCopy("field", identity.firstName ? "First name" : "Last name", identity.firstName ? t("First name") : t("Last name"))} /> : null,
      identity.company ? <RecordField key="id-company" label={t("Company")} value={identity.company} onCopy={() => onCopy("field", "Company", t("Company"))} /> : null,
      identity.email ? <RecordField key="id-email" label={t("Email")} value={identity.email} onCopy={() => onCopy("field", "Email", t("Email"))} /> : null,
      identity.phone ? <RecordField key="id-phone" label={t("Phone")} value={identity.phone} onCopy={() => onCopy("field", "Phone", t("Phone"))} /> : null,
      identityAddress ? <RecordField key="id-address" label={t("Address")} value={identityAddress} onCopy={() => onCopy("field", identity.address1 ? "Address line 1" : "Postal code", identity.address1 ? t("Address line 1") : t("Postal code"))} /> : null,
      identity.hasSsn ? <RecordField key="id-ssn" label={t("Social security number")} value="••••••••" masked onCopy={() => onCopy("field", "Social security number", t("Social security number"))} /> : null,
      identity.hasPassportNumber ? <RecordField key="id-passport" label={t("Passport number")} value="••••••••" masked onCopy={() => onCopy("field", "Passport number", t("Passport number"))} /> : null,
      identity.hasLicenseNumber ? <RecordField key="id-license" label={t("License number")} value="••••••••" masked onCopy={() => onCopy("field", "License number", t("License number"))} /> : null,
    ] : []),
    entry.username ? <RecordField key="username" label={t("Username")} value={entry.username} onCopy={onCopyUsername} /> : null,
    detail?.hasPassword ? <RecordField key="password" label={t("Password")} value="••••••••••••" masked onCopy={() => onCopy("password")} /> : null,
    detail?.hasTotp ? <TotpLiveField key={`totp:${detail.id}:${detail.revision}`} itemId={detail.id} revision={detail.revision} onCopy={() => onCopy("code")} /> : null,
    entry.url ? <RecordField key="url" label={t("Website")} value={entry.url} onCopy={onCopyUrl} /> : null,
    ...(detail?.fields ?? []).map((name) => <RecordField key={`field:${name}`} label={name} value="••••••••" masked onCopy={() => onCopy("field", name, name)} />),
  ].filter(Boolean);
  return <>{fields.length > 0 && <div className="record-card">{fields}</div>}{tags.length > 0 && <div className="detail-tags-row record-tags"><span className="detail-tags-label">{t("Tags")}</span><div className="tag-list">{tags.map((tag) => <button key={tag} type="button" className="tag-chip" onClick={() => onSelectTag(tag)}>#{tag}</button>)}</div></div>}{detail?.passkeys && detail.passkeys.length > 0 && <PasskeyList passkeys={detail.passkeys} onRemove={onRemovePasskey} />}{detail?.sshKey && <SshKeyCard sshKey={detail.sshKey} onCopyPublicKey={onCopySshPublicKey} onRemove={onRemoveSshKey} />}{detail?.attachments && detail.attachments.length > 0 && <AttachmentList attachments={detail.attachments} onSave={onSaveAttachment} onCopyText={onCopyAttachmentText} onRemove={onRemoveAttachment} />}{detail?.notes && <div className="record-card record-notes"><div className="record-field"><label>{t("Notes")}</label><p>{detail.notes}</p></div></div>}</>;
}

/** Formats a 6- or 8-digit TOTP code into two readable halves. */
function formatTotp(code: string): string {
  const mid = Math.floor(code.length / 2);
  return code.length >= 6 ? `${code.slice(0, mid)} ${code.slice(mid)}` : code;
}

/** Displays the live ephemeral TOTP code and remaining countdown without ever fetching the Base32 secret. */
function TotpLiveField({ itemId, revision, onCopy }: { itemId: string; revision: string; onCopy: () => void }) {
  const { t } = useI18n();
  const [live, setLive] = useState<{ code: string; period: number } | null>(null);
  const [remaining, setRemaining] = useState(0);
  const expiresAtRef = useRef(0);
  const fetchingRef = useRef(false);

  useEffect(() => {
    let active = true;
    fetchingRef.current = false;
    const refresh = () => {
      if (fetchingRef.current) return;
      fetchingRef.current = true;
      void bridge.currentTotp(itemId).then((totp: TotpCode) => {
        fetchingRef.current = false;
        if (!active) return;
        const period = Math.max(1, totp.period);
        const seconds = Math.max(1, totp.remainingSeconds);
        expiresAtRef.current = Date.now() + seconds * 1000;
        setLive({ code: totp.code, period });
        setRemaining(seconds);
      }).catch(() => {
        fetchingRef.current = false;
        if (active) {
          expiresAtRef.current = 0;
          setLive(null);
          setRemaining(0);
        }
      });
    };
    refresh();
    const timer = window.setInterval(() => {
      if (!expiresAtRef.current) return;
      const left = Math.ceil((expiresAtRef.current - Date.now()) / 1000);
      if (left <= 0) {
        refresh();
      } else {
        setRemaining(left);
      }
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [itemId, revision]);

  const ratio = live ? Math.max(0, Math.min(1, remaining / live.period)) : 0;
  const ringCircumference = 2 * Math.PI * 8.5;
  const ringOffset = ringCircumference * (1 - ratio);
  return <div className="record-field totp-field">
    <label>{t("One-time code")}</label>
    <div className="totp-row">
      <span className="totp-code" aria-label={t("Current one-time code")}>{live ? formatTotp(live.code) : "••• •••"}</span>
      {live && <span className={`totp-ring-group ${remaining <= 5 ? "low" : ""}`}>
        <svg className="totp-ring" viewBox="0 0 22 22" aria-hidden="true">
          <circle className="totp-ring-track" cx="11" cy="11" r="8.5" />
          <circle className={`totp-ring-progress ${remaining <= 5 ? "low" : ""}`} cx="11" cy="11" r="8.5" strokeDasharray={ringCircumference.toFixed(1)} strokeDashoffset={ringOffset.toFixed(1)} />
        </svg>
        <span className={`totp-ttl ${remaining <= 5 ? "low" : ""}`} aria-label={t("Seconds remaining")}>{t("{seconds}s", { seconds: remaining })}</span>
      </span>}
      <button className="field-action" title={t("Copy one-time code")} aria-label={t("Copy one-time code")} onClick={onCopy}><Copy size={14} /></button>
    </div>
  </div>;
}

/** A login's passkeys, by site and account; each is removed after the owner is told what that does. */
function PasskeyList({ passkeys, onRemove }: { passkeys: PasskeySummary[]; onRemove: (rpId: string, credentialId: string) => void }) {
  const { locale, t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  const account = (passkey: PasskeySummary) => passkey.userDisplayName && passkey.userDisplayName !== passkey.userName ? `${passkey.userName} (${passkey.userDisplayName})` : passkey.userName || t("No account name");
  return <div className="record-card passkey-list">{passkeys.map((passkey) => {
    const key = `${passkey.rpId}\0${passkey.credentialId}`;
    return <div key={key} className="record-field">
      <label>{t("Passkey for {rpId}", { rpId: passkey.rpId })}</label>
      <div><span>{account(passkey)}{passkey.createdAt > 0 && <span className="passkey-made">{t(" · made {date}", { date: new Date(passkey.createdAt * 1000).toLocaleDateString(locale === "ko" ? "ko-KR" : undefined, { dateStyle: "medium" }) })}</span>}</span>{confirming !== key && <button className="field-action" title={t("Remove passkey")} aria-label={t("Remove the passkey for {rpId}", { rpId: passkey.rpId })} onClick={() => setConfirming(key)}><Trash2 size={14} /></button>}</div>
      {confirming === key && <div className="delete-confirm"><span>{t("Remove this passkey on all your devices? You will no longer sign in to {rpId} with it. Its key stays in this item's history and in backups.", { rpId: passkey.rpId })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(null); onRemove(passkey.rpId, passkey.credentialId); }}>{t("Remove passkey")}</button></div></div>}
    </div>;
  })}</div>;
}

/** Displays non-secret SSH key metadata (public key, fingerprint, algorithm) inside item detail. */
function SshKeyCard({ sshKey, onCopyPublicKey, onRemove }: { sshKey: SshKeySummary; onCopyPublicKey: () => void; onRemove: () => void }) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState(false);
  return <div className="record-card ssh-key-card" data-testid="ssh-key-card">
    <div className="record-field">
      <label>{t("SSH key")}</label>
      <div className="ssh-key-head">
        <span className="ssh-alg-badge">{sshKey.keyType}</span>
        {!confirming && <div className="attachment-actions">
          <button type="button" className="field-action" title={t("Copy public key")} aria-label={t("Copy public key")} onClick={onCopyPublicKey}><Copy size={14} /></button>
          <button type="button" className="field-action" title={t("Remove SSH key")} aria-label={t("Remove SSH key")} onClick={() => setConfirming(true)}><Trash2 size={14} /></button>
        </div>}
      </div>
    </div>
    <div className="record-field">
      <label>{t("Fingerprint")}</label>
      <div><code className="ssh-mono">{sshKey.fingerprint}</code></div>
    </div>
    <div className="record-field">
      <label>{t("Public key")}</label>
      <div><code className="ssh-mono ssh-pubkey">{sshKey.publicKey}</code></div>
    </div>
    {confirming && <div className="delete-confirm"><span>{t("Remove this SSH key on all your devices? You will no longer sign with it from the SSH Agent. Its key stays in this item's history and in backups.")}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(false); onRemove(); }}>{t("Remove SSH key")}</button></div></div>}
  </div>;
}

/** Modal panel for generating a fresh SSH key or importing an OpenSSH (unencrypted or passphrase-protected) / PKCS#8 key file. */
function AddSshKeyPanel({
  onCancel,
  onGenerate,
  onImport,
  onCompletePassphrase,
  onCancelPassphrase,
}: {
  onCancel: () => void;
  onGenerate: (algorithm: SshKeyAlgorithm, comment: string) => Promise<void>;
  onImport: (comment: string) => Promise<string | null>;
  onCompletePassphrase: (passphrase: string) => Promise<string | null>;
  onCancelPassphrase: () => void;
}) {
  const { t } = useI18n();
  const [algorithm, setAlgorithm] = useState<SshKeyAlgorithm>("ed25519");
  const [comment, setComment] = useState("");
  const [pendingFile, setPendingFile] = useState<string | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [passphraseError, setPassphraseError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"generate" | "import" | "decrypt" | null>(null);

  async function startImport() {
    setBusy("import");
    try {
      const fileName = await onImport(comment);
      if (fileName) {
        setPendingFile(fileName);
        setPassphrase("");
        setPassphraseError(null);
      }
    } finally {
      setBusy(null);
    }
  }

  async function submitPassphrase() {
    if (!passphrase || busy !== null) return;
    const submitted = passphrase;
    setPassphrase("");
    setPassphraseError(null);
    setBusy("decrypt");
    try {
      const error = await onCompletePassphrase(submitted);
      if (error) setPassphraseError(error);
    } finally {
      setBusy(null);
    }
  }

  if (pendingFile) {
    return <div className="entry-form" data-testid="ssh-passphrase-form">
      <p className="review-hint">{t("Enter the passphrase for {file}. It is sent directly to native code to decrypt the key into this vault and is never stored.", { file: pendingFile })}</p>
      <label>{t("SSH key passphrase")}<input aria-label={t("SSH key passphrase")} type="password" autoComplete="off" autoFocus placeholder={t("Key file passphrase")} value={passphrase} disabled={busy !== null} onChange={(event) => { setPassphrase(event.target.value); if (passphraseError) setPassphraseError(null); }} onKeyDown={(event) => { if (event.key === "Enter" && passphrase) void submitPassphrase(); }} /></label>
      {passphraseError && <p className="field-hint" role="alert">{passphraseError}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" disabled={busy !== null} onClick={() => { setPassphrase(""); setPassphraseError(null); setPendingFile(null); onCancelPassphrase(); }}>{t("Back")}</button>
        <button type="button" className="secondary" disabled={busy !== null} onClick={() => { setPassphrase(""); setPassphraseError(null); onCancel(); }}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={busy !== null || !passphrase} onClick={() => void submitPassphrase()}>{busy === "decrypt" ? t("Decrypting…") : t("Unlock & import")}</button>
      </div>
    </div>;
  }

  return <div className="entry-form">
    <p className="review-hint">{t("Private keys stay encrypted inside this vault and never cross to the interface. Import an OpenSSH private key (unencrypted or passphrase-protected) or generate a fresh key here.")}</p>
    <label>{t("Algorithm")}<select aria-label={t("Algorithm")} value={algorithm} disabled={busy !== null} onChange={(event) => setAlgorithm(event.target.value as SshKeyAlgorithm)}>
      <option value="ed25519">{t("Ed25519 (recommended)")}</option>
      <option value="ecdsa_p256">{t("ECDSA P-256")}</option>
    </select></label>
    <label>{t("Comment (optional)")}<input type="text" placeholder={t("e.g. dev@workstation")} value={comment} disabled={busy !== null} onChange={(event) => setComment(event.target.value)} /></label>
    <div className="form-actions">
      <button type="button" className="secondary" disabled={busy !== null} onClick={onCancel}>{t("Cancel")}</button>
      <button type="button" className="secondary" disabled={busy !== null} onClick={() => void startImport()}>{busy === "import" ? t("Importing…") : t("Import OpenSSH key…")}</button>
      <button type="button" className="generate-button" disabled={busy !== null} onClick={() => { setBusy("generate"); void onGenerate(algorithm, comment).finally(() => setBusy(null)); }}>{busy === "generate" ? t("Generating…") : t("Generate SSH key")}</button>
    </div>
  </div>;
}

/** Approval modal for an incoming local `SSH_AGENTC_SIGN_REQUEST` (ADR-0006). */
function SshSignApprovalPanel({ asked, onApprove, onDeny }: { asked: SshSignAsked; onApprove: (allowForTenMinutes: boolean) => void; onDeny: () => void }) {
  const { t } = useI18n();
  return <div className="device-panel" data-testid="ssh-sign-approval">
    <div className="ssh-sign-meta">
      <VaultBadge name={asked.vaultName} color={asked.vaultColor} />
      <strong>{asked.itemTitle}</strong>
    </div>
    <p className="review-hint"><code className="ssh-mono">{asked.algorithm}</code> · <code className="ssh-mono">{asked.fingerprint}</code>{asked.comment ? ` · ${asked.comment}` : ""}</p>
    {asked.operationKind === "unknown" && <div className="conflict-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("SSH signature request")}</strong><span>{t("The request payload format was not recognized. Approve only if you just started an SSH command.")}</span></div></div>}
    <div className="form-actions">
      <button type="button" className="secondary" onClick={onDeny}>{t("Deny")}</button>
      <button type="button" className="secondary" onClick={() => onApprove(true)}>{t("Approve & allow for 10 min")}</button>
      <button type="button" className="generate-button" onClick={() => onApprove(false)}>{t("Approve once")}</button>
    </div>
  </div>;
}

/** Opt-in Desktop SSH Agent settings section (ADR-0006). */
function SshAgentSection({ locked, refreshKey, onNotice }: { locked: boolean; refreshKey: string; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<SshAgentStatus | null>(null);
  const [working, setWorking] = useState(false);

  useEffect(() => {
    let active = true;
    void bridge.sshAgentStatus().then((found) => { if (active) setStatus(found); }).catch(() => {});
    return () => { active = false; };
  }, [locked, refreshKey]);

  async function toggle(enabled: boolean) {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.setSshAgentEnabled(enabled);
      setStatus(next);
      onNotice(enabled ? t("SSH Agent enabled") : t("SSH Agent disabled"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not update SSH Agent setting")));
    } finally {
      setWorking(false);
    }
  }

  async function copyConfig() {
    try {
      await bridge.copySshAgentConfig();
      onNotice(t("SSH config snippet copied"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not copy SSH config snippet")));
    }
  }

  const runningText = !status?.running
    ? t("Stopped")
    : status.unlockedKeyCount === 0
      ? t("Running · no unlocked keys yet")
      : status.unlockedKeyCount === 1
        ? t("Running · 1 unlocked key")
        : t("Running · {count} unlocked keys", { count: status.unlockedKeyCount });

  return <>
    <h3 className="section-label">{t("SSH Agent")}</h3>
    <div className="storage-card" data-testid="settings-ssh-agent">
      <label className="check-row"><input type="checkbox" checked={Boolean(status?.enabled)} disabled={locked || working} onChange={(event) => void toggle(event.target.checked)} /> {t("Enable local SSH Agent")}</label>
      <p className="review-hint">{locked ? t("Unlock the vault to change SSH Agent.") : t("Off by default. Serves unlocked SSH keys from all unlocked vaults over an owner-only local socket or named pipe, requiring approval before signing.")}</p>
      {status?.enabled && <>
        <p className="review-hint"><strong>{runningText}</strong></p>
        <pre className="ssh-config-snippet"><code>{status.configSnippet}</code></pre>
        <div className="form-actions"><button type="button" className="secondary" onClick={() => void copyConfig()}><Copy size={14} aria-hidden="true" /> {t("Copy ~/.ssh/config snippet")}</button></div>
      </>}
      {status?.error && <p className="field-hint">{status.error}</p>}
    </div>
  </>;
}

/** An item's encrypted file attachments; keys and file bytes never enter the window. */
function AttachmentList({ attachments, onSave, onCopyText, onRemove }: { attachments: AttachmentSummary[]; onSave: (attachment: AttachmentSummary) => void; onCopyText: (attachment: AttachmentSummary) => void; onRemove: (attachmentId: string) => void }) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  return <div className="record-card attachment-list">
    <div className="record-field">
      <label>{t("Attachments")} ({attachments.length}/16)</label>
    </div>
    {attachments.map((attachment) => <div key={attachment.id} className="record-field">
      <div className="attachment-row">
        <div className="attachment-meta">
          <span className="attachment-name">{attachment.filename}</span>
          <span className="attachment-sub">
            {formatBytes(attachment.plaintextSize)}
            {attachment.mimeType ? ` · ${attachment.mimeType}` : ""}
            {!attachment.availableLocally && !attachment.pruned && <span className="attachment-pending"> · {t("Not on this device yet · sync with a device that holds it")}</span>}
            {attachment.pruned && <span className="attachment-pending"> · {t("Removed from older history")}</span>}
          </span>
        </div>
        {confirming !== attachment.id && <div className="attachment-actions">
          {attachment.availableLocally && attachment.copyableText && <button type="button" className="field-action" title={t("Copy text")} aria-label={t("Copy text of {filename}", { filename: attachment.filename })} onClick={() => onCopyText(attachment)}><Copy size={14} /></button>}
          {attachment.availableLocally && <button type="button" className="field-action" title={t("Save copy")} aria-label={t("Save an unencrypted copy of {filename}", { filename: attachment.filename })} onClick={() => onSave(attachment)}><ArrowDownToLine size={14} /></button>}
          <button type="button" className="field-action" title={t("Remove")} aria-label={t("Remove {filename}", { filename: attachment.filename })} onClick={() => setConfirming(attachment.id)}><Trash2 size={14} /></button>
        </div>}
      </div>
      {confirming === attachment.id && <div className="delete-confirm"><span>{t("Remove {filename} on all your devices? Local storage is reclaimed after removal.", { filename: attachment.filename })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(null); onRemove(attachment.id); }}>{t("Remove attachment")}</button></div></div>}
    </div>)}
  </div>;
}

function RecordField({ label, value, masked, onCopy }: { label: string; value: string; masked?: boolean; onCopy?: () => void }) {
  const { locale, t } = useI18n();
  return <div className="record-field"><label>{label}</label><div><span className={masked ? "masked" : ""}>{value}</span>{onCopy && <button className="field-action" title={t("Copy {label}", { label: locale === "en" ? label.toLowerCase() : label })} aria-label={t("Copy {label}", { label })} onClick={onCopy}><Copy size={14} /></button>}</div></div>;
}

/** A time a device recorded, in seconds since 1970, as this computer writes dates. */
function savedTime(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(getActiveLocale() === "ko" ? "ko-KR" : undefined, { dateStyle: "medium", timeStyle: "short" });
}

function deviceName(thisDevice: boolean, device: string): string {
  return thisDevice ? tStatic("This device") : tStatic("Device {device}", { device });
}

/** An item's versions, newest first; one that is not current can be brought back. */
function HistoryPanel({ versions, onRestore }: { versions: HistoryEntry[]; onRestore: (revision: string) => void }) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  const said = (version: HistoryEntry) => version.deleted ? t("Deleted the item") : version.first ? t("Made the item") : version.merged ? t("Settled a conflict between versions") : version.changed.length > 0 ? t("Changed {fields}", { fields: version.changed.join(", ") }) : t("Saved without a change");
  return <>
    <p className="review-hint">{t("Newest first. Restoring a version makes it the newest; the others stay here. Each time is by the clock of the device that saved the version; versions saved before times were kept have none.")}</p>
    <div className="version-list">{versions.map((version) => <div key={version.revision} className="version-card">
      <div className="version-meta"><strong>{deviceName(version.thisDevice, version.device)}{version.current ? t(" · current") : ""}</strong><code>{version.revision.slice(0, 10)}</code></div>
      <span className="history-time">{version.savedAt === null ? t("Time not recorded") : savedTime(version.savedAt)}</span>
      <span className={version.deleted ? "version-deleted" : "history-change"}>{said(version)}</span>
      {!version.deleted && <dl><dt>{t("Title")}</dt><dd>{version.title}</dd><dt>{t("Username")}</dt><dd>{version.username || "—"}</dd><dt>{t("Website")}</dt><dd>{version.url || "—"}</dd></dl>}
      {!version.current && !version.deleted && (confirming === version.revision
        ? <div className="form-actions"><button className="generate-button" onClick={() => onRestore(version.revision)}>{t("Restore this version")}</button><button className="secondary" onClick={() => setConfirming(null)}>{t("Keep the current")}</button></div>
        : <button className="secondary" onClick={() => setConfirming(version.revision)}>{t("Restore this version…")}</button>)}
    </div>)}</div>
  </>;
}

/** The items deleted on any device, which can be brought back or dismissed from Recently deleted. */
function DeletedPanel({ items, onRestore, onDismiss, onEmpty }: { items: DeletedEntry[]; onRestore: (item: DeletedEntry) => void; onDismiss: (item: DeletedEntry) => void; onEmpty: () => void }) {
  const { t } = useI18n();
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [confirmingEmpty, setConfirmingEmpty] = useState(false);
  if (items.length === 0) return <p className="review-hint">{t("Nothing has been deleted.")}</p>;
  return <>
    <p className="review-hint">{t("Deleted on any of your devices, most recently first. Restoring one brings it back on all of them, as it was before it was deleted.")}</p>
    {confirmingEmpty
      ? <div className="delete-confirm"><span>{items.length === 1 ? t("Remove all {count} item from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { count: items.length }) : t("Remove all {count} items from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { count: items.length })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingEmpty(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirmingEmpty(false); setConfirmingId(null); onEmpty(); }}>{t("Empty trash")}</button></div></div>
      : <div className="form-actions"><button type="button" className="secondary" onClick={() => { setConfirmingId(null); setConfirmingEmpty(true); }}>{t("Empty trash…")}</button></div>}
    <div className="version-list">{items.map((item) => <div key={item.id} className="version-card">
      <div className="version-meta"><strong>{item.title}</strong><code>{kindLabel(item.kind)}</code></div>
      <span className="history-change">{[item.username, item.url].filter(Boolean).join(" · ") || "—"}</span>
      <span className="version-deleted">{t("Deleted on {where}", { where: item.thisDevice ? t("this device") : t("device {device}", { device: item.device }) })}{item.deletedAt === null ? "" : ` · ${savedTime(item.deletedAt)}`}</span>
      {confirmingId === item.id
        ? <div className="delete-confirm"><span>{t("Remove {title} from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { title: item.title })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingId(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirmingId(null); onDismiss(item); }}>{t("Remove")}</button></div></div>
        : <div className="form-actions"><button type="button" className="generate-button" onClick={() => onRestore(item)}>{t("Restore")}</button><button type="button" className="secondary" onClick={() => { setConfirmingEmpty(false); setConfirmingId(item.id); }}>{t("Remove…")}</button></div>}
    </div>)}</div>
  </>;
}

/** What the owner sets on this computer. */
function SettingsPanel({ activeVaultName, localePreference, onLocaleChange, themePreference, onThemeChange, minutes, copyTotpOnFill, checkUpdatesPeriodically, biometric, locked, storageRefreshKey, breachReport, breachChecking, onChange, onCopyTotpOnFill, onCheckUpdatesPeriodically, onBiometricChange, onPasswordChanged, onVaultLocked, onOpenShortcuts, onOpenBreachCheck, onNotice }: { activeVaultName: string | null; localePreference: LocalePreference; onLocaleChange: (next: LocalePreference) => void; themePreference: ThemePreference; onThemeChange: (next: ThemePreference) => void; minutes: number; copyTotpOnFill: boolean; checkUpdatesPeriodically: boolean; biometric: BiometricUnlockStatus; locked: boolean; storageRefreshKey: string; breachReport: BreachCheckResult | null; breachChecking: boolean; onChange: (minutes: number) => void; onCopyTotpOnFill: (enabled: boolean) => void; onCheckUpdatesPeriodically: (enabled: boolean) => void; onBiometricChange: (status: BiometricUnlockStatus) => void; onPasswordChanged: () => void; onVaultLocked: () => void; onOpenShortcuts: () => void; onOpenBreachCheck: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const themeChoices: readonly (readonly [ThemePreference, MessageKey])[] = [
    ["system", "System"],
    ["light", "Light"],
    ["dark", "Dark"],
  ];
  return <div className="entry-form settings-layout">
    <div className="settings-section">
      <h3 className="section-label">{t("Appearance")}</h3>
      <div className="pref-group">
        <div className="pref-row">
          <div className="pref-copy">
            <strong>{t("Theme")}</strong>
            <span>{t("Uses Porcelain in light mode and Graphite in dark mode. This setting stays on this computer.")}</span>
          </div>
          <div className="pref-control">
            <div className="segmented-control" role="group" aria-label={t("Theme")}>
              {themeChoices.map(([value, label]) => (
                <button key={value} type="button" aria-pressed={themePreference === value} onClick={() => onThemeChange(value)}>{t(label)}</button>
              ))}
            </div>
          </div>
        </div>
        <div className="pref-row">
          <div className="pref-copy">
            <strong>{t("Language")}</strong>
            <span>{t("Follows this computer's language automatically, or uses the language you choose here. This setting stays on this computer.")}</span>
          </div>
          <div className="pref-control">
            <select className="compact-select" aria-label={t("Language")} value={localePreference} onChange={(event) => onLocaleChange(event.target.value as LocalePreference)}>
              <option value="auto">{t("Automatic (system)")}</option>
              <option value="en">English</option>
              <option value="ko">한국어</option>
            </select>
          </div>
        </div>
      </div>
    </div>

    <div className="settings-section">
      <h3 className="section-label">{t("Security & lock")}</h3>
      <div className="pref-group">
        <div className="pref-row">
          <div className="pref-copy">
            <strong>{t("Lock the vault after")}</strong>
            <span>{t("Hiding or covering the window leaves the vault unlocked for this long too. The computer going to sleep and the screen locking lock it at once, whatever this says. This setting stays on this computer; your other devices keep their own.")}</span>
          </div>
          <div className="pref-control">
            <select className="compact-select" aria-label={t("Lock the vault after")} value={minutes} disabled={locked} onChange={(event) => onChange(Number(event.target.value))}>{AUTO_LOCK_CHOICES.map((choice) => <option key={choice} value={choice}>{t("{duration} without activity", { duration: minutesText(choice) })}</option>)}</select>
          </div>
        </div>
        <label className="pref-row toggle-pref-row">
          <div className="pref-copy">
            <strong>{t("Copy one-time code after filling a login")}</strong>
            <span>{t("When a login has a 2FA code, copies the current code to the clipboard for 30 seconds right after filling it in a browser (cleared on lock and kept out of clipboard history).")}</span>
          </div>
          <div className="pref-control">
            <span className="toggle-switch"><input type="checkbox" aria-label={t("Copy one-time code after filling a login")} checked={copyTotpOnFill} disabled={locked} onChange={(event) => onCopyTotpOnFill(event.target.checked)} /><span className="toggle-track" aria-hidden="true" /></span>
          </div>
        </label>
      </div>
    </div>

    {biometric.available && <div className="settings-section">
      <BiometricUnlockSection status={biometric} locked={locked} onChange={onBiometricChange} onNotice={onNotice} />
    </div>}

    <div className="settings-section">
      {locked ? <p className="review-hint">{t("Unlock the vault to change this device's password.")}</p> : <ChangePassword vaultName={activeVaultName} onPasswordChanged={onPasswordChanged} onNotice={onNotice} />}
    </div>

    <div className="settings-section">
      <AttachmentStorageSection locked={locked} refreshKey={storageRefreshKey} />
    </div>

    <div className="settings-section">
      <h3 className="section-label">{t("Breached password check")}</h3>
      {locked ? (
        <p className="review-hint">{t("Unlock the vault to check for breached passwords.")}</p>
      ) : (
        <div className="storage-card" data-testid="settings-breach-check">
          <p className="review-hint">{t("Off by default and never runs automatically. Checks your login passwords against Have I Been Pwned using k-Anonymity only when you click below.")}</p>
          {breachReport && (
            <p className="review-hint"><strong>{breachReport.checkedLogins === 0 ? t("No login passwords to check") : breachReport.breached.length === 0 ? t("No breached passwords found ({checked} checked)", { checked: breachReport.checkedLogins }) : breachReport.breached.length === 1 ? t("Checked {checked} logins · 1 breached", { checked: breachReport.checkedLogins }) : t("Checked {checked} logins · {count} breached", { checked: breachReport.checkedLogins, count: breachReport.breached.length })}</strong>{breachReport.truncated ? ` · ${t("Stopped at the 500-prefix safety cap.")}` : ""}</p>
          )}
          <div className="form-actions"><button type="button" className="secondary" disabled={breachChecking} onClick={onOpenBreachCheck}><ShieldCheck size={15} aria-hidden="true" /> {breachChecking ? t("Checking…") : t("Check for breached passwords…")}</button></div>
        </div>
      )}
    </div>

    <div className="settings-section">
      <SshAgentSection locked={locked} refreshKey={storageRefreshKey} onNotice={onNotice} />
    </div>

    <div className="settings-section">
      <h3 className="section-label">{t("Autofill & tools")}</h3>
      <div className="pref-group">
        <div className="pref-row">
          <div className="pref-copy">
            <strong>{t("Keyboard shortcuts")}</strong>
            <span>{t("Open the quick command palette, jump between vaults, or copy secrets directly from the keyboard.")}</span>
          </div>
          <div className="pref-control">
            <button type="button" className="secondary" onClick={onOpenShortcuts}><Keyboard size={15} aria-hidden="true" /> {t("View keyboard shortcuts…")}</button>
          </div>
        </div>
      </div>
    </div>

    <div className="settings-section">
      <UpdateCheckSection checkUpdatesPeriodically={checkUpdatesPeriodically} locked={locked} onCheckUpdatesPeriodically={onCheckUpdatesPeriodically} onVaultLocked={onVaultLocked} onNotice={onNotice} />
    </div>
  </div>;
}

/** Shows encrypted attachment storage usage and per-file limits for the active vault. */
function AttachmentStorageSection({ locked, refreshKey }: { locked: boolean; refreshKey: string }) {
  const { t } = useI18n();
  const [info, setInfo] = useState<AttachmentStorageInfo | null>(null);

  useEffect(() => {
    if (locked) {
      setInfo(null);
      return;
    }
    let active = true;
    void bridge.attachmentStorageBytes()
      .then((found) => { if (active) setInfo(found); })
      .catch(() => { if (active) setInfo(null); });
    return () => { active = false; };
  }, [locked, refreshKey]);

  const percent = info && info.maxBytes > 0 ? Math.min(100, Math.round((info.usedBytes / info.maxBytes) * 100)) : 0;

  return <>
    <h3 className="section-label">{t("Encrypted attachment storage")}</h3>
    {locked ? (
      <p className="review-hint">{t("Unlock the vault to view encrypted attachment storage.")}</p>
    ) : info ? (
      <div className="storage-card" data-testid="settings-attachment-storage">
        <div className="storage-head">
          <strong>{t("{used} of {max} used", { used: formatBytes(info.usedBytes), max: formatBytes(info.maxBytes) })}</strong>
          <span>{t("Up to {maxFile} per file · up to 16 files per item", { maxFile: formatBytes(info.maxFileBytes) })}</span>
        </div>
        <div className="storage-bar" role="progressbar" aria-label={t("Encrypted attachment storage")} aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
          <div className={`storage-bar-fill ${percent >= 85 ? "high" : ""}`} style={{ width: `${percent}%` }} />
        </div>
        <p className="review-hint">{t("Attachments are encrypted inside this vault's local storage with independent per-attachment keys. Removed attachments are reclaimed automatically.")}</p>
      </div>
    ) : null}
  </>;
}

/** Opt-in Touch ID / Face ID / Windows Hello vault unlock on this computer. */
function BiometricUnlockSection({ status, locked, onChange, onNotice }: { status: BiometricUnlockStatus; locked: boolean; onChange: (status: BiometricUnlockStatus) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);
  const label = status.label ?? t("Biometric");
  const isWindows = status.label === "Windows Hello";

  async function enable() {
    if (!password || working) return;
    setWorking(true);
    try {
      const next = await bridge.enableBiometricUnlock(password);
      setPassword("");
      onChange(next);
      onNotice(t("{label} unlock enabled on this computer", { label }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? t("That is not this device's current password · nothing was changed")
        : commandMessage(error, t("{label} unlock was not enabled", { label })));
    } finally {
      setWorking(false);
    }
  }

  async function disable() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.disableBiometricUnlock();
      onChange(next);
      onNotice(t("{label} unlock disabled", { label }));
    } catch (error) {
      onNotice(commandMessage(error, t("{label} unlock was not disabled", { label })));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="section-label">{t("{label} unlock", { label })}</h3>
    {locked
      ? <p className="review-hint">{t("Unlock the vault to change {label} unlock.", { label })}</p>
      : status.enabled
        ? <>
            <p className="review-hint">{isWindows ? t("{label} unlock is enabled for this vault. Changing this device's password turns it off automatically.", { label }) : t("{label} unlock is enabled for this vault. Changing this device's password or enrolled fingerprints turns it off automatically.", { label })}</p>
            <div className="form-actions"><button className="secondary" disabled={working} onClick={() => void disable()}>{working ? t("Turning off…") : t("Disable {label} unlock", { label })}</button></div>
          </>
        : <>
            <p className="review-hint">{isWindows
              ? t("Keeps this device's password encrypted under a key in Windows Credential Manager (DPAPI) and asks Windows Hello before unlocking. Changing this device's password turns this off. Credential Manager protects at rest against other accounts, not against software already running inside your unlocked Windows session.")
              : t("Keeps this device's password encrypted under a key in the macOS Keychain, bound to your currently enrolled fingerprints. Adding or removing a fingerprint, or changing this device's password, turns this off automatically. Like the network key, Keychain entries protect at rest against other accounts, not against software already allowed by your macOS Keychain.")}</p>
            <label>{t("Confirm device password")}<input aria-label={t("Current device password for biometric unlock")} type="password" placeholder={t("Current device password")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password) void enable(); }} /></label>
            <div className="form-actions"><button className="generate-button" disabled={working || !password} onClick={() => void enable()}>{working ? t("Waiting for {label}…", { label }) : t("Enable {label} unlock", { label })}</button></div>
          </>}
  </>;
}

/** Opt-in 2-of-2 verified update check, download, and installer handoff (ADR-0003). */
function UpdateCheckSection({ checkUpdatesPeriodically, locked, onCheckUpdatesPeriodically, onVaultLocked, onNotice }: { checkUpdatesPeriodically: boolean; locked: boolean; onCheckUpdatesPeriodically: (enabled: boolean) => void; onVaultLocked: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [version, setVersion] = useState<string>("");
  const [checking, setChecking] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [opening, setOpening] = useState(false);
  const [result, setResult] = useState<UpdateCheck | null>(null);
  const [downloaded, setDownloaded] = useState<DownloadedUpdate | null>(null);
  const [showManualOverride, setShowManualOverride] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void bridge.appVersion().then((found) => { if (active) setVersion(found); }).catch(() => {});
    return () => { active = false; };
  }, []);

  async function check() {
    setChecking(true);
    setProblem(null);
    setDownloaded(null);
    setShowManualOverride(false);
    try {
      setResult(await bridge.checkForUpdates());
    } catch (error) {
      setResult(null);
      setProblem(commandMessage(error, t("Could not check for updates")));
    } finally {
      setChecking(false);
    }
  }

  async function downloadVerified() {
    setDownloading(true);
    setProblem(null);
    try {
      setDownloaded(await bridge.downloadVerifiedUpdate());
    } catch (error) {
      setDownloaded(null);
      setProblem(commandMessage(error, t("Could not download or verify the update")));
    } finally {
      setDownloading(false);
    }
  }

  async function openVerified() {
    setOpening(true);
    setProblem(null);
    try {
      await bridge.openVerifiedUpdate();
      onVaultLocked();
      onNotice(t("Vault locked and verified installer opened"));
    } catch (error) {
      setProblem(commandMessage(error, t("Could not open the verified installer")));
    } finally {
      setOpening(false);
    }
  }

  async function copyLink(url: string) {
    try {
      await bridge.copyReleaseUrl(url);
      onNotice(t("Release link copied"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not copy the release link")));
    }
  }

  async function copyCommand(kind: "package_manager" | "staged_install") {
    try {
      await bridge.copyUpdateCommand(kind);
      onNotice(kind === "package_manager" ? t("Upgrade command copied") : t("Install command copied"));
    } catch (error) {
      onNotice(commandMessage(error, kind === "package_manager" ? t("Could not copy the upgrade command") : t("Could not copy the install command")));
    }
  }

  const isManagedByPackageManager = Boolean(result?.packageManagerCommand);
  const allowDirectDownload = Boolean(result?.available && result.verified2of2 && result.installSource !== "flatpak");
  const handoffLabel = downloaded
    ? (downloaded.handoffKind === "reveal_deb"
        ? t("Lock vault & reveal .deb")
        : downloaded.handoffKind === "reveal_appimage"
          ? t("Lock vault & reveal AppImage")
          : t("Lock vault & open installer"))
    : "";

  return <>
    <h3 className="section-label">{version ? t("Updates · version {version}", { version }) : t("Updates")}</h3>
    <div className="pref-group">
      <label className="pref-row toggle-pref-row">
        <div className="pref-copy">
          <strong>{t("Check periodically for new releases")}</strong>
          <span>{t("Off by default. When turned on, asks GitHub once every 24 hours for the latest desktop release and shows a quiet notice. Nothing is ever downloaded or installed automatically.")}</span>
        </div>
        <div className="pref-control">
          <span className="toggle-switch"><input type="checkbox" aria-label={t("Check periodically for new releases")} checked={checkUpdatesPeriodically} disabled={locked} onChange={(event) => onCheckUpdatesPeriodically(event.target.checked)} /><span className="toggle-track" aria-hidden="true" /></span>
        </div>
      </label>
      <div className="pref-row">
        <div className="pref-copy">
          <strong>{t("Check for updates")}</strong>
          <span>{t("This app never checks for updates on its own. Checking asks GitHub once for the latest desktop release number; nothing is downloaded or installed automatically.")}</span>
        </div>
        <div className="pref-control">
          <button className="secondary" disabled={checking || downloading || opening} onClick={() => void check()}>{checking ? t("Checking…") : t("Check for updates")}</button>
        </div>
      </div>
    </div>
    {(result?.available || downloaded) && <div className="form-actions">
      {result?.available && result.packageManagerCommand && !downloaded && (
        <button className="generate-button" onClick={() => void copyCommand("package_manager")}>{t("Copy upgrade command")}</button>
      )}
      {allowDirectDownload && !isManagedByPackageManager && !downloaded && (
        <button className="generate-button" disabled={downloading} onClick={() => void downloadVerified()}>{downloading ? t("Downloading & verifying…") : t("Download & verify installer")}</button>
      )}
      {downloaded && (
        <button className="generate-button" disabled={opening} onClick={() => void openVerified()}>{opening ? t("Opening…") : handoffLabel}</button>
      )}
      {downloaded?.installCommand && (
        <button className="secondary" onClick={() => void copyCommand("staged_install")}>{t("Copy install command")}</button>
      )}
      {result?.available && <button className="secondary" onClick={() => void copyLink(result.releaseUrl)}>{t("Copy release link")}</button>}
    </div>}
    {result && (result.available
      ? <p className="review-hint">{t("Desktop {latest} is available{published}: ", { latest: result.latest, published: result.publishedAt ? ` (${result.publishedAt})` : "" })}<code>{result.releaseUrl}</code></p>
      : <p className="review-hint">{t("Up to date ({current}).", { current: result.current })}</p>)}
    {result?.available && result.verified2of2 && result.manifestKeyId && result.rekorLogIndex !== null && (
      <p className="review-hint">{t("2-of-2 verified (key {keyId} · Rekor #{logIndex})", { keyId: result.manifestKeyId, logIndex: result.rekorLogIndex })}</p>
    )}
    {result?.available && result.verified2of2 && result.packageManagerCommand && result.artifactSha256 && (
      <p className="review-hint">{t("Verified installer SHA-256 ({name}): ", { name: result.artifactName ?? "" })}<code>{result.artifactSha256}</code></p>
    )}
    {result?.available && result.packageManagerCommand && (
      <p className="review-hint">
        {result.installSource === "homebrew_cask"
          ? t("Installed via Homebrew Cask. Update with Homebrew so Caskroom stays in sync: ")
          : result.installSource === "flatpak"
            ? t("Installed via Flatpak. Update through Flatpak so sandbox permissions stay intact: ")
            : t("Installed via WinGet. Update with WinGet: ")}
        <code>{result.packageManagerCommand}</code>
      </p>
    )}
    {result?.available && isManagedByPackageManager && allowDirectDownload && !downloaded && (
      <div className="update-override">
        <button type="button" className="link-button" aria-expanded={showManualOverride} onClick={() => setShowManualOverride((open) => !open)}>
          {result.installSource === "homebrew_cask"
            ? (showManualOverride ? t("Hide direct .dmg download") : t("Download verified .dmg directly instead"))
            : (showManualOverride ? t("Hide direct installer download") : t("Download verified installer directly instead"))}
        </button>
        {showManualOverride && <>
          <p className="review-hint update-drift-warning">
            {result.installSource === "homebrew_cask"
              ? <>{t("Replacing Open Secret Manager.app directly from a .dmg leaves Homebrew Caskroom on the older version. To resync Homebrew afterward, run: ")}<code>brew reinstall --cask open-secret-manager</code></>
              : t("You can also download and run the 2-of-2 verified Windows installer directly; it updates the installed version in place.")}
          </p>
          <div className="form-actions">
            <button className="secondary" disabled={downloading} onClick={() => void downloadVerified()}>{downloading ? t("Downloading & verifying…") : t("Download & verify installer")}</button>
          </div>
        </>}
      </div>
    )}
    {result?.available && !result.verified2of2 && result.verificationNote && (
      <p className="field-hint">{result.verificationNote}</p>
    )}
    {downloaded && <>
      <p className="review-hint">{t("Verified installer ready ({name}) · SHA-256 ", { name: downloaded.artifactName })}<code>{downloaded.artifactSha256}</code></p>
      {downloaded.installCommand && <p className="review-hint">{t("Install from a terminal with: ")}<code>{downloaded.installCommand}</code></p>}
    </>}
    {problem && <p className="field-hint">{problem}</p>}
  </>;
}

/** This device's password changed, given the current one. */
function ChangePassword({ vaultName, onPasswordChanged, onNotice }: { vaultName: string | null; onPasswordChanged: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [working, setWorking] = useState(false);

  async function change() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    if (password !== again) { onNotice(t("The two passwords differ")); return; }
    setWorking(true);
    try {
      await bridge.changePassword(current, password);
      setCurrent("");
      setPassword("");
      setAgain("");
      onPasswordChanged();
      onNotice(t("Password changed · unlock with the new one from now on"));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials" ? t("That is not this device's current password · nothing was changed") : commandMessage(error, t("The password was not changed")));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="section-label">{vaultName ? t("This device's password · {name}", { name: vaultName }) : t("This device's password")}</h3>
    <div className="storage-card password-change-card">
      <label className="field-label">{t("Current password")}<input aria-label={t("Current device password")} type="password" value={current} disabled={working} onChange={(event) => setCurrent(event.target.value)} /></label>
      <div className="field-pair">
        <label className="field-label">{t("New password")}<input aria-label={t("New device password")} type="password" value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></label>
        <label className="field-label">{t("New password again")}<input aria-label={t("New device password again")} type="password" value={again} disabled={working} onChange={(event) => setAgain(event.target.value)} /></label>
      </div>
      <div className="form-actions"><button className="generate-button" disabled={working || !current || !password || !again} onClick={() => void change()}>{working ? t("Changing…") : t("Change this device's password")}</button></div>
      <p className="review-hint">{t("Only this device's password changes: your other devices keep their own, and the recovery key and backups open the vault as before.")}</p>
    </div>
  </>;
}

const importSources: { format: ImportFormat; name: string; detail: MessageKey }[] = [
  { format: "kdbx", name: "KeePass (.kdbx)", detail: "Encrypted KDBX 3.1 / 4 database (no plaintext CSV needed)" },
  { format: "bitwarden", name: "Bitwarden", detail: "An unencrypted JSON export" },
  { format: "protonpass", name: "Proton Pass (JSON)", detail: "Unencrypted JSON export (data.json)" },
  { format: "protonpass-csv", name: "Proton Pass (CSV)", detail: "Logins, cards, identities, and notes as CSV" },
  { format: "cxf", name: "FIDO CXF", detail: "Passkeys and credentials in Credential Exchange JSON" },
  { format: "1password", name: "1Password", detail: "Logins and notes exported as CSV" },
  { format: "keepassxc", name: "KeePassXC", detail: "Entries exported as CSV" },
  { format: "chrome", name: "Chrome", detail: "Passwords exported as CSV" },
  { format: "firefox", name: "Firefox", detail: "Logins exported as CSV" },
];

function describeCounts(counts: { logins: number; notes: number; cards: number; identities: number }): string {
  const parts: string[] = [];
  if (counts.logins > 0) parts.push(counts.logins === 1 ? tStatic("{count} login", { count: counts.logins }) : tStatic("{count} logins", { count: counts.logins }));
  if (counts.notes > 0) parts.push(counts.notes === 1 ? tStatic("{count} secure note", { count: counts.notes }) : tStatic("{count} secure notes", { count: counts.notes }));
  if (counts.cards > 0) parts.push(counts.cards === 1 ? tStatic("{count} card", { count: counts.cards }) : tStatic("{count} cards", { count: counts.cards }));
  if (counts.identities > 0) parts.push(counts.identities === 1 ? tStatic("{count} identity", { count: counts.identities }) : tStatic("{count} identities", { count: counts.identities }));
  return parts.join(", ");
}

/**
 * Brings in another app's export: the owner picks the file in the system's
 * dialog, which the shell reads, sees what it would add, and confirms.
 */
function ImportPanel({ onImported, onNotice }: { onImported: (added: number) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [kdbxFile, setKdbxFile] = useState<string | null>(null);
  const [kdbxKeyfile, setKdbxKeyfile] = useState<string | null>(null);
  const [kdbxPassword, setKdbxPassword] = useState("");
  const [kdbxError, setKdbxError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function choose(format: ImportFormat) {
    setBusy(true);
    try {
      if (format === "kdbx") {
        const picked = await bridge.chooseKdbxImport();
        if (picked) {
          setKdbxFile(picked);
          setKdbxKeyfile(null);
          setKdbxPassword("");
          setKdbxError(null);
        }
        return;
      }
      const read = await bridge.chooseImport(format);
      if (read) setSummary(read);
    } catch (error) {
      onNotice(commandMessage(error, t("That file could not be read")));
    } finally {
      setBusy(false);
    }
  }

  async function pickKeyfile() {
    setBusy(true);
    try {
      const picked = await bridge.chooseKdbxKeyfile();
      if (picked) {
        setKdbxKeyfile(picked);
        setKdbxError(null);
      }
    } catch (error) {
      setKdbxError(commandMessage(error, t("That file could not be read")));
    } finally {
      setBusy(false);
    }
  }

  async function removeKeyfile() {
    try {
      await bridge.clearKdbxKeyfile();
      setKdbxKeyfile(null);
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function unlockKdbx() {
    if ((!kdbxPassword && !kdbxKeyfile) || busy) return;
    const submitted = kdbxPassword;
    setKdbxPassword("");
    setKdbxError(null);
    setBusy(true);
    try {
      const read = await bridge.unlockKdbxImport(submitted);
      setKdbxFile(null);
      setKdbxKeyfile(null);
      setSummary(read);
    } catch (error) {
      setKdbxError(commandMessage(error, t("Could not decrypt that KeePass database")));
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    setBusy(true);
    try {
      onImported(await bridge.confirmImport());
    } catch (error) {
      onNotice(commandMessage(error, t("Nothing was imported")));
      setBusy(false);
    }
  }

  if (kdbxFile && !summary) {
    return <div className="entry-form" data-testid="kdbx-unlock-form">
      <p className="review-hint">{t("Decrypt {file} directly in native memory without exporting a plaintext CSV. Your database password is never stored.", { file: kdbxFile })}</p>
      <label>{t("KeePass database password")}<input aria-label={t("KeePass database password")} type="password" autoComplete="off" autoFocus placeholder={t("Database password (optional if using key file)")} value={kdbxPassword} disabled={busy} onChange={(event) => { setKdbxPassword(event.target.value); if (kdbxError) setKdbxError(null); }} onKeyDown={(event) => { if (event.key === "Enter" && (kdbxPassword || kdbxKeyfile)) void unlockKdbx(); }} /></label>
      <div className="form-actions">
        <span className="review-hint">{t("Key file (optional)")}: {kdbxKeyfile ? <code>{kdbxKeyfile}</code> : "—"}</span>
        <button type="button" className="secondary" disabled={busy} onClick={() => void pickKeyfile()}>{t("Choose key file…")}</button>
        {kdbxKeyfile && <button type="button" className="secondary" disabled={busy} onClick={() => void removeKeyfile()}>{t("Remove")}</button>}
      </div>
      {kdbxError && <p className="field-hint" role="alert">{kdbxError}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" disabled={busy} onClick={() => { setKdbxPassword(""); setKdbxFile(null); setKdbxKeyfile(null); setKdbxError(null); void bridge.cancelImport().catch(() => {}); }}>{t("Back")}</button>
        <button type="button" className="generate-button" disabled={busy || (!kdbxPassword && !kdbxKeyfile)} onClick={() => void unlockKdbx()}>{busy ? t("Decrypting…") : t("Decrypt & preview")}</button>
      </div>
    </div>;
  }

  if (!summary) {
    return <div className="entry-form">
      <p className="review-hint">{t("Export your logins from the other app first, then choose the export here. It is read on this computer, and nothing is added until you confirm.")}</p>
      <div className="import-sources">{importSources.map((source) => <button key={source.format} className="version-card import-source" disabled={busy} onClick={() => void choose(source.format)}><strong>{source.name}</strong><span>{t(source.detail)}</span></button>)}</div>
    </div>;
  }
  const described = describeCounts(summary);
  const itemsLabel = summary.items === 1 ? t("{count} item", { count: summary.items }) : t("{count} items", { count: summary.items });
  const attachmentLabel = summary.attachments && summary.attachments > 0
    ? (summary.attachments === 1 ? t(" · {count} attachment", { count: summary.attachments }) : t(" · {count} attachments", { count: summary.attachments }))
    : "";
  return <div className="entry-form" aria-label={t("What the import adds")}>
    <div className="version-card">
      <div className="version-meta"><strong>{summary.file}</strong></div>
      <span className="import-count">{t("{items} to add: {described}", { items: itemsLabel, described })}{attachmentLabel}</span>
      {summary.already > 0 && <span className="review-hint">{summary.already === 1 ? t("{count} of them looks like an item you already have (the same website and username). It is added all the same; delete what you do not need.", { count: summary.already }) : t("{count} of them look like items you already have (the same website and username). They are added all the same; delete what you do not need.", { count: summary.already })}</span>}
      {summary.warnings.length > 0 && <details className="import-skipped"><summary>{summary.warnings.length === 1 ? t("{count} entry was skipped", { count: summary.warnings.length }) : t("{count} entries were skipped", { count: summary.warnings.length })}</summary><ul>{summary.warnings.slice(0, 50).map((warning, index) => <li key={index}>{t("Entry {row}: {message}", { row: warning.row, message: warning.message })}</li>)}{summary.warnings.length > 50 && <li>{t("and {count} more", { count: summary.warnings.length - 50 })}</li>}</ul></details>}
    </div>
    <p className="review-hint">{summary.encryptedSource ? t("Your .kdbx database stays encrypted and untouched on disk. Nothing is added until you confirm.") : t("The export holds your passwords unencrypted. Once they are here, delete it and empty the trash.")}</p>
    <div className="form-actions"><button className="generate-button" disabled={busy} onClick={() => void confirm()}>{t("Add {items}", { items: itemsLabel })}</button><button className="secondary" disabled={busy} onClick={() => { setSummary(null); void bridge.cancelImport().catch(() => {}); }}>{t("Choose another")}</button></div>
  </div>;
}

/**
 * Exports all live vault items as unencrypted FIDO CXF 1.0 JSON directly from
 * native code after confirming this device's vault password. No exported secret
 * ever crosses into the window.
 */
function ExportPanel({ onOpenBackup, onNotice }: { onOpenBackup?: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [includePasskeys, setIncludePasskeys] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<ExportedCxf | null>(null);

  async function runExport() {
    if (!password || exporting) return;
    setExporting(true);
    try {
      const result = await bridge.exportFidoCxf(password, includePasskeys);
      setPassword("");
      if (result) setExported(result);
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") {
        onNotice(t("That is not this device's current password · nothing was exported"));
      } else if (code === "exists") {
        onNotice(t("A file of that name is already there · an existing file is never replaced, so choose another name"));
      } else {
        onNotice(commandMessage(error, t("The vault could not be exported")));
      }
    } finally {
      setExporting(false);
    }
  }

  const kinds = exported ? describeCounts(exported) : "";
  const passkeyDetail = exported
    ? exported.passkeys > 0
      ? (exported.passkeys === 1 ? t(" · {count} passkey", { count: exported.passkeys }) : t(" · {count} passkeys", { count: exported.passkeys }))
      : exported.skippedPasskeys > 0
        ? (exported.skippedPasskeys === 1 ? t(" · {count} passkey omitted", { count: exported.skippedPasskeys }) : t(" · {count} passkeys omitted", { count: exported.skippedPasskeys }))
        : ""
    : "";

  return <div className="entry-form" aria-label={t("Export vault as FIDO CXF")}>
    <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Unencrypted file")}</strong><span>{t("FIDO CXF JSON stores passwords, one-time codes, card numbers, government IDs, custom fields, and passkey private keys without encryption. Move it directly to the other app, then delete it and empty the trash.")}</span></div></div>
    <p className="review-hint">{t("Exports all live items (excluding Recently deleted) directly from native storage with owner-only permissions. For an encrypted backup with full history, use Back up instead.")}{onOpenBackup && <> <button type="button" className="link-button" onClick={onOpenBackup}>{t("Open Back up")}</button></>}</p>
    <label className="check-row"><input type="checkbox" checked={includePasskeys} disabled={exporting} onChange={(event) => setIncludePasskeys(event.target.checked)} /> {t("Include passkey private keys")}</label>
    <label>{t("Confirm this device's password")}<input aria-label={t("Current device password for export")} type="password" placeholder={t("Current device password")} value={password} disabled={exporting} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password) void runExport(); }} /></label>
    {exported && <div className="conflict-banner saved-banner"><ShieldCheck size={16} /><div><strong>{t("Exported as FIDO CXF")}</strong><span>{exported.path}</span><span>{exported.items === 1 ? t("{count} item", { count: exported.items }) : t("{count} items", { count: exported.items })}{kinds ? `: ${kinds}` : ""}{passkeyDetail}</span></div></div>}
    <div className="form-actions"><button type="button" className="generate-button" disabled={exporting || !password} onClick={() => void runExport()}>{exporting ? t("Exporting…") : exported ? t("Export another copy") : t("Choose where to export")}</button></div>
  </div>;
}

/** The keystore is there but did not give this device its network key. */
const KEYSTORE_UNAVAILABLE: MessageKey = "This computer's keystore (the Keychain on macOS, the keyring on Linux) did not answer, so this device has no network key and cannot pair or sync with your other devices. Your vault works here as before. Allow Open Secret Manager in the keystore, or unlock the keyring, then lock and unlock the vault to try again.";
/** The keystore answered that this device's network key is gone. */
const KEYSTORE_LOST: MessageKey = "This computer's keystore no longer holds this device's network key, so it cannot sync with your other devices. Remove this device from the vault on another device, then join again.";
/** The same as a command's answer, with or without a vault on this device. */
const KEYSTORE_REFUSED: MessageKey = "This computer's keystore (the Keychain on macOS, the keyring on Linux) did not answer, so this device has no network key and cannot pair or sync · allow Open Secret Manager in the keystore, or unlock the keyring, and try again";

function commandMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: string } | null)?.code;
  if (code === "keystore_unavailable") return tStatic(KEYSTORE_REFUSED);
  if (code === "keystore_lost") return tStatic(KEYSTORE_LOST);
  if (code === "control_missing") return tStatic("This device does not hold the vault's record of its devices · start over from this device's copy (Devices)");
  if (code === "conflict") return tStatic("This item changed since you opened it · reopen to edit");
  if (code === "unresolved") return tStatic("This item has conflicting versions · review them first");
  if (code === "missing_parent") return tStatic("That change builds on one this device has not received yet · sync first");
  if (code === "not_confirmed") return tStatic("The pairing was declined");
  if (code === "pin_mismatch") return tStatic("That device is not the one in the invitation");
  if (code === "invitation_expired") return tStatic("The invitation has expired · create a new one");
  if (code === "invalid_invitation") return tStatic("That is not a valid invitation");
  if (code === "no_relay") return tStatic("This computer is not connected to a relay · set one up first (Devices, “On different networks?”)");
  if (code === "invalid_relay_code") return tStatic("That is not a relay code · copy the whole code the relay printed");
  if (code === "quorum_unavailable") return tStatic("Not enough of your devices are reachable · most of them must be online to add or remove one · nothing was changed");
  if (code === "invalid_credentials") return tStatic("That password was rejected · nothing was changed");
  if (code === "no_archive") return tStatic("{fallback} · it is no longer there or no longer open", { fallback });
  if (code === "only_device") return tStatic("This is the vault's only device · there is no other vault to join");
  if (code === "joining") return tStatic("Finish or cancel joining first");
  if (code === "not_removed") return tStatic("Only a device that was removed from its vault can be reset");
  if (code === "removed") return tStatic("This device was removed from the vault");
  if (code === "change_in_progress") return tStatic("Another device is still being added or removed · finish or cancel that first");
  if (code === "enrollment_refused") return tStatic("Your other devices did not accept this device");
  if (code === "enrollment_timeout") return tStatic("This device was not enrolled in time · cancel it on the inviting device and try again");
  if (code === "vault_mismatch") return tStatic("That invitation is for a different vault");
  if (code === "vault_exists" || code === "already_managed") return tStatic("This device already belongs to a vault's devices");
  if (code === "rejected") return `${fallback} · ${(error as { message?: string }).message ?? tStatic("your devices refused it")}`;
  if (code === "invalid_recovery_key") return tStatic("That is not this vault's recovery key");
  if (code === "upgrade_requires_password") return tStatic("Unlock with your password once to upgrade this vault");
  if (code === "network" || code === "timeout") return `${fallback} · ${(error as { message?: string }).message ?? tStatic("network error")}`;
  if (code === "invalid_item") return (error as { message?: string }).message ?? fallback;
  if (code === "locked") return tStatic("Unlock the vault first");
  if (code === "invalid_import") return tStatic("That is not such an export · {reason}", { reason: (error as { message?: string }).message ?? tStatic("it could not be read") });
  if (code === "no_import") return tStatic("Choose an export first");
  if (code === "no_password") return tStatic("This item has no password");
  if (code === "clipboard") return tStatic("The clipboard is not available · nothing was copied");
  if (code === "invalid_setting") return tStatic("That is not one of the choices");
  if (code === "too_soon") return tStatic("Wait a moment before approving this request");
  if (code === "rows_changed") return tStatic("Confirm the file change warning before starting over");
  if (
    code === "biometric_cancelled" ||
    code === "biometric_locked_out" ||
    code === "biometric_unavailable" ||
    code === "biometric_disabled" ||
    code === "biometric_invalidated" ||
    code === "biometric_keystore_unavailable" ||
    code === "biometric_failed"
  ) {
    return (error as { message?: string }).message ?? fallback;
  }
  return fallback;
}

const entryKinds: { value: EntryKind; label: MessageKey }[] = [
  { value: "login", label: "Login" },
  { value: "secure_note", label: "Secure note" },
  { value: "identity", label: "Identity" },
  { value: "card", label: "Card" },
];

function EntryEditor({ detail, generator, onGeneratorChoice, onCancel, onSave, onDelete, onNotice }: { detail?: EntryDetail; generator: GeneratorChoice | null; onGeneratorChoice: (choice: GeneratorChoice) => void; onCancel: () => void; onSave: (input: EntryInput) => Promise<void>; onDelete?: () => Promise<void>; onNotice: (message: string) => void }) {
  const { t } = useI18n();
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [title, setTitle] = useState(detail?.title ?? "");
  const [kind, setKind] = useState<EntryKind>(detail?.kind ?? "login");
  const [username, setUsername] = useState(detail?.username ?? "");
  const [url, setUrl] = useState(detail?.url ?? "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  // The password the generator made, until the owner types over it.
  const [made, setMade] = useState(false);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  /** The owner set the password, which a password still being made then leaves alone. */
  const passwordSet = useRef(false);
  const prefilled = useRef(false);
  const [totpSecret, setTotpSecret] = useState("");
  const [removeTotp, setRemoveTotp] = useState(false);
  const [notes, setNotes] = useState(detail?.notes ?? "");
  const [tagsText, setTagsText] = useState((detail?.tags ?? []).join(", "));
  const [favorite, setFavorite] = useState(detail?.favorite ?? false);
  const nextCustomFieldKey = useRef(0);
  const [customFields, setCustomFields] = useState<{ key: string; name: string; existing: boolean; value: string; showValue: boolean }[]>(() =>
    (detail?.fields ?? []).map((name, index) => ({ key: `existing-${index}-${name}`, name, existing: true, value: "", showValue: false })),
  );
  const [existingAttachments, setExistingAttachments] = useState<AttachmentSummary[]>(() => detail?.attachments ?? []);
  const [removedAttachmentIds, setRemovedAttachmentIds] = useState<string[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<PendingAttachment[]>([]);
  const [pickingAttachment, setPickingAttachment] = useState(false);
  const pendingRef = useRef<PendingAttachment[]>([]);
  pendingRef.current = pendingAttachments;
  useEffect(() => () => {
    if (pendingRef.current.length > 0) void bridge.clearPendingAttachments().catch(() => {});
  }, []);
  const [saving, setSaving] = useState(false);
  const stored = detail?.card;
  const [cardholder, setCardholder] = useState(stored?.cardholder ?? "");
  const [number, setNumber] = useState("");
  const [showNumber, setShowNumber] = useState(false);
  const [expiryMonth, setExpiryMonth] = useState(stored?.expiryMonth ?? "");
  const [expiryYear, setExpiryYear] = useState(stored?.expiryYear ?? "");
  const [securityCode, setSecurityCode] = useState("");
  const [removeCode, setRemoveCode] = useState(false);
  // Untouched, the brand is the one a new number names, or else the stored one.
  const [brand, setBrand] = useState<string | null>(null);
  const storedId = detail?.identity;
  const [idTitlePrefix, setIdTitlePrefix] = useState(storedId?.titlePrefix ?? "");
  const [idFirstName, setIdFirstName] = useState(storedId?.firstName ?? "");
  const [idMiddleName, setIdMiddleName] = useState(storedId?.middleName ?? "");
  const [idLastName, setIdLastName] = useState(storedId?.lastName ?? "");
  const [idCompany, setIdCompany] = useState(storedId?.company ?? "");
  const [idEmail, setIdEmail] = useState(storedId?.email ?? "");
  const [idPhone, setIdPhone] = useState(storedId?.phone ?? "");
  const [idAddress1, setIdAddress1] = useState(storedId?.address1 ?? "");
  const [idAddress2, setIdAddress2] = useState(storedId?.address2 ?? "");
  const [idAddress3, setIdAddress3] = useState(storedId?.address3 ?? "");
  const [idCity, setIdCity] = useState(storedId?.city ?? "");
  const [idState, setIdState] = useState(storedId?.state ?? "");
  const [idPostalCode, setIdPostalCode] = useState(storedId?.postalCode ?? "");
  const [idCountry, setIdCountry] = useState(storedId?.country ?? "");
  const [idSsn, setIdSsn] = useState("");
  const [removeIdSsn, setRemoveIdSsn] = useState(false);
  const [idPassport, setIdPassport] = useState("");
  const [removeIdPassport, setRemoveIdPassport] = useState(false);
  const [idLicense, setIdLicense] = useState("");
  const [removeIdLicense, setRemoveIdLicense] = useState(false);
  const detected = cardBrand(number);
  const numberSlip = cardDigits(number) !== null && !passesCardCheck(number);

  // A new item opens with a password made for it, shown, unless the owner
  // set one before it came.
  useEffect(() => {
    if (detail || !generator || prefilled.current) return;
    prefilled.current = true;
    void bridge.generatePassword(generator).then((value) => {
      if (passwordSet.current) return;
      setPassword(value); setShowPassword(true); setMade(true);
    }).catch(() => {});
  }, [detail, generator]);
  function setPasswordTo(value: string, generated: boolean) {
    passwordSet.current = true;
    setPassword(value); setMade(generated);
    if (generated) setShowPassword(true);
  }
  async function generate() { if (generator) setPasswordTo(await bridge.generatePassword(generator), true); }
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!title.trim() || saving) return;
    setSaving(true);
    await onSave({
      title: title.trim(), kind, username, url: url.trim(), notes, favorite,
      tags: tagsText.split(",").map((tag) => tag.trim()).filter(Boolean),
      // Blank password/TOTP fields keep the stored value. Only a login
      // editor submits a password now.
      password: password && kind === "login" ? password : undefined,
      totpSecret: kind === "login" ? (removeTotp ? "" : totpSecret.trim() ? totpSecret : undefined) : undefined,
      // Blank number and code keep the stored ones too.
      card: kind === "card" ? {
        cardholder, expiryMonth, expiryYear,
        brand: brand ?? undefined,
        number: number.trim() ? number : undefined,
        securityCode: removeCode ? "" : securityCode.trim() ? securityCode : undefined,
      } : undefined,
      identity: kind === "identity" ? {
        titlePrefix: idTitlePrefix, firstName: idFirstName, middleName: idMiddleName, lastName: idLastName,
        company: idCompany, email: idEmail, phone: idPhone,
        address1: idAddress1, address2: idAddress2, address3: idAddress3,
        city: idCity, state: idState, postalCode: idPostalCode, country: idCountry,
        ssn: removeIdSsn ? "" : idSsn.trim() ? idSsn : undefined,
        passportNumber: removeIdPassport ? "" : idPassport.trim() ? idPassport : undefined,
        licenseNumber: removeIdLicense ? "" : idLicense.trim() ? idLicense : undefined,
      } : undefined,
      customFields: customFields
        .filter((row) => row.existing || row.name.trim() || row.value)
        .map((row) => ({
          name: row.name.trim(),
          value: row.value ? row.value : undefined,
        })),
      pendingAttachments: pendingAttachments.length > 0 ? pendingAttachments.map((row) => row.token) : undefined,
      removeAttachments: removedAttachmentIds.length > 0 ? removedAttachmentIds : undefined,
    });
    setSaving(false);
  }

  function addCustomField() {
    nextCustomFieldKey.current += 1;
    setCustomFields((rows) => [...rows, { key: `new-${nextCustomFieldKey.current}`, name: "", existing: false, value: "", showValue: false }]);
  }

  function updateCustomField(key: string, patch: Partial<{ name: string; value: string; showValue: boolean }>) {
    setCustomFields((rows) => rows.map((row) => row.key === key ? { ...row, ...patch } : row));
  }

  function removeCustomField(key: string) {
    setCustomFields((rows) => rows.filter((row) => row.key !== key));
  }

  const totalAttachments = existingAttachments.length + pendingAttachments.length;

  async function pickAttachment() {
    if (pickingAttachment || totalAttachments >= 16) return;
    setPickingAttachment(true);
    try {
      const picked = await bridge.pickPendingAttachment();
      if (picked) setPendingAttachments((rows) => [...rows, picked]);
    } catch (error) {
      onNotice(commandMessage(error, t("The file could not be attached")));
    } finally {
      setPickingAttachment(false);
    }
  }

  function removeExistingAttachment(id: string) {
    setExistingAttachments((rows) => rows.filter((row) => row.id !== id));
    setRemovedAttachmentIds((ids) => ids.includes(id) ? ids : [...ids, id]);
  }

  function removePendingAttachment(token: string) {
    setPendingAttachments((rows) => rows.filter((row) => row.token !== token));
    void bridge.discardPendingAttachment(token).catch(() => {});
  }

  return <form className="entry-form" onSubmit={submit}>
    <label>{t("Title")}<input autoFocus value={title} onChange={(event) => setTitle(event.target.value)} placeholder={t("e.g. GitHub")} /></label>
    <label>{t("Type")}<select value={kind} onChange={(event) => setKind(event.target.value as EntryKind)}>{entryKinds.map((option) => <option key={option.value} value={option.value}>{t(option.label)}</option>)}</select></label>
    {kind === "card" && <>
      <label>{t("Cardholder name")}<input value={cardholder} onChange={(event) => setCardholder(event.target.value)} autoComplete="off" /></label>
      <label>{t("Number")}<div className="field-row"><input type={showNumber ? "text" : "password"} inputMode="numeric" value={number} onChange={(event) => setNumber(event.target.value)} placeholder={stored?.hasNumber ? (stored.numberEnding ? t("Unchanged (•••• {ending})", { ending: stored.numberEnding }) : t("Unchanged")) : ""} autoComplete="off" /><button type="button" className="icon-button" title={showNumber ? t("Hide") : t("Show")} aria-label={showNumber ? t("Hide") : t("Show")} onClick={() => setShowNumber(!showNumber)}>{showNumber ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button></div></label>
      {numberSlip && <p className="field-hint" role="alert">{t("This number fails a card number's check: a digit may be mistyped. It is saved as typed.")}</p>}
      <div className="field-pair">
        <label>{t("Expiry month")}<select value={expiryMonth} onChange={(event) => setExpiryMonth(event.target.value)}><option value="">--</option>{Array.from({ length: 12 }, (_, index) => String(index + 1).padStart(2, "0")).map((month) => <option key={month} value={month}>{month}</option>)}{expiryMonth && !/^(0[1-9]|1[0-2])$/.test(expiryMonth) && <option value={expiryMonth}>{expiryMonth}</option>}</select></label>
        <label>{t("Expiry year")}<input value={expiryYear} onChange={(event) => setExpiryYear(event.target.value)} inputMode="numeric" placeholder={t("YYYY")} autoComplete="off" /></label>
      </div>
      <label>{t("Security code")}<input type="password" inputMode="numeric" value={securityCode} disabled={removeCode} onChange={(event) => setSecurityCode(event.target.value)} placeholder={stored?.hasSecurityCode ? t("Unchanged") : ""} autoComplete="off" /></label>
      {stored?.hasSecurityCode && <label className="check-row"><input type="checkbox" checked={removeCode} onChange={(event) => setRemoveCode(event.target.checked)} /> {t("Remove security code")}</label>}
      <label>{t("Brand")}<input value={brand ?? (number.trim() ? detected ?? "" : stored?.brand ?? "")} onChange={(event) => setBrand(event.target.value)} placeholder={t("From the number")} list="card-brands" autoComplete="off" /></label>
      <datalist id="card-brands">{["Visa", "Mastercard", "Amex", "JCB", "UnionPay", "Discover", "Diners Club"].map((name) => <option key={name} value={name} />)}</datalist>
    </>}
    {kind === "identity" && <>
      <div className="field-pair">
        <label>{t("Prefix")}<input value={idTitlePrefix} onChange={(event) => setIdTitlePrefix(event.target.value)} placeholder={t("Mr / Ms / Dr")} autoComplete="off" /></label>
        <label>{t("First name")}<input value={idFirstName} onChange={(event) => setIdFirstName(event.target.value)} autoComplete="off" /></label>
      </div>
      <div className="field-pair">
        <label>{t("Middle name")}<input value={idMiddleName} onChange={(event) => setIdMiddleName(event.target.value)} autoComplete="off" /></label>
        <label>{t("Last name")}<input value={idLastName} onChange={(event) => setIdLastName(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Company")}<input value={idCompany} onChange={(event) => setIdCompany(event.target.value)} autoComplete="off" /></label>
      <div className="field-pair">
        <label>{t("Email")}<input value={idEmail} onChange={(event) => setIdEmail(event.target.value)} autoComplete="off" /></label>
        <label>{t("Phone")}<input value={idPhone} onChange={(event) => setIdPhone(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Address line 1")}<input value={idAddress1} onChange={(event) => setIdAddress1(event.target.value)} autoComplete="off" /></label>
      <label>{t("Address line 2")}<input value={idAddress2} onChange={(event) => setIdAddress2(event.target.value)} autoComplete="off" /></label>
      <label>{t("Address line 3")}<input value={idAddress3} onChange={(event) => setIdAddress3(event.target.value)} autoComplete="off" /></label>
      <div className="field-pair">
        <label>{t("City")}<input value={idCity} onChange={(event) => setIdCity(event.target.value)} autoComplete="off" /></label>
        <label>{t("State or province")}<input value={idState} onChange={(event) => setIdState(event.target.value)} autoComplete="off" /></label>
      </div>
      <div className="field-pair">
        <label>{t("Postal code")}<input value={idPostalCode} onChange={(event) => setIdPostalCode(event.target.value)} autoComplete="off" /></label>
        <label>{t("Country")}<input value={idCountry} onChange={(event) => setIdCountry(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Social security number")}<input type="password" value={idSsn} disabled={removeIdSsn} onChange={(event) => setIdSsn(event.target.value)} placeholder={storedId?.hasSsn ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasSsn && <label className="check-row"><input type="checkbox" checked={removeIdSsn} onChange={(event) => setRemoveIdSsn(event.target.checked)} /> {t("Remove social security number")}</label>}
      <label>{t("Passport number")}<input type="password" value={idPassport} disabled={removeIdPassport} onChange={(event) => setIdPassport(event.target.value)} placeholder={storedId?.hasPassportNumber ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasPassportNumber && <label className="check-row"><input type="checkbox" checked={removeIdPassport} onChange={(event) => setRemoveIdPassport(event.target.checked)} /> {t("Remove passport number")}</label>}
      <label>{t("License number")}<input type="password" value={idLicense} disabled={removeIdLicense} onChange={(event) => setIdLicense(event.target.value)} placeholder={storedId?.hasLicenseNumber ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasLicenseNumber && <label className="check-row"><input type="checkbox" checked={removeIdLicense} onChange={(event) => setRemoveIdLicense(event.target.checked)} /> {t("Remove license number")}</label>}
    </>}
    {kind === "login" && <>
      <label>{t("Username")}<input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="off" /></label>
      <label>{t("Website")}<input value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://" autoComplete="off" /></label>
      <label>{t("Password")}<div className="field-row"><input type={showPassword ? "text" : "password"} value={password} onChange={(event) => setPasswordTo(event.target.value, false)} placeholder={detail?.hasPassword ? t("Unchanged") : ""} autoComplete="new-password" /><button type="button" className="icon-button" title={showPassword ? t("Hide") : t("Show")} aria-label={showPassword ? t("Hide") : t("Show")} onClick={() => setShowPassword(!showPassword)}>{showPassword ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button>{password && <button type="button" className="icon-button" title={t("Clear")} aria-label={t("Clear")} onClick={() => setPasswordTo("", false)}><Eraser size={15} aria-hidden="true" /></button>}<button type="button" className="icon-button" title={t("Generate")} aria-label={t("Generate")} onClick={() => void generate()} disabled={!generator}><RefreshCw size={15} aria-hidden="true" /></button><button type="button" className="icon-button" title={t("Generator options")} aria-label={t("Generator options")} aria-expanded={generatorOpen} onClick={() => setGeneratorOpen(!generatorOpen)} disabled={!generator}><SlidersHorizontal size={15} aria-hidden="true" /></button></div></label>
      {made && <p className="field-note">{t("Made for this item with the generator's choice. Type over it, or clear it.")}</p>}
      {generatorOpen && generator && <Generator choice={generator} onChoice={onGeneratorChoice} onUse={(value) => { setPasswordTo(value, true); setGeneratorOpen(false); }} />}
      <label>{t("TOTP secret")}<input type="password" value={totpSecret} disabled={removeTotp} onChange={(event) => setTotpSecret(event.target.value)} placeholder={detail?.hasTotp ? t("Unchanged") : t("Base32 secret or otpauth:// URI (optional)")} autoComplete="off" /></label>
      {detail?.hasTotp && <label className="check-row"><input type="checkbox" checked={removeTotp} onChange={(event) => setRemoveTotp(event.target.checked)} /> {t("Remove one-time code")}</label>}
    </>}
    <div className="custom-fields-section">
      <div className="custom-fields-head">
        <span>{t("Custom fields")}</span>
        <button type="button" className="secondary" onClick={addCustomField}><Plus size={13} /> {t("Add field")}</button>
      </div>
      {customFields.length > 0 && <div className="custom-fields-list">{customFields.map((row, index) => <div key={row.key} className="custom-field-row">
        {row.existing
          ? <span className="custom-field-name" title={row.name}>{row.name}</span>
          : <input aria-label={t("Custom field name {index}", { index: index + 1 })} value={row.name} onChange={(event) => updateCustomField(row.key, { name: event.target.value })} placeholder={t("Field name")} autoComplete="off" />}
        <div className="field-row">
          <input aria-label={row.existing ? t("Replace {name}", { name: row.name }) : t("Custom field value {index}", { index: index + 1 })} type={row.showValue ? "text" : "password"} value={row.value} onChange={(event) => updateCustomField(row.key, { value: event.target.value })} placeholder={row.existing ? t("Unchanged") : t("Value")} autoComplete="off" />
          <button type="button" className="icon-button" title={row.showValue ? t("Hide") : t("Show")} aria-label={row.showValue ? t("Hide") : t("Show")} onClick={() => updateCustomField(row.key, { showValue: !row.showValue })}>{row.showValue ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button>
          <button type="button" className="icon-button" aria-label={t("Remove {name}", { name: row.name || t("custom field {index}", { index: index + 1 }) })} title={t("Remove field")} onClick={() => removeCustomField(row.key)}><X size={15} aria-hidden="true" /></button>
        </div>
      </div>)}</div>}
    </div>
    <div className="custom-fields-section editor-attachments-section">
      <div className="custom-fields-head">
        <span>{t("Attachments")}</span>
        <button type="button" className="secondary" onClick={() => void pickAttachment()} disabled={totalAttachments >= 16 || pickingAttachment}><Paperclip size={13} aria-hidden="true" /> {t("Attach file")}</button>
      </div>
      {totalAttachments === 0
        ? <p className="field-note editor-attachments-hint">{t("Up to 10 MiB per file · 16 per item")}</p>
        : <div className="custom-fields-list">{existingAttachments.map((attachment) => <div key={attachment.id} className="editor-attachment-row">
          <div className="editor-attachment-copy">
            <strong title={attachment.filename}>{attachment.filename}</strong>
            <span>{formatBytes(attachment.plaintextSize)}{!attachment.availableLocally && !attachment.pruned ? ` · ${t("Not on this device yet · sync with a device that holds it")}` : attachment.pruned ? ` · ${t("Removed from older history")}` : ""}</span>
          </div>
          <button type="button" className="icon-button" aria-label={t("Remove {filename}", { filename: attachment.filename })} title={t("Remove attachment")} onClick={() => removeExistingAttachment(attachment.id)}><X size={15} aria-hidden="true" /></button>
        </div>)}{pendingAttachments.map((attachment) => <div key={attachment.token} className="editor-attachment-row pending">
          <div className="editor-attachment-copy">
            <strong title={attachment.filename}>{attachment.filename}</strong>
            <span>{formatBytes(attachment.size)} · {t("Attached on save")}</span>
          </div>
          <button type="button" className="icon-button" aria-label={t("Remove {filename}", { filename: attachment.filename })} title={t("Remove attachment")} onClick={() => removePendingAttachment(attachment.token)}><X size={15} aria-hidden="true" /></button>
        </div>)}</div>}
    </div>
    <label>{t("Tags")}<input value={tagsText} onChange={(event) => setTagsText(event.target.value)} placeholder={t("e.g. work, finance")} autoComplete="off" /></label>
    <label>{t("Notes")}<textarea rows={kind === "secure_note" ? 7 : 3} value={notes} onChange={(event) => setNotes(event.target.value)} /></label>
    <label className="check-row"><input type="checkbox" checked={favorite} onChange={(event) => setFavorite(event.target.checked)} /> {t("Favorite")}</label>
    {confirmingDelete
      ? <div className="delete-confirm"><span>{t("Delete this item on all your devices? Its earlier versions stay in the vault's history and in backups.")}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingDelete(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => void onDelete?.()}>{t("Delete")}</button></div></div>
      : <div className="form-actions">{onDelete && <button type="button" className="secondary" onClick={() => setConfirmingDelete(true)}>{t("Delete…")}</button>}<button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button><button type="submit" className="generate-button" disabled={!title.trim() || saving}>{detail ? t("Save changes") : t("Create item")}</button></div>}
  </form>;
}

/**
 * The generator: the owner's choice of length and of characters, kept on
 * this device, and a password made with it, made again at each change. From
 * the sidebar, `onCopy` copies it; in the editor, `onUse` puts it in the
 * password field.
 */
function Generator({ choice, onChoice, onCopy, onUse }: { choice: GeneratorChoice; onChoice: (choice: GeneratorChoice) => void; onCopy?: (value: string) => void; onUse?: (value: string) => void }) {
  const { t } = useI18n();
  const [length, setLength] = useState(choice.length);
  const [words, setWords] = useState(choice.words);
  const [value, setValue] = useState("");
  const shown = { ...choice, length, words };
  async function generate() {
    try { setValue(await bridge.generatePassword(shown)); } catch { setValue(""); }
  }
  useEffect(() => {
    void generate();
  }, [
    choice.passphrase,
    length,
    choice.lowercase,
    choice.uppercase,
    choice.digits,
    choice.symbols,
    choice.avoidLookAlike,
    words,
    choice.separator,
    choice.capitalize,
    choice.includeNumber,
  ]);
  // The sliders are kept once they rest, or the generator closes.
  const latest = useRef({ choice, length, words, onChoice });
  latest.current = { choice, length, words, onChoice };
  useEffect(() => {
    if (length === choice.length && words === choice.words) return;
    // The options as they are when it fires, not as they were when the slider
    // moved: a box unchecked meanwhile would be put back.
    const timer = setTimeout(() => {
      const { choice, length, words, onChoice } = latest.current;
      onChoice({ ...choice, length, words });
    }, 300);
    return () => clearTimeout(timer);
  }, [length, words]);
  useEffect(() => () => {
    const { choice, length, words, onChoice } = latest.current;
    if (length !== choice.length || words !== choice.words) onChoice({ ...choice, length, words });
  }, []);
  const kinds = [["uppercase", "A–Z"], ["lowercase", "a–z"], ["digits", "0–9"], ["symbols", "!@#$"]] as const;
  const chosen = kinds.filter(([kind]) => choice[kind]).length;
  const separators: readonly (readonly [string, MessageKey])[] = [["-", "Hyphen (-)"], [".", "Period (.)"], ["_", "Underscore (_)"], [" ", "Space"], ["", "None"]];
  const poolSize = choice.passphrase
    ? 7776
    : (choice.uppercase ? (choice.avoidLookAlike ? 24 : 26) : 0)
      + (choice.lowercase ? (choice.avoidLookAlike ? 25 : 26) : 0)
      + (choice.digits ? (choice.avoidLookAlike ? 8 : 10) : 0)
      + (choice.symbols ? 28 : 0);
  const entropyBits = Math.round(choice.passphrase
    ? words * Math.log2(7776) + (choice.includeNumber ? Math.log2(10) : 0)
    : length * Math.log2(Math.max(2, poolSize)));
  const strengthTier = entropyBits >= 96 ? 4 : entropyBits >= 72 ? 3 : entropyBits >= 52 ? 2 : 1;
  const strengthLabel = strengthTier >= 4 ? t("Very strong") : strengthTier >= 3 ? t("Strong") : t("Fair");
  const rangePct = choice.passphrase
    ? `${((words - 3) / (12 - 3)) * 100}%`
    : `${((length - 8) / (64 - 8)) * 100}%`;
  const renderStyledPassword = (raw: string) => {
    if (!raw) return <span className="muted">{t("Generate a fresh password")}</span>;
    return Array.from(raw).map((ch, idx) => {
      if (ch >= "0" && ch <= "9") return <span key={idx} className="pw-digit">{ch}</span>;
      if (!/[A-Za-z0-9]/.test(ch)) return <span key={idx} className="pw-symbol">{ch}</span>;
      return ch;
    });
  };
  const regenerateLabel = choice.passphrase ? t("Generate new passphrase") : t("Generate new password");
  return <div className="generator">
    <div className="generated-stage">
      <div className="generated-value">
        <code aria-label={value || t("Generate a fresh password")}>{renderStyledPassword(value)}</code>
        <button type="button" title={regenerateLabel} aria-label={regenerateLabel} onClick={() => void generate()}><RefreshCw size={15} aria-hidden="true" /></button>
      </div>
      <div className="strength-meter" aria-hidden="true">
        <span className="strength-label">{strengthLabel} · {t("~{bits} bits", { bits: entropyBits })}</span>
      </div>
    </div>
    <div className="segmented-control generator-mode" role="group" aria-label={t("Generator mode")}>
      <button type="button" aria-pressed={!choice.passphrase} onClick={() => onChoice({ ...shown, passphrase: false })}>{t("Password")}</button>
      <button type="button" aria-pressed={choice.passphrase} onClick={() => onChoice({ ...shown, passphrase: true })}>{t("Passphrase")}</button>
    </div>
    {choice.passphrase ? <>
      <div className="range-group">
        <div className="range-label" aria-hidden="true"><span>{t("Words")}</span><strong>{words}</strong></div>
        <input className="tactile-range" style={{ ["--pct" as string]: rangePct }} type="range" aria-label={t("Words")} min="3" max="12" value={words} onChange={(event) => setWords(Number(event.target.value))} />
      </div>
      <div className="pref-group generator-pref-group">
        <div className="pref-row compact-pref-row">
          <span className="pref-inline-label">{t("Separator")}</span>
          <select className="compact-select" aria-label={t("Separator")} value={choice.separator} onChange={(event) => onChoice({ ...shown, separator: event.target.value })}>
            {separators.map(([sep, label]) => <option key={label} value={sep}>{t(label)}</option>)}
          </select>
        </div>
        <label className="pref-row compact-pref-row toggle-pref-row">
          <span className="pref-inline-label">{t("Capitalize")}</span>
          <span className="toggle-switch"><input type="checkbox" checked={choice.capitalize} onChange={(event) => onChoice({ ...shown, capitalize: event.target.checked })} /><span className="toggle-track" aria-hidden="true" /></span>
        </label>
        <label className="pref-row compact-pref-row toggle-pref-row">
          <span className="pref-inline-label">{t("Include a number")}</span>
          <span className="toggle-switch"><input type="checkbox" checked={choice.includeNumber} onChange={(event) => onChoice({ ...shown, includeNumber: event.target.checked })} /><span className="toggle-track" aria-hidden="true" /></span>
        </label>
      </div>
    </> : <>
      <div className="range-group">
        <div className="range-label" aria-hidden="true"><span>{t("Length")}</span><strong>{length}</strong></div>
        <input className="tactile-range" style={{ ["--pct" as string]: rangePct }} type="range" aria-label={t("Length")} min="8" max="64" value={length} onChange={(event) => setLength(Number(event.target.value))} />
      </div>
      {/* The last kind chosen stays: a password needs one. */}
      <div className="charset-pills">{kinds.map(([kind, label]) => <label key={kind} className={`charset-pill ${choice[kind] ? "on" : ""} ${choice[kind] && chosen === 1 ? "locked-on" : ""}`}><input type="checkbox" checked={choice[kind]} disabled={choice[kind] && chosen === 1} onChange={(event) => onChoice({ ...shown, [kind]: event.target.checked })} /><span>{label}</span></label>)}</div>
      <label className="generator-toggle-row toggle-pref-row">
        <span className="pref-inline-label">{t("Avoid look-alikes")} <code>l I 1 O 0</code></span>
        <span className="toggle-switch"><input type="checkbox" checked={choice.avoidLookAlike} onChange={(event) => onChoice({ ...shown, avoidLookAlike: event.target.checked })} /><span className="toggle-track" aria-hidden="true" /></span>
      </label>
    </>}
    <div className="generator-actions">
      {onCopy && <button type="button" className="generate-button" disabled={!value} onClick={() => onCopy(value)}><Copy size={15} aria-hidden="true" /> {t("Copy")}</button>}
      {onUse && <button type="button" className="generate-button" disabled={!value} onClick={() => onUse(value)}>{t("Use this password")}</button>}
      {!onCopy && !onUse && <button type="button" className="generate-button" onClick={() => void generate()}><RefreshCw size={15} aria-hidden="true" /> {regenerateLabel}</button>}
    </div>
  </div>;
}

function AddVaultPanel({ existingCount, onCancel, onCreate }: { existingCount: number; onCancel: () => void; onCreate: (name: string, color: string) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [color, setColor] = useState<string>(VAULT_COLORS[existingCount % VAULT_COLORS.length]);
  const valid = name.trim().length > 0;
  return (
    <div className="device-panel">
      <p className="review-hint">{t("Each vault has its own encrypted file, master password, recovery key, and device sync group. After adding a slot, create a new vault, join an existing vault from another device, or restore from a backup.")}</p>
      <label className="field-label">
        {t("Vault name")}
        <input aria-label={t("Vault name")} type="text" maxLength={64} placeholder={t("e.g. Work, Finance, Family")} value={name} autoFocus onChange={(event) => setName(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && valid) onCreate(name.trim(), color); }} />
      </label>
      <div className="field-label">
        <span>{t("Badge color")}</span>
        <div className="color-palette" role="radiogroup" aria-label={t("Badge color")}>
          {VAULT_COLORS.map((swatch) => (
            <button key={swatch} type="button" role="radio" aria-checked={color === swatch} aria-label={t("Color {color}", { color: swatch })} className={`color-swatch vault-color-${swatch} ${color === swatch ? "selected" : ""}`} onClick={() => setColor(swatch)} />
          ))}
        </div>
      </div>
      <div className="form-actions">
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!valid} onClick={() => onCreate(name.trim(), color)}>{t("Create slot")}</button>
      </div>
    </div>
  );
}

function ManageVaultPanel({ slot, canRemove, onCancel, onSave, onLock, onRemove }: {
  slot: VaultSlotSummary;
  canRemove: boolean;
  onCancel: () => void;
  onSave: (name: string, color: string) => void;
  onLock: () => void;
  onRemove: (keepArchive: boolean) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(slot.name);
  const [color, setColor] = useState(slot.badgeColor);
  const [confirmingRemove, setConfirmingRemove] = useState(false);
  const [keepArchive, setKeepArchive] = useState(true);
  const valid = name.trim().length > 0;
  return (
    <div className="device-panel">
      <label className="field-label">
        {t("Vault name")}
        <input aria-label={t("Vault name")} type="text" maxLength={64} value={name} onChange={(event) => setName(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && valid) onSave(name.trim(), color); }} />
      </label>
      <div className="field-label">
        <span>{t("Badge color")}</span>
        <div className="color-palette" role="radiogroup" aria-label={t("Badge color")}>
          {VAULT_COLORS.map((swatch) => (
            <button key={swatch} type="button" role="radio" aria-checked={color === swatch} aria-label={t("Color {color}", { color: swatch })} className={`color-swatch vault-color-${swatch} ${color === swatch ? "selected" : ""}`} onClick={() => setColor(swatch)} />
          ))}
        </div>
      </div>
      <div className="form-actions">
        {slot.status === "unlocked" && <button type="button" className="secondary" onClick={onLock}><LockKeyhole size={14} aria-hidden="true" /> {t("Lock this vault")}</button>}
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!valid} onClick={() => onSave(name.trim(), color)}>{t("Save changes")}</button>
      </div>
      <div className="vault-danger-zone">
        {!canRemove ? (
          <p className="review-hint">{t("At least one vault must remain on this device.")}</p>
        ) : !confirmingRemove ? (
          <button type="button" className="secondary danger-action" onClick={() => setConfirmingRemove(true)}>{t("Remove vault")}</button>
        ) : (
          <>
            <p className="review-hint"><strong>{t("Remove “{name}” from this device?", { name: slot.name })}</strong></p>
            <label className="check-row"><input type="checkbox" checked={keepArchive} onChange={(event) => setKeepArchive(event.target.checked)} /> {t("Keep an archived copy on this device")}</label>
            <div className="form-actions">
              <button type="button" className="secondary" onClick={() => setConfirmingRemove(false)}>{t("Cancel")}</button>
              <button type="button" className="generate-button danger-action" onClick={() => onRemove(keepArchive)}>{t("Confirm remove vault")}</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function TransferItemPanel({ sourceSlotId, slots, onCancel, onConfirm }: {
  sourceSlotId: string;
  slots: VaultSlotSummary[];
  onCancel: () => void;
  onConfirm: (destSlotId: string, moveItem: boolean) => void;
}) {
  const { t } = useI18n();
  const candidates = slots.filter((slot) => slot.slotId !== sourceSlotId);
  const unlocked = candidates.filter((slot) => slot.status === "unlocked");
  const [moveItem, setMoveItem] = useState(false);
  const [destSlotId, setDestSlotId] = useState(unlocked[0]?.slotId ?? "");
  return (
    <div className="device-panel">
      <p className="review-hint">{t("Secrets and encrypted file attachments are re-encrypted directly inside the native vault process for the destination vault. Plaintext never crosses the UI bridge.")}</p>
      <div className="form-actions" role="group" aria-label={t("TRANSFER ITEM")}>
        <button type="button" className={!moveItem ? "generate-button" : "secondary"} aria-pressed={!moveItem} onClick={() => setMoveItem(false)}>{t("Copy to vault")}</button>
        <button type="button" className={moveItem ? "generate-button" : "secondary"} aria-pressed={moveItem} onClick={() => setMoveItem(true)}>{t("Move to vault")}</button>
      </div>
      <div className="field-label">
        <span>{t("Destination vault")}</span>
        <div className="vault-slot-list">
          {candidates.map((slot) => {
            const ready = slot.status === "unlocked";
            return (
              <button
                key={slot.slotId}
                type="button"
                disabled={!ready}
                className={`peer-row fill-choice ${destSlotId === slot.slotId ? "selected" : ""}`}
                aria-pressed={destSlotId === slot.slotId}
                onClick={() => setDestSlotId(slot.slotId)}
              >
                <span className={`vault-dot vault-color-${slot.badgeColor}`} aria-hidden="true" />
                <div>
                  <strong>{slot.name}</strong>
                  <span>{ready ? `${slot.itemCount ?? 0} ${t("items")}` : t("Locked · unlock to transfer")}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
      {unlocked.length === 0 && <p className="review-hint">{t("Unlock another vault first to copy or move this item into it.")}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!destSlotId} onClick={() => onConfirm(destSlotId, moveItem)}>{moveItem ? t("Move item") : t("Copy item")}</button>
      </div>
    </div>
  );
}

type PaletteCommand = {
  id: string;
  section: "items" | "vaults" | "actions";
  title: string;
  subtitle?: string;
  shortcut?: string;
  vaultColor?: string;
  kind?: EntryKind;
  run: () => void;
};

/** Zero-plaintext keyboard command palette over live item metadata, vault slots, and UI actions. */
function CommandPalettePanel({
  entries,
  slots,
  activeSlotId,
  unlockedSlotCount,
  canCopyPassword,
  canCopyTotp,
  devicesUnavailable,
  onClose,
  onSelectEntry,
  onSelectSlot,
  onNewItem,
  onCopyPassword,
  onCopyTotp,
  onOpenGenerator,
  onOpenSettings,
  onOpenDevices,
  onLock,
  onLockAll,
  onOpenShortcuts,
}: {
  entries: VaultEntry[];
  slots: VaultSlotSummary[];
  activeSlotId: string | null;
  unlockedSlotCount: number;
  canCopyPassword: boolean;
  canCopyTotp: boolean;
  devicesUnavailable: boolean;
  onClose: () => void;
  onSelectEntry: (id: string) => void;
  onSelectSlot: (slotId: string) => void;
  onNewItem: () => void;
  onCopyPassword: () => void;
  onCopyTotp: () => void;
  onOpenGenerator: () => void;
  onOpenSettings: () => void;
  onOpenDevices: () => void;
  onLock: () => void;
  onLockAll: () => void;
  onOpenShortcuts: () => void;
}) {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const needle = search.trim().toLowerCase();

  const commands = useMemo<PaletteCommand[]>(() => {
    const list: PaletteCommand[] = [];
    const matchedEntries = entries.filter((entry) => {
      if (!needle) return true;
      const haystack = `${entry.title} ${entry.username ?? ""} ${entry.url ?? ""} ${entry.brand ?? ""} ${(entry.tags ?? []).join(" ")}`.toLowerCase();
      return haystack.includes(needle);
    }).slice(0, needle ? 8 : 5);
    for (const entry of matchedEntries) {
      list.push({
        id: `entry:${entry.id}`,
        section: "items",
        title: entry.title,
        subtitle: subtitle(entry),
        kind: entry.kind,
        run: () => {
          onSelectEntry(entry.id);
          onClose();
        },
      });
    }

    if (slots.length > 1) {
      slots.forEach((slot, idx) => {
        if (slot.slotId === activeSlotId) return;
        const statusText = slot.status === "unlocked" ? t("Unlocked") : slot.status === "locked" ? t("Locked") : t("Setup");
        if (needle && !`${slot.name} ${statusText} vault`.toLowerCase().includes(needle)) return;
        list.push({
          id: `slot:${slot.slotId}`,
          section: "vaults",
          title: slot.name,
          subtitle: statusText,
          vaultColor: slot.badgeColor,
          shortcut: idx < MAX_VAULT_SLOTS ? `${MOD_LABEL} ${idx + 1}` : undefined,
          run: () => {
            onClose();
            onSelectSlot(slot.slotId);
          },
        });
      });
    }

    const actions: { id: string; key: MessageKey; keywords: string; shortcut?: string; run: () => void }[] = [
      { id: "act:new", key: "New item", keywords: "create add new login note card", shortcut: `${MOD_LABEL} N`, run: () => { onClose(); onNewItem(); } },
      ...(canCopyPassword ? [{ id: "act:copy-pw", key: "Copy password" as MessageKey, keywords: "copy password secret", shortcut: `${MOD_LABEL} ⇧ C`, run: () => { onClose(); onCopyPassword(); } }] : []),
      ...(canCopyTotp ? [{ id: "act:copy-totp", key: "Copy one-time code" as MessageKey, keywords: "copy totp 2fa otp code", shortcut: `${MOD_LABEL} ⇧ T`, run: () => { onClose(); onCopyTotp(); } }] : []),
      { id: "act:gen", key: "Password generator", keywords: "generate password passphrase", run: () => { onClose(); onOpenGenerator(); } },
      { id: "act:settings", key: "Settings", keywords: "settings preferences theme language storage", run: () => { onClose(); onOpenSettings(); } },
      ...(!devicesUnavailable ? [{ id: "act:devices", key: "Devices and sync" as MessageKey, keywords: "devices sync relay pairing", run: () => { onClose(); onOpenDevices(); } }] : []),
      { id: "act:lock", key: "Lock vault", keywords: "lock vault security", shortcut: `${MOD_LABEL} L`, run: () => { onClose(); onLock(); } },
      ...(unlockedSlotCount > 1 ? [{ id: "act:lock-all", key: "Lock all vaults" as MessageKey, keywords: "lock all vaults", shortcut: `${MOD_LABEL} ⇧ L`, run: () => { onClose(); onLockAll(); } }] : []),
      { id: "act:shortcuts", key: "Keyboard shortcuts", keywords: "keyboard shortcuts hotkeys help ?", shortcut: "?", run: () => { onClose(); onOpenShortcuts(); } },
    ];

    for (const action of actions) {
      const label = t(action.key);
      if (needle && !`${label} ${action.key} ${action.keywords}`.toLowerCase().includes(needle)) continue;
      list.push({
        id: action.id,
        section: "actions",
        title: label,
        shortcut: action.shortcut,
        run: action.run,
      });
    }
    return list;
  }, [entries, slots, activeSlotId, unlockedSlotCount, canCopyPassword, canCopyTotp, devicesUnavailable, needle, t, onClose, onSelectEntry, onSelectSlot, onNewItem, onCopyPassword, onCopyTotp, onOpenGenerator, onOpenSettings, onOpenDevices, onLock, onLockAll, onOpenShortcuts]);

  useEffect(() => {
    setActiveIndex(0);
  }, [needle]);

  const clampedIndex = commands.length > 0 ? Math.min(activeIndex, commands.length - 1) : -1;

  function onInputKeyDown(event: ReactKeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown" && commands.length > 0) {
      event.preventDefault();
      setActiveIndex((current) => (current + 1) % commands.length);
    } else if (event.key === "ArrowUp" && commands.length > 0) {
      event.preventDefault();
      setActiveIndex((current) => (current - 1 + commands.length) % commands.length);
    } else if (event.key === "Enter" && clampedIndex >= 0) {
      event.preventDefault();
      commands[clampedIndex]?.run();
    }
  }

  let lastSection: PaletteCommand["section"] | null = null;
  return (
    <div className="palette-panel">
      <div className="palette-search">
        <Search size={16} aria-hidden="true" />
        <input
          type="text"
          autoFocus
          aria-label={t("Search items, vaults, or actions")}
          placeholder={t("Jump to an item, vault, or action…")}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          onKeyDown={onInputKeyDown}
        />
      </div>
      <div className="palette-list" role="region" aria-label={t("Quick search and commands")}>
        {commands.length === 0 ? (
          <p className="palette-empty">{t("No matching items or actions")}</p>
        ) : (
          commands.map((command, index) => {
            const showHeading = command.section !== lastSection;
            lastSection = command.section;
            const sectionLabel = command.section === "items" ? t("Items") : command.section === "vaults" ? t("Vaults") : t("Actions");
            return (
              <div key={command.id}>
                {showHeading && <p className="palette-section-title">{sectionLabel}</p>}
                <button
                  type="button"
                  className={`palette-row ${index === clampedIndex ? "active" : ""}`}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => command.run()}
                >
                  {command.vaultColor ? (
                    <span className={`vault-dot vault-color-${command.vaultColor}`} aria-hidden="true" />
                  ) : command.kind ? (
                    <span className={`entry-logo logo-${command.kind}`} aria-hidden="true">{command.kind === "secure_note" ? <FileText size={16} /> : command.title.slice(0, 1)}</span>
                  ) : null}
                  <span className="palette-row-copy">
                    <strong>{command.title}</strong>
                    {command.subtitle && <span>{command.subtitle}</span>}
                  </span>
                  {command.shortcut && <kbd className="shortcut-kbd" aria-hidden="true">{command.shortcut}</kbd>}
                </button>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

/** Reference sheet of all desktop keyboard shortcuts. */
function KeyboardShortcutsPanel() {
  const { t } = useI18n();
  const groups: { title: MessageKey; rows: { label: MessageKey; keys: string[] }[] }[] = [
    {
      title: "Navigation & search",
      rows: [
        { label: "Quick search and commands", keys: [MOD_LABEL, "K"] },
        { label: "Focus item search", keys: ["/"] },
        { label: "Move through item list", keys: ["↑", "↓"] },
        { label: "Show keyboard shortcuts", keys: ["?"] },
        { label: "Close dialog or panel", keys: ["Esc"] },
      ],
    },
    {
      title: "Items & clipboard",
      rows: [
        { label: "New item", keys: [MOD_LABEL, "N"] },
        { label: "Copy selected password (clears in 30 seconds)", keys: [MOD_LABEL, "⇧", "C"] },
        { label: "Copy selected one-time code (clears in 30 seconds)", keys: [MOD_LABEL, "⇧", "T"] },
      ],
    },
    {
      title: "Security & vaults",
      rows: [
        { label: "Lock current vault", keys: [MOD_LABEL, "L"] },
        { label: "Lock all vaults", keys: [MOD_LABEL, "⇧", "L"] },
        { label: "Switch vault workspace", keys: [MOD_LABEL, "1–8"] },
      ],
    },
  ];

  return (
    <div className="shortcuts-panel">
      {groups.map((group) => (
        <section key={group.title} className="shortcuts-group">
          <h3>{t(group.title)}</h3>
          <div className="shortcuts-list">
            {group.rows.map((row) => (
              <div key={row.label} className="shortcut-row">
                <span>{t(row.label)}</span>
                <span className="shortcut-keys" aria-hidden="true">
                  {row.keys.map((key) => <kbd key={key} className="shortcut-kbd">{key}</kbd>)}
                </span>
              </div>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}

export default App;
