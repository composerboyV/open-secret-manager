// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { invoke as tauriInvoke, isTauri, type InvokeArgs } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";
import { cardBrand, cardDigits } from "./card";
import type { ArchiveInfo, AttachedResult, AttachmentStorageInfo, AttachmentSummary, BackupAge, BiometricUnlockStatus, BreachCheckResult, BrowserStatus, CardDetail, DeletedEntry, DesktopBridge, DevicesInfo, DownloadedUpdate, EntryDetail, EntryInput, ExportedCxf, FillAsked, GeneratorChoice, HeldChange, HistoryEntry, IdentityDetail, ImportSummary, PasskeySummary, PasswordHealth, PendingAttachment, SavedAttachment, Settings, SshAgentStatus, SshKeyAlgorithm, SshKeyImportResult, SshKeySummary, SshKeyUpdateResult, SshSignAsked, SyncStatus, TotpCode, TransferItemResult, UnlockedVaultChoice, UpdateCheck, VaultEntry, VaultSlotSummary, VerifiedBackup, VersionSummary } from "./types";

type Invoke = (cmd: string, args?: unknown) => Promise<unknown>;
type Listen = (event: string, handler: (event: { payload: unknown }) => void) => Promise<() => void>;
type TauriGlobal = { __TAURI__?: { core?: { invoke?: Invoke }; event?: { listen?: Listen } } };

function native(): Invoke | undefined {
  if (isTauri()) return (cmd, args) => tauriInvoke(cmd, args as InvokeArgs);
  return (globalThis as TauriGlobal).__TAURI__?.core?.invoke;
}

/** Pairing and sync need the native shell; the browser preview has neither. */
async function nativeOnly<T>(cmd: string, args?: unknown): Promise<T> {
  const invoke = native();
  if (!invoke) throw new Error("preview");
  return (await invoke(cmd, args)) as T;
}

/**
 * Whether the preview's address asks for a state the browser preview
 * otherwise never has, so that it can be looked at and tested: as in
 * `/?rows-changed`, `/?recovery-key`, `/?held`, `/?conflict`, `/?devices`,
 * `/?many`, or `/?backup-due` (or `/?no-backup`).
 * Each shows sample data, no secret.
 */
function previewAsks(what: string): boolean {
  return new URLSearchParams(globalThis.location?.search).has(what);
}

/** Whether the preview shows a vault of two devices (`?devices`): this one, which votes, and a phone, which does not. With `?without-vote` as well, this one is the device that does not vote, and the other the only one that does. */
export function previewHasDevices(): boolean {
  return !native() && previewAsks("devices");
}

export function previewHasBackup(): boolean {
  return !native() && previewAsks("backup-panel");
}

const previewDevices: DevicesInfo = {
  setup: "ready",
  thisDevice: "a1b2c3d4e5f60718",
  // In the shell's order, by ID: this device is not first.
  members: [
    { id: "9f8e7d6c5b4a3921", thisDevice: false, leader: false, votes: false, address: "192.168.1.23:47820", addresses: ["192.168.1.23:47820", "100.101.102.103:47820"], cutOff: false, pqReady: true },
    { id: "a1b2c3d4e5f60718", thisDevice: true, leader: true, votes: true, addresses: ["192.168.1.10:47820", "100.101.102.104:47820"], cutOff: false, pqReady: true },
  ],
  epoch: 1,
  epochPq: "hybrid",
  quorum: 1,
};

let previewEpoch = 1;
let previewEpochPq: DevicesInfo["epochPq"] = previewAsks("classical-pq") || previewAsks("rotate-to-pq") ? "classical" : "hybrid";
let previewRelay: DevicesInfo["relay"] = null;
/** Whether the preview was unlocked with the password that stands for items that cannot all be read. */
let previewUnreadable = false;
/** Preview state for desktop biometric unlock (`?biometric`, `?biometric-enabled`, `?biometric-invalidated`, `?biometric-cancelled`). */
let previewBiometric: BiometricUnlockStatus = previewAsks("biometric") || previewAsks("biometric-enabled") || previewAsks("biometric-invalidated") || previewAsks("biometric-cancelled")
  ? {
    available: true,
    enabled: previewAsks("biometric-enabled") || previewAsks("biometric-invalidated") || previewAsks("biometric-cancelled"),
    label: new URLSearchParams(globalThis.location?.search).get("biometric") === "windows" ? "Windows Hello" : "Touch ID",
  }
  : { available: false, enabled: false, label: null };

let previewEntries: VaultEntry[] = ([
  { id: "1", title: "Proton Mail", kind: "login", username: "hello@northstar.dev", url: "proton.me", favorite: true, tags: ["personal"] },
  { id: "2", title: "GitHub", kind: "login", username: "northstar-labs", url: "github.com", favorite: true, passkeys: 1, tags: ["work", "dev"] },
  { id: "3", title: "Banking — checking", kind: "login", username: "•••• 4821", url: "secure.bank.example", favorite: false, tags: ["finance"] },
  { id: "4", title: "Recovery codes", kind: "secure_note", favorite: false, attachments: previewAsks("attachments") ? 2 : 0, hasSshKey: previewAsks("ssh"), tags: ["personal"] },
  { id: "5", title: "Studio Wi-Fi", kind: "login", username: "studio", url: "network", favorite: false },
  { id: "6", title: "Everyday card", kind: "card", favorite: false, cardEnding: "4242", brand: "Visa", tags: ["finance"] },
  // With `?many`: a vault of hundreds of items, longer than any window.
  ...(previewAsks("many") ? Array.from({ length: 400 }, (_, index) => ({ id: `many-${index + 1}`, title: `Sample login ${index + 1}`, kind: "login" as const, username: `user${index + 1}@example.test`, url: `site${index + 1}.example`, favorite: false })) : []),
] satisfies VaultEntry[]).map((entry) => (entry.id === "2" && previewAsks("conflict") ? { ...entry, conflict: true } : entry));

/** With `?conflict`: the two versions of GitHub that were changed independently. */
const previewConflict: VersionSummary[] = [
  {
    revision: "preview-conflict-here",
    deleted: false,
    title: "GitHub",
    username: "northstar-labs",
    url: "github.com",
    device: "preview",
    thisDevice: true,
    differs: previewAsks("attachments") ? ["username", "password", "passkeys", "attachments"] : ["username", "password", "passkeys"],
    attachments: previewAsks("attachments")
      ? [{ id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", filename: "recovery-codes.txt", plaintextSize: 512 }]
      : [],
  },
  {
    revision: "preview-conflict-there",
    deleted: false,
    title: "GitHub",
    username: "northstar-ops",
    url: "github.com",
    device: "3f9a1c2e",
    thisDevice: false,
    differs: previewAsks("attachments") ? ["username", "password", "passkeys", "attachments"] : ["username", "password", "passkeys"],
    attachments: previewAsks("attachments")
      ? [{ id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", filename: "ssh-backup.pem", plaintextSize: 3240 }]
      : [],
  },
];

/** With `?login-fill`: a sign-in page asking for the login saved for its address.
 * With `?login-fill-none`: a subdomain sign-in page with no exact-origin match, offering same-site/other logins and new-login creation.
 * With `?signup-fill`: a sign-up page with new-password fields (optional `&max=16` cap).
 * With `?signup-change-fill`: a change-password page on a site with an existing login. */
let previewLoginFill: FillAsked | null = previewAsks("signup-change-fill") ? {
  requestId: "preview-signup-change", origin: "https://github.com", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [{ id: "2", title: "GitHub", username: "northstar-labs", url: "https://github.com", conflict: false }],
  otherLogins: [],
  notOffered: [],
  signUp: { maxLength: Number(new URLSearchParams(globalThis.location?.search).get("max") ?? 0) || 0, hasCurrentPassword: true },
} : previewAsks("signup-fill") ? {
  requestId: "preview-signup-fill", origin: "https://newsite.example", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [],
  otherLogins: [],
  notOffered: [],
  signUp: { maxLength: Number(new URLSearchParams(globalThis.location?.search).get("max") ?? 0) || 0, hasCurrentPassword: false },
} : previewAsks("login-fill-none") ? {
  requestId: "preview-login-fill-none", origin: "https://auth.github.com", browser: "Firefox", secondsLeft: 120, session: "preview",
  logins: [],
  otherLogins: [
    { id: "2", title: "GitHub", username: "northstar-labs", url: "https://github.com", conflict: false, sameSite: true },
    { id: "1", title: "Cloudflare", username: "ops@northstar.test", url: "https://dash.cloudflare.com", conflict: false, sameSite: false },
  ],
  notOffered: [],
} : previewAsks("login-fill") ? {
  requestId: "preview-login-fill", origin: "https://github.com", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [{ id: "2", title: "GitHub", username: "northstar-labs", url: "https://github.com", conflict: false }],
  otherLogins: [
    { id: "1", title: "Cloudflare", username: "ops@northstar.test", url: "https://dash.cloudflare.com", conflict: false, sameSite: false },
  ],
  notOffered: [],
} : null;

/** With `?save-login`: a captured browser login waiting to be saved or updated. */
let previewSaveLogin: FillAsked | null = previewAsks("save-login") ? {
  requestId: "preview-save-login", origin: "https://signup.example.com", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [{ id: "1", title: "Example", username: "hello@northstar.dev", url: "https://signup.example.com", conflict: false }],
  otherLogins: [], notOffered: [],
  save: { username: "new@signup.example.com", passwordLen: 20 },
} : null;

/** With `?card-fill`: a checkout page asking for a card, its number and code in a payment provider's frame. */
let previewCardFill: FillAsked | null = previewAsks("card-fill") ? {
  requestId: "preview-card-fill", origin: "https://shop.example", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [], otherLogins: [], notOffered: [],
  card: {
    documents: [
      { origin: "https://shop.example", page: true, fields: ["cardholder", "expiry_month", "expiry_year"] },
      { origin: "https://pay.example.net", page: false, fields: ["number", "security_code"] },
    ],
    cards: [{ id: "6", title: "Everyday card", brand: "Visa", ending: "4242" }],
  },
} : null;

/** With `?identity-fill`: a shipping/contact form asking for non-secret identity fields. */
let previewIdentityFill: FillAsked | null = previewAsks("identity-fill") ? {
  requestId: "preview-identity-fill", origin: "https://shop.example", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [], otherLogins: [], notOffered: [],
  identity: {
    fields: ["full_name", "email", "address1", "city", "postal_code"],
    identities: [{ id: "7", title: "Home address" }],
  },
} : null;

/** With `?passkey-create` or `?passkey-get`: a page's request for a passkey for example.com. */
let previewPasskey: FillAsked | null = previewAsks("passkey-create") || previewAsks("passkey-get") ? {
  requestId: "preview-passkey", origin: "https://login.example.com", browser: "Chromium", secondsLeft: 120, session: "preview",
  logins: [], otherLogins: [], notOffered: [],
  passkey: previewAsks("passkey-create") ? {
    ceremony: "create", rpId: "example.com", rpName: "Example", userName: "hello@northstar.dev", userDisplayName: "Northstar", verification: "required",
    passkeys: [], logins: [{ id: "1", title: "Proton Mail", username: "hello@northstar.dev", url: "https://example.com", conflict: false }], ownerCheck: true,
  } : {
    ceremony: "get", rpId: "example.com", rpName: "", userName: "", userDisplayName: "", verification: "discouraged",
    passkeys: [{ itemId: "2", title: "GitHub", credentialId: "cHJldmlldy1wYXNza2V5", userName: "northstar-labs", userDisplayName: "Northstar Labs" }], logins: [], ownerCheck: false,
  },
} : null;

/** With `?held`: changes written by a device that was removed, waiting for the owner. */
let previewHeld: HeldChange[] = previewAsks("held") ? [
  { revision: "preview-held-new", device: "7c41d09e", removedDevice: true, change: "new", title: "Old router", username: "admin", url: "192.168.0.1", changed: [] },
  { revision: "preview-held-edit", device: "7c41d09e", removedDevice: true, change: "edit", title: "Proton Mail", username: "hello@northstar.dev", url: "proton.me", changed: ["password"] },
] : [];

/** Whether the preview's owner confirmed storing the sample recovery key `?recovery-key` shows. */
let previewRecoveryConfirmed = false;

/** What the preview's import would add: sample data, no secret. */
const previewImport: ImportSummary = { file: "sample-export.csv", items: 2, logins: 2, notes: 0, cards: 0, identities: 0, attachments: 0, encryptedSource: false, already: 1, warnings: [{ row: 4, message: "entry has no password" }] };
const previewKdbxSummary: ImportSummary = { file: "sample-vault.kdbx", items: 3, logins: 2, notes: 1, cards: 0, identities: 0, attachments: 1, encryptedSource: true, already: 0, warnings: [] };
let previewImportChosen: "plain" | "kdbx" | null = null;
let previewPendingKdbx: { file: string; keyfile: string | null } | null = null;
let previewSettings: Settings = {
  autoLockMinutes: 5,
  copyTotpOnFill: true,
  checkUpdatesPeriodically: false,
  sshAgentEnabled: previewAsks("ssh-agent"),
  generator: {
    length: 20,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    avoidLookAlike: true,
    passphrase: false,
    words: 5,
    separator: "-",
    capitalize: false,
    includeNumber: false,
  },
};

const PREVIEW_WORDS = [
  "acorn", "amber", "anchor", "apple", "arbor", "aspen", "atlas", "badge",
  "baker", "basil", "beach", "berry", "birch", "bison", "bloom", "board",
  "bread", "briar", "brook", "cabin", "cacao", "camel", "canoe", "cedar",
  "chair", "charm", "chess", "chili", "chime", "cider", "coral", "corgi",
  "craft", "crane", "creek", "crest", "crown", "daisy", "dance", "delta",
  "denim", "diner", "dolphin", "dozen", "drake", "dream", "drift", "eagle",
  "earth", "easel", "ember", "fable", "fairy", "feast", "fern", "field",
  "finch", "flame", "flare", "flint", "float", "flora", "flute", "focus",
  "forge", "fount", "frost", "fruit", "glade", "glass", "gleam", "glide",
  "globe", "glory", "grain", "grand", "grape", "graph", "grass", "grove",
  "guava", "haven", "hazel", "heart", "heath", "helix", "heron", "honey",
  "honor", "horse", "ivory", "jewel", "jolly", "karma", "kayak", "label",
  "lance", "latte", "lemon", "light", "lilac", "linen", "lotus", "lunar",
  "lyric", "magic", "maple", "medal", "melon", "merry", "metal", "mint",
  "music", "noble", "north", "novel", "oaken", "ocean", "olive", "omega",
  "onion", "opera", "orbit", "otter", "ozone", "paint", "panel", "paper",
  "parka", "pasta", "patch", "patio", "peace", "peach", "pearl", "pecan",
  "pedal", "penny", "perch", "pesto", "petal", "phase", "piano", "pilot",
  "pixel", "pizza", "plain", "plane", "plank", "plant", "plate", "plaza",
  "point", "polar", "porch", "power", "press", "price", "pride", "prime",
  "print", "prism", "prize", "proof", "proud", "quail", "queen", "query",
  "quest", "queue", "quick", "quiet", "quill", "quilt", "radar", "radio",
  "rainy", "raise", "rally", "ramen", "ranch", "range", "rapid", "raven",
  "razor", "reach", "ready", "realm", "relay", "renew", "rhyme", "rider",
  "ridge", "river", "robin", "robot", "rocky", "round", "route", "royal",
  "ruler", "rural", "saint", "salad", "salon", "salsa", "satin", "scale",
  "scarf", "scene", "scent", "scoop", "scope", "score", "scout", "sense",
  "shade", "shape", "share", "sharp", "sheep", "sheet", "shelf", "shell",
  "shift", "shine", "shirt", "shore", "short", "sight", "since", "skate",
  "skill", "slate", "sleep", "slice", "slide", "slope", "smart", "smile",
  "smith", "snack", "solar", "solid", "solve", "sonar", "sonic", "sound",
  "south", "space", "spark", "speak", "speck", "speed", "spell", "spice",
  "spire", "spoon", "sport", "spray", "stack", "staff", "stage", "stair",
  "stand", "start", "state", "steam", "steel", "steep", "steer", "stone",
  "stool", "store", "storm", "story", "stove", "strap", "straw", "study",
  "style", "sugar", "suite", "sunny", "super", "surge", "sweep", "sweet",
  "swift", "swing", "swirl", "syrup", "table", "tango", "taste", "teach",
  "tempo", "thank", "theme", "thick", "thing", "think", "thorn", "three",
  "tidal", "tiger", "tight", "timer", "titan", "title", "toast", "today",
  "token", "tonic", "topaz", "topic", "torch", "total", "touch", "towel",
  "tower", "trace", "track", "trade", "trail", "train", "trait", "treat",
  "trend", "trial", "tribe", "troop", "trout", "truck", "truly", "trunk",
  "trust", "truth", "tulip", "turbo", "tutor", "twice", "ultra", "uncle",
  "under", "unify", "union", "unite", "unity", "until", "upper", "urban",
  "usage", "usher", "usual", "valid", "valor", "value", "valve", "vapor",
  "vault", "vegan", "venue", "verse", "video", "vigil", "vigor", "villa",
  "vinyl", "visit", "vista", "vital", "vivid", "vocal", "vogue", "voice",
  "voter", "vowel", "wafer", "wagon", "waist", "watch", "water", "waver",
  "weave", "weigh", "whale", "wheat", "wheel", "where", "which", "while",
  "whirl", "whisk", "white", "whole", "widen", "width", "wield", "winch",
  "windy", "wiser", "world", "worth", "write", "yacht", "yearn", "yeast",
  "yield", "young", "youth", "zebra",
];

/**
 * The characters of each kind a password takes, and the look-alikes, as the
 * shared code names them (crates/vault-core/src/util.rs); a test of the
 * desktop app checks they are the same.
 */
const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?";
const LOOK_ALIKES = "lIO01";

/** A random whole number below `bound`, without the bias of a remainder. */
function randomBelow(bound: number): number {
  const limit = Math.floor(0x100000000 / bound) * bound;
  const value = new Uint32Array(1);
  do crypto.getRandomValues(value); while (value[0] >= limit);
  return value[0] % bound;
}

/** The preview's generator, made as the shared code's: random characters or a multi-word passphrase. */
function previewPassword(choice: GeneratorChoice): string {
  if (choice.passphrase) {
    if (choice.words < 3 || choice.words > 12) throw new Error("invalid_item");
    const digitSlot = choice.includeNumber ? randomBelow(choice.words) : -1;
    const digit = choice.includeNumber ? String(randomBelow(10)) : "";
    const parts: string[] = [];
    for (let index = 0; index < choice.words; index++) {
      let word = PREVIEW_WORDS[randomBelow(PREVIEW_WORDS.length)];
      if (choice.capitalize) word = word[0].toUpperCase() + word.slice(1);
      if (index === digitSlot) word += digit;
      parts.push(word);
    }
    return parts.join(choice.separator);
  }
  const letters = choice.lowercase || choice.uppercase;
  const sets = ([[choice.lowercase, LOWERCASE, true], [choice.uppercase, UPPERCASE, true], [choice.digits, DIGITS, letters], [choice.symbols, SYMBOLS, true]] as const)
    .filter(([chosen]) => chosen)
    .map(([, set, lookAlikesMatter]) => [...set].filter((character) => !(choice.avoidLookAlike && lookAlikesMatter && LOOK_ALIKES.includes(character))).join(""));
  if (sets.length === 0 || choice.length < sets.length || choice.length > 1024) throw new Error("invalid_item");
  const all = sets.join("");
  const characters = sets.map((set) => set[randomBelow(set.length)]);
  while (characters.length < choice.length) characters.push(all[randomBelow(all.length)]);
  for (let index = characters.length - 1; index > 0; index--) {
    const other = randomBelow(index + 1);
    [characters[index], characters[other]] = [characters[other], characters[index]];
  }
  return characters.join("");
}
/** Whether the preview's owner confirmed its warning that records were taken out of the file. */
let previewRowsConfirmed = false;

const previewDetails = new Map<string, EntryDetail>();
/** Items deleted in the preview, which it can bring back. */
let previewDeleted: VaultEntry[] = [];
const previewDeletedAt = new Map<string, number>();
/** The versions the preview's own edits made, newest first, with what each held: sample data, no secret. */
const previewHistory = new Map<string, { version: HistoryEntry; entry: VaultEntry }[]>();

type PreviewSlot = {
  slotId: string;
  name: string;
  badgeColor: string;
  order: number;
  status: "missing" | "locked" | "unlocked";
  entries: VaultEntry[];
  details: Map<string, EntryDetail>;
};

const PREVIEW_SLOT_COLORS = ["cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate"] as const;
let previewSlotCounter = 0;
let previewActiveSlotId = "default";
let previewSlots: PreviewSlot[] = (() => {
  const personal: PreviewSlot = {
    slotId: "default",
    name: "Personal",
    badgeColor: "cobalt",
    order: 0,
    status: "unlocked",
    entries: previewEntries,
    details: previewDetails,
  };
  if (!previewAsks("multi-vault")) return [personal];
  const workEntries: VaultEntry[] = [
    { id: "work-1", title: "Work GitHub", kind: "login", username: "eng@corp.example", url: "https://github.com", favorite: true, tags: ["work"] },
    { id: "work-2", title: "Corp AWS", kind: "login", username: "admin@corp.example", url: "https://aws.amazon.com", favorite: false, tags: ["cloud"] },
  ];
  const workDetails = new Map<string, EntryDetail>([
    ["work-1", { id: "work-1", title: "Work GitHub", kind: "login", username: "eng@corp.example", url: "https://github.com", notes: "Organization SSO", favorite: true, hasPassword: true, hasTotp: true, fields: [], passkeys: [], attachments: [], tags: ["work"], revision: "work-rev-1" }],
    ["work-2", { id: "work-2", title: "Corp AWS", kind: "login", username: "admin@corp.example", url: "https://aws.amazon.com", notes: "", favorite: false, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: ["cloud"], revision: "work-rev-2" }],
  ]);
  const financeEntries: VaultEntry[] = [
    { id: "fin-1", title: "Treasury Portal", kind: "login", username: "cfo@corp.example", url: "https://treasury.example", favorite: false, tags: ["finance"] },
  ];
  const financeDetails = new Map<string, EntryDetail>([
    ["fin-1", { id: "fin-1", title: "Treasury Portal", kind: "login", username: "cfo@corp.example", url: "https://treasury.example", notes: "", favorite: false, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: ["finance"], revision: "fin-rev-1" }],
  ]);
  return [
    personal,
    { slotId: "work000100020003", name: "Work", badgeColor: "emerald", order: 1, status: "unlocked", entries: workEntries, details: workDetails },
    { slotId: "fin0000100020003", name: "Finance", badgeColor: "amber", order: 2, status: "locked", entries: financeEntries, details: financeDetails },
  ];
})();

function activePreviewSlot(): PreviewSlot {
  return previewSlots.find((slot) => slot.slotId === previewActiveSlotId) ?? previewSlots[0];
}

function syncActivePreviewEntries() {
  const slot = activePreviewSlot();
  slot.entries = previewEntries;
}

function loadActivePreviewSlot(slot: PreviewSlot) {
  previewActiveSlotId = slot.slotId;
  previewEntries = slot.entries;
}

function previewSlotSummaries(): VaultSlotSummary[] {
  syncActivePreviewEntries();
  return previewSlots.map((slot) => ({
    slotId: slot.slotId,
    name: slot.name,
    badgeColor: slot.badgeColor,
    order: slot.order,
    status: slot.status,
    active: slot.slotId === previewActiveSlotId,
    itemCount: slot.status === "unlocked" ? slot.entries.length : null,
    sync: { state: "local", devices: 0, pending: 0, replaced: [] },
  }));
}

function enrichPreviewFill(asked: FillAsked | null): FillAsked | null {
  if (!asked) return null;
  syncActivePreviewEntries();
  const lockedVaultCount = previewSlots.filter((slot) => slot.status === "locked").length;
  const unlockedSlots = previewSlots.filter((slot) => slot.status === "unlocked");
  const unlockedVaults: UnlockedVaultChoice[] = unlockedSlots.map((slot) => ({
    slotId: slot.slotId,
    name: slot.name,
    badgeColor: slot.badgeColor,
    session: `preview-${slot.slotId}`,
  }));
  const defaultTarget = unlockedVaults.find((v) => v.slotId === previewActiveSlotId) ?? unlockedVaults[0] ?? null;
  if (!previewAsks("multi-vault") && previewSlots.length === 1) {
    const solo = previewSlots[0];
    return {
      ...asked,
      session: solo.status === "unlocked" ? (asked.session ?? "preview") : null,
      lockedVaultCount,
      unlockedVaults,
      defaultTargetSlotId: defaultTarget?.slotId ?? null,
    };
  }
  const baseLogins = asked.logins.map((login) => ({
    ...login,
    slotId: login.slotId ?? "default",
    vaultName: login.vaultName ?? previewSlots[0].name,
    vaultColor: login.vaultColor ?? previewSlots[0].badgeColor,
    session: login.session ?? "preview-default",
  }));
  const extraLogins = unlockedSlots
    .filter((slot) => slot.slotId !== "default")
    .flatMap((slot) =>
      slot.entries
        .filter((entry) => entry.kind === "login" && entry.url === asked.origin)
        .map((entry) => ({
          id: entry.id,
          title: entry.title,
          username: entry.username ?? "",
          url: entry.url ?? "",
          conflict: Boolean(entry.conflict),
          hasTotp: Boolean(slot.details.get(entry.id)?.hasTotp),
          slotId: slot.slotId,
          vaultName: slot.name,
          vaultColor: slot.badgeColor,
          session: `preview-${slot.slotId}`,
        })),
    );
  return {
    ...asked,
    session: defaultTarget?.session ?? null,
    logins: [...baseLogins, ...extraLogins],
    otherLogins: asked.otherLogins.map((login) => ({
      ...login,
      slotId: login.slotId ?? "default",
      vaultName: login.vaultName ?? previewSlots[0].name,
      vaultColor: login.vaultColor ?? previewSlots[0].badgeColor,
      session: login.session ?? "preview-default",
    })),
    lockedVaultCount,
    unlockedVaults,
    defaultTargetSlotId: defaultTarget?.slotId ?? null,
  };
}

function previewVersions(entry: VaultEntry): { version: HistoryEntry; entry: VaultEntry }[] {
  return previewHistory.get(entry.id) ?? [{ version: { revision: entry.revision ?? "preview", deleted: false, current: true, first: true, merged: false, title: entry.title, username: entry.username ?? "", url: entry.url ?? "", changed: [], device: "preview", thisDevice: true, savedAt: null }, entry }];
}

/** Records the version an edit in the preview made, with the fields it changed. */
function recordPreviewVersion(entry: VaultEntry, input: EntryInput, previous?: EntryDetail) {
  const before = previewEntries.find((existing) => existing.id === entry.id);
  const versions = before ? previewVersions(before) : [];
  const nextTags = input.tags !== undefined ? normalizePreviewTags(input.tags) : previous?.tags ?? [];
  const nextFields = input.customFields !== undefined
    ? [...new Set(input.customFields.map((field) => field.name.trim()).filter(Boolean))].sort()
    : previous?.fields ?? [];
  const changed = previous ? [
    previous.title !== input.title ? "title" : "",
    previous.username !== input.username ? "username" : "",
    input.password !== undefined ? "password" : "",
    previous.url !== input.url ? "website" : "",
    previous.notes !== input.notes ? "notes" : "",
    JSON.stringify(previous.fields) !== JSON.stringify(nextFields) || input.customFields?.some((field) => field.value !== undefined) ? "other fields" : "",
    JSON.stringify(previous.tags) !== JSON.stringify(nextTags) ? "tags" : "",
  ].filter(Boolean) : [];
  const version: HistoryEntry = { revision: entry.revision ?? crypto.randomUUID(), deleted: false, current: true, first: !previous, merged: false, title: entry.title, username: entry.username ?? "", url: entry.url ?? "", changed, device: "preview", thisDevice: true, savedAt: Math.floor(Date.now() / 1000) };
  previewHistory.set(entry.id, [{ version, entry }, ...versions.map((older) => ({ ...older, version: { ...older.version, current: false } }))]);
}

/** The sample login's passkey: a site and an account, and no key. */
const PREVIEW_PASSKEY: PasskeySummary = { credentialId: "cHJldmlldy1wYXNza2V5", rpId: "github.com", userName: "northstar-labs", userDisplayName: "Northstar Labs", createdAt: 1767225600 };

/** The sample card's fields: no number or code is kept, only its last four digits. */
const PREVIEW_CARD: CardDetail = { cardholder: "Alex Northstar", expiryMonth: "08", expiryYear: "2029", brand: "Visa", numberEnding: "4242", hasNumber: true, hasSecurityCode: true };

function normalizePreviewTags(tags: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tags) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

/** Sample attachments for `?attachments` preview mode (metadata only, no bytes or keys). */
const PREVIEW_ATTACHMENTS: AttachmentSummary[] = [
  {
    id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    filename: "recovery-codes.txt",
    mimeType: "text/plain",
    plaintextSize: 512,
    createdAt: 1767225600,
    availableLocally: true,
    pruned: false,
    copyableText: true,
  },
  {
    id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    filename: "passport-scan.pdf",
    mimeType: "application/pdf",
    plaintextSize: 1_258_291,
    createdAt: 1767225700,
    availableLocally: !previewAsks("attachments-missing"),
    pruned: false,
    copyableText: false,
  },
];

const PREVIEW_SSH_KEY: SshKeySummary = {
  algorithm: "ed25519",
  keyType: "ssh-ed25519",
  publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPreviewPublicKeyOnlyNotASecret000000000001 dev@workstation",
  fingerprint: "SHA256:PreviewFingerprintEd25519Example00000000001",
  comment: "dev@workstation",
  createdAt: 1767225600,
};

let previewSshSign: SshSignAsked | null = previewAsks("ssh-sign") ? {
  requestId: "preview-ssh-sign-1",
  slotId: "default",
  vaultName: "Personal",
  vaultColor: "cobalt",
  itemId: "4",
  itemTitle: "Recovery codes",
  algorithm: "ssh-ed25519",
  fingerprint: PREVIEW_SSH_KEY.fingerprint,
  comment: PREVIEW_SSH_KEY.comment,
  operationKind: previewAsks("ssh-sign-unknown") ? "unknown" : previewAsks("ssh-sign-login") ? "userauth" : "sshsig",
  operationDetail: previewAsks("ssh-sign-unknown") ? "" : "git",
  secondsLeft: 60,
} : null;

let previewAttachCounter = 0;
let previewPendingCounter = 0;
const previewPendingAttachments = new Map<string, PendingAttachment>();
let previewPendingSshImport: { id: string; expectedRevision: string; comment?: string; fileName: string } | null = null;

function previewDetail(entry: VaultEntry): EntryDetail {
  const details = activePreviewSlot().details;
  return details.get(entry.id) ?? { id: entry.id, title: entry.title, kind: entry.kind, username: entry.username ?? "", url: entry.url ?? "", notes: "", favorite: Boolean(entry.favorite), hasPassword: entry.kind === "login", hasTotp: false, fields: [], card: entry.kind === "card" ? PREVIEW_CARD : null, passkeys: entry.passkeys ? [PREVIEW_PASSKEY] : [], attachments: entry.id === "4" && previewAsks("attachments") ? PREVIEW_ATTACHMENTS.map((a) => ({ ...a })) : [], sshKey: entry.hasSshKey ? { ...PREVIEW_SSH_KEY } : null, tags: [...(entry.tags ?? [])], revision: entry.revision ?? "preview" };
}

/** A card's fields after `input`, as the shell would store them, keeping of the number only its last four digits. */
function previewCard(input: NonNullable<EntryInput["card"]>, previous?: CardDetail | null): CardDetail {
  const digits = input.number === undefined ? null : cardDigits(input.number);
  const numberEnding = input.number === undefined ? previous?.numberEnding ?? null : digits ? digits.slice(-4) : null;
  return {
    cardholder: input.cardholder.trim(), expiryMonth: input.expiryMonth, expiryYear: input.expiryYear,
    brand: input.brand ?? (input.number === undefined ? previous?.brand ?? "" : cardBrand(input.number) ?? previous?.brand ?? ""),
    numberEnding,
    hasNumber: input.number === undefined ? Boolean(previous?.hasNumber) : input.number.length > 0,
    hasSecurityCode: input.securityCode === undefined ? Boolean(previous?.hasSecurityCode) : input.securityCode.length > 0,
  };
}

function previewIdentity(input: NonNullable<EntryInput["identity"]>, previous?: IdentityDetail | null): IdentityDetail {
  return {
    titlePrefix: input.titlePrefix.trim(),
    firstName: input.firstName.trim(),
    middleName: input.middleName.trim(),
    lastName: input.lastName.trim(),
    company: input.company.trim(),
    email: input.email.trim(),
    phone: input.phone.trim(),
    address1: input.address1.trim(),
    address2: input.address2.trim(),
    address3: input.address3.trim(),
    city: input.city.trim(),
    state: input.state.trim(),
    postalCode: input.postalCode.trim(),
    country: input.country.trim(),
    hasSsn: input.ssn === undefined ? Boolean(previous?.hasSsn) : input.ssn.trim().length > 0,
    hasPassportNumber: input.passportNumber === undefined ? Boolean(previous?.hasPassportNumber) : input.passportNumber.trim().length > 0,
    hasLicenseNumber: input.licenseNumber === undefined ? Boolean(previous?.hasLicenseNumber) : input.licenseNumber.trim().length > 0,
  };
}

/** Preview writes stay in memory and never retain the password or TOTP secret. */
function savePreview(id: string, input: EntryInput, previous?: EntryDetail): VaultEntry {
  const revision = crypto.randomUUID();
  const tags = input.tags !== undefined ? normalizePreviewTags(input.tags) : [...(previous?.tags ?? [])];
  const fields = input.customFields !== undefined
    ? [...new Set(input.customFields.map((field) => field.name.trim()).filter(Boolean))].sort()
    : previous?.fields ?? [];
  const removedIds = new Set(input.removeAttachments ?? []);
  const keptAttachments = (previous?.attachments ?? []).filter((att) => !removedIds.has(att.id));
  const addedAttachments: AttachmentSummary[] = [];
  for (const token of input.pendingAttachments ?? []) {
    const staged = previewPendingAttachments.get(token);
    if (!staged) throw { code: "invalid_item", message: "a staged attachment is no longer available; pick it again" };
    previewPendingAttachments.delete(token);
    previewAttachCounter += 1;
    addedAttachments.push({
      id: previewAttachCounter.toString(16).padStart(32, "0"),
      filename: staged.filename,
      mimeType: "text/plain",
      plaintextSize: staged.size,
      createdAt: Math.floor(Date.now() / 1000),
      availableLocally: true,
      pruned: false,
      copyableText: true,
    });
  }
  const attachments = [...keptAttachments, ...addedAttachments];
  if (attachments.length > 16) throw { code: "invalid_item", message: "an item may have at most 16 attachments" };
  const detail: EntryDetail = {
    id, title: input.title, kind: input.kind, username: input.username, url: input.url, notes: input.notes, favorite: input.favorite,
    hasPassword: input.password !== undefined ? input.password.length > 0 : Boolean(previous?.hasPassword),
    hasTotp: input.totpSecret !== undefined ? input.totpSecret.trim().length > 0 : Boolean(previous?.hasTotp),
    fields,
    card: input.kind === "card" && input.card ? previewCard(input.card, previous?.card) : input.kind === "card" ? previous?.card ?? null : null,
    identity: input.kind === "identity" && input.identity ? previewIdentity(input.identity, previous?.identity) : input.kind === "identity" ? previous?.identity ?? null : null,
    passkeys: previous?.passkeys ?? [],
    attachments,
    sshKey: previous?.sshKey ?? null,
    tags,
    revision,
  };
  activePreviewSlot().details.set(id, detail);
  const entry: VaultEntry = { id, title: input.title, kind: input.kind, username: input.username || undefined, url: input.url || undefined, favorite: input.favorite, revision, cardEnding: detail.card?.numberEnding ?? null, brand: detail.card?.brand || null, passkeys: detail.passkeys?.length ?? 0, attachments: detail.attachments?.length ?? 0, hasSshKey: Boolean(detail.sshKey), tags };
  recordPreviewVersion(entry, input, previous);
  previewEntries = [entry, ...previewEntries.filter((existing) => existing.id !== id)];
  syncActivePreviewEntries();
  return entry;
}

export function hasNativeBridge(): boolean {
  return Boolean(native());
}

/** The preview's sample invitation as a QR code, drawn as the app's `qr_of` (`src-tauri/src/qr.rs`) draws it. */
const PREVIEW_INVITATION_QR = {
  side: 37,
  path: "M4 4h7v1h-7zM12 4h2v1h-2zM16 4h1v1h-1zM18 4h2v1h-2zM21 4h1v1h-1zM26 4h7v1h-7zM4 5h1v1h-1zM10 5h1v1h-1zM14 5h2v1h-2zM17 5h1v1h-1zM19 5h1v1h-1zM21 5h2v1h-2zM24 5h1v1h-1zM26 5h1v1h-1zM32 5h1v1h-1zM4 6h1v1h-1zM6 6h3v1h-3zM10 6h1v1h-1zM12 6h1v1h-1zM20 6h3v1h-3zM26 6h1v1h-1zM28 6h3v1h-3zM32 6h1v1h-1zM4 7h1v1h-1zM6 7h3v1h-3zM10 7h1v1h-1zM12 7h4v1h-4zM17 7h1v1h-1zM19 7h4v1h-4zM24 7h1v1h-1zM26 7h1v1h-1zM28 7h3v1h-3zM32 7h1v1h-1zM4 8h1v1h-1zM6 8h3v1h-3zM10 8h1v1h-1zM13 8h7v1h-7zM21 8h1v1h-1zM23 8h2v1h-2zM26 8h1v1h-1zM28 8h3v1h-3zM32 8h1v1h-1zM4 9h1v1h-1zM10 9h1v1h-1zM12 9h1v1h-1zM15 9h3v1h-3zM22 9h1v1h-1zM26 9h1v1h-1zM32 9h1v1h-1zM4 10h7v1h-7zM12 10h1v1h-1zM14 10h1v1h-1zM16 10h1v1h-1zM18 10h1v1h-1zM20 10h1v1h-1zM22 10h1v1h-1zM24 10h1v1h-1zM26 10h7v1h-7zM12 11h3v1h-3zM16 11h1v1h-1zM20 11h2v1h-2zM24 11h1v1h-1zM5 12h1v1h-1zM7 12h1v1h-1zM9 12h6v1h-6zM20 12h2v1h-2zM25 12h3v1h-3zM29 12h2v1h-2zM32 12h1v1h-1zM8 13h1v1h-1zM11 13h4v1h-4zM16 13h4v1h-4zM24 13h1v1h-1zM26 13h2v1h-2zM30 13h2v1h-2zM4 14h1v1h-1zM6 14h1v1h-1zM9 14h4v1h-4zM15 14h4v1h-4zM24 14h1v1h-1zM26 14h1v1h-1zM29 14h3v1h-3zM4 15h4v1h-4zM9 15h1v1h-1zM12 15h2v1h-2zM15 15h1v1h-1zM18 15h2v1h-2zM21 15h1v1h-1zM23 15h3v1h-3zM28 15h2v1h-2zM5 16h1v1h-1zM8 16h1v1h-1zM10 16h2v1h-2zM13 16h1v1h-1zM16 16h1v1h-1zM18 16h1v1h-1zM20 16h1v1h-1zM22 16h2v1h-2zM25 16h2v1h-2zM30 16h3v1h-3zM4 17h1v1h-1zM7 17h2v1h-2zM11 17h2v1h-2zM14 17h1v1h-1zM16 17h3v1h-3zM20 17h1v1h-1zM22 17h1v1h-1zM24 17h1v1h-1zM26 17h2v1h-2zM30 17h3v1h-3zM5 18h2v1h-2zM8 18h1v1h-1zM10 18h4v1h-4zM15 18h1v1h-1zM19 18h1v1h-1zM25 18h3v1h-3zM31 18h2v1h-2zM5 19h1v1h-1zM8 19h1v1h-1zM11 19h3v1h-3zM15 19h2v1h-2zM18 19h1v1h-1zM20 19h3v1h-3zM25 19h1v1h-1zM27 19h3v1h-3zM32 19h1v1h-1zM4 20h3v1h-3zM8 20h1v1h-1zM10 20h1v1h-1zM13 20h2v1h-2zM22 20h1v1h-1zM24 20h1v1h-1zM27 20h6v1h-6zM5 21h3v1h-3zM9 21h1v1h-1zM11 21h3v1h-3zM15 21h1v1h-1zM19 21h3v1h-3zM23 21h1v1h-1zM29 21h1v1h-1zM31 21h1v1h-1zM4 22h1v1h-1zM6 22h2v1h-2zM9 22h3v1h-3zM13 22h3v1h-3zM17 22h1v1h-1zM19 22h2v1h-2zM22 22h1v1h-1zM25 22h2v1h-2zM31 22h2v1h-2zM6 23h1v1h-1zM8 23h1v1h-1zM11 23h3v1h-3zM15 23h3v1h-3zM22 23h2v1h-2zM25 23h1v1h-1zM28 23h1v1h-1zM30 23h1v1h-1zM32 23h1v1h-1zM4 24h1v1h-1zM7 24h1v1h-1zM9 24h3v1h-3zM13 24h1v1h-1zM16 24h1v1h-1zM19 24h1v1h-1zM23 24h10v1h-10zM12 25h3v1h-3zM16 25h2v1h-2zM19 25h2v1h-2zM23 25h2v1h-2zM28 25h1v1h-1zM30 25h1v1h-1zM32 25h1v1h-1zM4 26h7v1h-7zM12 26h2v1h-2zM16 26h2v1h-2zM19 26h3v1h-3zM23 26h2v1h-2zM26 26h1v1h-1zM28 26h1v1h-1zM31 26h2v1h-2zM4 27h1v1h-1zM10 27h1v1h-1zM12 27h3v1h-3zM17 27h5v1h-5zM23 27h2v1h-2zM28 27h3v1h-3zM4 28h1v1h-1zM6 28h3v1h-3zM10 28h1v1h-1zM14 28h2v1h-2zM18 28h2v1h-2zM24 28h8v1h-8zM4 29h1v1h-1zM6 29h3v1h-3zM10 29h1v1h-1zM12 29h1v1h-1zM14 29h3v1h-3zM18 29h3v1h-3zM25 29h1v1h-1zM29 29h2v1h-2zM32 29h1v1h-1zM4 30h1v1h-1zM6 30h3v1h-3zM10 30h1v1h-1zM13 30h1v1h-1zM15 30h4v1h-4zM21 30h1v1h-1zM25 30h2v1h-2zM32 30h1v1h-1zM4 31h1v1h-1zM10 31h1v1h-1zM12 31h2v1h-2zM15 31h2v1h-2zM18 31h2v1h-2zM23 31h1v1h-1zM25 31h2v1h-2zM28 31h1v1h-1zM30 31h3v1h-3zM4 32h7v1h-7zM14 32h3v1h-3zM20 32h2v1h-2zM23 32h4v1h-4z",
};

/**
 * The preview keeps the interface useful in a browser. Tauri injects the
 * command bridge in production; no secret is placed in this fallback data.
 */
/** The turn of the last call handing the time without activity over (lockWhenIdle). */
let handOverTurn = 0;

export const bridge: DesktopBridge = {
  async status() {
    const invoke = native();
    if (invoke) return String(await invoke("vault_status")) as "missing" | "locked" | "unlocked";
    return activePreviewSlot().status;
  },
  async listEntries() {
    const invoke = native();
    if (invoke) return (await invoke("list_entries")) as VaultEntry[];
    if (previewUnreadable) throw { code: "vault_error", message: "revision signature is invalid" };
    syncActivePreviewEntries();
    // A new list each time, as the shell's is: the window reloads what goes
    // with the items when the list changes.
    return [...previewEntries];
  },
  async passwordHealth() {
    const invoke = native();
    if (invoke) return (await invoke("password_health")) as PasswordHealth;
    // The preview keeps no password, so it answers with a sample: a short
    // password on the Wi-Fi login, and one shared by the two first logins.
    return { weak: [{ id: "5", reasons: ["too_short", "one_kind"] }], reused: [["1", "2"]] };
  },
  async checkBreachedPasswords() {
    const invoke = native();
    if (invoke) return (await invoke("check_breached_passwords")) as BreachCheckResult;
    const logins = previewEntries.filter((entry) => entry.kind === "login");
    const breached = previewAsks("breach")
      ? [{ id: "5", count: 4821 }]
      : [];
    return { breached, checkedLogins: logins.length, truncated: false };
  },
  async lock() {
    const invoke = native();
    if (invoke) { await invoke("lock_vault"); return; }
    previewPendingSshImport = null;
    previewPendingKdbx = null;
    previewImportChosen = null;
    for (const slot of previewSlots) {
      if (slot.status === "unlocked") slot.status = "locked";
    }
  },
  async lockWhenIdle(milliseconds) {
    const invoke = native();
    // Strictly monotonic integer turn ordering out-of-order IPC calls.
    handOverTurn += 1;
    if (invoke) await invoke("lock_when_idle", { milliseconds, turn: handOverTurn });
    // The preview has no native side: what it would have been handed is
    // kept where the window's tests can read it.
    else {
      const handed = globalThis as { osmHandedOver?: number | null; osmHandOvers?: number };
      handed.osmHandedOver = milliseconds;
      handed.osmHandOvers = (handed.osmHandOvers ?? 0) + 1;
    }
  },
  async unlock(password) {
    const invoke = native();
    if (invoke) await invoke("unlock_vault", { password });
    // The preview takes any password but these, which stand for what the
    // native side refuses: a wrong password, and a file that does not pass
    // the unlock's checks. A third unlocks a vault whose items cannot all be
    // read, as one with a revision changed in its file.
    else if (password === "wrong") throw { code: "invalid_credentials", message: "the password or recovery key is invalid" };
    else if (password === "damaged") throw { code: "vault_error", message: "cryptographic operation failed" };
    else {
      previewUnreadable = password === "unreadable";
      activePreviewSlot().status = "unlocked";
    }
  },
  async createVault(password) {
    const invoke = native();
    if (invoke) return String(await invoke("create_vault", { password }));
    if (password.length < 12) throw { code: "invalid_item", message: "use at least 12 characters for this device password" };
    activePreviewSlot().status = "unlocked";
    return "OSM-RK1-PREVIEW-NEW-VAULT-KEY";
  },
  async generatePassword(choice) {
    const invoke = native();
    if (invoke) return String(await invoke("generate_password", { choice }));
    return previewPassword(choice);
  },
  copyGenerated: (value) => nativeOnly("copy_generated", { value }),
  async copyInvitation(code) {
    const invoke = native();
    if (invoke) { await invoke("copy_invitation", { code }); return; }
    await navigator.clipboard?.writeText(code);
  },
  async copyTotp(id) {
    const invoke = native();
    if (invoke) await invoke("copy_totp", { id });
  },
  async currentTotp(id) {
    const invoke = native();
    if (invoke) return (await invoke("current_totp", { id })) as TotpCode;
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry || !previewDetail(entry).hasTotp) throw { code: "invalid_item", message: "item has no TOTP secret" };
    const now = Math.floor(Date.now() / 1000);
    const period = 30;
    const step = Math.floor(now / period);
    const code = String(((step * 2654435761) >>> 0) % 1_000_000).padStart(6, "0");
    return { code, period, remainingSeconds: period - (now % period) };
  },
  copyPassword: (id) => nativeOnly("copy_password", { id }),
  copyField: (id, name) => nativeOnly("copy_field", { id, name }),
  async getEntry(id) {
    const invoke = native();
    if (invoke) return (await invoke("get_entry", { id })) as EntryDetail;
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw new Error("not_found");
    return previewDetail(entry);
  },
  async createEntry(input) {
    const invoke = native();
    if (invoke) return (await invoke("create_entry", { input })) as VaultEntry;
    return savePreview(crypto.randomUUID(), input);
  },
  async updateEntry(id, expectedRevision, input) {
    const invoke = native();
    if (invoke) return (await invoke("update_entry", { id, expectedRevision, input })) as VaultEntry;
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw new Error("not_found");
    return savePreview(id, input, previewDetail(entry));
  },
  async removePasskey(id, expectedRevision, rpId, credentialId) {
    const invoke = native();
    if (invoke) return (await invoke("remove_passkey", { id, expectedRevision, rpId, credentialId })) as VaultEntry;
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw new Error("not_found");
    const detail = previewDetail(entry);
    const passkeys = (detail.passkeys ?? []).filter((passkey) => !(passkey.rpId === rpId && passkey.credentialId === credentialId));
    const revision = crypto.randomUUID();
    activePreviewSlot().details.set(id, { ...detail, passkeys, revision });
    const updated: VaultEntry = { ...entry, revision, passkeys: passkeys.length };
    previewEntries = previewEntries.map((existing) => existing.id === id ? updated : existing);
    syncActivePreviewEntries();
    return updated;
  },
  async pickPendingAttachment() {
    const invoke = native();
    if (invoke) return (await invoke("pick_pending_attachment")) as PendingAttachment | null;
    previewPendingCounter += 1;
    const token = `preview-pending-${previewPendingCounter}`;
    const staged: PendingAttachment = {
      token,
      filename: `draft-file-${previewPendingCounter}.txt`,
      size: 512,
    };
    previewPendingAttachments.set(token, staged);
    return staged;
  },
  async discardPendingAttachment(token) {
    const invoke = native();
    if (invoke) {
      await invoke("discard_pending_attachment", { token });
      return;
    }
    previewPendingAttachments.delete(token);
  },
  async clearPendingAttachments() {
    const invoke = native();
    if (invoke) {
      await invoke("clear_pending_attachments");
      return;
    }
    previewPendingAttachments.clear();
  },
  async attachFile(itemId, expectedRevision) {
    const invoke = native();
    if (invoke) return (await invoke("attach_file", { itemId, expectedRevision })) as AttachedResult | null;
    const entry = previewEntries.find((existing) => existing.id === itemId);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const detail = previewDetail(entry);
    const existing = detail.attachments ?? [];
    if (existing.length >= 16) throw { code: "invalid_item", message: "item already has the maximum of 16 attachments" };
    previewAttachCounter += 1;
    const id = previewAttachCounter.toString(16).padStart(32, "0");
    const attachment: AttachmentSummary = {
      id,
      filename: `sample-key-${previewAttachCounter}.txt`,
      mimeType: "text/plain",
      plaintextSize: 256,
      createdAt: Math.floor(Date.now() / 1000),
      availableLocally: true,
      pruned: false,
      copyableText: true,
    };
    const revision = crypto.randomUUID();
    const attachments = [...existing, attachment];
    activePreviewSlot().details.set(itemId, { ...detail, attachments, revision });
    previewEntries = previewEntries.map((row) => row.id === itemId ? { ...row, revision, attachments: attachments.length } : row);
    syncActivePreviewEntries();
    return { attachment, revision };
  },
  async saveAttachment(itemId, attachmentId) {
    const invoke = native();
    if (invoke) return (await invoke("save_attachment", { itemId, attachmentId })) as SavedAttachment | null;
    const entry = previewEntries.find((existing) => existing.id === itemId);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const attachment = (previewDetail(entry).attachments ?? []).find((a) => a.id === attachmentId);
    if (!attachment) throw { code: "not_found", message: "attachment not found" };
    if (!attachment.availableLocally) throw { code: "not_available", message: "this attachment is not stored on this device yet" };
    return { filename: attachment.filename, bytes: attachment.plaintextSize };
  },
  async copyAttachmentText(itemId, attachmentId) {
    const invoke = native();
    if (invoke) { await invoke("copy_attachment_text", { itemId, attachmentId }); return; }
    const entry = previewEntries.find((existing) => existing.id === itemId);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const attachment = (previewDetail(entry).attachments ?? []).find((a) => a.id === attachmentId);
    if (!attachment) throw { code: "not_found", message: "attachment not found" };
    if (!attachment.availableLocally) throw { code: "not_available", message: "this attachment is not stored on this device yet" };
    if (!attachment.copyableText) throw { code: "invalid_item", message: "attachment cannot be copied as text" };
  },
  async removeAttachment(itemId, expectedRevision, attachmentId) {
    const invoke = native();
    if (invoke) return String(await invoke("remove_attachment", { itemId, expectedRevision, attachmentId }));
    const entry = previewEntries.find((existing) => existing.id === itemId);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const detail = previewDetail(entry);
    const attachments = (detail.attachments ?? []).filter((a) => a.id !== attachmentId);
    const revision = crypto.randomUUID();
    activePreviewSlot().details.set(itemId, { ...detail, attachments, revision });
    previewEntries = previewEntries.map((row) => row.id === itemId ? { ...row, revision, attachments: attachments.length } : row);
    syncActivePreviewEntries();
    return revision;
  },
  async attachmentStorageBytes() {
    const invoke = native();
    if (invoke) return (await invoke("attachment_storage_bytes")) as AttachmentStorageInfo;
    const usedBytes = previewEntries.reduce((total, entry) => {
      const list = previewDetail(entry).attachments ?? [];
      return total + list.reduce((sum, a) => sum + (a.availableLocally ? a.plaintextSize : 0), 0);
    }, 0);
    return { usedBytes, maxBytes: 512 * 1024 * 1024, maxFileBytes: 10 * 1024 * 1024 };
  },
  async deleteEntry(id, expectedRevision) {
    const invoke = native();
    if (invoke) { await invoke("delete_entry", { id, expectedRevision }); return; }
    const gone = previewEntries.find((existing) => existing.id === id);
    if (!gone) throw new Error("not_found");
    previewEntries = previewEntries.filter((existing) => existing.id !== id);
    syncActivePreviewEntries();
    previewDeleted = [gone, ...previewDeleted];
    previewDeletedAt.set(id, Math.floor(Date.now() / 1000));
  },
  // Conflicts only arise from revisions received from another device, so
  // the browser preview has one only when its address asks (`?conflict`).
  async listVersions(id) {
    const invoke = native();
    if (invoke) return (await invoke("list_versions", { id })) as VersionSummary[];
    if (previewEntries.find((entry) => entry.id === id)?.conflict) return previewConflict;
    throw new Error("preview");
  },
  // Held changes come from other devices too; the preview has them only
  // when its address asks (`?held`).
  async listHeld() {
    const invoke = native();
    return invoke ? ((await invoke("list_held")) as HeldChange[]) : previewHeld;
  },
  async acceptHeld(revision) {
    const invoke = native();
    if (invoke) { await invoke("accept_held", { revision }); return; }
    const change = previewHeld.find((held) => held.revision === revision);
    if (!change) throw Object.assign(new Error("not_found"), { code: "not_found" });
    previewHeld = previewHeld.filter((held) => held !== change);
    if (change.change === "new") previewEntries = [...previewEntries, { id: crypto.randomUUID(), title: change.title, kind: "login", username: change.username, url: change.url, favorite: false }];
  },
  async discardHeld(revision) {
    const invoke = native();
    if (invoke) { await invoke("discard_held", { revision }); return; }
    if (!previewHeld.some((held) => held.revision === revision)) throw Object.assign(new Error("not_found"), { code: "not_found" });
    previewHeld = previewHeld.filter((held) => held.revision !== revision);
  },
  async syncStatus() {
    const invoke = native();
    if (invoke) return (await invoke("sync_status")) as SyncStatus;
    return previewHasDevices() ? { state: "idle", devices: 1, pending: 0, replaced: [] } : { state: "local", devices: 0, pending: 0, replaced: [] };
  },
  async devices() {
    const invoke = native();
    if (invoke) return (await invoke("devices")) as DevicesInfo;
    // `?devices&keystore-refused`: the keystore did not give this device its network key.
    if (previewHasDevices() && previewAsks("keystore-refused")) return { setup: "keystore_unavailable", members: [], epoch: 0, quorum: 0 };
    // `?devices&control-missing`: the vault's control plane is not on this device.
    if (previewHasDevices() && previewAsks("control-missing")) return { setup: "control_missing", members: [], epoch: 0, quorum: 0 };
    if (!previewHasDevices()) return { setup: "none", members: [], epoch: 0, quorum: 0 };
    const members = (previewAsks("without-vote") ? previewDevices.members.map((member) => ({ ...member, votes: !member.votes, leader: !member.leader })) : previewDevices.members)
      .map((member) => previewAsks("classical-pq") && !member.thisDevice ? { ...member, pqReady: false } : member)
      // `?cut-off`: a voter that a change no device signed took out of the membership.
      .concat(previewAsks("cut-off") ? [{ id: "77c0ffee77c0ffee", thisDevice: false, leader: false, votes: true, addresses: [], cutOff: true, pqReady: true }] : []);
    return { ...previewDevices, members, epoch: previewEpoch, epochPq: previewEpochPq, relay: previewRelay };
  },
  // The preview's relay is sample data: no connection is made.
  async setRelay(code) {
    const invoke = native();
    if (invoke) { await invoke("set_relay", { code }); return; }
    if (code !== null && !code.trim().startsWith("OSM-RELAY1-")) throw Object.assign(new Error("invalid_relay_code"), { code: "invalid_relay_code" });
    previewRelay = code === null ? null : { address: "relay.example:47830", connected: true };
  },
  foundControlPlane: () => nativeOnly("found_control_plane"),
  removeDevice: (device) => nativeOnly("remove_device", { device }),
  cancelEnrollment: () => nativeOnly("cancel_enrollment"),
  async rotateVaultKey() {
    const invoke = native();
    if (invoke) return (await invoke("rotate_vault_key")) as number;
    previewEpoch += 1;
    previewEpochPq = previewAsks("classical-pq") ? "classical" : "hybrid";
    return previewEpoch;
  },
  recoverVault: (password) => nativeOnly("recover_vault", { password }),
  async startupProblem() {
    const invoke = native();
    return invoke ? ((await invoke("startup_problem")) as string | null) : null;
  },
  async vaultProblem() {
    const invoke = native();
    return invoke ? ((await invoke("vault_problem")) as string | null) : null;
  },
  putUnreadableAway: () => nativeOnly("put_unreadable_away"),
  saveBackup: () => nativeOnly("save_backup"),
  async verifyBackup(recoveryKey) {
    const invoke = native();
    if (invoke) return (await invoke("verify_backup", { recoveryKey: recoveryKey ?? null })) as VerifiedBackup | null;
    const trimmed = recoveryKey?.trim() ?? "";
    if (trimmed && !trimmed.startsWith("OSM-RK1-")) {
      throw { code: "invalid_recovery_key", message: "invalid recovery key format" };
    }
    if (trimmed === "OSM-RK1-WRONG") {
      throw { code: "invalid_credentials", message: "the password or recovery key is invalid" };
    }
    return {
      filename: "Open Secret Manager backup 2026-12-15.osmbackup",
      formatVersion: 5,
      items: previewEntries.length,
      revisions: previewEntries.length * 2,
      held: 0,
      attachments: 2,
      matchesActiveVault: trimmed !== "OSM-RK1-OTHER",
    };
  },
  async exportFidoCxf(currentPassword, includePasskeys) {
    const invoke = native();
    if (invoke) return (await invoke("export_fido_cxf", { currentPassword, includePasskeys })) as ExportedCxf | null;
    if (currentPassword === "wrong") throw { code: "invalid_credentials", message: "the password or recovery key is invalid" };
    if (currentPassword === "exists") throw { code: "exists", message: "a file of that name is already there" };
    const logins = previewEntries.filter((entry) => entry.kind === "login").length;
    const notes = previewEntries.filter((entry) => entry.kind === "secure_note").length;
    const cards = previewEntries.filter((entry) => entry.kind === "card").length;
    const identities = previewEntries.filter((entry) => entry.kind === "identity").length;
    const totalPasskeys = previewEntries.reduce((sum, entry) => sum + (entry.passkeys ?? 0), 0);
    return {
      path: "Open Secret Manager preview.cxf.json",
      items: previewEntries.length,
      logins,
      notes,
      cards,
      identities,
      passkeys: includePasskeys ? totalPasskeys : 0,
      skippedPasskeys: includePasskeys ? 0 : totalPasskeys,
    };
  },
  /** The preview's last backup was 45 days ago with `?backup-due`, there is none with `?no-backup`, and it is recent otherwise. */
  async backupAge() {
    const invoke = native();
    if (invoke) return (await invoke("backup_age")) as BackupAge;
    if (previewAsks("no-backup")) return { days: null, due: true, device: null };
    return previewAsks("backup-due") ? { days: 45, due: true, device: null } : { days: 2, due: false, device: null };
  },
  chooseBackup: () => nativeOnly("choose_backup"),
  restoreBackup: (recoveryKey, password) => nativeOnly("restore_backup", { recoveryKey, password }),
  resetPassword: (recoveryKey, newPassword) => nativeOnly("reset_password", { recoveryKey, newPassword }),
  /** The preview, whose unlock takes any password, takes any current one, and keeps nothing. */
  async changePassword(currentPassword, newPassword) {
    const invoke = native();
    if (invoke) { await invoke("change_password", { currentPassword, newPassword }); return; }
    if (newPassword.length < 12) throw Object.assign(new Error("use at least 12 characters for this device password"), { code: "invalid_item" });
    previewBiometric = { ...previewBiometric, enabled: false };
  },
  resetDevice: () => nativeOnly("reset_device"),
  leaveVault: (password) => nativeOnly("leave_vault", { password }),
  async recoveryStatus() {
    const invoke = native();
    return invoke ? Boolean(await invoke("recovery_status")) : true;
  },
  /** The preview shows a sample, until confirmed, with `?recovery-key`: not a key of any vault. */
  async pendingRecoveryKey() {
    const invoke = native();
    if (invoke) return (await invoke("pending_recovery_key")) as string | null;
    return previewAsks("recovery-key") && !previewRecoveryConfirmed ? "OSM-RK1-PREVIEW-SAMPLE-NOT-A-REAL-KEY" : null;
  },
  async confirmRecoveryKey() {
    const invoke = native();
    if (invoke) await invoke("confirm_recovery_key");
    else previewRecoveryConfirmed = true;
  },
  /** The preview says so, until confirmed, with `?rows-changed`. */
  async rowsChanged() {
    const invoke = native();
    return invoke ? Boolean(await invoke("rows_changed")) : !previewRowsConfirmed && previewAsks("rows-changed");
  },
  /** The preview says so with `?rows-unchecked`. */
  async rowsUnchecked() {
    const invoke = native();
    return invoke ? Boolean(await invoke("rows_unchecked")) : previewAsks("rows-unchecked");
  },
  async confirmRowsChanged() {
    const invoke = native();
    if (invoke) await invoke("confirm_rows_changed");
    else previewRowsConfirmed = true;
  },
  enableRecovery: (recoveryKey) => nativeOnly("enable_recovery", { recoveryKey }),
  syncNow: () => nativeOnly("sync_now"),
  async listArchives() {
    const invoke = native();
    return invoke ? ((await invoke("list_archives")) as ArchiveInfo[]) : [];
  },
  openArchive: (name, password) => nativeOnly("open_archive", { name, password }),
  copyFromArchive: (id) => nativeOnly("copy_from_archive", { id }),
  async closeArchive() {
    const invoke = native();
    if (invoke) await invoke("close_archive");
  },
  deleteArchive: (name) => nativeOnly("delete_archive", { name }),
  // Requests come from a browser through the native shell; the preview
  // has one only when its address asks (`?login-fill`, `?card-fill`,
  // `?passkey-create`, `?passkey-get`).
  async fillRequest() {
    const invoke = native();
    return invoke
      ? ((await invoke("fill_request")) as FillAsked | null)
      : enrichPreviewFill(previewLoginFill ?? previewSaveLogin ?? previewCardFill ?? previewIdentityFill ?? previewPasskey);
  },
  async approveFill(requestId, itemId, session, slotId) {
    const invoke = native();
    if (invoke) return Boolean(await invoke("approve_fill", { requestId, itemId, session, slotId: slotId ?? null }));
    if (!previewLoginFill) throw new Error("preview");
    const enriched = enrichPreviewFill(previewLoginFill);
    const chosen = enriched?.logins.find((candidate) => candidate.id === itemId && (!slotId || candidate.slotId === slotId));
    previewLoginFill = null;
    return Boolean(chosen?.hasTotp && previewSettings.copyTotpOnFill);
  },
  async approveFillOther(requestId, itemId, session, slotId) {
    const invoke = native();
    if (invoke) return Boolean(await invoke("approve_fill_other", { requestId, itemId, session, slotId: slotId ?? null }));
    if (!previewLoginFill) throw new Error("preview");
    const chosen = previewLoginFill.otherLogins?.find((candidate) => candidate.id === itemId);
    previewLoginFill = null;
    return Boolean(chosen?.hasTotp && previewSettings.copyTotpOnFill);
  },
  async approveNewLogin(requestId, session, title, username, password, slotId) {
    const invoke = native();
    if (invoke) return (await invoke("approve_new_login", { requestId, session, title, username, password, slotId: slotId ?? null })) as string;
    if (!previewLoginFill) throw new Error("preview");
    const origin = previewLoginFill.origin;
    const prevSlotId = previewActiveSlotId;
    const target = slotId ? previewSlots.find((s) => s.slotId === slotId) : activePreviewSlot();
    if (!target || target.status !== "unlocked") throw { code: "locked" };
    loadActivePreviewSlot(target);
    const created = await this.createEntry({ title, kind: "login", username, password, url: origin, notes: "", favorite: false });
    const prev = previewSlots.find((s) => s.slotId === prevSlotId);
    if (prev) loadActivePreviewSlot(prev);
    previewLoginFill = null;
    return created.id;
  },
  async approveUpdatePassword(requestId, itemId, session, password, slotId) {
    const invoke = native();
    if (invoke) { await invoke("approve_update_password", { requestId, itemId, session, password, slotId: slotId ?? null }); return; }
    if (!previewLoginFill) throw new Error("preview");
    const targetSlot = slotId ? previewSlots.find((s) => s.slotId === slotId) : activePreviewSlot();
    const target = targetSlot?.entries.find((entry) => entry.id === itemId);
    if (!target) throw { code: "not_for_this_page" };
    previewLoginFill = null;
  },
  async approveSaveNew(requestId, session, title, username, slotId) {
    const invoke = native();
    if (invoke) return (await invoke("approve_save_new", { requestId, session, title, username, slotId: slotId ?? null })) as string;
    if (!previewSaveLogin) throw new Error("preview");
    const origin = previewSaveLogin.origin;
    const prevSlotId = previewActiveSlotId;
    const target = slotId ? previewSlots.find((s) => s.slotId === slotId) : activePreviewSlot();
    if (!target || target.status !== "unlocked") throw { code: "locked" };
    loadActivePreviewSlot(target);
    const created = await this.createEntry({ title, kind: "login", username, password: "captured-preview-password", url: origin, notes: "", favorite: false });
    const prev = previewSlots.find((s) => s.slotId === prevSlotId);
    if (prev) loadActivePreviewSlot(prev);
    previewSaveLogin = null;
    return created.id;
  },
  async approveSaveUpdate(requestId, itemId, session, slotId) {
    const invoke = native();
    if (invoke) { await invoke("approve_save_update", { requestId, itemId, session, slotId: slotId ?? null }); return; }
    if (!previewSaveLogin) throw new Error("preview");
    const targetSlot = slotId ? previewSlots.find((s) => s.slotId === slotId) : activePreviewSlot();
    const target = targetSlot?.entries.find((entry) => entry.id === itemId);
    if (!target) throw { code: "not_for_this_page" };
    previewSaveLogin = null;
  },
  async approveCard(requestId, itemId, session, slotId) {
    const invoke = native();
    if (invoke) { await invoke("approve_card", { requestId, itemId, session, slotId: slotId ?? null }); return; }
    previewCardFill = null;
  },
  async approveIdentity(requestId, itemId, session, slotId) {
    const invoke = native();
    if (invoke) { await invoke("approve_identity", { requestId, itemId, session, slotId: slotId ?? null }); return; }
    previewIdentityFill = null;
  },
  async approvePasskey(requestId, session, choice) {
    const invoke = native();
    if (invoke) {
      await invoke("approve_passkey", {
        requestId,
        session: choice.session ?? session,
        into: choice.into ?? null,
        itemId: choice.itemId ?? null,
        credentialId: choice.credentialId ?? null,
        password: choice.password ?? null,
        ownerCheck: Boolean(choice.ownerCheck),
        slotId: choice.slotId ?? null,
      });
      return;
    }
    // The preview's device password is anything but empty; a site that asks
    // to verify the owner gets nothing without it or the system's check.
    if (previewPasskey?.passkey?.verification !== "discouraged" && !choice.ownerCheck && !choice.password) throw { code: "not_verified" };
    if (choice.password === "wrong") throw { code: "wrong_password" };
    previewPasskey = null;
  },
  async listVaultSlots() {
    const invoke = native();
    if (invoke) return (await invoke("list_vault_slots")) as VaultSlotSummary[];
    return previewSlotSummaries();
  },
  async selectVaultSlot(slotId) {
    const invoke = native();
    if (invoke) return (await invoke("select_vault_slot", { slotId })) as VaultSlotSummary[];
    syncActivePreviewEntries();
    const target = previewSlots.find((slot) => slot.slotId === slotId);
    if (!target) throw { code: "not_found", message: "vault slot not found" };
    loadActivePreviewSlot(target);
    return previewSlotSummaries();
  },
  async createVaultSlot(name, badgeColor) {
    const invoke = native();
    if (invoke) return (await invoke("create_vault_slot", { name, badgeColor: badgeColor ?? null })) as VaultSlotSummary;
    syncActivePreviewEntries();
    const trimmed = name.trim();
    if (!trimmed) throw { code: "invalid_item", message: "vault name cannot be empty" };
    if (previewSlots.length >= 8) throw { code: "invalid_item", message: "at most 8 vaults can be configured on one device" };
    previewSlotCounter += 1;
    const slotId = `slot${previewSlotCounter.toString(16).padStart(12, "0")}`;
    const color = badgeColor && PREVIEW_SLOT_COLORS.includes(badgeColor as (typeof PREVIEW_SLOT_COLORS)[number])
      ? badgeColor
      : PREVIEW_SLOT_COLORS[previewSlots.length % PREVIEW_SLOT_COLORS.length];
    const created: PreviewSlot = {
      slotId,
      name: trimmed,
      badgeColor: color,
      order: previewSlots.length,
      status: "missing",
      entries: [],
      details: new Map(),
    };
    previewSlots = [...previewSlots, created];
    loadActivePreviewSlot(created);
    return previewSlotSummaries().find((slot) => slot.slotId === slotId)!;
  },
  async renameVaultSlot(slotId, name, badgeColor) {
    const invoke = native();
    if (invoke) return (await invoke("rename_vault_slot", { slotId, name, badgeColor: badgeColor ?? null })) as VaultSlotSummary;
    const trimmed = name.trim();
    if (!trimmed) throw { code: "invalid_item", message: "vault name cannot be empty" };
    const slot = previewSlots.find((candidate) => candidate.slotId === slotId);
    if (!slot) throw { code: "not_found", message: "vault slot not found" };
    slot.name = trimmed;
    if (badgeColor) slot.badgeColor = badgeColor;
    return previewSlotSummaries().find((candidate) => candidate.slotId === slotId)!;
  },
  async removeVaultSlot(slotId, keepArchive) {
    const invoke = native();
    if (invoke) return (await invoke("remove_vault_slot", { slotId, keepArchive })) as VaultSlotSummary[];
    syncActivePreviewEntries();
    if (previewSlots.length <= 1) throw { code: "invalid_item", message: "cannot remove the last remaining vault" };
    const remaining = previewSlots.filter((slot) => slot.slotId !== slotId);
    if (remaining.length === previewSlots.length) throw { code: "not_found", message: "vault slot not found" };
    previewSlots = remaining.map((slot, index) => ({ ...slot, order: index }));
    if (previewActiveSlotId === slotId) {
      loadActivePreviewSlot(previewSlots[0]);
    }
    return previewSlotSummaries();
  },
  async lockVaultSlot(slotId) {
    const invoke = native();
    if (invoke) return (await invoke("lock_vault_slot", { slotId })) as VaultSlotSummary[];
    const slot = previewSlots.find((candidate) => candidate.slotId === slotId);
    if (!slot) throw { code: "not_found", message: "vault slot not found" };
    if (slot.status === "unlocked") slot.status = "locked";
    return previewSlotSummaries();
  },
  async lockAllVaults() {
    const invoke = native();
    if (invoke) return (await invoke("lock_all_vaults")) as VaultSlotSummary[];
    for (const slot of previewSlots) {
      if (slot.status === "unlocked") slot.status = "locked";
    }
    return previewSlotSummaries();
  },
  async copyOrMoveItemToVault(sourceSlotId, destSlotId, itemId, expectedRevision, moveItem) {
    const invoke = native();
    if (invoke) {
      return (await invoke("copy_or_move_item_to_vault", {
        sourceSlotId,
        destSlotId,
        itemId,
        expectedRevision,
        moveItem,
      })) as TransferItemResult;
    }
    syncActivePreviewEntries();
    if (sourceSlotId === destSlotId) throw { code: "invalid_item", message: "choose a different destination vault" };
    const src = previewSlots.find((s) => s.slotId === sourceSlotId);
    const dst = previewSlots.find((s) => s.slotId === destSlotId);
    if (!src || !dst) throw { code: "not_found", message: "vault slot not found" };
    if (src.status !== "unlocked" || dst.status !== "unlocked") throw { code: "locked", message: "unlock both vaults first" };
    const entry = src.entries.find((candidate) => candidate.id === itemId);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const prevActive = activePreviewSlot();
    loadActivePreviewSlot(src);
    const detail = previewDetail(entry);
    loadActivePreviewSlot(prevActive);
    const destItemId = crypto.randomUUID();
    const revision = crypto.randomUUID();
    const copiedEntry: VaultEntry = { ...entry, id: destItemId, revision };
    const copiedDetail: EntryDetail = { ...detail, id: destItemId, revision };
    dst.entries = [copiedEntry, ...dst.entries];
    dst.details.set(destItemId, copiedDetail);
    if (moveItem) {
      src.entries = src.entries.filter((candidate) => candidate.id !== itemId);
      src.details.delete(itemId);
      if (previewActiveSlotId === src.slotId) previewEntries = src.entries;
    }
    if (previewActiveSlotId === dst.slotId) previewEntries = dst.entries;
    return { destSlotId, destItemId, moved: moveItem };
  },
  async useBrowserPasskey(requestId) {
    const invoke = native();
    if (invoke) { await invoke("use_browser_passkey", { requestId }); return; }
    previewPasskey = null;
  },
  async denyFill(requestId) {
    const invoke = native();
    if (invoke) { await invoke("deny_fill", { requestId }); return; }
    if (previewLoginFill) { previewLoginFill = null; return; }
    if (previewSaveLogin) { previewSaveLogin = null; return; }
    if (previewCardFill) { previewCardFill = null; return; }
    if (previewIdentityFill) { previewIdentityFill = null; return; }
    if (previewPasskey) { previewPasskey = null; return; }
    throw new Error("preview");
  },
  async browserStatus() {
    const invoke = native();
    if (invoke) return (await invoke("browser_status")) as BrowserStatus;
    return { supported: false, listening: false, problem: null, host: null, temporaryPlace: false, browsers: [] };
  },
  connectBrowser: (browser) => nativeOnly("connect_browser", { browser }),
  disconnectBrowser: (browser) => nativeOnly("disconnect_browser", { browser }),
  /** With `?devices`, a sample invitation that pairs nothing. */
  async startInvite(votes, away) {
    if (native() || !previewHasDevices()) return nativeOnly("start_invite", { votes, away: away ?? false });
    return { code: "OSM-PAIR1-PREVIEW-SAMPLE-NOT-AN-INVITATION", expiresAt: Date.now() + 15 * 60_000, qr: PREVIEW_INVITATION_QR };
  },
  confirmInvite: (accept) => nativeOnly("confirm_invite", { accept }),
  async cancelInvite() {
    if (native() || !previewHasDevices()) await nativeOnly("cancel_invite");
  },
  joinStart: (code) => nativeOnly("join_start", { code }),
  joinFinish: (password) => nativeOnly("join_finish", { password: password ?? null }),
  cancelJoin: () => nativeOnly("cancel_join"),
  // The preview keeps no history but the item as it is now.
  async itemHistory(id) {
    const invoke = native();
    if (invoke) return (await invoke("item_history", { id })) as HistoryEntry[];
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw new Error("not_found");
    return previewVersions(entry).map((saved) => saved.version);
  },
  async deletedEntries() {
    const invoke = native();
    if (invoke) return (await invoke("deleted_entries")) as DeletedEntry[];
    return previewDeleted.map((entry) => ({ id: entry.id, title: entry.title, kind: entry.kind, username: entry.username ?? "", url: entry.url ?? "", last: entry.revision ?? "preview", heads: ["preview-deletion"], device: "preview", thisDevice: true, deletedAt: previewDeletedAt.get(entry.id) ?? null }));
  },
  async restoreEntry(id, revision, heads) {
    const invoke = native();
    if (invoke) return (await invoke("restore_entry", { id, revision, heads })) as VaultEntry;
    const deleted = previewDeleted.find((gone) => gone.id === id);
    const current = deleted ?? previewEntries.find((existing) => existing.id === id);
    if (!current) throw new Error("not_found");
    const earlier = previewVersions(current).find((saved) => saved.version.revision === revision);
    const restored = deleted ?? { ...(earlier?.entry ?? current), revision: crypto.randomUUID() };
    if (!deleted && earlier) {
      const versions = previewVersions(current).map((saved) => ({ ...saved, version: { ...saved.version, current: false } }));
      const changed = [current.title !== restored.title ? "title" : "", current.username !== restored.username ? "username" : "", current.url !== restored.url ? "website" : ""].filter(Boolean);
      previewHistory.set(id, [{ version: { ...earlier.version, revision: restored.revision ?? "", current: true, first: false, changed, savedAt: Math.floor(Date.now() / 1000) }, entry: restored }, ...versions]);
      previewDetails.delete(id);
    }
    previewDeleted = previewDeleted.filter((gone) => gone.id !== id);
    previewEntries = [restored, ...previewEntries.filter((existing) => existing.id !== id)];
    return restored;
  },
  async dismissDeletedEntry(id, heads) {
    const invoke = native();
    if (invoke) { await invoke("dismiss_deleted_entry", { id, heads }); return; }
    if (!previewDeleted.some((gone) => gone.id === id)) throw new Error("not_found");
    previewDeleted = previewDeleted.filter((gone) => gone.id !== id);
    previewDeletedAt.delete(id);
  },
  async emptyTrash() {
    const invoke = native();
    if (invoke) return (await invoke("empty_trash")) as number;
    const count = previewDeleted.length;
    previewDeleted = [];
    previewDeletedAt.clear();
    return count;
  },
  // The preview's import is sample data: no file is read.
  async chooseImport(format) {
    const invoke = native();
    if (invoke) return (await invoke("choose_import", { format })) as ImportSummary | null;
    previewPendingKdbx = null;
    previewImportChosen = "plain";
    return previewImport;
  },
  async chooseKdbxImport() {
    const invoke = native();
    if (invoke) return (await invoke("choose_kdbx_import")) as string | null;
    previewImportChosen = null;
    previewPendingKdbx = { file: "sample-vault.kdbx", keyfile: null };
    return previewPendingKdbx.file;
  },
  async chooseKdbxKeyfile() {
    const invoke = native();
    if (invoke) return (await invoke("choose_kdbx_keyfile")) as string | null;
    if (!previewPendingKdbx) throw { code: "no_import", message: "choose a KeePass database first" };
    previewPendingKdbx = { ...previewPendingKdbx, keyfile: "sample.keyx" };
    return previewPendingKdbx.keyfile;
  },
  async clearKdbxKeyfile() {
    const invoke = native();
    if (invoke) { await invoke("clear_kdbx_keyfile"); return; }
    if (previewPendingKdbx) previewPendingKdbx = { ...previewPendingKdbx, keyfile: null };
  },
  async unlockKdbxImport(password) {
    const invoke = native();
    if (invoke) return (await invoke("unlock_kdbx_import", { password })) as ImportSummary;
    if (!previewPendingKdbx) throw { code: "no_import", message: "choose a KeePass database first" };
    if (!password && !previewPendingKdbx.keyfile) {
      throw { code: "invalid_import", message: "enter the database password or choose a key file" };
    }
    if (password !== "kdbx-pass") {
      throw { code: "invalid_import", message: "wrong password, key file, or tampered KDBX database" };
    }
    previewPendingKdbx = null;
    previewImportChosen = "kdbx";
    return previewKdbxSummary;
  },
  async confirmImport() {
    const invoke = native();
    if (invoke) return (await invoke("confirm_import")) as number;
    if (!previewImportChosen) throw new Error("no_import");
    const kind = previewImportChosen;
    previewImportChosen = null;
    if (kind === "kdbx") {
      previewEntries = [
        ...previewEntries,
        { id: crypto.randomUUID(), title: "KeePass GitHub", kind: "login", username: "alice", url: "https://github.com", favorite: false, attachments: 1, tags: ["Personal", "dev"] },
        { id: crypto.randomUUID(), title: "KeePass AWS", kind: "login", username: "root@example.com", url: "https://console.aws.amazon.com", favorite: false, tags: ["Personal"] },
        { id: crypto.randomUUID(), title: "Safe Combination", kind: "secure_note", favorite: false, tags: ["Personal"] },
      ];
      syncActivePreviewEntries();
      return previewKdbxSummary.items;
    }
    previewEntries = [...previewEntries, { id: crypto.randomUUID(), title: "Sample import one", kind: "login", username: "sample", url: "one.example", favorite: false }, { id: crypto.randomUUID(), title: "Sample import two", kind: "login", username: "sample", url: "two.example", favorite: false }];
    syncActivePreviewEntries();
    return previewImport.items;
  },
  async cancelImport() {
    const invoke = native();
    if (invoke) await invoke("cancel_import");
    previewImportChosen = null;
    previewPendingKdbx = null;
  },
  async settings() {
    const invoke = native();
    return invoke ? ((await invoke("settings")) as Settings) : previewSettings;
  },
  async setAutoLock(minutes) {
    const invoke = native();
    if (invoke) return (await invoke("set_auto_lock", { minutes })) as Settings;
    previewSettings = { ...previewSettings, autoLockMinutes: minutes };
    return previewSettings;
  },
  async setGenerator(choice) {
    const invoke = native();
    if (invoke) return (await invoke("set_generator", { choice })) as Settings;
    previewSettings = { ...previewSettings, generator: choice };
    return previewSettings;
  },
  async setCopyTotpOnFill(enabled) {
    const invoke = native();
    if (invoke) return (await invoke("set_copy_totp_on_fill", { enabled })) as Settings;
    previewSettings = { ...previewSettings, copyTotpOnFill: enabled };
    return previewSettings;
  },
  async setCheckUpdatesPeriodically(enabled) {
    const invoke = native();
    if (invoke) return (await invoke("set_check_updates_periodically", { enabled })) as Settings;
    previewSettings = { ...previewSettings, checkUpdatesPeriodically: enabled };
    return previewSettings;
  },
  async biometricUnlockStatus() {
    const invoke = native();
    if (invoke) return (await invoke("biometric_unlock_status")) as BiometricUnlockStatus;
    return { ...previewBiometric };
  },
  async enableBiometricUnlock(password) {
    const invoke = native();
    if (invoke) return (await invoke("enable_biometric_unlock", { password })) as BiometricUnlockStatus;
    if (!previewBiometric.available) throw { code: "biometric_unavailable", message: "biometric unlock is not available on this computer" };
    if (password === "wrong") throw { code: "invalid_credentials", message: "the password or recovery key is invalid" };
    previewBiometric = { ...previewBiometric, enabled: true };
    return { ...previewBiometric };
  },
  async disableBiometricUnlock() {
    const invoke = native();
    if (invoke) return (await invoke("disable_biometric_unlock")) as BiometricUnlockStatus;
    previewBiometric = { ...previewBiometric, enabled: false };
    return { ...previewBiometric };
  },
  async unlockWithBiometrics() {
    const invoke = native();
    if (invoke) { await invoke("unlock_with_biometrics"); return; }
    if (!previewBiometric.available) throw { code: "biometric_unavailable", message: "biometric unlock is not available on this computer" };
    if (!previewBiometric.enabled) throw { code: "biometric_disabled", message: `${previewBiometric.label ?? "Biometric"} unlock is not enabled for this vault` };
    if (previewAsks("biometric-cancelled")) throw { code: "biometric_cancelled", message: `${previewBiometric.label ?? "Biometric"} was cancelled` };
    if (previewAsks("biometric-invalidated")) {
      previewBiometric = { ...previewBiometric, enabled: false };
      throw { code: "biometric_invalidated", message: `enrolled biometrics changed · unlock with your vault password to turn ${previewBiometric.label ?? "biometric"} back on` };
    }
    previewUnreadable = false;
  },
  async appVersion() {
    const invoke = native();
    return invoke ? String(await invoke("app_version")) : "0.3.0";
  },
  async checkForUpdates() {
    const invoke = native();
    if (invoke) return (await invoke("check_for_updates")) as UpdateCheck;
    if (previewAsks("update-homebrew")) {
      return {
        current: "0.3.0",
        latest: "0.4.0",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0",
        publishedAt: "2026-12-12",
        verified2of2: true,
        artifactName: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
        artifactSha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
        artifactSize: 10634365,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        verificationNote: null,
        installSource: "homebrew_cask",
        packageManagerCommand: "brew upgrade --cask open-secret-manager",
      };
    }
    if (previewAsks("update-flatpak")) {
      return {
        current: "0.3.0",
        latest: "0.4.0",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0",
        publishedAt: "2026-12-12",
        verified2of2: true,
        artifactName: null,
        artifactSha256: null,
        artifactSize: null,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        verificationNote: null,
        installSource: "flatpak",
        packageManagerCommand: "flatpak update org.opensecretmanager.desktop",
      };
    }
    if (previewAsks("update-appimage")) {
      return {
        current: "0.3.0",
        latest: "0.4.0",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0",
        publishedAt: "2026-12-12",
        verified2of2: true,
        artifactName: "Open-Secret-Manager-0.4.0-linux-amd64.AppImage",
        artifactSha256: "7f757e07b1e59400a94cf817e29ca9e77cafc94b97e55b9e607fa6d34f6583f2",
        artifactSize: 14200000,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        verificationNote: null,
        installSource: "app_image",
        packageManagerCommand: null,
      };
    }
    if (previewAsks("update-winget")) {
      return {
        current: "0.3.0",
        latest: "0.4.0",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0",
        publishedAt: "2026-12-12",
        verified2of2: true,
        artifactName: "Open-Secret-Manager-0.4.0-windows-x64-setup.exe",
        artifactSha256: "06c739364a0c258d87f2290caee279e08b51c4edc5b0aec9b5ae328d8fe95659",
        artifactSize: 9800000,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        verificationNote: null,
        installSource: "winget",
        packageManagerCommand: "winget upgrade --id tksuns12.OpenSecretManager",
      };
    }
    if (previewAsks("update-verified")) {
      return {
        current: "0.3.0",
        latest: "0.4.0",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0",
        publishedAt: "2026-12-12",
        verified2of2: true,
        artifactName: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
        artifactSha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
        artifactSize: 10634365,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        verificationNote: null,
        installSource: "standalone",
        packageManagerCommand: null,
      };
    }
    if (previewAsks("update-available")) {
      return {
        current: "0.3.0",
        latest: "0.3.1",
        available: true,
        releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.3.1",
        publishedAt: "2026-12-10",
        verified2of2: false,
        artifactName: null,
        artifactSha256: null,
        artifactSize: null,
        manifestKeyId: null,
        rekorLogIndex: null,
        verificationNote: "This release does not include a 2-of-2 signed manifest yet; verify and download from the GitHub release page.",
        installSource: "standalone",
        packageManagerCommand: null,
      };
    }
    return {
      current: "0.3.0",
      latest: "0.3.0",
      available: false,
      releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.3.0",
      publishedAt: "2026-12-09",
      verified2of2: false,
      artifactName: null,
      artifactSha256: null,
      artifactSize: null,
      manifestKeyId: null,
      rekorLogIndex: null,
      verificationNote: null,
      installSource: "standalone",
      packageManagerCommand: null,
    };
  },
  async downloadVerifiedUpdate() {
    const invoke = native();
    if (invoke) return (await invoke("download_and_verify_update")) as DownloadedUpdate;
    if (previewAsks("update-flatpak")) {
      throw {
        code: "update_check_failed",
        message: "this build is managed by Flatpak; update with `flatpak update org.opensecretmanager.desktop`",
      };
    }
    if (previewAsks("update-appimage")) {
      const path = "/tmp/verified-updates/Open-Secret-Manager-0.4.0-linux-amd64.AppImage";
      return {
        version: "0.4.0",
        artifactName: "Open-Secret-Manager-0.4.0-linux-amd64.AppImage",
        artifactSha256: "7f757e07b1e59400a94cf817e29ca9e77cafc94b97e55b9e607fa6d34f6583f2",
        artifactSize: 14200000,
        filePath: path,
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        handoffKind: "reveal_appimage",
        installCommand: `chmod +x '${path}' && '${path}'`,
      };
    }
    if (previewAsks("update-winget")) {
      return {
        version: "0.4.0",
        artifactName: "Open-Secret-Manager-0.4.0-windows-x64-setup.exe",
        artifactSha256: "06c739364a0c258d87f2290caee279e08b51c4edc5b0aec9b5ae328d8fe95659",
        artifactSize: 9800000,
        filePath: "C:\\Users\\preview\\AppData\\Local\\OpenSecretManager\\verified-updates\\Open-Secret-Manager-0.4.0-windows-x64-setup.exe",
        manifestKeyId: "5dd63d873a08b985",
        rekorLogIndex: 4359820615,
        handoffKind: "run_installer",
        installCommand: null,
      };
    }
    if (!previewAsks("update-verified") && !previewAsks("update-homebrew")) {
      throw { code: "update_check_failed", message: "no 2-of-2 verified update available" };
    }
    return {
      version: "0.4.0",
      artifactName: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
      artifactSha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
      artifactSize: 10634365,
      filePath: "/tmp/verified-updates/Open-Secret-Manager-0.4.0-macos-arm64.dmg",
      manifestKeyId: "5dd63d873a08b985",
      rekorLogIndex: 4359820615,
      handoffKind: "open_dmg",
      installCommand: null,
    };
  },
  async openVerifiedUpdate() {
    const invoke = native();
    if (invoke) { await invoke("lock_and_open_verified_update"); return; }
  },
  async copyReleaseUrl(url) {
    const invoke = native();
    if (invoke) { await invoke("copy_release_url", { url }); return; }
    await navigator.clipboard?.writeText(url);
  },
  async copyUpdateCommand(kind) {
    const invoke = native();
    if (invoke) { await invoke("copy_update_command", { kind }); return; }
    const command = kind === "package_manager"
      ? (previewAsks("update-homebrew")
          ? "brew upgrade --cask open-secret-manager"
          : previewAsks("update-flatpak")
            ? "flatpak update org.opensecretmanager.desktop"
            : previewAsks("update-winget")
              ? "winget upgrade --id tksuns12.OpenSecretManager"
              : null)
      : (previewAsks("update-appimage")
          ? "chmod +x '/tmp/verified-updates/Open-Secret-Manager-0.4.0-linux-amd64.AppImage' && '/tmp/verified-updates/Open-Secret-Manager-0.4.0-linux-amd64.AppImage'"
          : null);
    if (!command) {
      throw { code: "update_check_failed", message: "no update command available" };
    }
    await navigator.clipboard?.writeText(command);
  },
  async sshAgentStatus() {
    const invoke = native();
    if (invoke) return (await invoke("ssh_agent_status")) as SshAgentStatus;
    const enabled = Boolean(previewSettings.sshAgentEnabled);
    const unlockedKeyCount = previewSlots
      .filter((slot) => slot.status === "unlocked")
      .reduce((sum, slot) => sum + slot.entries.filter((entry) => entry.hasSshKey).length, 0);
    const socketPath = "/Users/preview/Library/Application Support/OpenSecretManager/agent.sock";
    return {
      enabled,
      running: enabled,
      socketPath,
      configSnippet: `Host *\n    IdentityAgent "${socketPath}"`,
      unlockedKeyCount,
      error: null,
    };
  },
  async setSshAgentEnabled(enabled) {
    const invoke = native();
    if (invoke) return (await invoke("set_ssh_agent_enabled", { enabled })) as SshAgentStatus;
    previewSettings = { ...previewSettings, sshAgentEnabled: enabled };
    if (!enabled) previewSshSign = null;
    return this.sshAgentStatus();
  },
  async sshSignRequest() {
    const invoke = native();
    if (invoke) return (await invoke("ssh_sign_request")) as SshSignAsked | null;
    return previewSshSign ? { ...previewSshSign } : null;
  },
  async approveSshSign(requestId, allowForTenMinutes) {
    const invoke = native();
    if (invoke) { await invoke("approve_ssh_sign", { requestId, allowForTenMinutes }); return; }
    if (previewSshSign?.requestId === requestId) previewSshSign = null;
  },
  async denySshSign(requestId) {
    const invoke = native();
    if (invoke) { await invoke("deny_ssh_sign", { requestId }); return; }
    if (previewSshSign?.requestId === requestId) previewSshSign = null;
  },
  async copySshAgentConfig() {
    const invoke = native();
    if (invoke) { await invoke("copy_ssh_agent_config"); return; }
    const status = await this.sshAgentStatus();
    await navigator.clipboard?.writeText(status.configSnippet);
  },
  async copySshPublicKey(id) {
    const invoke = native();
    if (invoke) { await invoke("copy_ssh_public_key", { id }); return; }
    const entry = previewEntries.find((existing) => existing.id === id);
    const pub = entry ? previewDetail(entry).sshKey?.publicKey : null;
    if (pub) await navigator.clipboard?.writeText(pub);
  },
  async generateSshKey(id, _expectedRevision, algorithm: SshKeyAlgorithm, comment: string) {
    const invoke = native();
    if (invoke) return (await invoke("generate_ssh_key", { id, expectedRevision: _expectedRevision, algorithm, comment })) as SshKeyUpdateResult;
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const detail = previewDetail(entry);
    const keyType = algorithm === "ecdsa_p256" ? "ecdsa-sha2-nistp256" : "ssh-ed25519";
    const trimmed = comment.trim();
    const sshKey: SshKeySummary = {
      algorithm,
      keyType,
      publicKey: trimmed ? `${keyType} AAAAC3PreviewGeneratedPublicKey0000000000002 ${trimmed}` : `${keyType} AAAAC3PreviewGeneratedPublicKey0000000000002`,
      fingerprint: algorithm === "ecdsa_p256" ? "SHA256:PreviewFingerprintP256Generated0000000002" : "SHA256:PreviewFingerprintEd25519Generated0000002",
      comment: trimmed,
      createdAt: Math.floor(Date.now() / 1000),
    };
    const revision = crypto.randomUUID();
    activePreviewSlot().details.set(id, { ...detail, sshKey, revision });
    const updated: VaultEntry = { ...entry, hasSshKey: true, revision };
    previewEntries = previewEntries.map((existing) => existing.id === id ? updated : existing);
    syncActivePreviewEntries();
    return { sshKey, revision };
  },
  async importSshKey(id, expectedRevision, comment) {
    const invoke = native();
    if (invoke) return (await invoke("import_ssh_key", { id, expectedRevision, comment })) as SshKeyImportResult | null;
    if (previewAsks("ssh-passphrase")) {
      const fileName = "id_ed25519_encrypted";
      previewPendingSshImport = { id, expectedRevision, comment, fileName };
      return { status: "needsPassphrase", fileName };
    }
    const updated = await this.generateSshKey(id, expectedRevision, "ed25519", comment?.trim() || "imported@preview");
    return { status: "imported", ...updated };
  },
  async completeSshKeyImport(passphrase) {
    const invoke = native();
    if (invoke) return (await invoke("complete_ssh_key_import", { passphrase })) as SshKeyUpdateResult;
    if (!previewPendingSshImport) {
      throw { code: "not_found", message: "no encrypted SSH key is waiting for a passphrase" };
    }
    if (passphrase !== "test-pass") {
      throw { code: "invalid_item", message: "invalid SSH key passphrase or corrupted encrypted OpenSSH key" };
    }
    const staged = previewPendingSshImport;
    previewPendingSshImport = null;
    return this.generateSshKey(staged.id, staged.expectedRevision, "ed25519", staged.comment?.trim() || "imported@preview");
  },
  async cancelSshKeyImport() {
    const invoke = native();
    if (invoke) { await invoke("cancel_ssh_key_import"); return; }
    previewPendingSshImport = null;
  },
  async removeSshKey(id, expectedRevision) {
    const invoke = native();
    if (invoke) return String(await invoke("remove_ssh_key", { id, expectedRevision }));
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!entry) throw { code: "not_found", message: "item not found" };
    const detail = previewDetail(entry);
    const revision = crypto.randomUUID();
    activePreviewSlot().details.set(id, { ...detail, sshKey: null, revision });
    const updated: VaultEntry = { ...entry, hasSshKey: false, revision };
    previewEntries = previewEntries.map((existing) => existing.id === id ? updated : existing);
    syncActivePreviewEntries();
    return revision;
  },
  async listen(event, handler) {
    if (isTauri()) return tauriListen(event, (message) => handler(message.payload as never));
    const listen = (globalThis as TauriGlobal).__TAURI__?.event?.listen;
    if (!listen) return () => {};
    return listen(event, (message) => handler(message.payload as never));
  },
  async resolveEntry(id, keepRevision, heads) {
    const invoke = native();
    if (invoke) { await invoke("resolve_entry", { id, keepRevision, heads }); return; }
    const kept = previewConflict.find((version) => version.revision === keepRevision);
    const entry = previewEntries.find((existing) => existing.id === id);
    if (!kept || !entry?.conflict) throw new Error("preview");
    previewEntries = previewEntries.map((existing) => existing.id === id ? { ...existing, conflict: false, title: kept.title, username: kept.username, url: kept.url, revision: crypto.randomUUID() } : existing);
    previewDetails.delete(id);
  },
};
