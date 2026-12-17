// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// The extension's background: it acts only when the owner presses its
// toolbar button on a page. It then asks the desktop app, through the
// native messaging host, for a login for that page's origin, or for a card
// if the page has a card form, and puts the one the owner chooses there
// into the page. It holds no login or card before that and keeps none
// after, and never learns what the vault contains.
//
// Once the owner gives it access to all sites on its options page, it also
// puts scripts into pages for passkeys (passkey-page.ts, passkey-bridge.ts),
// and hands a page's call for a passkey to the app, for the page's origin
// as the browser reports it; and it reaches a card form's frames of other
// sites.

import { answers, answersCard, answersIdentity, answersPasskey, answersSave, answersSignup, cancel, cardRequest, explain, fillRequest, GIVE_UP_AFTER_MS, identityRequest, MAX_CARD_FRAMES, MAX_PASSKEY_OPTIONS, MAX_SAVE_PASSWORD, MAX_SAVE_USERNAME, NATIVE_HOST, pageOrigin, passkeyRequest, readResponse, saveRequest, signupRequest, type CardField, type CardFrame, type CardReply, type CardRequest, type CardValues, type FillReply, type FillRequest, type IdentityField, type IdentityReply, type IdentityRequest, type PasskeyRequest, type SaveRequest, type SignupReply, type SignupRequest } from "./protocol";
import { isFilled, isFilledCard, isFilledIdentity, isPrepared, isTypedLogin, type Field, type Prepared, type ToPage, type TypedLogin } from "./page";
import { outcomeOf, siteKeyOf, toBrowser, waitFor, type Outcome } from "./passkey";
import { msg } from "./i18n";
import { defaultBrowserLabel, detectBrowserKind, loadRemoteConfig, RemoteFillSession, RemoteTransportError, runRemotePairing, saveRemoteConfig, toRemoteStatusSnapshot, type PairingProgress, type StoredRemoteConfig, type TransportMode } from "./relay-transport";
import { clampIdleLockMinutes, defaultStandaloneConfig, loadStandaloneConfig, loadStandaloneSnapshotMeta, saveStandaloneConfig, STANDALONE_CONFIG_KEY, STANDALONE_VAULT_KEY, toStandaloneStatusSnapshot, wipeStandaloneVault, type StandaloneConfig } from "./standalone-storage";
import { isWasmBridgeAvailable, loadWasmBridge } from "./wasm-bridge";
import { WASM_VAULT_AVAILABLE } from "./wasm-vault-avail";

/**
 * A request the owner has yet to decide in the app (Tier 1) or in the
 * extension's Zero Standing Key popup (Tier 2 standalone): a login's, with the
 * connection to the document it was made in, or a card's, with one to each
 * document it names.
 */
type Waiting = { tabId: number; giveUp: ReturnType<typeof setTimeout>; transport?: "native" | "remote" | "standalone" } & (
  | { kind: "login"; request: FillRequest; page: chrome.runtime.Port; typedUsername: string; hasTypedPassword: boolean }
  | { kind: "signup"; request: SignupRequest; page: chrome.runtime.Port; typedUsername: string; hasTypedPassword: boolean }
  | { kind: "save"; request: SaveRequest }
  | { kind: "card"; request: CardRequest; pages: Map<number, chrome.runtime.Port> }
  | { kind: "identity"; request: IdentityRequest; page: chrome.runtime.Port; fallbackLogin: boolean }
  | { kind: "passkey"; request: PasskeyRequest; page: chrome.runtime.Port }
);

/**
 * Volatile in-memory captured login waiting for the owner to click the amber
 * `+` toolbar badge (never written to any storage area; auto-wiped after 2 min).
 */
type PendingSave = {
  tabId: number;
  origin: string;
  siteKey: string;
  username: string;
  password: string;
  timer: ReturnType<typeof setTimeout>;
};

/** A document of the tab, connected to, and what its script found. */
type Document = { frameId: number; port: chrome.runtime.Port; found: Prepared; attested: string | "null" | null };

type PendingFillPort = {
  tabId: number;
  frameId: number;
  resolve: (connected: { port: chrome.runtime.Port; attested: string | "null" | null }) => void;
};

type Mark = "waiting" | "filled" | "save" | "problem" | "none";

const actionTitle = () => msg("actionTitle", "Fill a login from Open Secret Manager");
const notConnectedText = () => msg("errNotConnected", "This browser is not connected to Open Secret Manager. In the app, open Browser and connect it.");
/** How long the page's script has to answer. */
const PAGE_ANSWERS_WITHIN_MS = 5_000;
/** How long the mark for a finished fill stays on the button. */
const FILLED_MARK_MS = 6_000;
/** How long a captured login stays in volatile memory before auto-wipe (2 minutes). */
const PENDING_SAVE_TTL_MS = 120_000;
/** Suppresses re-capturing the exact login OSM itself just autofilled into a tab. */
const RECENT_FILL_SUPPRESS_MS = 30_000;
/** How long a site's requests for passkeys go to the browser's own after the owner turned one down, or let it run out. */
const PASSKEY_PAUSE_MS = 60_000;
/** How many silent `no_passkey` responses in a window trigger a per-origin/site cooldown. */
const NO_PASSKEY_LIMIT = 3;
const NO_PASSKEY_WINDOW_MS = 60_000;
const SESSION_STATE_KEY = "osmPasskeyThrottle";
/** The access the owner gives on the options page: every https site, which is all the extension ever serves. */
const ALL_SITES = ["https://*/*"];

/** How a card's fields are named to the owner. */
const CARD_FIELD_LABELS: Record<CardField, [string, string]> = {
  number: ["fieldCardNumber", "number"],
  cardholder: ["fieldCardholder", "cardholder's name"],
  expiry: ["fieldExpiry", "expiry"],
  expiry_month: ["fieldExpiryMonth", "expiry month"],
  expiry_year: ["fieldExpiryYear", "expiry year"],
  security_code: ["fieldSecurityCode", "security code"],
};

/** How an identity's non-secret fields are named to the owner. */
const IDENTITY_FIELD_LABELS: Record<IdentityField, [string, string]> = {
  full_name: ["fieldFullName", "full name"],
  title_prefix: ["fieldTitlePrefix", "prefix"],
  first_name: ["fieldFirstName", "first name"],
  middle_name: ["fieldMiddleName", "middle name"],
  last_name: ["fieldLastName", "last name"],
  company: ["fieldCompany", "company"],
  email: ["fieldEmail", "email"],
  phone: ["fieldPhone", "phone"],
  address1: ["fieldAddress1", "address line 1"],
  address2: ["fieldAddress2", "address line 2"],
  address3: ["fieldAddress3", "address line 3"],
  city: ["fieldCity", "city"],
  state: ["fieldState", "state"],
  postal_code: ["fieldPostalCode", "postal code"],
  country: ["fieldCountry", "country"],
};

const waiting = new Map<string, Waiting>();
let host: chrome.runtime.Port | undefined;
let remoteSession: RemoteFillSession | undefined;
let remoteConfig: StoredRemoteConfig = { version: 1, mode: "native", pairing: null };
let remoteConfigLoaded = false;
const remoteConfigReady: Promise<void> = loadRemoteConfig().then((cfg) => {
  remoteConfig = cfg;
  remoteConfigLoaded = true;
});
let standaloneConfig: StandaloneConfig = defaultStandaloneConfig();
let standaloneConfigLoaded = false;
const standaloneConfigReady: Promise<void> = loadStandaloneConfig().then((cfg) => {
  standaloneConfig = cfg;
  standaloneConfigLoaded = true;
});
const configReady: Promise<void> = Promise.all([remoteConfigReady, standaloneConfigReady]).then(() => {});
/** Dedicated popup windows/tabs opened for standalone WebAuthn passkey prompts. */
const standalonePromptWindows = new Map<string, { windowId?: number; tabId?: number }>();
let pairingState: PairingProgress = { state: "idle" };
let pairingAbort: AbortController | null = null;
/** Open options pages subscribed to Track 1 remote-device and Track 2 standalone status. */
const optionsPorts = new Set<chrome.runtime.Port>();
/** Until when each origin or site's requests for passkeys are the browser's own. */
const paused = new Map<string, number>();
/** Recent `no_passkey` response timestamps per origin and site, to bound probing. */
const noPasskeyHits = new Map<string, number[]>();
/** Reverse-connect handshakes waiting for content scripts to connect back. */
const pendingFillPorts = new Map<string, PendingFillPort>();
/** Last toolbar status per tab, mirrored into the status popup. */
const tabStatus = new Map<number, { mark: Mark; text: string }>();
/** Open status popup ports per tab, receiving live status updates. */
const popupPorts = new Map<number, Set<chrome.runtime.Port>>();
/** Volatile in-memory captured logins awaiting owner confirmation via the amber `+` badge. */
const pendingSaves = new Map<number, PendingSave>();
/** Volatile 30s memory of logins OSM itself just filled, so submitting them unchanged does not re-prompt. */
const recentlyFilled = new Map<number, { origin: string; username: string; password: string; until: number }>();

function clearPendingSave(tabId: number, clearBadge = true) {
  const existing = pendingSaves.get(tabId);
  if (!existing) return;
  clearTimeout(existing.timer);
  existing.username = "";
  existing.password = "";
  pendingSaves.delete(tabId);
  if (clearBadge && tabStatus.get(tabId)?.mark === "save") {
    show(tabId, "none", "");
  }
}

function storePendingSave(tabId: number, origin: string, username: string, password: string) {
  clearPendingSave(tabId, false);
  const timer = setTimeout(() => clearPendingSave(tabId, true), PENDING_SAVE_TTL_MS);
  pendingSaves.set(tabId, {
    tabId,
    origin,
    siteKey: siteKeyOf(origin),
    username,
    password,
    timer,
  });
  let host = origin;
  try { host = new URL(origin).hostname; } catch { /* fallback to origin */ }
  show(tabId, "save", msg("statusSaveBadge", "Save login for $1", host));
}

function saveOfferPayload(pending: PendingSave, mode: "native" | "remote" | "standalone") {
  // Never expose plaintext password to Tier 1 popup DOM: Tier 1 forwards the
  // captured password straight from background volatile memory into save_request v3.
  return {
    type: "save:offer" as const,
    origin: pending.origin,
    username: pending.username,
    passwordLen: pending.password.length,
    standalone: mode === "standalone",
    ...(mode === "standalone" ? { password: pending.password } : {}),
  };
}

function sessionStorageArea(): chrome.storage.StorageArea | undefined {
  return (chrome.storage as { session?: chrome.storage.StorageArea } | undefined)?.session;
}

/** Loads persisted cooldown state on service-worker wake so restarts cannot reset throttling. */
const throttleReady: Promise<void> = (async () => {
  const area = sessionStorageArea();
  if (!area) return;
  try {
    const stored = await area.get(SESSION_STATE_KEY);
    const saved = stored?.[SESSION_STATE_KEY] as { paused?: Record<string, number>; hits?: Record<string, number[]> } | undefined;
    const now = Date.now();
    if (saved?.paused && typeof saved.paused === "object") {
      for (const [key, until] of Object.entries(saved.paused)) {
        if (typeof until === "number" && until > now) paused.set(key, until);
      }
    }
    if (saved?.hits && typeof saved.hits === "object") {
      for (const [key, list] of Object.entries(saved.hits)) {
        if (Array.isArray(list)) {
          const recent = list.filter((at): at is number => typeof at === "number" && now - at < NO_PASSKEY_WINDOW_MS);
          if (recent.length > 0) noPasskeyHits.set(key, recent);
        }
      }
    }
  } catch { /* in-memory fallback */ }
})();

function saveThrottle() {
  const area = sessionStorageArea();
  if (!area) return;
  const now = Date.now();
  const pausedObj: Record<string, number> = {};
  for (const [key, until] of paused) {
    if (until > now) pausedObj[key] = until;
    else paused.delete(key);
  }
  const hitsObj: Record<string, number[]> = {};
  for (const [key, list] of noPasskeyHits) {
    const recent = list.filter((at) => now - at < NO_PASSKEY_WINDOW_MS);
    if (recent.length > 0) {
      noPasskeyHits.set(key, recent);
      hitsObj[key] = recent;
    } else {
      noPasskeyHits.delete(key);
    }
  }
  void area.set({ [SESSION_STATE_KEY]: { paused: pausedObj, hits: hitsObj } }).catch(() => {});
}

function throttleKeys(origin: string, options?: string): [string, string] {
  return [origin, siteKeyOf(origin, options)];
}

function isPasskeyPaused(origin: string, options?: string): boolean {
  const now = Date.now();
  return throttleKeys(origin, options).some((key) => (paused.get(key) ?? 0) > now);
}

function pausePasskey(origin: string, options?: string) {
  const until = Date.now() + PASSKEY_PAUSE_MS;
  for (const key of throttleKeys(origin, options)) paused.set(key, until);
  saveThrottle();
}

function recordNoPasskeyHit(origin: string, options?: string) {
  const now = Date.now();
  let exceeded = false;
  for (const key of throttleKeys(origin, options)) {
    const recent = (noPasskeyHits.get(key) ?? []).filter((at) => now - at < NO_PASSKEY_WINDOW_MS);
    recent.push(now);
    noPasskeyHits.set(key, recent);
    if (recent.length >= NO_PASSKEY_LIMIT) exceeded = true;
  }
  if (exceeded) {
    for (const key of throttleKeys(origin, options)) paused.set(key, now + PASSKEY_PAUSE_MS);
  }
  saveThrottle();
}

/** Says on the toolbar button, for one tab, how its request stands. */
function show(tabId: number, mark: Mark, text: string) {
  tabStatus.set(tabId, { mark, text });
  const badge = { waiting: "…", filled: "✓", save: "+", problem: "!", none: "" }[mark];
  const color = mark === "problem" ? "#a32919" : mark === "filled" ? "#1e7a46" : "#b44b2c";
  // Chain title -> color -> badge text so any caller observing the badge already sees the matching title.
  const baseTitle = actionTitle();
  void chrome.action.setTitle({ tabId, title: text ? `${baseTitle}\n${text}` : baseTitle })
    .catch(() => {})
    .then(() => chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {}))
    .then(() => chrome.action.setBadgeText({ tabId, text: badge }).catch(() => {}));
  const popups = popupPorts.get(tabId);
  if (popups) {
    for (const port of [...popups]) {
      try { port.postMessage({ type: "status", mark, text }); } catch { popups.delete(port); }
    }
    if (popups.size === 0) popupPorts.delete(tabId);
  }
}

/** "a, b, and c", as a sentence names several things. */
function listed(names: string[]): string {
  const uiLang = globalThis.chrome?.i18n?.getUILanguage?.() ?? "en";
  if (uiLang.toLowerCase().startsWith("ko")) {
    return new Intl.ListFormat("ko", { style: "long", type: "conjunction" }).format(names);
  }
  return names.length <= 2 ? names.join(" and ") : `${names.slice(0, -1).join(", ")}, and ${names[names.length - 1]}`;
}

/** What the page's script found, once it says. */
function prepared(page: chrome.runtime.Port): Promise<Prepared> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("the page did not answer")), PAGE_ANSWERS_WITHIN_MS);
    page.onDisconnect.addListener(() => { clearTimeout(timer); reject(new Error("the page went away")); });
    page.onMessage.addListener((message: unknown) => {
      if (!isPrepared(message)) return;
      clearTimeout(timer);
      resolve(message);
    });
    page.postMessage({ type: "prepare" } satisfies ToPage);
  });
}

/**
 * Puts the page's script into every document of the tab the extension may
 * reach, the page itself and the frames of its origin, and says which. Its
 * press gives it the page's origin only; frames of another origin are not
 * reached.
 */
async function reachable(tabId: number): Promise<number[]> {
  try {
    const injected = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["content.js"] });
    const frames = [...new Set(injected.map((result) => result.frameId))];
    if (frames.includes(0)) return frames;
  } catch { /* a browser that refuses for a frame it may not reach: the page itself, then */ }
  await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  return [0];
}

/** The origin the browser process attests for a connected frame's sender. */
function attestedOrigin(sender: chrome.runtime.MessageSender | undefined): string | "null" | null {
  if (!sender) return null;
  if (sender.origin === "null") return "null";
  const fromUrl = pageOrigin(sender.url);
  if (!fromUrl) return null;
  if (sender.origin !== undefined && sender.origin !== fromUrl) return null;
  return fromUrl;
}

/** Completes a reverse-connect handshake initiated by `connectFrame`. */
function acceptFillPort(port: chrome.runtime.Port) {
  const pending = pendingFillPorts.get(port.name);
  if (!pending || port.sender?.tab?.id !== pending.tabId || port.sender?.frameId !== pending.frameId) {
    try { port.disconnect(); } catch { /* already closed */ }
    return;
  }
  pendingFillPorts.delete(port.name);
  pending.resolve({ port, attested: attestedOrigin(port.sender) });
}

/** Asks `frameId` in `tabId` to open a connection back so `port.sender` is browser-attested. */
function connectFrame(tabId: number, requestId: string, frameId: number): Promise<{ port: chrome.runtime.Port; attested: string | "null" | null }> {
  const portName = `fill:${requestId}:${frameId}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingFillPorts.delete(portName);
      reject(new Error("the page did not connect"));
    }, PAGE_ANSWERS_WITHIN_MS);
    pendingFillPorts.set(portName, {
      tabId,
      frameId,
      resolve: (connected) => {
        clearTimeout(timer);
        resolve(connected);
      },
    });
    void chrome.tabs.sendMessage(tabId, { type: "connect", name: portName }, { frameId }).catch(() => {
      if (pendingFillPorts.delete(portName)) {
        clearTimeout(timer);
        reject(new Error("the page could not be reached"));
      }
    });
  });
}

/** The owner pressed the button on this tab. */
async function ask(tab: chrome.tabs.Tab) {
  const tabId = tab.id;
  if (tabId === undefined) return;
  // A page's own call for a passkey gives way to the owner's press, and
  // goes on to the browser's own passkeys.
  for (const [requestId, other] of waiting) {
    if (other.tabId === tabId && other.kind === "passkey") end(requestId, "none", "", true, toBrowser(true));
  }
  // This tab's request is already waiting in the app.
  if ([...waiting.values()].some((other) => other.tabId === tabId)) return;
  // The address comes from the browser, not from the page.
  const origin = pageOrigin(tab.url);
  if (!origin) { show(tabId, "problem", msg("errHttpsOnly", "Only pages opened over https can be filled.")); return; }

  const requestId = crypto.randomUUID();
  let documents: Document[];
  try {
    const frames = await reachable(tabId);
    documents = (await Promise.all(frames.map(async (frameId) => {
      try {
        const { port, attested } = await connectFrame(tabId, requestId, frameId);
        return { frameId, port, found: await prepared(port), attested };
      } catch {
        return null;
      }
    }))).filter((document): document is Document => document !== null);
  } catch {
    show(tabId, "problem", msg("errCannotFill", "This page cannot be filled."));
    return;
  }
  /** Lets go of the documents a request does not name. */
  const release = (kept: number[] = []) => {
    for (const document of documents) if (!kept.includes(document.frameId)) document.port.disconnect();
  };
  const top = documents.find((document) => document.frameId === 0);
  if (!top) {
    release();
    show(tabId, "problem", msg("errCannotFill", "This page cannot be filled."));
    return;
  }
  if (top.attested === "null" || top.found.origin === "null") {
    release();
    show(tabId, "problem", msg("errSandboxed", "This page is sandboxed by its site and has no origin of its own, so no login can be filled into it."));
    return;
  }
  if (top.attested !== origin || top.found.origin !== origin) {
    release();
    show(tabId, "problem", msg("errPageChangedAsk", "The page changed while you asked. Try again."));
    return;
  }

  // A card form, when one of the documents asks for the number: each
  // document with a card's fields, verified against the browser-attested
  // `port.sender` origin.
  const carded = documents
    .filter((document): document is Document & { attested: string } =>
      document.found.card.length > 0
      && typeof document.attested === "string"
      && document.attested !== "null"
      && document.attested === document.found.origin
      && pageOrigin(`${document.attested}/`) === document.attested)
    .slice(0, MAX_CARD_FRAMES);
  if (carded.some((document) => document.found.card.includes("number"))) {
    const otherOrigins = new Set(carded.map((document) => document.attested).filter((frameOrigin) => frameOrigin !== origin));
    if (otherOrigins.size > 1) {
      release();
      show(tabId, "problem", msg("errCardMultipleSites", "This page has card fields from more than one other site. Nothing was filled."));
      return;
    }
    const seenFields = new Set<CardField>();
    for (const document of carded) {
      for (const field of document.found.card) {
        if (seenFields.has(field)) {
          release();
          show(tabId, "problem", msg("errCardMultipleForms", "This page has more than one card form. Nothing was filled."));
          return;
        }
        seenFields.add(field);
      }
    }
    release(carded.map((document) => document.frameId));
    const frames: CardFrame[] = carded.map((document) => ({ frameId: document.frameId, documentId: document.found.documentId, origin: document.attested, fields: document.found.card }));
    const pages = new Map(carded.map((document) => [document.frameId, document.port]));
    begin(requestId, { kind: "card", request: cardRequest(requestId, tabId, origin, frames), pages, tabId, giveUp: giveUp(requestId) });
    // A document went away: a navigation, a reload, or the tab closing.
    for (const port of pages.values()) port.onDisconnect.addListener(() => end(requestId, "none", "", true));
    return;
  }
  const notifyTypedAvailable = (typedOrigin: string, typedUsername: string, hasTypedPassword: boolean) => {
    if (!hasTypedPassword) return;
    const popups = popupPorts.get(tabId);
    if (!popups) return;
    for (const port of [...popups]) {
      try { port.postMessage({ type: "typed:available", origin: typedOrigin, username: typedUsername }); } catch { popups.delete(port); }
    }
  };
  if (top.found.newPassword !== null) {
    release([0]);
    begin(requestId, {
      kind: "signup",
      request: signupRequest(
        requestId,
        tabId,
        top.found.documentId,
        origin,
        top.found.newPassword.maxLength,
        top.found.newPassword.hasCurrent,
      ),
      page: top.port,
      typedUsername: top.found.typedUsername,
      hasTypedPassword: top.found.hasTypedPassword,
      tabId,
      giveUp: giveUp(requestId),
    });
    notifyTypedAvailable(origin, top.found.typedUsername, top.found.hasTypedPassword);
    top.port.onDisconnect.addListener(() => end(requestId, "none", "", true));
    return;
  }
  if (top.found.fields.includes("password")) {
    release([0]);
    begin(requestId, {
      kind: "login",
      request: fillRequest(requestId, tabId, top.found.documentId, origin),
      page: top.port,
      typedUsername: top.found.typedUsername,
      hasTypedPassword: top.found.hasTypedPassword,
      tabId,
      giveUp: giveUp(requestId),
    });
    notifyTypedAvailable(origin, top.found.typedUsername, top.found.hasTypedPassword);
    top.port.onDisconnect.addListener(() => end(requestId, "none", "", true));
    return;
  }
  if (top.found.identity.length > 0) {
    release([0]);
    begin(requestId, {
      kind: "identity",
      request: identityRequest(requestId, tabId, top.found.documentId, origin, top.found.identity),
      page: top.port,
      tabId,
      fallbackLogin: top.found.fields.length > 0,
      giveUp: giveUp(requestId),
    });
    top.port.onDisconnect.addListener(() => end(requestId, "none", "", true));
    return;
  }
  if (top.found.fields.length > 0) {
    release([0]);
    begin(requestId, {
      kind: "login",
      request: fillRequest(requestId, tabId, top.found.documentId, origin),
      page: top.port,
      typedUsername: top.found.typedUsername,
      hasTypedPassword: top.found.hasTypedPassword,
      tabId,
      giveUp: giveUp(requestId),
    });
    top.port.onDisconnect.addListener(() => end(requestId, "none", "", true));
    return;
  }
  release();
  show(tabId, "problem", carded.length > 0
    ? msg("errCardCrossOriginFrame", "This page's card number is in a frame of another site, which the extension cannot reach. Give it access to all sites in its options, or copy the number in Open Secret Manager.")
    : msg("errNoForm", "No login form or card form was found on this page."));
}

function giveUp(requestId: string): ReturnType<typeof setTimeout> {
  return setTimeout(() => end(requestId, "problem", msg("errNoAnswer", "Open Secret Manager did not answer. Nothing was filled."), true), GIVE_UP_AFTER_MS);
}

function activeTransportMode(): "native" | "remote" | "standalone" {
  if (standaloneConfig.enabled && standaloneConfig.active) return "standalone";
  if (remoteConfig.mode === "remote" && remoteConfig.pairing !== null) return "remote";
  return "native";
}

function closeStandalonePrompt(requestId: string) {
  const handle = standalonePromptWindows.get(requestId);
  if (!handle) return;
  standalonePromptWindows.delete(requestId);
  if (handle.windowId !== undefined) {
    void chrome.windows.remove(handle.windowId).catch(() => {});
  } else if (handle.tabId !== undefined) {
    void chrome.tabs.remove(handle.tabId).catch(() => {});
  }
}

async function openStandalonePasskeyPrompt(requestId: string) {
  const url = chrome.runtime.getURL(`popup.html?standaloneRequest=${encodeURIComponent(requestId)}`);
  try {
    const win = await chrome.windows.create({ url, type: "popup", width: 380, height: 540, focused: true });
    if (win?.id !== undefined) {
      if (waiting.has(requestId)) {
        standalonePromptWindows.set(requestId, { windowId: win.id });
      } else {
        void chrome.windows.remove(win.id).catch(() => {});
      }
      return;
    }
  } catch { /* fall back to tab */ }
  try {
    const tab = await chrome.tabs.create({ url, active: true });
    if (tab?.id !== undefined) {
      if (waiting.has(requestId)) {
        standalonePromptWindows.set(requestId, { tabId: tab.id });
      } else {
        void chrome.tabs.remove(tab.id).catch(() => {});
      }
    }
  } catch {
    end(requestId, "none", "", false, toBrowser());
  }
}

/** Sends a request to the app (Tier 1) or routes it to the extension's Zero Standing Key popup (Tier 2). */
function begin(requestId: string, request: Waiting) {
  waiting.set(requestId, request);
  if (remoteConfigLoaded && standaloneConfigLoaded) {
    dispatchRequest(requestId, request);
    return;
  }
  show(request.tabId, "waiting", msg("statusAsking", "Asking Open Secret Manager…"));
  void configReady.then(() => {
    if (!waiting.has(requestId)) return;
    dispatchRequest(requestId, request);
  });
}

function dispatchRequest(requestId: string, request: Waiting) {
  const mode = activeTransportMode();
  if (mode === "standalone") {
    request.transport = "standalone";
    if (!WASM_VAULT_AVAILABLE) {
      end(requestId, "problem", msg("errStandaloneUnavailable", "Standalone vault support is not included in this extension build."), false);
      return;
    }
    void loadStandaloneSnapshotMeta().then((meta) => {
      if (!waiting.has(requestId)) return;
      if (!meta.hasVault) {
        if (request.kind === "passkey") {
          end(requestId, "none", "", false, toBrowser());
          return;
        }
        const popups = popupPorts.get(request.tabId);
        if (popups) {
          for (const port of [...popups]) {
            try { port.postMessage({ type: "standalone:needs-setup", tabId: request.tabId }); } catch { popups.delete(port); }
          }
        }
        end(requestId, "problem", msg("errStandaloneNoVault", "No standalone vault exists in this browser yet. Open the vault to create or restore one."), false);
        return;
      }
      show(request.tabId, "waiting", request.kind === "passkey"
        ? msg("statusStandaloneUnlockPasskey", "Unlock your standalone vault to answer this passkey request.")
        : msg("statusStandaloneUnlock", "Unlock your standalone vault in the popup to fill this page."));
      if (request.kind === "passkey") {
        void openStandalonePasskeyPrompt(requestId);
        return;
      }
      const popups = popupPorts.get(request.tabId);
      if (popups) {
        const context = request.kind === "login" || request.kind === "signup"
          ? { typedUsername: request.typedUsername, hasTypedPassword: request.hasTypedPassword }
          : undefined;
        for (const port of [...popups]) {
          try { port.postMessage({ type: "standalone:request", request: request.request, context }); } catch { popups.delete(port); }
        }
      }
    });
    return;
  }

  show(request.tabId, "waiting", msg("statusAsking", "Asking Open Secret Manager…"));
  if (mode === "remote" && remoteConfig.pairing !== null) {
    request.transport = "remote";
    const pairing = remoteConfig.pairing;
    if (!isWasmBridgeAvailable()) {
      end(requestId, "problem", msg("errRemoteUnavailable", "Remote device support is not included in this extension build."), false);
      return;
    }
    if (!remoteSession) {
      void loadWasmBridge().then((bridge) => {
        if (!waiting.has(requestId)) return;
        if (!remoteSession) {
          remoteSession = new RemoteFillSession({
            pairing,
            bridge,
            onMessage: fromHost,
            onError: (text) => {
              remoteSession = undefined;
              for (const id of [...waiting.keys()]) end(id, "problem", text, false);
            },
          });
        }
        remoteSession.send(request.request);
      }, () => {
        end(requestId, "problem", msg("errRemoteUnavailable", "Remote device support is not included in this extension build."), false);
      });
      return;
    }
    remoteSession.send(request.request);
    return;
  }
  request.transport = "native";
  try {
    connectHost().postMessage(request.request);
  } catch {
    end(requestId, "problem", notConnectedText(), false);
  }
}

/** The host's process, started by the browser when first needed. */
function connectHost(): chrome.runtime.Port {
  if (host) return host;
  const port = chrome.runtime.connectNative(NATIVE_HOST);
  port.onMessage.addListener(fromHost);
  port.onDisconnect.addListener(() => {
    // The browser says why: no host is registered for it, the host does not
    // allow this extension, or the host's process ended. Firefox says it on
    // the connection itself, Chromium beside it.
    const reason = (port as { error?: { message?: string } | null }).error?.message ?? chrome.runtime.lastError?.message ?? "";
    if (host === port) host = undefined;
    const text = /not found|forbidden|no such native application/i.test(reason)
      ? notConnectedText()
      : msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled.");
    for (const requestId of [...waiting.keys()]) end(requestId, "problem", text, false);
  });
  host = port;
  return port;
}

/** Lets the host's process or ephemeral remote relay session end once nothing waits for it. */
function releaseHost() {
  if (waiting.size > 0) return;
  if (host) {
    const port = host;
    host = undefined;
    port.disconnect();
  }
  if (remoteSession) {
    const session = remoteSession;
    remoteSession = undefined;
    session.close();
  }
}

/**
 * Ends a request without a fill. `withdraw` tells the host, for a request
 * the app may still be showing. A page's call for a passkey ends as
 * `outcome` says, or else goes on to the browser's own passkeys.
 */
function end(requestId: string, mark: Mark, text: string, withdraw: boolean, outcome?: Outcome) {
  const request = waiting.get(requestId);
  if (!request) return;
  waiting.delete(requestId);
  clearTimeout(request.giveUp);
  if (request.transport === "standalone") {
    closeStandalonePrompt(requestId);
    const popups = popupPorts.get(request.tabId);
    if (popups) {
      for (const port of [...popups]) {
        try { port.postMessage({ type: "standalone:cancelled", requestId }); } catch { popups.delete(port); }
      }
    }
  } else if (withdraw) {
    if (remoteSession) {
      if (waiting.size === 0) {
        const session = remoteSession;
        remoteSession = undefined;
        session.cancelAndClose(cancel(requestId));
      } else {
        remoteSession.send(cancel(requestId));
      }
    } else {
      try { host?.postMessage(cancel(requestId)); } catch { /* the host is gone, which withdraws it too */ }
    }
  }
  finish(request, mark, text, outcome);
}

function finish(request: Waiting, mark: Mark, text: string, outcome?: Outcome) {
  closeStandalonePrompt(request.request.requestId);
  if (request.kind === "passkey") {
    try { request.page.postMessage(outcome ?? toBrowser()); } catch { /* the page went away */ }
  }
  const pages = request.kind === "save"
    ? []
    : request.kind === "card"
      ? [...request.pages.values()]
      : [request.page];
  for (const page of pages) {
    try { page.disconnect(); } catch { /* already closed */ }
  }
  show(request.tabId, mark, text);
  if (mark === "filled") setTimeout(() => show(request.tabId, "none", ""), FILLED_MARK_MS);
  releaseHost();
}

function fromHost(message: unknown) {
  const response = readResponse(message);
  if (!response || response.requestId === null) return;
  // A response for a request that is not waiting is dropped: one that was
  // never made, one that ended, and a reply that comes a second time.
  const request = waiting.get(response.requestId);
  if (!request) return;
  if (response.type === "waiting") {
    show(request.tabId, "waiting", request.kind === "passkey"
      ? msg("statusWaitingPasskey", "The page asks for a passkey. Choose in Open Secret Manager how to answer it.")
      : request.kind === "save"
        ? msg("statusWaitingSave", "Waiting for you in Open Secret Manager. Confirm saving or updating this login there.")
        : request.kind === "signup"
          ? msg("statusWaitingSignup", "Waiting for you in Open Secret Manager. Make a strong password or choose a login there.")
          : request.kind === "card"
            ? msg("statusWaitingCard", "Waiting for you in Open Secret Manager. Choose a card there.")
            : request.kind === "identity"
              ? msg("statusWaitingIdentity", "Waiting for you in Open Secret Manager. Choose an identity there.")
              : msg("statusWaitingLogin", "Waiting for you in Open Secret Manager. Choose a login there."));
    return;
  }
  if (response.type === "error") {
    if (request.kind === "save" && (response.code === "unsupported_message" || response.code === "unsupported_version")) {
      end(response.requestId, "problem", msg("errSaveUnsupported", "Open Secret Manager on this device does not support saving logins from the browser yet. Update the app, or save it in the app."), false);
      return;
    }
    if ((request.kind === "signup" || (request.kind === "identity" && request.fallbackLogin)) && (response.code === "unsupported_message" || response.code === "unsupported_version")) {
      // Older desktop app that predates signup_request/identity_request v2: fall back transparently to v1 fill_request.
      waiting.delete(response.requestId);
      clearTimeout(request.giveUp);
      const fallbackId = crypto.randomUUID();
      request.page.onDisconnect.addListener(() => end(fallbackId, "none", "", true));
      begin(fallbackId, {
        kind: "login",
        request: fillRequest(fallbackId, request.request.tabId, request.request.documentId, request.request.origin),
        page: request.page,
        typedUsername: request.kind === "signup" ? request.typedUsername : "",
        hasTypedPassword: request.kind === "signup" ? request.hasTypedPassword : false,
        tabId: request.tabId,
        giveUp: giveUp(fallbackId),
      });
      return;
    }
    if (request.kind === "passkey") {
      // A request the owner turned down, deferred to the browser, or let run
      // out is not asked again at once: the site may not nag across subdomains.
      if (response.code === "denied" || response.code === "expired" || response.code === "use_browser") {
        pausePasskey(request.request.origin, request.request.options);
      }
      if (response.code === "no_passkey") {
        recordNoPasskeyHit(request.request.origin, request.request.options);
      }
      end(response.requestId, response.code === "denied" ? "problem" : "none", response.code === "denied" ? msg("errPasskeyDenied", "You turned down the page's request for a passkey.") : "", false, outcomeOf(response.code));
      return;
    }
    end(response.requestId, "problem", explain(response.code), false);
    return;
  }
  // A reply is used once, and only if it answers exactly this request.
  waiting.delete(response.requestId);
  clearTimeout(request.giveUp);
  if (response.type === "fill_reply" && request.kind === "login" && answers(response, request.request)) {
    void deliver(request, response, "login");
  } else if (response.type === "signup_reply" && request.kind === "signup" && answersSignup(response, request.request)) {
    void deliver(request, response, "new_password");
  } else if (response.type === "fill_reply" && request.kind === "signup" && answersSignup(response, request.request)) {
    void deliver(request, response, "login");
  } else if (response.type === "save_reply" && request.kind === "save" && answersSave(response, request.request)) {
    finish(
      request,
      "filled",
      response.updated
        ? msg("statusSavedUpdated", "Updated the saved password in Open Secret Manager.")
        : msg("statusSavedNew", "Saved the new login in Open Secret Manager."),
    );
  } else if (response.type === "card_reply" && request.kind === "card" && answersCard(response, request.request)) {
    void deliverCard(request, response);
  } else if (response.type === "identity_reply" && request.kind === "identity" && answersIdentity(response, request.request)) {
    void deliverIdentity(request, response);
  } else if (response.type === "passkey_reply" && request.kind === "passkey" && answersPasskey(response, request.request)) {
    void deliverPasskey(request, response.credential);
  } else {
    finish(request, "problem", msg("errWrongPage", "The answer from Open Secret Manager was not for this page. Nothing was filled."));
  }
}

/**
 * Which document the browser says a frame of the tab shows now: the script
 * put into the one the request was made in left that document's name
 * there, and a document loaded since has none. This is the browser's
 * answer, not the page's.
 */
async function documentIn(tabId: number, frameId: number): Promise<unknown> {
  try {
    const [inTab] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [frameId] }, func: () => globalThis.osmFillDocument ?? null });
    return inTab?.result ?? null;
  } catch {
    // The tab is gone, or is no longer one the extension may look at.
    return null;
  }
}

/** The page's origin now, asked of the browser at the last moment. */
async function originNow(tabId: number): Promise<string | null> {
  try { return pageOrigin((await chrome.tabs.get(tabId)).url); } catch { return null; }
}

/** Puts the owner's choice into the page, if the page is still the one that asked. */
async function deliver(
  request: Waiting & ({ kind: "login" } | { kind: "signup" }),
  reply: FillReply | SignupReply,
  target: "login" | "new_password",
) {
  const { tabId, origin } = request.request;
  if (await originNow(tabId) !== origin || await documentIn(tabId, 0) !== request.request.documentId) {
    finish(request, "problem", msg("errPageChangedLogin", "The page changed before the login arrived. Nothing was filled."));
    return;
  }
  const filled = await new Promise<Field[]>((resolve) => {
    const timer = setTimeout(() => resolve([]), PAGE_ANSWERS_WITHIN_MS);
    const done = (fields: Field[]) => { clearTimeout(timer); resolve(fields); };
    request.page.onDisconnect.addListener(() => done([]));
    // Only an answer that names fields of a form, each once, is believed.
    request.page.onMessage.addListener((message: unknown) => { if (isFilled(message)) done(message.fields); });
    try {
      request.page.postMessage({
        type: "fill",
        documentId: reply.documentId,
        origin: reply.origin,
        username: reply.username,
        password: reply.password,
        target,
      } satisfies ToPage);
    } catch {
      done([]);
    }
  });
  if (filled.length > 0) {
    recentlyFilled.set(tabId, {
      origin,
      username: reply.username,
      password: reply.password,
      until: Date.now() + RECENT_FILL_SUPPRESS_MS,
    });
    const names = filled.map((field) => field === "username" ? msg("fieldUsername", "user name") : msg("fieldPassword", "password"));
    finish(request, "filled", msg("statusFilledLogin", "Filled the $1. The form was not submitted.", listed(names)));
  } else {
    finish(request, "problem", msg("errLoginFormGone", "The login form is gone. Nothing was filled."));
  }
}

/** A card's values for one document: only those of the fields it found. */
function forDocument(card: CardValues, fields: CardField[]): CardValues {
  const has = (...wanted: CardField[]) => wanted.some((field) => fields.includes(field));
  return {
    cardholder: has("cardholder") ? card.cardholder : "",
    number: has("number") ? card.number : "",
    expiryMonth: has("expiry_month", "expiry") ? card.expiryMonth : "",
    expiryYear: has("expiry_year", "expiry") ? card.expiryYear : "",
    securityCode: has("security_code") ? card.securityCode : "",
  };
}

/** Puts the owner's card into each document of the page that asked, if the page still shows each. */
async function deliverCard(request: Waiting & { kind: "card" }, reply: CardReply) {
  const { tabId, topOrigin, frames } = request.request;
  const shown = await Promise.all(frames.map((frame) => documentIn(tabId, frame.frameId)));
  if (await originNow(tabId) !== topOrigin || frames.some((frame, index) => shown[index] !== frame.documentId)) {
    finish(request, "problem", msg("errPageChangedCard", "The page changed before the card arrived. Nothing was filled."));
    return;
  }
  const filled = new Set<CardField>();
  await Promise.all(frames.map((frame) => new Promise<void>((resolve) => {
    const page = request.pages.get(frame.frameId);
    if (!page) { resolve(); return; }
    const timer = setTimeout(resolve, PAGE_ANSWERS_WITHIN_MS);
    const done = () => { clearTimeout(timer); resolve(); };
    page.onDisconnect.addListener(done);
    // Only an answer that names fields of a card form, each once, and only
    // those the document was asked for, is believed.
    page.onMessage.addListener((message: unknown) => {
      if (!isFilledCard(message)) return;
      for (const field of message.fields) if (frame.fields.includes(field)) filled.add(field);
      done();
    });
    try {
      page.postMessage({ type: "fill_card", documentId: frame.documentId, origin: frame.origin, card: forDocument(reply.card, frame.fields) } satisfies ToPage);
    } catch {
      done();
    }
  })));
  const names = (Object.keys(CARD_FIELD_LABELS) as CardField[])
    .filter((field) => filled.has(field))
    .map((field) => msg(CARD_FIELD_LABELS[field][0], CARD_FIELD_LABELS[field][1]));
  if (names.length > 0) finish(request, "filled", msg("statusFilledCard", "Filled the card's $1. The form was not submitted.", listed(names)));
  else finish(request, "problem", msg("errCardFormGone", "The card form is gone. Nothing was filled."));
}

/** Puts the owner's non-secret identity fields into the top-level document that asked. */
async function deliverIdentity(request: Waiting & { kind: "identity" }, reply: IdentityReply) {
  const { tabId, origin, documentId, fields: asked } = request.request;
  if (await originNow(tabId) !== origin || await documentIn(tabId, 0) !== documentId) {
    finish(request, "problem", msg("errPageChangedIdentity", "The page changed before the identity arrived. Nothing was filled."));
    return;
  }
  const filled = await new Promise<IdentityField[]>((resolve) => {
    const timer = setTimeout(() => resolve([]), PAGE_ANSWERS_WITHIN_MS);
    const done = (fields: IdentityField[]) => { clearTimeout(timer); resolve(fields); };
    request.page.onDisconnect.addListener(() => done([]));
    request.page.onMessage.addListener((message: unknown) => {
      if (isFilledIdentity(message)) done(message.fields.filter((field) => asked.includes(field)));
    });
    try {
      request.page.postMessage({
        type: "fill_identity",
        documentId: reply.documentId,
        origin: reply.origin,
        identity: reply.identity,
      } satisfies ToPage);
    } catch {
      done([]);
    }
  });
  const names = (Object.keys(IDENTITY_FIELD_LABELS) as IdentityField[])
    .filter((field) => filled.includes(field))
    .map((field) => msg(IDENTITY_FIELD_LABELS[field][0], IDENTITY_FIELD_LABELS[field][1]));
  if (names.length > 0) finish(request, "filled", msg("statusFilledIdentity", "Filled the identity's $1. The form was not submitted.", listed(names)));
  else finish(request, "problem", msg("errIdentityFormGone", "The identity form is gone. Nothing was filled."));
}

/** Hands the page the credential, if access is still granted and the tab still shows a page of the origin that asked. */
async function deliverPasskey(request: Waiting & { kind: "passkey" }, credential: string) {
  const granted = await chrome.permissions.contains({ origins: ALL_SITES }).catch(() => false);
  if (!granted) {
    finish(request, "none", "", toBrowser());
    return;
  }
  if (await originNow(request.tabId) !== request.request.origin) {
    finish(request, "problem", msg("errPageChangedPasskey", "The page changed before the passkey's answer arrived. Nothing was sent."));
    return;
  }
  finish(request, "filled", msg("statusPasskeyAnswered", "Open Secret Manager answered the page's request for a passkey."), { credential });
}

/** Whether the bridge's first message is a request: a call, its options as WebAuthn's JSON, and the page's time limit. */
function isBridgeAsk(message: unknown): message is { type: "ask"; kind: "create" | "get"; options: string; timeout: number | null } {
  if (typeof message !== "object" || message === null) return false;
  const asked = message as Record<string, unknown>;
  return asked.type === "ask" && (asked.kind === "create" || asked.kind === "get") && typeof asked.options === "string"
    && asked.options.length > 0 && asked.options.length <= MAX_PASSKEY_OPTIONS && (asked.timeout === null || typeof asked.timeout === "number");
}

/**
 * A page's call for a passkey, from the bridge in the page. The page's
 * origin is the browser's: what it reports for the connection's sender,
 * which must be the page itself, of an https address, and the origin of
 * both that document's address and the tab's. One request per tab, and
 * none from a site while it is paused or after all-sites access is revoked;
 * anything else goes on to the browser's own passkeys.
 */
function servePasskey(port: chrome.runtime.Port) {
  const sender = port.sender;
  const tabId = sender?.tab?.id;
  const origin = sender?.origin ?? pageOrigin(sender?.url);
  const refuse = () => {
    try { port.postMessage(toBrowser()); port.disconnect(); } catch { /* the page went away */ }
  };
  if (tabId === undefined || sender?.frameId !== 0 || !origin || origin === "null" || pageOrigin(sender.url) !== origin || pageOrigin(sender.tab?.url) !== origin) {
    refuse();
    return;
  }
  let requestId: string | null = null;
  let requestOptions: string | undefined;
  let starting = false;
  let disconnected = false;
  port.onMessage.addListener((message: unknown) => {
    if (requestId !== null) {
      // The page's call was aborted: throttle repeat nag loops on withdraw too.
      if ((message as { type?: unknown } | null)?.type === "withdraw") {
        pausePasskey(origin, requestOptions);
        end(requestId, "none", "", true, outcomeOf("cancelled"));
      }
      return;
    }
    if (starting) return;
    if (!isBridgeAsk(message)) {
      refuse();
      return;
    }
    starting = true;
    void (async () => {
      await throttleReady;
      const granted = await chrome.permissions.contains({ origins: ALL_SITES }).catch(() => false);
      if (
        disconnected
        || !granted
        || [...waiting.values()].some((other) => other.tabId === tabId)
        || isPasskeyPaused(origin, message.options)
      ) {
        if (!disconnected) refuse();
        return;
      }
      const id = crypto.randomUUID();
      requestId = id;
      requestOptions = message.options;
      const giveUp = setTimeout(() => {
        pausePasskey(origin, message.options);
        end(id, "none", "", true, outcomeOf("expired"));
      }, waitFor(message.timeout));
      begin(id, { kind: "passkey", request: passkeyRequest(message.kind, id, tabId, origin, message.options), page: port, tabId, giveUp });
    })();
  });
  // The document went: a navigation, a reload, or the tab closing.
  port.onDisconnect.addListener(() => {
    disconnected = true;
    if (requestId !== null) end(requestId, "none", "", true);
  });
}

/** The scripts for passkeys, put into the page itself of every https page once the owner gives access to all sites. */
const PASSKEY_SCRIPTS = [
  { id: "passkey-page", js: ["passkey-page.js"], matches: ["https://*/*"], runAt: "document_start", world: "MAIN", allFrames: false, persistAcrossSessions: true },
  { id: "passkey-bridge", js: ["passkey-bridge.js"], matches: ["https://*/*"], runAt: "document_start", world: "ISOLATED", allFrames: false, persistAcrossSessions: true },
] satisfies chrome.scripting.RegisteredContentScript[];

/** Brings the scripts for passkeys in line with the access the owner gave, one change at a time. */
let following: Promise<void> = Promise.resolve();
function followAccess() {
  following = following.then(async () => {
    const granted = await chrome.permissions.contains({ origins: ALL_SITES });
    if (!granted) {
      for (const [requestId, request] of [...waiting]) {
        if (request.kind === "passkey") end(requestId, "none", "", true, toBrowser());
      }
      for (const tabId of [...pendingSaves.keys()]) {
        clearPendingSave(tabId, true);
      }
    }
    const registered = await chrome.scripting.getRegisteredContentScripts({ ids: PASSKEY_SCRIPTS.map((script) => script.id) });
    if (granted && registered.length === PASSKEY_SCRIPTS.length) return;
    if (registered.length > 0) await chrome.scripting.unregisterContentScripts({ ids: registered.map((script) => script.id) });
    if (granted) await chrome.scripting.registerContentScripts(PASSKEY_SCRIPTS);
  }).catch(() => { /* tried again at the next change or start */ });
}

/** Ends the request made in a tab, when the browser says the tab navigated or closed. */
function tabLeft(tabId: number, closing = false) {
  let endedAny = false;
  for (const [requestId, request] of waiting) {
    if (request.tabId === tabId && (closing || request.kind !== "save")) {
      end(requestId, "none", "", true);
      endedAny = true;
    }
  }
  if (closing || endedAny) {
    const popups = popupPorts.get(tabId);
    if (popups) {
      for (const port of [...popups]) {
        try { port.postMessage({ type: "close" }); } catch { /* already closed */ }
      }
    }
  }
}

/** Handles the extension's own popup (status in Tier 1; Zero Standing Key unlock/picker in Tier 2). */
function servePopup(port: chrome.runtime.Port) {
  const sender = port.sender;
  const popupUrl = chrome.runtime.getURL("popup.html");
  if (
    sender?.id !== chrome.runtime.id
    || typeof sender.url !== "string"
    || (sender.url !== popupUrl && !sender.url.startsWith(`${popupUrl}?`) && !sender.url.startsWith(`${popupUrl}#`))
  ) {
    try { port.disconnect(); } catch { /* already closed */ }
    return;
  }
  let boundTab: number | null = null;
  let claimedPasskeyId: string | null = null;
  const bindTab = (tabId: number) => {
    if (boundTab === tabId) return;
    unbind(false);
    boundTab = tabId;
    let set = popupPorts.get(tabId);
    if (!set) { set = new Set(); popupPorts.set(tabId, set); }
    set.add(port);
  };
  const unbind = (cancelStandaloneOnClose: boolean) => {
    const prevTab = boundTab;
    if (prevTab !== null) {
      const set = popupPorts.get(prevTab);
      if (set) {
        set.delete(port);
        if (set.size === 0) popupPorts.delete(prevTab);
      }
      boundTab = null;
    }
    if (!cancelStandaloneOnClose) return;
    if (claimedPasskeyId !== null) {
      const reqId = claimedPasskeyId;
      claimedPasskeyId = null;
      const req = waiting.get(reqId);
      if (req && req.transport === "standalone") {
        end(reqId, "none", "", false, toBrowser());
      }
    }
    if (prevTab !== null && !popupPorts.has(prevTab)) {
      for (const [reqId, req] of [...waiting]) {
        if (req.tabId === prevTab && req.transport === "standalone" && req.kind !== "passkey") {
          end(reqId, "none", "", false);
        }
      }
    }
  };
  port.onDisconnect.addListener(() => unbind(true));
  port.onMessage.addListener((message: unknown) => {
    if (typeof message !== "object" || message === null) return;
    const msgObj = message as { type?: unknown; tabId?: unknown; requestId?: unknown; reply?: unknown; code?: unknown };
    const { type } = msgObj;

    if (type === "standalone:claim" && typeof msgObj.requestId === "string") {
      const reqId = msgObj.requestId;
      void configReady.then(async () => {
        const req = waiting.get(reqId);
        if (!req || req.transport !== "standalone") {
          try { port.postMessage({ type: "close" }); } catch { /* gone */ }
          return;
        }
        claimedPasskeyId = reqId;
        bindTab(req.tabId);
        const meta = await loadStandaloneSnapshotMeta();
        try {
          port.postMessage({ type: "mode", mode: activeTransportMode(), wasmVaultAvailable: WASM_VAULT_AVAILABLE, hasVault: meta.hasVault });
          port.postMessage({ type: "standalone:request", request: req.request });
        } catch { unbind(true); }
      });
      return;
    }

    if (type === "standalone:reply") {
      void configReady.then(() => {
        if (activeTransportMode() !== "standalone") return;
        const reply = msgObj.reply;
        if (typeof reply !== "object" || reply === null) return;
        const reqId = (reply as { requestId?: unknown }).requestId;
        if (typeof reqId !== "string") return;
        const pending = waiting.get(reqId);
        if (!pending || pending.transport !== "standalone") return;
        if (claimedPasskeyId === reqId) claimedPasskeyId = null;
        fromHost(reply);
      });
      return;
    }

    if (type === "standalone:error" && typeof msgObj.requestId === "string" && typeof msgObj.code === "string") {
      const reqId = msgObj.requestId;
      const code = msgObj.code;
      void configReady.then(() => {
        if (activeTransportMode() !== "standalone") return;
        const pending = waiting.get(reqId);
        if (!pending || pending.transport !== "standalone") return;
        if (claimedPasskeyId === reqId) claimedPasskeyId = null;
        fromHost({ type: "error", requestId: reqId, code });
      });
      return;
    }

    const tabId = msgObj.tabId;
    if (typeof tabId !== "number" || !Number.isInteger(tabId)) return;
    bindTab(tabId);
    if (type === "cancel") {
      for (const [requestId, request] of waiting) {
        if (request.tabId === tabId) end(requestId, "none", msg("statusRequestCancelled", "Request cancelled."), true);
      }
      return;
    }
    if (type === "save:dismiss") {
      clearPendingSave(tabId, true);
      try { port.postMessage({ type: "status", mark: "none", text: msg("statusSaveDismissed", "Login not saved.") }); } catch { unbind(false); }
      return;
    }
    if (type === "save:done") {
      const updated = Boolean((msgObj as { updated?: unknown }).updated);
      clearPendingSave(tabId, false);
      const text = updated
        ? msg("statusSavedUpdated", "Updated the saved password in Open Secret Manager.")
        : msg("statusSavedNew", "Saved the new login in Open Secret Manager.");
      show(tabId, "filled", text);
      setTimeout(() => show(tabId, "none", ""), FILLED_MARK_MS);
      return;
    }
    if (type === "save:send") {
      void configReady.then(() => {
        const pending = pendingSaves.get(tabId);
        if (!pending) {
          try { port.postMessage({ type: "status", mark: "problem", text: msg("errSaveExpired", "The captured login expired. Submit the form again to save it.") }); } catch { unbind(false); }
          return;
        }
        const { origin, username, password } = pending;
        clearPendingSave(tabId, false);
        const requestId = crypto.randomUUID();
        begin(requestId, {
          kind: "save",
          request: saveRequest(requestId, tabId, origin, username, password),
          tabId,
          giveUp: giveUp(requestId),
        });
      });
      return;
    }
    if (type === "save:from-page") {
      void configReady.then(async () => {
        const active = [...waiting.values()].find(
          (other): other is Waiting & ({ kind: "login" } | { kind: "signup" }) =>
            other.tabId === tabId && (other.kind === "login" || other.kind === "signup"),
        );
        if (!active) return;
        const { documentId, origin } = active.request;
        const typed = await new Promise<TypedLogin | null>((resolve) => {
          const timer = setTimeout(() => resolve(null), PAGE_ANSWERS_WITHIN_MS);
          const onMsg = (m: unknown) => {
            if (!isTypedLogin(m)) return;
            clearTimeout(timer);
            active.page.onMessage.removeListener(onMsg);
            resolve(m);
          };
          active.page.onMessage.addListener(onMsg);
          try {
            active.page.postMessage({ type: "read_typed", documentId, origin } satisfies ToPage);
          } catch {
            clearTimeout(timer);
            active.page.onMessage.removeListener(onMsg);
            resolve(null);
          }
        });
        if (!typed || !typed.password) {
          try { port.postMessage({ type: "status", mark: "problem", text: msg("errNoTypedPassword", "No typed password was found in the form.") }); } catch { unbind(false); }
          return;
        }
        end(active.request.requestId, "none", "", true);
        const mode = activeTransportMode();
        storePendingSave(tabId, origin, typed.username, typed.password);
        const pending = pendingSaves.get(tabId);
        if (!pending) return;
        if (mode === "standalone") {
          try { port.postMessage(saveOfferPayload(pending, mode)); } catch { unbind(false); }
        } else {
          const { username, password } = pending;
          clearPendingSave(tabId, false);
          const requestId = crypto.randomUUID();
          begin(requestId, {
            kind: "save",
            request: saveRequest(requestId, tabId, origin, username, password),
            tabId,
            giveUp: giveUp(requestId),
          });
        }
      });
      return;
    }
    if (type === "open" || type === "ask") {
      void configReady.then(async () => {
        const mode = activeTransportMode();
        const meta = mode === "standalone" ? await loadStandaloneSnapshotMeta() : { hasVault: false, updatedAtMs: null };
        try {
          port.postMessage({ type: "mode", mode, wasmVaultAvailable: WASM_VAULT_AVAILABLE, hasVault: meta.hasVault });
        } catch { unbind(false); return; }

        if (type === "open") {
          const pendingSave = pendingSaves.get(tabId);
          if (pendingSave) {
            try { port.postMessage(saveOfferPayload(pendingSave, mode)); } catch { unbind(false); }
            return;
          }
          const existing = [...waiting.values()].find((other) => other.tabId === tabId && other.kind !== "passkey");
          if (existing) {
            if (mode === "standalone" && existing.transport === "standalone") {
              const context = existing.kind === "login" || existing.kind === "signup"
                ? { typedUsername: existing.typedUsername, hasTypedPassword: existing.hasTypedPassword }
                : undefined;
              try { port.postMessage({ type: "standalone:request", request: existing.request, context }); } catch { unbind(false); }
            } else {
              const current = tabStatus.get(tabId) ?? { mark: "waiting" as Mark, text: msg("statusWaitingGeneric", "Waiting for you in Open Secret Manager.") };
              try { port.postMessage({ type: "status", ...current }); } catch { unbind(false); }
            }
            if ((existing.kind === "login" || existing.kind === "signup") && existing.hasTypedPassword) {
              try { port.postMessage({ type: "typed:available", origin: existing.request.origin, username: existing.typedUsername }); } catch { unbind(false); }
            }
            return;
          }
        } else {
          clearPendingSave(tabId, false);
        }
        void chrome.tabs.get(tabId).then((tab) => ask(tab), () => {
          try { port.postMessage({ type: "status", mark: "problem", text: msg("errTabReadFailed", "This tab could not be read.") }); } catch { unbind(false); }
        });
      });
    }
  });
}

function broadcastRemoteStatus() {
  const snapshot = toRemoteStatusSnapshot(remoteConfig, pairingState, isWasmBridgeAvailable());
  for (const port of [...optionsPorts]) {
    try { port.postMessage({ type: "remote:status", status: snapshot }); } catch { optionsPorts.delete(port); }
  }
}

async function broadcastStandaloneStatus() {
  const meta = await loadStandaloneSnapshotMeta();
  const snapshot = toStandaloneStatusSnapshot(standaloneConfig, meta, WASM_VAULT_AVAILABLE);
  for (const port of [...optionsPorts]) {
    try { port.postMessage({ type: "standalone:status", status: snapshot }); } catch { optionsPorts.delete(port); }
  }
}

function cancelActivePairing(resetToIdle = true) {
  if (pairingAbort) {
    const controller = pairingAbort;
    pairingAbort = null;
    controller.abort();
  }
  if (resetToIdle && pairingState.state !== "idle") {
    pairingState = { state: "idle" };
    broadcastRemoteStatus();
  }
}

async function startOptionsPairing(linkCodeText: string, browserLabel: string) {
  await remoteConfigReady;
  if (!isWasmBridgeAvailable()) {
    pairingState = {
      state: "error",
      message: msg("errRemoteUnavailable", "Remote device support is not included in this extension build."),
    };
    broadcastRemoteStatus();
    return;
  }
  cancelActivePairing(false);
  const controller = new AbortController();
  pairingAbort = controller;
  pairingState = { state: "connecting" };
  broadcastRemoteStatus();

  try {
    const bridge = await loadWasmBridge();
    const browserKind = detectBrowserKind();
    const label = browserLabel.trim() || defaultBrowserLabel(browserKind);
    const paired = await runRemotePairing({
      linkCodeText,
      browserKind,
      browserLabel: label,
      bridge,
      signal: controller.signal,
      onUpdate: (progress) => {
        if (pairingAbort !== controller) return;
        pairingState = progress;
        broadcastRemoteStatus();
      },
    });
    if (pairingAbort !== controller) return;
    pairingAbort = null;
    if (remoteSession) {
      remoteSession.close();
      remoteSession = undefined;
    }
    remoteConfig = { version: 1, mode: "remote", pairing: paired };
    await saveRemoteConfig(remoteConfig);
    if (standaloneConfig.active) {
      standaloneConfig = { ...standaloneConfig, active: false };
      await saveStandaloneConfig(standaloneConfig);
    }
    pairingState = { state: "idle" };
    broadcastRemoteStatus();
    void broadcastStandaloneStatus();
  } catch (err) {
    if (pairingAbort !== controller) return;
    pairingAbort = null;
    if (err instanceof RemoteTransportError && err.code === "pairing_cancelled") {
      pairingState = { state: "idle" };
    } else {
      pairingState = {
        state: "error",
        message: err instanceof Error
          ? err.message
          : msg("errRemotePairRejected", "Your device did not accept the pairing handshake. Keep its pairing screen open and try again."),
      };
    }
    broadcastRemoteStatus();
  }
}

/** Handles Track 1 remote-device pairing and Track 2 opt-in standalone controls from the extension's Options page. */
function serveOptions(port: chrome.runtime.Port) {
  const sender = port.sender;
  const optionsUrl = chrome.runtime.getURL("options.html");
  if (
    sender?.id !== chrome.runtime.id
    || typeof sender.url !== "string"
    || (sender.url !== optionsUrl && !sender.url.startsWith(`${optionsUrl}?`) && !sender.url.startsWith(`${optionsUrl}#`))
  ) {
    try { port.disconnect(); } catch { /* already closed */ }
    return;
  }
  optionsPorts.add(port);
  port.onDisconnect.addListener(() => {
    optionsPorts.delete(port);
    if (optionsPorts.size === 0 && pairingAbort) {
      cancelActivePairing(true);
    }
  });
  port.onMessage.addListener((message: unknown) => {
    if (typeof message !== "object" || message === null) return;
    const msgObj = message as { type?: unknown; linkCode?: unknown; browserLabel?: unknown; mode?: unknown; minutes?: unknown };
    if (msgObj.type === "remote:status") {
      void remoteConfigReady.then(() => {
        try {
          port.postMessage({
            type: "remote:status",
            status: toRemoteStatusSnapshot(remoteConfig, pairingState, isWasmBridgeAvailable()),
          });
        } catch { optionsPorts.delete(port); }
      });
      return;
    }
    if (msgObj.type === "standalone:status") {
      void standaloneConfigReady.then(async () => {
        const meta = await loadStandaloneSnapshotMeta();
        try {
          port.postMessage({
            type: "standalone:status",
            status: toStandaloneStatusSnapshot(standaloneConfig, meta, WASM_VAULT_AVAILABLE),
          });
        } catch { optionsPorts.delete(port); }
      });
      return;
    }
    if (msgObj.type === "remote:pair-start") {
      const linkCode = typeof msgObj.linkCode === "string" ? msgObj.linkCode : "";
      const browserLabel = typeof msgObj.browserLabel === "string" ? msgObj.browserLabel : "";
      void startOptionsPairing(linkCode, browserLabel);
      return;
    }
    if (msgObj.type === "remote:pair-cancel") {
      cancelActivePairing(true);
      return;
    }
    if (msgObj.type === "remote:disconnect") {
      cancelActivePairing(false);
      void remoteConfigReady.then(async () => {
        if (remoteSession) {
          remoteSession.close();
          remoteSession = undefined;
        }
        remoteConfig = { version: 1, mode: "native", pairing: null };
        await saveRemoteConfig(remoteConfig);
        pairingState = { state: "idle" };
        broadcastRemoteStatus();
      });
      return;
    }
    if (msgObj.type === "remote:set-mode" && (msgObj.mode === "native" || msgObj.mode === "remote")) {
      const requestedMode: TransportMode = msgObj.mode;
      void configReady.then(async () => {
        const nextMode: TransportMode = requestedMode === "remote" && remoteConfig.pairing !== null ? "remote" : "native";
        if (nextMode !== remoteConfig.mode && remoteSession) {
          remoteSession.close();
          remoteSession = undefined;
        }
        remoteConfig = { ...remoteConfig, mode: nextMode };
        await saveRemoteConfig(remoteConfig);
        if (standaloneConfig.active) {
          standaloneConfig = { ...standaloneConfig, active: false };
          await saveStandaloneConfig(standaloneConfig);
        }
        broadcastRemoteStatus();
        void broadcastStandaloneStatus();
      });
      return;
    }
    if (msgObj.type === "standalone:enable") {
      if (!WASM_VAULT_AVAILABLE) return;
      void configReady.then(async () => {
        if (remoteSession) {
          remoteSession.close();
          remoteSession = undefined;
        }
        standaloneConfig = {
          ...standaloneConfig,
          enabled: true,
          active: true,
          consentedAtMs: standaloneConfig.consentedAtMs ?? Date.now(),
        };
        await saveStandaloneConfig(standaloneConfig);
        broadcastRemoteStatus();
        void broadcastStandaloneStatus();
      });
      return;
    }
    if (msgObj.type === "standalone:set-mode" && (msgObj.mode === "native" || msgObj.mode === "remote" || msgObj.mode === "standalone")) {
      const requested = msgObj.mode;
      void configReady.then(async () => {
        if (requested === "standalone") {
          if (!standaloneConfig.enabled || !WASM_VAULT_AVAILABLE) return;
          if (remoteSession) {
            remoteSession.close();
            remoteSession = undefined;
          }
          standaloneConfig = { ...standaloneConfig, active: true };
          await saveStandaloneConfig(standaloneConfig);
        } else {
          const nextRemote: TransportMode = requested === "remote" && remoteConfig.pairing !== null ? "remote" : "native";
          if (nextRemote !== remoteConfig.mode && remoteSession) {
            remoteSession.close();
            remoteSession = undefined;
          }
          remoteConfig = { ...remoteConfig, mode: nextRemote };
          await saveRemoteConfig(remoteConfig);
          if (standaloneConfig.active) {
            standaloneConfig = { ...standaloneConfig, active: false };
            await saveStandaloneConfig(standaloneConfig);
          }
        }
        broadcastRemoteStatus();
        void broadcastStandaloneStatus();
      });
      return;
    }
    if (msgObj.type === "standalone:set-idle-lock") {
      const minutes = clampIdleLockMinutes(msgObj.minutes);
      void standaloneConfigReady.then(async () => {
        standaloneConfig = { ...standaloneConfig, idleLockMinutes: minutes };
        await saveStandaloneConfig(standaloneConfig);
        void broadcastStandaloneStatus();
      });
      return;
    }
    if (msgObj.type === "standalone:wipe") {
      void configReady.then(async () => {
        await wipeStandaloneVault();
        standaloneConfig = defaultStandaloneConfig();
        await saveStandaloneConfig(standaloneConfig);
        broadcastRemoteStatus();
        void broadcastStandaloneStatus();
      });
    }
  });
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (STANDALONE_CONFIG_KEY in changes) {
    void loadStandaloneConfig().then((cfg) => {
      standaloneConfig = cfg;
      standaloneConfigLoaded = true;
      void broadcastStandaloneStatus();
    });
  } else if (STANDALONE_VAULT_KEY in changes) {
    void broadcastStandaloneStatus();
  }
});

chrome.runtime.onMessage.addListener((message: unknown, sender) => {
  if (sender.id !== chrome.runtime.id) return;
  if (typeof message !== "object" || message === null) return;
  const obj = message as { type?: unknown; username?: unknown; password?: unknown };
  if (obj.type !== "capture_login") return;
  const tabId = sender.tab?.id;
  if (tabId === undefined || sender.frameId !== 0) return;
  const origin = attestedOrigin(sender);
  if (!origin || origin === "null" || pageOrigin(sender.tab?.url) !== origin) return;
  if (typeof obj.username !== "string" || typeof obj.password !== "string") return;
  if (
    obj.username.length > MAX_SAVE_USERNAME
    || obj.password.length === 0
    || obj.password.length > MAX_SAVE_PASSWORD
    || obj.username.includes("\0")
    || obj.password.includes("\0")
  ) {
    return;
  }
  const username = obj.username.trim();
  const password = obj.password;
  void chrome.permissions.contains({ origins: ALL_SITES }).then((granted) => {
    if (!granted) return;
    const recent = recentlyFilled.get(tabId);
    if (recent && Date.now() < recent.until) {
      if (recent.origin === origin && recent.password === password && (recent.username === username || !username)) {
        return;
      }
    }
    storePendingSave(tabId, origin, username, password);
  }).catch(() => {});
});

chrome.action.onClicked.addListener((tab) => { void ask(tab); });
chrome.tabs.onRemoved.addListener((tabId) => {
  tabLeft(tabId, true);
  clearPendingSave(tabId, false);
  recentlyFilled.delete(tabId);
  tabStatus.delete(tabId);
  popupPorts.delete(tabId);
});
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading" || changeInfo.url !== undefined) tabLeft(tabId, false);
  const pending = pendingSaves.get(tabId);
  if (!pending) return;
  if (changeInfo.url !== undefined) {
    const nextOrigin = pageOrigin(changeInfo.url);
    if (!nextOrigin || siteKeyOf(nextOrigin) !== pending.siteKey) {
      clearPendingSave(tabId, true);
      return;
    }
  }
  if (changeInfo.status === "complete") {
    let host = pending.origin;
    try { host = new URL(pending.origin).hostname; } catch { /* fallback */ }
    show(tabId, "save", msg("statusSaveBadge", "Save login for $1", host));
  }
});
chrome.tabs.onReplaced.addListener((_addedTabId, removedTabId) => {
  tabLeft(removedTabId, true);
  clearPendingSave(removedTabId, false);
  recentlyFilled.delete(removedTabId);
  tabStatus.delete(removedTabId);
  popupPorts.delete(removedTabId);
});
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "passkey") {
    servePasskey(port);
  } else if (port.name === "popup") {
    servePopup(port);
  } else if (port.name === "options") {
    serveOptions(port);
  } else if (port.name.startsWith("fill:")) {
    acceptFillPort(port);
  } else {
    try { port.disconnect(); } catch { /* already closed */ }
  }
});
chrome.permissions.onAdded.addListener(followAccess);
chrome.permissions.onRemoved.addListener(followAccess);
chrome.runtime.onInstalled.addListener(followAccess);
chrome.runtime.onStartup.addListener(followAccess);
followAccess();
