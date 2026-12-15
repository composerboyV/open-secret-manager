// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Toolbar popup (and dedicated passkey prompt window in Tier 2 standalone mode).
//
// - Tier 1 (Desktop native host / Track 1 remote phone): starts a fill on open
//   (one-click UX), shows live waiting/error/filled status, and NEVER loads
//   `osm-wasm-vault` or sees any vault list.
// - Tier 2 (Opt-in standalone vault): enforces Zero Standing Key — loads the
//   encrypted `OSM-SV1` snapshot from `chrome.storage.local`, unlocks on demand
//   via WebAuthn PRF or Master Password inside the popup, releases ONLY the
//   single chosen login/card/identity/passkey back to `background.ts`, and
//   immediately calls `vault.lock(); vault.free();` before closing or showing
//   confirmation.

import { applyDocumentI18n, msg } from "./i18n.ts";
import type { CardReply, CardRequest, FillReply, FillRequest, IdentityReply, IdentityRequest, PasskeyReply, PasskeyRequest, SignupReply, SignupRequest } from "./protocol.ts";
import { loadStandaloneSnapshotBytes, saveStandaloneSnapshotBytes } from "./standalone-storage.ts";
import { avatarGlyphFor, initExtensionTheme } from "./theme.ts";
import { loadWasmVault } from "./wasm-vault.ts";
import type {
  FillCredentialsDto,
  ItemSummaryDto,
  PasskeyCreateChoicesDto,
  PasskeyGetChoicesDto,
  StandaloneCardFillDto,
  StandaloneIdentityFillDto,
  WasmStandaloneVaultHandle,
  WasmVault,
  WebAuthnPrfDescriptorDto,
} from "./wasm-vault-types.ts";
import { evaluateWebAuthnPrf } from "./webauthn-prf.ts";

type Mark = "waiting" | "filled" | "save" | "problem" | "none";
type Mode = "native" | "remote" | "standalone";
type StandaloneSaveOffer = {
  type: "save_offer";
  origin: string;
  username: string;
  password: string;
  passwordLen: number;
};
type ActiveStandaloneRequest = FillRequest | SignupRequest | CardRequest | IdentityRequest | PasskeyRequest | StandaloneSaveOffer;
type RequestContext = { typedUsername: string; hasTypedPassword: boolean };

const modePillEl = document.getElementById("mode-pill") as HTMLSpanElement | null;
const badgeEl = document.getElementById("badge") as HTMLSpanElement;
const messageEl = document.getElementById("message") as HTMLParagraphElement;
const noteEl = document.getElementById("note") as HTMLParagraphElement;
const typedSaveBar = document.getElementById("typed-save-bar") as HTMLDivElement | null;
const typedSaveBtn = document.getElementById("typed-save-btn") as HTMLButtonElement | null;
const saveOfferCard = document.getElementById("save-offer-card") as HTMLDivElement | null;
const saveOfferOriginEl = document.getElementById("save-offer-origin") as HTMLDivElement | null;
const saveOfferMetaEl = document.getElementById("save-offer-meta") as HTMLParagraphElement | null;
const saveOfferSendBtn = document.getElementById("save-offer-send-btn") as HTMLButtonElement | null;
const saveOfferDismissBtn = document.getElementById("save-offer-dismiss-btn") as HTMLButtonElement | null;
const saveOfferFillBtn = document.getElementById("save-offer-fill-btn") as HTMLButtonElement | null;
const openVaultBtn = document.getElementById("open-vault") as HTMLButtonElement;
const cancelBtn = document.getElementById("cancel") as HTMLButtonElement;
const retryBtn = document.getElementById("retry") as HTMLButtonElement;
const optionsBtn = document.getElementById("options") as HTMLButtonElement;

const standaloneSection = document.getElementById("standalone-section") as HTMLElement;
const setupBox = document.getElementById("standalone-setup-box") as HTMLDivElement;
const setupBtn = document.getElementById("standalone-setup-btn") as HTMLButtonElement;
const requestCard = document.getElementById("standalone-request-card") as HTMLDivElement;
const kindLabelEl = document.getElementById("standalone-kind-label") as HTMLSpanElement;
const originEl = document.getElementById("standalone-origin") as HTMLDivElement;
const extraMetaEl = document.getElementById("standalone-extra-meta") as HTMLDivElement;
const unlockPanel = document.getElementById("standalone-unlock-panel") as HTMLDivElement;
const prfBtn = document.getElementById("standalone-prf-btn") as HTMLButtonElement;
const unlockForm = document.getElementById("standalone-unlock-form") as HTMLFormElement;
const passwordInput = document.getElementById("standalone-password") as HTMLInputElement;
const unlockBtn = document.getElementById("standalone-unlock-btn") as HTMLButtonElement;
const pickerPanel = document.getElementById("standalone-picker-panel") as HTMLDivElement;
const pickerBody = document.getElementById("standalone-picker-body") as HTMLDivElement;
const errorBox = document.getElementById("standalone-error") as HTMLDivElement;

applyDocumentI18n();
initExtensionTheme();

const LABELS: Record<Mark, string> = {
  waiting: msg("badgeWaiting", "Waiting"),
  filled: msg("badgeFilled", "Filled"),
  save: msg("badgeSave", "Save"),
  problem: msg("badgeProblem", "Problem"),
  none: msg("badgeReady", "Ready"),
};

const params = new URLSearchParams(location.search);
const standaloneClaimId = params.get("standaloneRequest");

let currentMode: Mode = "native";
let activeTabId: number | null = null;
let activePort: chrome.runtime.Port | null = null;
let activeRequest: ActiveStandaloneRequest | null = null;
let activeContext: RequestContext = { typedUsername: "", hasTypedPassword: false };
let activeWasm: WasmVault | null = null;
let activeVault: WasmStandaloneVaultHandle | null = null;
let activePrfDescriptor: WebAuthnPrfDescriptorDto | null = null;
let unlocking = false;

function setVaultState(state: "locked" | "unlocked" | "wiped") {
  standaloneSection.dataset.vaultState = state;
}

function showStandaloneError(text: string) {
  if (!text) {
    errorBox.hidden = true;
    errorBox.textContent = "";
  } else {
    errorBox.hidden = false;
    errorBox.textContent = text;
  }
}

/** Zero Standing Key: wipes WASM vault keys, inputs, and picker DOM immediately. */
function wipeVault(nextState: "locked" | "wiped" = "wiped") {
  if (activeVault) {
    try { activeVault.lock(); } catch { /* already locked */ }
    try { activeVault.free(); } catch { /* already freed */ }
    activeVault = null;
  }
  if (activeRequest?.type === "save_offer") {
    activeRequest.password = "";
    activeRequest.username = "";
  }
  activePrfDescriptor = null;
  unlocking = false;
  passwordInput.value = "";
  pickerBody.textContent = "";
  pickerPanel.hidden = true;
  unlockPanel.hidden = true;
  prfBtn.hidden = true;
  setVaultState(nextState);
}

window.addEventListener("pagehide", () => wipeVault("wiped"));
window.addEventListener("beforeunload", () => wipeVault("wiped"));

function render(mark: Mark, text: string) {
  badgeEl.dataset.mark = mark;
  badgeEl.textContent = LABELS[mark];
  messageEl.dataset.mark = mark;
  messageEl.textContent = text || msg("popupChooseDefault", "Choose a login or card in Open Secret Manager.");
  cancelBtn.hidden = mark !== "waiting";
  retryBtn.hidden = mark === "waiting" || mark === "save" || standaloneClaimId !== null;
  retryBtn.textContent = mark === "problem" ? msg("popupTryAgain", "Try again") : msg("popupFillPage", "Fill this page");
  if (mark === "filled" || mark === "problem") {
    if (typedSaveBar) typedSaveBar.hidden = true;
    if (saveOfferCard) saveOfferCard.hidden = true;
    requestCard.hidden = true;
    wipeVault("wiped");
  }
}

function applyMode(mode: Mode, hasVault: boolean) {
  currentMode = mode;
  const standalone = mode === "standalone";
  if (modePillEl) {
    modePillEl.hidden = false;
    modePillEl.textContent = mode === "standalone"
      ? msg("popupModeStandalone", "Standalone")
      : mode === "remote"
        ? msg("popupModeRemote", "Phone")
        : msg("popupModeDesktop", "Desktop");
  }
  openVaultBtn.hidden = !standalone;
  standaloneSection.hidden = !standalone;
  noteEl.textContent = standalone
    ? msg("popupStandaloneNote", "Standalone vault (Tier 2). Unlocks only for this fill and wipes keys immediately afterward.")
    : mode === "remote"
      ? msg("popupRemoteNote", "Approve this fill on your paired device. This extension never sees your vault list.")
      : msg("popupNote", "Logins are chosen in the Open Secret Manager app. This extension never sees your vault list.");
  if (standalone) {
    setupBox.hidden = hasVault;
    if (!hasVault) {
      requestCard.hidden = true;
      wipeVault("locked");
    }
  } else {
    setupBox.hidden = true;
    requestCard.hidden = true;
    wipeVault("wiped");
  }
}

function openVaultPage() {
  wipeVault("wiped");
  void chrome.tabs.create({ url: chrome.runtime.getURL("vault.html") });
  window.close();
}

openVaultBtn.addEventListener("click", openVaultPage);
setupBtn.addEventListener("click", openVaultPage);
optionsBtn.addEventListener("click", () => {
  wipeVault("wiped");
  void chrome.runtime.openOptionsPage();
  window.close();
});

function requestKindLabel(req: ActiveStandaloneRequest): string {
  switch (req.type) {
    case "fill_request": return msg("popupKindLogin", "Login");
    case "signup_request": return msg("popupKindSignup", "Sign up / New password");
    case "save_offer": return msg("popupKindSave", "Save login");
    case "card_request": return msg("popupKindCard", "Payment card");
    case "identity_request": return msg("popupKindIdentity", "Identity");
    case "passkey_create": return msg("popupKindPasskeyCreate", "Create passkey");
    case "passkey_get": return msg("popupKindPasskeyGet", "Sign in with passkey");
  }
}

function requestTargetOrigin(req: ActiveStandaloneRequest): string {
  return req.type === "card_request" ? req.topOrigin : req.origin;
}

async function prepareStandaloneRequest(req: ActiveStandaloneRequest, ctx?: Partial<RequestContext>) {
  wipeVault("locked");
  activeRequest = req;
  activeContext = {
    typedUsername: typeof ctx?.typedUsername === "string" ? ctx.typedUsername : "",
    hasTypedPassword: Boolean(ctx?.hasTypedPassword),
  };
  showStandaloneError("");
  if (saveOfferCard) saveOfferCard.hidden = true;
  standaloneSection.hidden = false;
  setupBox.hidden = true;
  requestCard.hidden = false;
  kindLabelEl.textContent = requestKindLabel(req);
  originEl.textContent = requestTargetOrigin(req);
  unlockBtn.textContent = req.type === "save_offer"
    ? msg("popupStandaloneUnlockSaveBtn", "Unlock once to save")
    : msg("popupStandaloneUnlockBtn", "Unlock once to fill");

  if (req.type === "card_request") {
    const otherOrigins = [...new Set(req.frames.map((f) => f.origin).filter((o) => o !== req.topOrigin))];
    if (otherOrigins.length > 0) {
      extraMetaEl.hidden = false;
      extraMetaEl.textContent = msg("popupCardFrameOrigins", "Payment frame: $1", otherOrigins.join(", "));
    } else {
      extraMetaEl.hidden = true;
      extraMetaEl.textContent = "";
    }
  } else {
    extraMetaEl.hidden = true;
    extraMetaEl.textContent = "";
  }

  try {
    const [wasm, snapshot] = await Promise.all([loadWasmVault(), loadStandaloneSnapshotBytes()]);
    if (activeRequest !== req) return;
    if (!snapshot) {
      setupBox.hidden = false;
      requestCard.hidden = true;
      return;
    }
    activeWasm = wasm;
    activeVault = wasm.WasmStandaloneVault.from_snapshot(snapshot);
    setVaultState("locked");
    const prfJson = activeVault.prf_descriptor_json();
    activePrfDescriptor = prfJson ? (JSON.parse(prfJson) as WebAuthnPrfDescriptorDto) : null;
    prfBtn.hidden = activePrfDescriptor === null;
    unlockPanel.hidden = false;
    pickerPanel.hidden = true;
    if (activePrfDescriptor) {
      prfBtn.focus();
    } else {
      passwordInput.focus();
    }
  } catch (err) {
    wipeVault("locked");
    showStandaloneError(err instanceof Error ? err.message : msg("errStandaloneLoadFailed", "Could not load the local standalone vault."));
  }
}

function sendStandaloneReplyAndWipe(reply: FillReply | SignupReply | CardReply | IdentityReply | PasskeyReply) {
  const isPasskeyPrompt = standaloneClaimId !== null;
  activeRequest = null;
  wipeVault("wiped");
  requestCard.hidden = true;
  activePort?.postMessage({ type: "standalone:reply", reply });
  if (isPasskeyPrompt) {
    setTimeout(() => window.close(), 120);
  }
}

function sendStandaloneErrorAndWipe(requestId: string, code: string) {
  const isPasskeyPrompt = standaloneClaimId !== null;
  activeRequest = null;
  wipeVault("wiped");
  requestCard.hidden = true;
  activePort?.postMessage({ type: "standalone:error", requestId, code });
  if (isPasskeyPrompt) {
    setTimeout(() => window.close(), 120);
  }
}

function createItemButton(
  title: string,
  subtitle: string,
  onClick: () => void,
  testId?: string,
  opts?: { kind?: string; badge?: string },
): HTMLButtonElement {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "item-btn";
  if (testId) btn.dataset.itemId = testId;
  const kind = opts?.kind ?? "login";
  const avatar = document.createElement("span");
  avatar.className = `kind-avatar kind-${kind}`;
  avatar.setAttribute("aria-hidden", "true");
  avatar.textContent = avatarGlyphFor(kind, title);
  btn.appendChild(avatar);

  const copy = document.createElement("span");
  copy.className = "item-btn-copy";
  const titleSpan = document.createElement("span");
  titleSpan.className = "item-title";
  titleSpan.textContent = title;
  copy.appendChild(titleSpan);
  if (subtitle) {
    const subSpan = document.createElement("span");
    subSpan.className = "item-sub";
    subSpan.textContent = subtitle;
    copy.appendChild(subSpan);
  }
  btn.appendChild(copy);
  if (opts?.badge) {
    const tag = document.createElement("span");
    tag.className = "item-tag";
    tag.textContent = opts.badge;
    btn.appendChild(tag);
  }
  btn.addEventListener("click", onClick);
  return btn;
}

pickerBody.addEventListener("keydown", (event) => {
  if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
  const buttons = Array.from(pickerBody.querySelectorAll<HTMLButtonElement>(".item-btn"))
    .filter((btn) => btn.offsetParent !== null);
  if (buttons.length === 0) return;
  const currentIdx = buttons.indexOf(document.activeElement as HTMLButtonElement);
  let nextIdx = 0;
  if (event.key === "ArrowDown") nextIdx = currentIdx < 0 ? 0 : (currentIdx + 1) % buttons.length;
  else if (event.key === "ArrowUp") nextIdx = currentIdx <= 0 ? buttons.length - 1 : currentIdx - 1;
  else if (event.key === "Home") nextIdx = 0;
  else if (event.key === "End") nextIdx = buttons.length - 1;
  event.preventDefault();
  buttons[nextIdx]?.focus();
});

interface PopupGenPolicy {
  passphrase: boolean;
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoidLookAlike: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

function defaultGenPolicy(maxLength: number): PopupGenPolicy {
  const length = maxLength >= 8 && maxLength < 20 ? maxLength : 20;
  return {
    passphrase: false,
    length,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    avoidLookAlike: true,
    words: 5,
    separator: "-",
    capitalize: false,
    includeNumber: false,
  };
}

function generateWithPolicy(policy: PopupGenPolicy, maxLength: number): string {
  if (!activeWasm) return "";
  if (policy.passphrase) {
    const phrase = activeWasm.generate_passphrase_json(JSON.stringify({
      words: policy.words,
      separator: policy.separator,
      capitalize: policy.capitalize,
      include_number: policy.includeNumber,
    }));
    if (maxLength < 8 || phrase.length <= maxLength) return phrase;
  }
  const effectiveLength = maxLength >= 8 && policy.length > maxLength ? maxLength : policy.length;
  return activeWasm.generate_password_json(JSON.stringify({
    length: Math.max(8, effectiveLength),
    lowercase: policy.lowercase,
    uppercase: policy.uppercase,
    digits: policy.digits,
    symbols: policy.symbols,
    avoid_look_alike: policy.avoidLookAlike,
  }));
}

function renderStandaloneCreateForm(
  vault: WasmStandaloneVaultHandle,
  origin: string,
  maxLength: number,
  hasCurrentPassword: boolean,
  prefilledUsername: string,
  onSaveFill: (creds: FillCredentialsDto) => void,
  onUpdateFill: (creds: FillCredentialsDto) => void,
  onFillExisting?: (creds: FillCredentialsDto) => void,
  onBack?: () => void,
) {
  pickerBody.textContent = "";
  const hostname = (() => { try { return new URL(origin).hostname; } catch { return origin; } })();
  const policy = defaultGenPolicy(maxLength);
  const maxSlider = maxLength >= 8 ? Math.min(64, maxLength) : 64;

  const titleLabel = document.createElement("label");
  titleLabel.className = "field";
  titleLabel.htmlFor = "signup-title";
  titleLabel.textContent = msg("vaultFieldTitle", "Title");
  const titleInput = document.createElement("input");
  titleInput.id = "signup-title";
  titleInput.type = "text";
  titleInput.value = hostname;

  const userLabel = document.createElement("label");
  userLabel.className = "field";
  userLabel.htmlFor = "signup-username";
  userLabel.textContent = msg("vaultFieldUsername", "Username or email");
  const userInput = document.createElement("input");
  userInput.id = "signup-username";
  userInput.type = "text";
  userInput.autocomplete = "off";
  userInput.value = prefilledUsername;

  const pwLabel = document.createElement("label");
  pwLabel.className = "field";
  pwLabel.htmlFor = "signup-password";
  pwLabel.textContent = msg("popupStandaloneGeneratedPw", "Generated strong password");
  const pwRow = document.createElement("div");
  pwRow.className = "gen-row";
  const pwInput = document.createElement("input");
  pwInput.id = "signup-password";
  pwInput.type = "text";
  pwInput.autocomplete = "off";
  pwInput.spellcheck = false;
  pwInput.value = generateWithPolicy(policy, maxLength);

  const toggleVisBtn = document.createElement("button");
  toggleVisBtn.type = "button";
  toggleVisBtn.textContent = msg("vaultHideBtn", "Hide");
  toggleVisBtn.addEventListener("click", () => {
    const hiding = pwInput.type === "text";
    pwInput.type = hiding ? "password" : "text";
    toggleVisBtn.textContent = hiding ? msg("vaultRevealBtn", "Reveal") : msg("vaultHideBtn", "Hide");
  });

  const regenBtn = document.createElement("button");
  regenBtn.type = "button";
  regenBtn.textContent = msg("vaultRegenerate", "New");
  const regenerate = () => {
    pwInput.value = generateWithPolicy(policy, maxLength);
  };
  regenBtn.addEventListener("click", regenerate);
  pwRow.append(pwInput, toggleVisBtn, regenBtn);

  // Collapsible inline password generator customization.
  const genDetails = document.createElement("details");
  genDetails.className = "override";
  const genSummary = document.createElement("summary");
  genSummary.textContent = msg("popupGenOptionsSummary", "Generator options");
  genDetails.appendChild(genSummary);
  const genBox = document.createElement("div");
  genBox.className = "gen-opts-box";

  const modeRow = document.createElement("div");
  modeRow.className = "gen-mode-row";
  const pwModeBtn = document.createElement("button");
  pwModeBtn.type = "button";
  pwModeBtn.className = "primary";
  pwModeBtn.textContent = msg("vaultGenPasswordBtn", "Password");
  const phraseModeBtn = document.createElement("button");
  phraseModeBtn.type = "button";
  phraseModeBtn.textContent = msg("vaultGenPassphraseBtn", "Passphrase");
  modeRow.append(pwModeBtn, phraseModeBtn);

  const pwOptsPane = document.createElement("div");
  const lenRow = document.createElement("div");
  lenRow.className = "gen-range-row";
  const lenLabel = document.createElement("span");
  lenLabel.textContent = msg("popupGenLengthShort", "Length");
  const lenSlider = document.createElement("input");
  lenSlider.type = "range";
  lenSlider.min = "8";
  lenSlider.max = String(maxSlider);
  lenSlider.value = String(policy.length);
  lenSlider.setAttribute("aria-label", msg("vaultGenLengthLabel", "Password length"));
  const lenVal = document.createElement("strong");
  lenVal.textContent = String(policy.length);
  lenSlider.addEventListener("input", () => {
    policy.length = Number(lenSlider.value);
    lenVal.textContent = String(policy.length);
    regenerate();
  });
  lenRow.append(lenLabel, lenSlider, lenVal);

  const checksGrid = document.createElement("div");
  checksGrid.className = "gen-checks";
  const kindDefs: Array<[keyof Pick<PopupGenPolicy, "uppercase" | "lowercase" | "digits" | "symbols">, string]> = [
    ["uppercase", "A–Z"],
    ["lowercase", "a–z"],
    ["digits", "0–9"],
    ["symbols", "!@#$"],
  ];
  const kindInputs: HTMLInputElement[] = [];
  const syncDisabledKinds = () => {
    const activeCount = kindDefs.filter(([k]) => policy[k]).length;
    kindDefs.forEach(([k], idx) => {
      kindInputs[idx].disabled = policy[k] && activeCount === 1;
    });
  };
  for (const [key, labelText] of kindDefs) {
    const lbl = document.createElement("label");
    lbl.className = "gen-check";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = policy[key];
    cb.addEventListener("change", () => {
      policy[key] = cb.checked;
      syncDisabledKinds();
      regenerate();
    });
    kindInputs.push(cb);
    lbl.append(cb, document.createTextNode(labelText));
    checksGrid.appendChild(lbl);
  }
  const lookLbl = document.createElement("label");
  lookLbl.className = "gen-check";
  const lookCb = document.createElement("input");
  lookCb.type = "checkbox";
  lookCb.checked = policy.avoidLookAlike;
  lookCb.addEventListener("change", () => {
    policy.avoidLookAlike = lookCb.checked;
    regenerate();
  });
  lookLbl.append(lookCb, document.createTextNode(msg("popupGenAvoidLookAlike", "Avoid look-alikes (0O1lI)")));
  pwOptsPane.append(lenRow, checksGrid, lookLbl);

  const phraseOptsPane = document.createElement("div");
  phraseOptsPane.hidden = true;
  const wordsRow = document.createElement("div");
  wordsRow.className = "gen-range-row";
  const wordsLabel = document.createElement("span");
  wordsLabel.textContent = msg("popupGenWordsShort", "Words");
  const wordsSlider = document.createElement("input");
  wordsSlider.type = "range";
  wordsSlider.min = "3";
  wordsSlider.max = "10";
  wordsSlider.value = String(policy.words);
  wordsSlider.setAttribute("aria-label", msg("vaultGenWordsLabel", "Passphrase words"));
  const wordsVal = document.createElement("strong");
  wordsVal.textContent = String(policy.words);
  wordsSlider.addEventListener("input", () => {
    policy.words = Number(wordsSlider.value);
    wordsVal.textContent = String(policy.words);
    regenerate();
  });
  wordsRow.append(wordsLabel, wordsSlider, wordsVal);
  const phraseChecks = document.createElement("div");
  phraseChecks.className = "gen-checks";
  const capLbl = document.createElement("label");
  capLbl.className = "gen-check";
  const capCb = document.createElement("input");
  capCb.type = "checkbox";
  capCb.checked = policy.capitalize;
  capCb.addEventListener("change", () => { policy.capitalize = capCb.checked; regenerate(); });
  capLbl.append(capCb, document.createTextNode(msg("popupGenCapitalize", "Capitalize")));
  const numLbl = document.createElement("label");
  numLbl.className = "gen-check";
  const numCb = document.createElement("input");
  numCb.type = "checkbox";
  numCb.checked = policy.includeNumber;
  numCb.addEventListener("change", () => { policy.includeNumber = numCb.checked; regenerate(); });
  numLbl.append(numCb, document.createTextNode(msg("popupGenIncludeNumber", "Include number")));
  phraseChecks.append(capLbl, numLbl);
  phraseOptsPane.append(wordsRow, phraseChecks);

  const setGenMode = (usePassphrase: boolean) => {
    policy.passphrase = usePassphrase;
    pwModeBtn.classList.toggle("primary", !usePassphrase);
    phraseModeBtn.classList.toggle("primary", usePassphrase);
    pwOptsPane.hidden = usePassphrase;
    phraseOptsPane.hidden = !usePassphrase;
    regenerate();
  };
  pwModeBtn.addEventListener("click", () => setGenMode(false));
  phraseModeBtn.addEventListener("click", () => setGenMode(true));

  genBox.append(modeRow, pwOptsPane, phraseOptsPane);
  genDetails.appendChild(genBox);

  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.id = "signup-save-fill";
  saveBtn.className = "primary full-btn";
  saveBtn.textContent = msg("popupStandaloneSaveFillBtn", "Save new login & fill");
  saveBtn.addEventListener("click", () => {
    void (async () => {
      if (!pwInput.value) {
        showStandaloneError(msg("errSavePasswordRequired", "Enter or generate a password first."));
        return;
      }
      try {
        const creds = JSON.parse(
          vault.save_and_fill_login_json(
            titleInput.value.trim() || hostname,
            userInput.value.trim(),
            pwInput.value,
            origin,
          ),
        ) as FillCredentialsDto;
        await saveStandaloneSnapshotBytes(vault.export_snapshot());
        pwInput.value = "";
        onSaveFill(creds);
      } catch (err) {
        showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
      }
    })();
  });

  pickerBody.append(titleLabel, titleInput, userLabel, userInput, pwLabel, pwRow, genDetails, saveBtn);

  if (onBack) {
    const backBtn = document.createElement("button");
    backBtn.type = "button";
    backBtn.className = "full-btn";
    backBtn.textContent = msg("popupStandaloneBackToLogins", "Back to saved logins");
    backBtn.addEventListener("click", onBack);
    pickerBody.appendChild(backBtn);
  }

  const matches = JSON.parse(vault.logins_for_origin_json(origin)) as ItemSummaryDto[];
  if (matches.length > 0 && !onBack) {
    const heading = document.createElement("p");
    heading.className = "field";
    heading.textContent = hasCurrentPassword
      ? msg("popupStandaloneUpdateExisting", "Or update an existing login's password")
      : msg("popupStandaloneFillExisting", "Or fill an existing login");
    pickerBody.appendChild(heading);
    const list = document.createElement("div");
    list.className = "picker-list";
    for (const item of matches) {
      list.appendChild(createItemButton(
        item.title,
        item.username || item.url,
        () => {
          void (async () => {
            try {
              if (hasCurrentPassword) {
                const creds = JSON.parse(vault.update_and_fill_password_json(item.id, pwInput.value, origin)) as FillCredentialsDto;
                await saveStandaloneSnapshotBytes(vault.export_snapshot());
                pwInput.value = "";
                onUpdateFill(creds);
              } else if (onFillExisting) {
                const creds = JSON.parse(vault.fill_login_json(item.id, origin, false)) as FillCredentialsDto;
                pwInput.value = "";
                onFillExisting(creds);
              }
            } catch (err) {
              showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
            }
          })();
        },
        item.id,
        { kind: "login", badge: item.hasTotp ? "2FA" : undefined },
      ));
    }
    pickerBody.appendChild(list);
  }
}

function renderUnlockedPicker() {
  if (!activeVault || !activeRequest) return;
  const vault = activeVault;
  const req = activeRequest;
  showStandaloneError("");
  unlockPanel.hidden = true;
  pickerPanel.hidden = false;
  pickerBody.textContent = "";
  setVaultState("unlocked");

  try {
    if (req.type === "save_offer") {
      const hostname = (() => { try { return new URL(req.origin).hostname; } catch { return req.origin; } })();
      const titleLabel = document.createElement("label");
      titleLabel.className = "field";
      titleLabel.htmlFor = "save-title";
      titleLabel.textContent = msg("vaultFieldTitle", "Title");
      const titleInput = document.createElement("input");
      titleInput.id = "save-title";
      titleInput.type = "text";
      titleInput.value = hostname;

      const userLabel = document.createElement("label");
      userLabel.className = "field";
      userLabel.htmlFor = "save-username";
      userLabel.textContent = msg("vaultFieldUsername", "Username or email");
      const userInput = document.createElement("input");
      userInput.id = "save-username";
      userInput.type = "text";
      userInput.autocomplete = "off";
      userInput.value = req.username;

      const pwLabel = document.createElement("label");
      pwLabel.className = "field";
      pwLabel.htmlFor = "save-password";
      pwLabel.textContent = msg("vaultFieldPassword", "Password");
      const pwRow = document.createElement("div");
      pwRow.className = "gen-row";
      const pwInput = document.createElement("input");
      pwInput.id = "save-password";
      pwInput.type = "password";
      pwInput.autocomplete = "off";
      pwInput.spellcheck = false;
      pwInput.value = req.password;
      const visBtn = document.createElement("button");
      visBtn.type = "button";
      visBtn.textContent = msg("vaultRevealBtn", "Reveal");
      visBtn.addEventListener("click", () => {
        const showing = pwInput.type === "password";
        pwInput.type = showing ? "text" : "password";
        visBtn.textContent = showing ? msg("vaultHideBtn", "Hide") : msg("vaultRevealBtn", "Reveal");
      });
      pwRow.append(pwInput, visBtn);

      const finishSave = (updated: boolean) => {
        pwInput.value = "";
        activeRequest = null;
        wipeVault("wiped");
        requestCard.hidden = true;
        if (activeTabId !== null) {
          activePort?.postMessage({ type: "save:done", tabId: activeTabId, updated });
        }
      };

      const saveNewBtn = document.createElement("button");
      saveNewBtn.type = "button";
      saveNewBtn.id = "save-new-login-btn";
      saveNewBtn.className = "primary full-btn";
      saveNewBtn.textContent = msg("popupSaveAsNewBtn", "Save as new login");
      saveNewBtn.addEventListener("click", () => {
        void (async () => {
          if (!pwInput.value) {
            showStandaloneError(msg("errSavePasswordRequired", "Enter or generate a password first."));
            return;
          }
          try {
            vault.save_and_fill_login_json(
              titleInput.value.trim() || hostname,
              userInput.value.trim(),
              pwInput.value,
              req.origin,
            );
            await saveStandaloneSnapshotBytes(vault.export_snapshot());
            finishSave(false);
          } catch (err) {
            showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
          }
        })();
      });

      const secondaryRow = document.createElement("div");
      secondaryRow.className = "save-btn-row";
      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.id = "save-dismiss-btn";
      dismissBtn.textContent = msg("popupSaveDismissBtn", "Dismiss");
      dismissBtn.addEventListener("click", () => {
        pwInput.value = "";
        activeRequest = null;
        wipeVault("wiped");
        requestCard.hidden = true;
        if (activeTabId !== null) activePort?.postMessage({ type: "save:dismiss", tabId: activeTabId });
      });
      const fillInsteadBtn = document.createElement("button");
      fillInsteadBtn.type = "button";
      fillInsteadBtn.textContent = msg("popupSaveFillInsteadBtn", "Fill instead");
      fillInsteadBtn.addEventListener("click", () => {
        pwInput.value = "";
        activeRequest = null;
        wipeVault("wiped");
        requestCard.hidden = true;
        render("waiting", msg("popupChecking", "Checking this page…"));
        if (activeTabId !== null) activePort?.postMessage({ type: "ask", tabId: activeTabId });
      });
      secondaryRow.append(dismissBtn, fillInsteadBtn);

      pickerBody.append(titleLabel, titleInput, userLabel, userInput, pwLabel, pwRow, saveNewBtn, secondaryRow);

      const matches = (JSON.parse(vault.logins_for_origin_json(req.origin)) as ItemSummaryDto[])
        .filter((item) => !item.conflict);
      if (matches.length > 0) {
        const heading = document.createElement("p");
        heading.className = "field";
        heading.textContent = msg("popupStandaloneUpdateExisting", "Or update an existing login's password");
        pickerBody.appendChild(heading);
        const list = document.createElement("div");
        list.className = "picker-list";
        for (const item of matches) {
          const sameUser = Boolean(item.username && req.username && item.username.toLowerCase() === req.username.trim().toLowerCase());
          list.appendChild(createItemButton(
            item.title,
            item.username || item.url,
            () => {
              void (async () => {
                try {
                  vault.update_and_fill_password_json(item.id, pwInput.value, req.origin);
                  await saveStandaloneSnapshotBytes(vault.export_snapshot());
                  finishSave(true);
                } catch (err) {
                  showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
                }
              })();
            },
            item.id,
            { kind: "login", badge: sameUser ? msg("popupSaveMatchBadge", "Match") : undefined },
          ));
        }
        pickerBody.appendChild(list);
      }
      return;
    }

    if (req.type === "fill_request") {
      const matches = JSON.parse(vault.logins_for_origin_json(req.origin)) as ItemSummaryDto[];
      const list = document.createElement("div");
      list.className = "picker-list";
      list.id = "standalone-exact-matches";
      if (matches.length === 0) {
        const empty = document.createElement("p");
        empty.className = "note";
        empty.textContent = msg("popupStandaloneNoLoginMatch", "No saved login matches this exact website.");
        pickerBody.appendChild(empty);
      } else {
        for (const item of matches) {
          list.appendChild(createItemButton(
            item.title,
            item.username || item.url,
            () => {
              try {
                const creds = JSON.parse(vault.fill_login_json(item.id, req.origin, false)) as FillCredentialsDto;
                sendStandaloneReplyAndWipe({
                  type: "fill_reply",
                  requestId: req.requestId,
                  tabId: req.tabId,
                  frameId: req.frameId,
                  documentId: req.documentId,
                  origin: req.origin,
                  username: creds.username,
                  password: creds.password,
                });
              } catch (err) {
                showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
              }
            },
            item.id,
            { kind: "login", badge: item.hasTotp ? "2FA" : undefined },
          ));
        }
        pickerBody.appendChild(list);
        list.querySelector<HTMLButtonElement>(".item-btn")?.focus();
      }

      const createNewBtn = document.createElement("button");
      createNewBtn.type = "button";
      createNewBtn.id = "standalone-create-new-btn";
      createNewBtn.className = matches.length === 0 ? "primary full-btn" : "full-btn";
      createNewBtn.textContent = msg("popupStandaloneCreateNewBtn", "+ Create & fill new login");
      createNewBtn.addEventListener("click", () => {
        renderStandaloneCreateForm(
          vault,
          req.origin,
          0,
          false,
          activeContext.typedUsername,
          (creds) => sendStandaloneReplyAndWipe({
            type: "fill_reply",
            requestId: req.requestId,
            tabId: req.tabId,
            frameId: req.frameId,
            documentId: req.documentId,
            origin: req.origin,
            username: creds.username,
            password: creds.password,
          }),
          (creds) => sendStandaloneReplyAndWipe({
            type: "fill_reply",
            requestId: req.requestId,
            tabId: req.tabId,
            frameId: req.frameId,
            documentId: req.documentId,
            origin: req.origin,
            username: creds.username,
            password: creds.password,
          }),
          undefined,
          () => renderUnlockedPicker(),
        );
      });
      pickerBody.appendChild(createNewBtn);

      // Explicit cross-origin override expander (collapsed by default).
      const allLogins = (JSON.parse(vault.list_items_json()) as ItemSummaryDto[])
        .filter((item) => item.kind === "login" && !matches.some((m) => m.id === item.id));
      if (allLogins.length > 0) {
        const details = document.createElement("details");
        details.className = "override";
        details.id = "standalone-override-details";
        const summary = document.createElement("summary");
        summary.textContent = msg("popupStandaloneOtherLogins", "Fill a different login (other website)");
        details.appendChild(summary);
        const warn = document.createElement("p");
        warn.className = "override-warn";
        warn.textContent = msg("popupStandaloneOverrideWarning", "Warning: these logins belong to other websites. Verify the address above before filling.");
        details.appendChild(warn);
        const otherList = document.createElement("div");
        otherList.className = "picker-list";
        for (const item of allLogins) {
          otherList.appendChild(createItemButton(
            item.title,
            [item.username, item.url].filter(Boolean).join(" · "),
            () => {
              try {
                const creds = JSON.parse(vault.fill_login_json(item.id, req.origin, true)) as FillCredentialsDto;
                sendStandaloneReplyAndWipe({
                  type: "fill_reply",
                  requestId: req.requestId,
                  tabId: req.tabId,
                  frameId: req.frameId,
                  documentId: req.documentId,
                  origin: req.origin,
                  username: creds.username,
                  password: creds.password,
                });
              } catch (err) {
                showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
              }
            },
            item.id,
          ));
        }
        details.appendChild(otherList);
        pickerBody.appendChild(details);
      }
      return;
    }

    if (req.type === "signup_request") {
      renderStandaloneCreateForm(
        vault,
        req.origin,
        req.maxLength,
        req.hasCurrentPassword,
        activeContext.typedUsername,
        (creds) => sendStandaloneReplyAndWipe({
          type: "signup_reply",
          requestId: req.requestId,
          tabId: req.tabId,
          frameId: req.frameId,
          documentId: req.documentId,
          origin: req.origin,
          username: creds.username,
          password: creds.password,
        }),
        (creds) => sendStandaloneReplyAndWipe({
          type: "signup_reply",
          requestId: req.requestId,
          tabId: req.tabId,
          frameId: req.frameId,
          documentId: req.documentId,
          origin: req.origin,
          username: creds.username,
          password: creds.password,
        }),
        (creds) => sendStandaloneReplyAndWipe({
          type: "fill_reply",
          requestId: req.requestId,
          tabId: req.tabId,
          frameId: req.frameId,
          documentId: req.documentId,
          origin: req.origin,
          username: creds.username,
          password: creds.password,
        }),
      );
      return;
    }

    if (req.type === "card_request") {
      const cards = JSON.parse(vault.cards_json()) as ItemSummaryDto[];
      if (cards.length === 0) {
        const empty = document.createElement("p");
        empty.className = "note";
        empty.textContent = msg("popupStandaloneNoCards", "No payment cards are saved in this vault.");
        pickerBody.appendChild(empty);
        return;
      }
      const list = document.createElement("div");
      list.className = "picker-list";
      for (const card of cards) {
        const sub = [card.brand, card.cardEnding ? `•••• ${card.cardEnding}` : ""].filter(Boolean).join(" · ");
        list.appendChild(createItemButton(card.title, sub, () => {
          try {
            const values = JSON.parse(vault.fill_card_json(card.id)) as StandaloneCardFillDto;
            sendStandaloneReplyAndWipe({
              type: "card_reply",
              requestId: req.requestId,
              tabId: req.tabId,
              topOrigin: req.topOrigin,
              frames: req.frames,
              card: values,
            });
          } catch (err) {
            showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
          }
        }, card.id, { kind: "card" }));
      }
      pickerBody.appendChild(list);
      list.querySelector<HTMLButtonElement>(".item-btn")?.focus();
      return;
    }

    if (req.type === "identity_request") {
      const identities = JSON.parse(vault.identities_json()) as ItemSummaryDto[];
      if (identities.length === 0) {
        const empty = document.createElement("p");
        empty.className = "note";
        empty.textContent = msg("popupStandaloneNoIdentities", "No identities are saved in this vault.");
        pickerBody.appendChild(empty);
        return;
      }
      const list = document.createElement("div");
      list.className = "picker-list";
      for (const item of identities) {
        list.appendChild(createItemButton(item.title, item.username, () => {
          try {
            const values = JSON.parse(vault.fill_identity_json(item.id)) as StandaloneIdentityFillDto;
            sendStandaloneReplyAndWipe({
              type: "identity_reply",
              requestId: req.requestId,
              tabId: req.tabId,
              frameId: req.frameId,
              documentId: req.documentId,
              origin: req.origin,
              fields: req.fields,
              identity: values,
            });
          } catch (err) {
            showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
          }
        }, item.id, { kind: "identity" }));
      }
      pickerBody.appendChild(list);
      list.querySelector<HTMLButtonElement>(".item-btn")?.focus();
      return;
    }

    if (req.type === "passkey_create") {
      const choices = JSON.parse(vault.inspect_passkey_create_json(req.origin, req.options)) as PasskeyCreateChoicesDto;
      const info = document.createElement("p");
      info.className = "note";
      info.textContent = msg("popupStandalonePasskeyCreateMeta", "Site: $1 · Account: $2", [choices.rpId, choices.userName || choices.userDisplayName]);
      pickerBody.appendChild(info);

      if (choices.alreadyExists) {
        showStandaloneError(msg("popupStandalonePasskeyExists", "A matching passkey for this account already exists in your vault."));
      } else {
        let targetSelect: HTMLSelectElement | null = null;
        if (choices.logins.length > 0) {
          const label = document.createElement("label");
          label.className = "field";
          label.htmlFor = "passkey-target-login";
          label.textContent = msg("popupStandalonePasskeyAttachLabel", "Save passkey into");
          targetSelect = document.createElement("select");
          targetSelect.id = "passkey-target-login";
          const newOpt = document.createElement("option");
          newOpt.value = "";
          newOpt.textContent = msg("popupStandalonePasskeyNewLogin", "New login item");
          targetSelect.appendChild(newOpt);
          for (const login of choices.logins) {
            const opt = document.createElement("option");
            opt.value = login.id;
            opt.textContent = login.username ? `${login.title} (${login.username})` : login.title;
            targetSelect.appendChild(opt);
          }
          pickerBody.append(label, targetSelect);
        }
        const approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.id = "passkey-approve-create";
        approveBtn.className = "primary full-btn";
        approveBtn.textContent = msg("popupStandalonePasskeyCreateBtn", "Create & save passkey");
        approveBtn.addEventListener("click", () => {
          void (async () => {
            try {
              const intoId = targetSelect?.value || undefined;
              // Unlocking via Master Password or WebAuthn PRF (userVerification="required") verifies the owner.
              const credential = vault.approve_passkey_create_json(req.origin, req.options, intoId, true);
              await saveStandaloneSnapshotBytes(vault.export_snapshot());
              sendStandaloneReplyAndWipe({
                type: "passkey_reply",
                requestId: req.requestId,
                tabId: req.tabId,
                origin: req.origin,
                credential,
              });
            } catch (err) {
              showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
            }
          })();
        });
        pickerBody.appendChild(approveBtn);
      }

      const useBrowserBtn = document.createElement("button");
      useBrowserBtn.type = "button";
      useBrowserBtn.className = "full-btn";
      useBrowserBtn.textContent = msg("popupStandaloneUseBrowserPasskey", "Use browser passkeys instead");
      useBrowserBtn.addEventListener("click", () => sendStandaloneErrorAndWipe(req.requestId, "use_browser"));
      pickerBody.appendChild(useBrowserBtn);
      return;
    }

    if (req.type === "passkey_get") {
      const choices = JSON.parse(vault.inspect_passkey_get_json(req.origin, req.options)) as PasskeyGetChoicesDto;
      if (choices.passkeys.length === 0) {
        const empty = document.createElement("p");
        empty.className = "note";
        empty.textContent = msg("popupStandaloneNoPasskey", "No passkey in this vault matches $1.", choices.rpId);
        pickerBody.appendChild(empty);
      } else {
        const list = document.createElement("div");
        list.className = "picker-list";
        for (const pk of choices.passkeys) {
          list.appendChild(createItemButton(
            pk.title,
            pk.userName || pk.userDisplayName || choices.rpId,
            () => {
              void (async () => {
                try {
                  const credential = vault.approve_passkey_get_json(req.origin, req.options, pk.itemId, pk.credentialId, true);
                  await saveStandaloneSnapshotBytes(vault.export_snapshot());
                  sendStandaloneReplyAndWipe({
                    type: "passkey_reply",
                    requestId: req.requestId,
                    tabId: req.tabId,
                    origin: req.origin,
                    credential,
                  });
                } catch (err) {
                  showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
                }
              })();
            },
            pk.credentialId,
            { kind: "login", badge: "Passkey" },
          ));
        }
        pickerBody.appendChild(list);
        list.querySelector<HTMLButtonElement>(".item-btn")?.focus();
      }
      const useBrowserBtn = document.createElement("button");
      useBrowserBtn.type = "button";
      useBrowserBtn.className = "full-btn";
      useBrowserBtn.textContent = msg("popupStandaloneUseBrowserPasskey", "Use browser passkeys instead");
      useBrowserBtn.addEventListener("click", () => sendStandaloneErrorAndWipe(req.requestId, choices.passkeys.length === 0 ? "no_passkey" : "use_browser"));
      pickerBody.appendChild(useBrowserBtn);
    }
  } catch (err) {
    showStandaloneError(err instanceof Error ? err.message : msg("errRefused", "Open Secret Manager refused the request. Nothing was filled."));
  }
}

prfBtn.addEventListener("click", () => {
  if (!activeVault || !activePrfDescriptor || unlocking) return;
  unlocking = true;
  prfBtn.disabled = true;
  unlockBtn.disabled = true;
  showStandaloneError("");
  void (async () => {
    let prfOutput: Uint8Array | null = null;
    try {
      prfOutput = await evaluateWebAuthnPrf({ descriptor: activePrfDescriptor! });
      activeVault!.unlock_with_prf(prfOutput);
      renderUnlockedPicker();
    } catch (err) {
      showStandaloneError(err instanceof Error ? err.message : msg("errPrfFailed", "Could not complete WebAuthn PRF verification. Unlock with your master password instead."));
    } finally {
      prfOutput?.fill(0);
      unlocking = false;
      prfBtn.disabled = false;
      unlockBtn.disabled = false;
    }
  })();
});

unlockForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!activeVault || unlocking) return;
  const password = passwordInput.value;
  if (!password) return;
  unlocking = true;
  unlockBtn.disabled = true;
  prfBtn.disabled = true;
  showStandaloneError("");
  // Yield one paint frame so the disabled state is visible during 64 MiB Argon2id.
  setTimeout(() => {
    try {
      activeVault?.unlock_with_password(password);
      passwordInput.value = "";
      renderUnlockedPicker();
    } catch {
      passwordInput.value = "";
      showStandaloneError(msg("errStandaloneWrongPassword", "Wrong master password. Try again."));
      passwordInput.focus();
    } finally {
      unlocking = false;
      unlockBtn.disabled = false;
      prfBtn.disabled = false;
    }
  }, 0);
});

async function start() {
  const port = chrome.runtime.connect({ name: "popup" });
  activePort = port;

  port.onMessage.addListener((message: unknown) => {
    if (typeof message !== "object" || message === null) return;
    const obj = message as Record<string, unknown>;
    if (obj.type === "close") {
      wipeVault("wiped");
      window.close();
      return;
    }
    if (obj.type === "mode" && (obj.mode === "native" || obj.mode === "remote" || obj.mode === "standalone")) {
      applyMode(obj.mode, obj.hasVault === true);
      return;
    }
    if (obj.type === "standalone:needs-setup") {
      applyMode("standalone", false);
      return;
    }
    if (obj.type === "standalone:cancelled") {
      activeRequest = null;
      requestCard.hidden = true;
      wipeVault("wiped");
      if (standaloneClaimId !== null) window.close();
      return;
    }
    if (obj.type === "typed:available" && typeof obj.origin === "string") {
      if (typedSaveBar) {
        const user = typeof obj.username === "string" ? obj.username.trim() : "";
        const label = document.getElementById("typed-save-label");
        if (label) {
          label.textContent = user
            ? msg("popupTypedSavePromptUser", "Save typed login ($1)?", user)
            : msg("popupTypedSavePrompt", "Save the login you typed?");
        }
        typedSaveBar.hidden = false;
      }
      return;
    }
    if (obj.type === "save:offer" && typeof obj.origin === "string") {
      if (typedSaveBar) typedSaveBar.hidden = true;
      const origin = obj.origin;
      const username = typeof obj.username === "string" ? obj.username : "";
      const passwordLen = typeof obj.passwordLen === "number" ? obj.passwordLen : 0;
      const host = (() => { try { return new URL(origin).hostname; } catch { return origin; } })();
      render("save", msg("popupSavePromptHeading", "Save login for $1?", host));
      if (obj.standalone === true && typeof obj.password === "string") {
        void prepareStandaloneRequest({
          type: "save_offer",
          origin,
          username,
          password: obj.password,
          passwordLen,
        });
      } else if (saveOfferCard && saveOfferOriginEl && saveOfferMetaEl) {
        saveOfferOriginEl.textContent = origin;
        saveOfferMetaEl.textContent = username
          ? msg("popupSaveMetaUser", "$1 · •••••••• ($2 chars)", [username, String(passwordLen)])
          : msg("popupSaveMetaNoUser", "•••••••• ($1 chars)", String(passwordLen));
        saveOfferCard.hidden = false;
      }
      return;
    }
    if (obj.type === "standalone:request" && typeof obj.request === "object" && obj.request !== null) {
      const ctx = typeof obj.context === "object" && obj.context !== null
        ? (obj.context as Partial<RequestContext>)
        : undefined;
      void prepareStandaloneRequest(obj.request as ActiveStandaloneRequest, ctx);
      return;
    }
    if (
      obj.type === "status"
      && typeof obj.mark === "string"
      && typeof obj.text === "string"
    ) {
      const mark = obj.mark as Mark;
      render(mark in LABELS ? mark : "none", obj.text);
    }
  });

  if (standaloneClaimId !== null) {
    cancelBtn.addEventListener("click", () => {
      sendStandaloneErrorAndWipe(standaloneClaimId, "denied");
    });
    port.postMessage({ type: "standalone:claim", requestId: standaloneClaimId });
    return;
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabId = tab?.id;
  if (tabId === undefined) {
    render("problem", msg("popupNoTab", "No active tab was found."));
    return;
  }
  activeTabId = tabId;

  typedSaveBtn?.addEventListener("click", () => {
    if (typedSaveBar) typedSaveBar.hidden = true;
    render("waiting", msg("statusAsking", "Asking Open Secret Manager…"));
    port.postMessage({ type: "save:from-page", tabId });
  });
  saveOfferSendBtn?.addEventListener("click", () => {
    if (saveOfferCard) saveOfferCard.hidden = true;
    render("waiting", msg("statusAsking", "Asking Open Secret Manager…"));
    port.postMessage({ type: "save:send", tabId });
  });
  saveOfferDismissBtn?.addEventListener("click", () => {
    if (saveOfferCard) saveOfferCard.hidden = true;
    port.postMessage({ type: "save:dismiss", tabId });
  });
  saveOfferFillBtn?.addEventListener("click", () => {
    if (saveOfferCard) saveOfferCard.hidden = true;
    render("waiting", msg("popupChecking", "Checking this page…"));
    port.postMessage({ type: "ask", tabId });
  });
  const closeIfOtherTab = ({ tabId: activeId }: { tabId: number }) => {
    if (activeId !== tabId) {
      wipeVault("wiped");
      window.close();
    }
  };
  const closeIfSameTab = (removedId: number) => {
    if (removedId === tabId) {
      wipeVault("wiped");
      window.close();
    }
  };
  chrome.tabs.onActivated.addListener(closeIfOtherTab);
  chrome.tabs.onRemoved.addListener(closeIfSameTab);

  cancelBtn.addEventListener("click", () => {
    if (currentMode === "standalone") {
      activeRequest = null;
      requestCard.hidden = true;
      wipeVault("wiped");
    }
    port.postMessage({ type: "cancel", tabId });
  });
  retryBtn.addEventListener("click", () => {
    render("waiting", msg("popupChecking", "Checking this page…"));
    port.postMessage({ type: "ask", tabId });
  });
  port.postMessage({ type: "open", tabId });
}

void start();
