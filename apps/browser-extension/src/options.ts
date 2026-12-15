// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// The extension's options:
// 1. Access to all https sites (passkeys and cross-origin payment card frames).
// 2. Track 1 remote-device pairing (`OSM-BROWSER1-` + 6-digit SAS over relay)
//    so this browser can fill from a paired phone or other device without a
//    local desktop install. Secret material never leaves background.ts or
//    `chrome.storage.local`.
// 3. Track 2 opt-in standalone vault mode (Tier 2) with explicit security
//    trade-off acknowledgement, mode switch, auto-lock setting, and wipe.

import { applyDocumentI18n, msg } from "./i18n.ts";
import { defaultBrowserLabel, type RemoteStatusSnapshot } from "./relay-transport.ts";
import type { StandaloneStatusSnapshot } from "./standalone-storage.ts";
import { initExtensionTheme } from "./theme.ts";

// Only https sites, all the extension serves: `<all_urls>` would also take
// plain http pages and the computer's own files, which Firefox lists as a
// second switch.
const ALL_SITES = { origins: ["https://*/*"] };
const themeSelect = document.getElementById("theme-select") as HTMLSelectElement | null;
const modeCardNative = document.getElementById("mode-card-native") as HTMLButtonElement | null;
const modeCardRemote = document.getElementById("mode-card-remote") as HTMLButtonElement | null;
const modeCardStandalone = document.getElementById("mode-card-standalone") as HTMLButtonElement | null;
const modeCardNativeStatus = document.getElementById("mode-card-native-status") as HTMLElement | null;
const modeCardRemoteStatus = document.getElementById("mode-card-remote-status") as HTMLElement | null;
const modeCardStandaloneStatus = document.getElementById("mode-card-standalone-status") as HTMLElement | null;
const sectionRemote = document.getElementById("section-remote") as HTMLElement | null;
const sectionStandalone = document.getElementById("section-standalone") as HTMLElement | null;

const box = document.getElementById("all-sites") as HTMLInputElement;
const state = document.getElementById("state") as HTMLElement;

const remoteUnavailableEl = document.getElementById("remote-unavailable") as HTMLParagraphElement;
const pairedPanelEl = document.getElementById("remote-paired-panel") as HTMLDivElement;
const deviceLabelEl = document.getElementById("remote-device-label") as HTMLElement;
const pairedMetaEl = document.getElementById("remote-paired-meta") as HTMLParagraphElement;
const modeRemoteRadio = document.getElementById("mode-remote") as HTMLInputElement;
const modeNativeRadio = document.getElementById("mode-native") as HTMLInputElement;
const disconnectBtn = document.getElementById("remote-disconnect") as HTMLButtonElement;

const pairForm = document.getElementById("remote-pair-form") as HTMLFormElement;
const linkCodeInput = document.getElementById("remote-link-code") as HTMLTextAreaElement;
const browserNameInput = document.getElementById("remote-browser-name") as HTMLInputElement;
const pairBtn = document.getElementById("remote-pair-btn") as HTMLButtonElement;

const sasBoxEl = document.getElementById("remote-sas-box") as HTMLDivElement;
const sasCodeEl = document.getElementById("remote-sas-code") as HTMLDivElement;
const sasPromptEl = document.getElementById("remote-sas-prompt") as HTMLParagraphElement;
const pairCancelBtn = document.getElementById("remote-pair-cancel") as HTMLButtonElement;

const remoteStatusEl = document.getElementById("remote-status") as HTMLParagraphElement;

const standaloneUnavailableEl = document.getElementById("standalone-unavailable") as HTMLParagraphElement;
const standaloneConsentPanel = document.getElementById("standalone-consent-panel") as HTMLDivElement;
const standaloneConsentCheck = document.getElementById("standalone-consent-check") as HTMLInputElement;
const standaloneEnableBtn = document.getElementById("standalone-enable-btn") as HTMLButtonElement;
const standaloneEnabledPanel = document.getElementById("standalone-enabled-panel") as HTMLDivElement;
const standaloneVaultCard = document.getElementById("standalone-vault-card") as HTMLDivElement;
const standaloneVaultState = document.getElementById("standalone-vault-state") as HTMLElement;
const standaloneVaultMeta = document.getElementById("standalone-vault-meta") as HTMLParagraphElement;
const modeStandaloneRadio = document.getElementById("mode-standalone") as HTMLInputElement;
const modeTier1Radio = document.getElementById("mode-tier1") as HTMLInputElement;
const idleLockSelect = document.getElementById("standalone-idle-lock") as HTMLSelectElement;
const openVaultBtn = document.getElementById("standalone-open-vault") as HTMLButtonElement;
const wipeBtn = document.getElementById("standalone-wipe-btn") as HTMLButtonElement;
const wipeConfirmBox = document.getElementById("standalone-wipe-confirm-box") as HTMLDivElement;
const wipeConfirmBtn = document.getElementById("standalone-wipe-confirm-btn") as HTMLButtonElement;
const wipeCancelBtn = document.getElementById("standalone-wipe-cancel-btn") as HTMLButtonElement;
const standaloneStatusEl = document.getElementById("standalone-status") as HTMLParagraphElement;

let latestRemote: RemoteStatusSnapshot | null = null;
let latestStandalone: StandaloneStatusSnapshot | null = null;

applyDocumentI18n();
initExtensionTheme(themeSelect);
browserNameInput.value = defaultBrowserLabel();

async function shown() {
  box.checked = await chrome.permissions.contains(ALL_SITES);
  state.textContent = box.checked
    ? msg("optionsStateOn", "On: the extension has access to all sites.")
    : msg("optionsStateOff", "Off: the extension has access only to the page you press its button on.");
}

box.addEventListener("change", () => {
  // Asked for in the owner's click, as the browser requires.
  const asked = box.checked ? chrome.permissions.request(ALL_SITES) : chrome.permissions.remove(ALL_SITES);
  void asked.catch(() => false).finally(() => { void shown(); });
});
chrome.permissions.onAdded.addListener(() => { void shown(); });
chrome.permissions.onRemoved.addListener(() => { void shown(); });
void shown();

function formatSas(sas: string): string {
  return sas.length === 6 ? `${sas.slice(0, 3)} ${sas.slice(3)}` : sas;
}

function setRemoteStatus(kind: "info" | "error" | "none", text: string) {
  remoteStatusEl.dataset.kind = kind;
  remoteStatusEl.textContent = text;
}

function setStandaloneStatus(kind: "info" | "error" | "none", text: string) {
  standaloneStatusEl.dataset.kind = kind;
  standaloneStatusEl.textContent = text;
}

function syncModeRadios() {
  const standaloneActive = Boolean(latestStandalone?.enabled && latestStandalone.active);
  const remoteActive = !standaloneActive && Boolean(latestRemote?.paired && latestRemote.mode === "remote");
  const nativeActive = !standaloneActive && !remoteActive;

  if (latestRemote?.paired) {
    modeRemoteRadio.checked = remoteActive;
    modeNativeRadio.checked = nativeActive;
  }
  if (latestStandalone?.enabled) {
    modeStandaloneRadio.checked = standaloneActive;
    modeTier1Radio.checked = !standaloneActive;
  }

  if (modeCardNative) modeCardNative.dataset.active = String(nativeActive);
  if (modeCardRemote) modeCardRemote.dataset.active = String(remoteActive);
  if (modeCardStandalone) modeCardStandalone.dataset.active = String(standaloneActive);
  if (sectionRemote) sectionRemote.dataset.highlight = String(remoteActive);
  if (sectionStandalone) sectionStandalone.dataset.highlight = String(standaloneActive);

  if (modeCardNativeStatus) {
    modeCardNativeStatus.textContent = nativeActive
      ? msg("optionsCardStatusActive", "Active")
      : msg("optionsCardStatusSwitch", "Click to use");
  }
  if (modeCardRemoteStatus) {
    if (!latestRemote?.wasmAvailable) {
      modeCardRemoteStatus.textContent = msg("optionsCardStatusUnavailable", "Unavailable");
    } else if (remoteActive && latestRemote.paired) {
      modeCardRemoteStatus.textContent = msg("optionsCardStatusActiveNamed", "Active · $1", latestRemote.paired.deviceLabel);
    } else if (latestRemote.paired) {
      modeCardRemoteStatus.textContent = msg("optionsCardStatusReadyNamed", "Paired · $1", latestRemote.paired.deviceLabel);
    } else {
      modeCardRemoteStatus.textContent = msg("optionsCardStatusNotPaired", "Not paired");
    }
  }
  if (modeCardStandaloneStatus) {
    if (!latestStandalone?.wasmVaultAvailable) {
      modeCardStandaloneStatus.textContent = msg("optionsCardStatusUnavailable", "Unavailable");
    } else if (standaloneActive) {
      modeCardStandaloneStatus.textContent = latestStandalone.hasVault
        ? msg("optionsCardStatusActive", "Active")
        : msg("optionsCardStatusNeedsVault", "Active · Create vault");
    } else if (latestStandalone.enabled) {
      modeCardStandaloneStatus.textContent = msg("optionsCardStatusSwitch", "Click to use");
    } else {
      modeCardStandaloneStatus.textContent = msg("optionsCardStatusOptIn", "Opt-in");
    }
  }
}

function renderRemote(snapshot: RemoteStatusSnapshot) {
  latestRemote = snapshot;
  if (!snapshot.wasmAvailable) {
    remoteUnavailableEl.hidden = false;
    pairedPanelEl.hidden = true;
    pairForm.hidden = true;
    sasBoxEl.hidden = true;
    setRemoteStatus("none", "");
    return;
  }
  remoteUnavailableEl.hidden = true;

  const isPairing = snapshot.pairing.state === "connecting" || snapshot.pairing.state === "awaiting_confirm";

  if (snapshot.paired && !isPairing) {
    pairedPanelEl.hidden = false;
    pairForm.hidden = true;
    sasBoxEl.hidden = true;
    deviceLabelEl.textContent = snapshot.paired.deviceLabel;
    pairedMetaEl.textContent = msg(
      "optionsRemotePairedMeta",
      "Paired as \"$1\" via $2 (fingerprint $3).",
      [snapshot.paired.browserLabel, snapshot.paired.relayHost, snapshot.paired.devicePinShort],
    );
  } else {
    pairedPanelEl.hidden = true;
    pairForm.hidden = snapshot.pairing.state === "awaiting_confirm";
    pairBtn.disabled = snapshot.pairing.state === "connecting";
  }

  if (snapshot.pairing.state === "connecting") {
    sasBoxEl.hidden = true;
    setRemoteStatus("info", msg("optionsRemoteConnecting", "Connecting to your device over the relay…"));
  } else if (snapshot.pairing.state === "awaiting_confirm") {
    sasBoxEl.hidden = false;
    sasCodeEl.dataset.sas = snapshot.pairing.sas;
    sasCodeEl.textContent = formatSas(snapshot.pairing.sas);
    sasPromptEl.textContent = msg(
      "optionsRemoteSasPrompt",
      "Confirm this 6-digit code matches the one shown on $1, then approve pairing there.",
      snapshot.pairing.deviceLabel,
    );
    setRemoteStatus("none", "");
  } else if (snapshot.pairing.state === "error") {
    sasBoxEl.hidden = true;
    setRemoteStatus("error", snapshot.pairing.message);
  } else {
    sasBoxEl.hidden = true;
    if (snapshot.paired) {
      linkCodeInput.value = "";
    }
    setRemoteStatus("none", "");
  }
  syncModeRadios();
}

function renderStandalone(snapshot: StandaloneStatusSnapshot) {
  latestStandalone = snapshot;
  if (!snapshot.wasmVaultAvailable) {
    standaloneUnavailableEl.hidden = false;
    standaloneConsentPanel.hidden = true;
    standaloneEnabledPanel.hidden = true;
    return;
  }
  standaloneUnavailableEl.hidden = true;

  if (!snapshot.enabled) {
    standaloneConsentPanel.hidden = false;
    standaloneEnabledPanel.hidden = true;
    standaloneConsentCheck.checked = false;
    standaloneEnableBtn.disabled = true;
    wipeConfirmBox.hidden = true;
  } else {
    standaloneConsentPanel.hidden = true;
    standaloneEnabledPanel.hidden = false;
    standaloneVaultCard.classList.toggle("paired", snapshot.hasVault);
    standaloneVaultState.textContent = snapshot.hasVault
      ? msg("optionsStandaloneVaultReady", "Encrypted local vault stored in this browser")
      : msg("optionsStandaloneVaultEmpty", "Standalone mode enabled — no local vault created yet");
    standaloneVaultMeta.textContent = snapshot.hasVault
      ? msg("optionsStandaloneVaultReadyMeta", "Stored only in local browser extension storage (never synced by the browser). Popup fills unlock on demand and wipe keys immediately.")
      : msg("optionsStandaloneVaultEmptyMeta", "Open the standalone vault window to create a new vault or restore a Desktop .osmbackup file.");
    idleLockSelect.value = String(snapshot.idleLockMinutes);
    wipeBtn.disabled = false;
  }
  syncModeRadios();
}

const optionsPort = chrome.runtime.connect({ name: "options" });

optionsPort.onMessage.addListener((message: unknown) => {
  if (typeof message !== "object" || message === null) return;
  const obj = message as { type?: unknown; status?: unknown };
  if (obj.type === "remote:status" && obj.status) {
    renderRemote(obj.status as RemoteStatusSnapshot);
  } else if (obj.type === "standalone:status" && obj.status) {
    renderStandalone(obj.status as StandaloneStatusSnapshot);
  }
});

pairForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const linkCode = linkCodeInput.value.trim();
  if (!linkCode) {
    setRemoteStatus("error", msg("optionsRemoteCodeRequired", "Paste the OSM-BROWSER1- pairing code from your device first."));
    return;
  }
  const browserLabel = browserNameInput.value.trim() || defaultBrowserLabel();
  optionsPort.postMessage({ type: "remote:pair-start", linkCode, browserLabel });
});

pairCancelBtn.addEventListener("click", () => {
  optionsPort.postMessage({ type: "remote:pair-cancel" });
});

disconnectBtn.addEventListener("click", () => {
  optionsPort.postMessage({ type: "remote:disconnect" });
});

modeRemoteRadio.addEventListener("change", () => {
  if (modeRemoteRadio.checked) optionsPort.postMessage({ type: "remote:set-mode", mode: "remote" });
});

modeNativeRadio.addEventListener("change", () => {
  if (modeNativeRadio.checked) optionsPort.postMessage({ type: "remote:set-mode", mode: "native" });
});

standaloneConsentCheck.addEventListener("change", () => {
  standaloneEnableBtn.disabled = !standaloneConsentCheck.checked;
});

standaloneEnableBtn.addEventListener("click", () => {
  if (!standaloneConsentCheck.checked) return;
  optionsPort.postMessage({ type: "standalone:enable" });
  setStandaloneStatus("info", msg("optionsStandaloneEnabledNotice", "Standalone vault mode enabled (Tier 2)."));
});

modeStandaloneRadio.addEventListener("change", () => {
  if (modeStandaloneRadio.checked) {
    optionsPort.postMessage({ type: "standalone:set-mode", mode: "standalone" });
    setStandaloneStatus("none", "");
  }
});

modeTier1Radio.addEventListener("change", () => {
  if (modeTier1Radio.checked) {
    const tier1Target = latestRemote?.paired ? latestRemote.mode : "native";
    optionsPort.postMessage({ type: "standalone:set-mode", mode: tier1Target });
    setStandaloneStatus("none", "");
  }
});

idleLockSelect.addEventListener("change", () => {
  const minutes = Number.parseInt(idleLockSelect.value, 10);
  if (Number.isFinite(minutes)) {
    optionsPort.postMessage({ type: "standalone:set-idle-lock", minutes });
  }
});

openVaultBtn.addEventListener("click", () => {
  void chrome.tabs.create({ url: chrome.runtime.getURL("vault.html") });
});

wipeBtn.addEventListener("click", () => {
  wipeConfirmBox.hidden = false;
  wipeCancelBtn.focus();
});

wipeCancelBtn.addEventListener("click", () => {
  wipeConfirmBox.hidden = true;
  wipeBtn.focus();
});

wipeConfirmBtn.addEventListener("click", () => {
  wipeConfirmBox.hidden = true;
  optionsPort.postMessage({ type: "standalone:wipe" });
  setStandaloneStatus("info", msg("optionsStandaloneWipedNotice", "Local standalone vault deleted and standalone mode disabled."));
});

modeCardNative?.addEventListener("click", () => {
  if (latestStandalone?.enabled && latestStandalone.active) {
    optionsPort.postMessage({ type: "standalone:set-mode", mode: "native" });
  } else if (latestRemote?.paired && latestRemote.mode !== "native") {
    optionsPort.postMessage({ type: "remote:set-mode", mode: "native" });
  }
});

modeCardRemote?.addEventListener("click", () => {
  if (latestRemote?.paired) {
    if (latestStandalone?.enabled && latestStandalone.active) {
      optionsPort.postMessage({ type: "standalone:set-mode", mode: "remote" });
    } else {
      optionsPort.postMessage({ type: "remote:set-mode", mode: "remote" });
    }
  } else {
    sectionRemote?.scrollIntoView({ behavior: "smooth", block: "start" });
    if (!pairForm.hidden) linkCodeInput.focus();
  }
});

modeCardStandalone?.addEventListener("click", () => {
  if (latestStandalone?.enabled) {
    optionsPort.postMessage({ type: "standalone:set-mode", mode: "standalone" });
    setStandaloneStatus("none", "");
  } else {
    sectionStandalone?.scrollIntoView({ behavior: "smooth", block: "start" });
    if (!standaloneConsentPanel.hidden) standaloneConsentCheck.focus();
  }
});

optionsPort.postMessage({ type: "remote:status" });
optionsPort.postMessage({ type: "standalone:status" });
