// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Dedicated standalone vault management page (`vault.html`, Tier 2 opt-in).
//
// Security invariants:
// - Runs `osm-wasm-vault` strictly inside this extension tab; never shares keys
//   with `background.ts`, `chrome.storage.session`, or `chrome.storage.sync`.
// - Persists ONLY encrypted `OSM-SV1` snapshot bytes to `chrome.storage.local`.
// - Enforces idle auto-lock (configurable 1/5/15 min) plus immediate wipe of
//   WASM memory and DOM inputs on `Lock now`, `pagehide`, and `beforeunload`.
// - Write-only secret model: passwords, card numbers/CVVs, TOTP secrets, and
//   government IDs are never read across the WASM boundary until explicitly
//   revealed by owner click; manual copies display an explicit non-concealed
//   clipboard warning.

import { applyDocumentI18n, msg } from "./i18n.ts";
import {
  DEFAULT_IDLE_LOCK_MINUTES,
  loadStandaloneConfig,
  loadStandaloneSnapshotBytes,
  saveStandaloneSnapshotBytes,
  STANDALONE_CONFIG_KEY,
} from "./standalone-storage.ts";
import { ActiveJoinController, runUnlockedLearnerSync } from "./standalone-sync.ts";
import { avatarGlyphFor, initExtensionTheme } from "./theme.ts";
import { isWasmVaultAvailable, loadWasmVault } from "./wasm-vault.ts";
import type {
  CxfExportOutDto,
  DeletedEntryDto,
  HealthReportDto,
  ImportPreviewDto,
  ItemDetailDto,
  ItemKind,
  ItemSummaryDto,
  JoinSessionStatusDto,
  LearnerSyncOverviewDto,
  TotpCodeDto,
  WasmStandaloneVaultHandle,
  WasmVault,
  WebAuthnPrfDescriptorDto,
} from "./wasm-vault-types.ts";
import { enrollWebAuthnPrf, evaluateWebAuthnPrf } from "./webauthn-prf.ts";

applyDocumentI18n();
const themeSelect = document.getElementById("theme-select") as HTMLSelectElement | null;
initExtensionTheme(themeSelect);

const statusEl = document.getElementById("vault-status") as HTMLParagraphElement;
const sidebarNewBtn = document.getElementById("sidebar-new-btn") as HTMLButtonElement | null;
const sidebarItemsCountEl = document.getElementById("sidebar-items-count") as HTMLSpanElement | null;
const detailAvatarEl = document.getElementById("detail-avatar") as HTMLSpanElement | null;
const idleInfoEl = document.getElementById("idle-info") as HTMLSpanElement;
const lockNowBtn = document.getElementById("lock-now-btn") as HTMLButtonElement;
const openOptionsBtn = document.getElementById("open-options-btn") as HTMLButtonElement;

const viewUnavailable = document.getElementById("view-unavailable") as HTMLElement;
const viewSetup = document.getElementById("view-setup") as HTMLElement;
const viewLocked = document.getElementById("view-locked") as HTMLElement;
const viewUnlocked = document.getElementById("view-unlocked") as HTMLElement;
const setupNotEnabledBanner = document.getElementById("setup-not-enabled-banner") as HTMLDivElement;

const createForm = document.getElementById("create-form") as HTMLFormElement;
const createPassword = document.getElementById("create-password") as HTMLInputElement;
const createConfirm = document.getElementById("create-confirm") as HTMLInputElement;
const createSubmit = document.getElementById("create-submit") as HTMLButtonElement;

const restoreForm = document.getElementById("restore-form") as HTMLFormElement;
const restoreFile = document.getElementById("restore-file") as HTMLInputElement;
const restoreRecoveryKey = document.getElementById("restore-recovery-key") as HTMLInputElement;
const restorePassword = document.getElementById("restore-password") as HTMLInputElement;
const restoreConfirm = document.getElementById("restore-confirm") as HTMLInputElement;
const restoreSubmit = document.getElementById("restore-submit") as HTMLButtonElement;

const joinForm = document.getElementById("join-form") as HTMLFormElement;
const joinCodeInput = document.getElementById("join-code") as HTMLInputElement;
const joinRelayWsInput = document.getElementById("join-relay-ws") as HTMLInputElement;
const joinPasswordInput = document.getElementById("join-password") as HTMLInputElement;
const joinConfirmInput = document.getElementById("join-confirm") as HTMLInputElement;
const joinStartBtn = document.getElementById("join-start-btn") as HTMLButtonElement;
const joinProgressBox = document.getElementById("join-progress-box") as HTMLDivElement;
const joinStageText = document.getElementById("join-stage-text") as HTMLParagraphElement;
const joinSasBox = document.getElementById("join-sas-box") as HTMLDivElement;
const joinSasCode = document.getElementById("join-sas-code") as HTMLSpanElement;
const joinConfirmSasBtn = document.getElementById("join-confirm-sas-btn") as HTMLButtonElement;
const joinCancelBtn = document.getElementById("join-cancel-btn") as HTMLButtonElement;

const unlockPrfBtn = document.getElementById("unlock-prf-btn") as HTMLButtonElement;
const unlockForm = document.getElementById("unlock-form") as HTMLFormElement;
const unlockPassword = document.getElementById("unlock-password") as HTMLInputElement;
const unlockSubmit = document.getElementById("unlock-submit") as HTMLButtonElement;

const resetForm = document.getElementById("reset-form") as HTMLFormElement;
const resetRecoveryKey = document.getElementById("reset-recovery-key") as HTMLInputElement;
const resetNewPassword = document.getElementById("reset-new-password") as HTMLInputElement;
const resetConfirm = document.getElementById("reset-confirm") as HTMLInputElement;

const recoveryBanner = document.getElementById("recovery-banner") as HTMLDivElement;
const recoveryKeyText = document.getElementById("recovery-key-text") as HTMLDivElement;
const recoveryConfirmCheck = document.getElementById("recovery-confirm-check") as HTMLInputElement;
const recoveryConfirmBtn = document.getElementById("recovery-confirm-btn") as HTMLButtonElement;

const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab-btn"));
const panels = new Map<string, HTMLElement>(
  tabButtons.map((btn) => [btn.dataset.panel!, document.getElementById(btn.dataset.panel!) as HTMLElement]),
);

const searchInput = document.getElementById("search-input") as HTMLInputElement;
const kindFilter = document.getElementById("kind-filter") as HTMLSelectElement;
const newItemBtn = document.getElementById("new-item-btn") as HTMLButtonElement;
const itemListEl = document.getElementById("item-list") as HTMLDivElement;
const itemEmptyEl = document.getElementById("item-empty") as HTMLDivElement;
const itemDetailEl = document.getElementById("item-detail") as HTMLDivElement;
const detailTitleEl = document.getElementById("detail-title") as HTMLHeadingElement;
const detailEditBtn = document.getElementById("detail-edit-btn") as HTMLButtonElement;
const detailDeleteBtn = document.getElementById("detail-delete-btn") as HTMLButtonElement;
const detailBodyEl = document.getElementById("detail-body") as HTMLDivElement;

const itemForm = document.getElementById("item-form") as HTMLFormElement;
const formHeadingEl = document.getElementById("form-heading") as HTMLHeadingElement;
const itemIdInput = document.getElementById("item-id") as HTMLInputElement;
const itemRevisionInput = document.getElementById("item-revision") as HTMLInputElement;
const itemKindSelect = document.getElementById("item-kind") as HTMLSelectElement;
const itemTitleInput = document.getElementById("item-title") as HTMLInputElement;
const fieldsLogin = document.getElementById("fields-login") as HTMLDivElement;
const fieldsCard = document.getElementById("fields-card") as HTMLDivElement;
const fieldsIdentity = document.getElementById("fields-identity") as HTMLDivElement;

const itemUsernameInput = document.getElementById("item-username") as HTMLInputElement;
const itemPasswordInput = document.getElementById("item-password") as HTMLInputElement;
const itemGenPwBtn = document.getElementById("item-gen-pw-btn") as HTMLButtonElement;
const itemUrlInput = document.getElementById("item-url") as HTMLInputElement;
const itemTotpInput = document.getElementById("item-totp") as HTMLInputElement;

const cardHolderInput = document.getElementById("card-holder") as HTMLInputElement;
const cardNumberInput = document.getElementById("card-number") as HTMLInputElement;
const cardExpMonthInput = document.getElementById("card-exp-month") as HTMLInputElement;
const cardExpYearInput = document.getElementById("card-exp-year") as HTMLInputElement;
const cardCvvInput = document.getElementById("card-cvv") as HTMLInputElement;

const idFirstInput = document.getElementById("id-first") as HTMLInputElement;
const idLastInput = document.getElementById("id-last") as HTMLInputElement;
const idEmailInput = document.getElementById("id-email") as HTMLInputElement;
const idPhoneInput = document.getElementById("id-phone") as HTMLInputElement;
const idCompanyInput = document.getElementById("id-company") as HTMLInputElement;
const idAddress1Input = document.getElementById("id-address1") as HTMLInputElement;
const idCityInput = document.getElementById("id-city") as HTMLInputElement;
const idStateInput = document.getElementById("id-state") as HTMLInputElement;
const idPostalInput = document.getElementById("id-postal") as HTMLInputElement;
const idCountryInput = document.getElementById("id-country") as HTMLInputElement;
const idSsnInput = document.getElementById("id-ssn") as HTMLInputElement;

const itemTagsInput = document.getElementById("item-tags") as HTMLInputElement;
const itemNotesInput = document.getElementById("item-notes") as HTMLTextAreaElement;
const itemFavoriteInput = document.getElementById("item-favorite") as HTMLInputElement;
const itemCancelBtn = document.getElementById("item-cancel-btn") as HTMLButtonElement;

const trashListEl = document.getElementById("trash-list") as HTMLDivElement;
const emptyTrashBtn = document.getElementById("empty-trash-btn") as HTMLButtonElement;

const genOutputInput = document.getElementById("gen-output") as HTMLInputElement;
const genRunPwBtn = document.getElementById("gen-run-pw") as HTMLButtonElement;
const genRunPhraseBtn = document.getElementById("gen-run-phrase") as HTMLButtonElement;
const genCopyBtn = document.getElementById("gen-copy-btn") as HTMLButtonElement;
const genLengthInput = document.getElementById("gen-length") as HTMLInputElement;
const genWordsInput = document.getElementById("gen-words") as HTMLInputElement;

const healthBodyEl = document.getElementById("health-body") as HTMLDivElement;

const exportBackupBtn = document.getElementById("export-backup-btn") as HTMLButtonElement;
const cxfExportForm = document.getElementById("cxf-export-form") as HTMLFormElement;
const cxfPasswordInput = document.getElementById("cxf-password") as HTMLInputElement;
const cxfIncludePasskeys = document.getElementById("cxf-include-passkeys") as HTMLInputElement;

const importForm = document.getElementById("import-form") as HTMLFormElement;
const importFormatSelect = document.getElementById("import-format") as HTMLSelectElement;
const importFileInput = document.getElementById("import-file") as HTMLInputElement;
const importPreviewBox = document.getElementById("import-preview-box") as HTMLDivElement;
const importPreviewSummary = document.getElementById("import-preview-summary") as HTMLParagraphElement;
const importConfirmBtn = document.getElementById("import-confirm-btn") as HTMLButtonElement;
const importCancelBtn = document.getElementById("import-cancel-btn") as HTMLButtonElement;

const prfStatusEl = document.getElementById("prf-status") as HTMLParagraphElement;
const prfEnableBtn = document.getElementById("prf-enable-btn") as HTMLButtonElement;
const prfDisableBtn = document.getElementById("prf-disable-btn") as HTMLButtonElement;

const syncRemovedBanner = document.getElementById("sync-removed-banner") as HTMLDivElement;
const syncLocalOnlyNote = document.getElementById("sync-local-only-note") as HTMLDivElement;
const syncEnrolledBody = document.getElementById("sync-enrolled-body") as HTMLDivElement;
const syncMetaEl = document.getElementById("sync-meta") as HTMLDivElement;
const syncNowBtn = document.getElementById("sync-now-btn") as HTMLButtonElement;
const syncResultText = document.getElementById("sync-result-text") as HTMLParagraphElement;
const syncRelayForm = document.getElementById("sync-relay-form") as HTMLFormElement;
const syncRelayWsInput = document.getElementById("sync-relay-ws-input") as HTMLInputElement;
const syncRelaySaveBtn = document.getElementById("sync-relay-save-btn") as HTMLButtonElement;

const changePwForm = document.getElementById("change-pw-form") as HTMLFormElement;
const changeCurrentPw = document.getElementById("change-current-pw") as HTMLInputElement;
const changeNewPw = document.getElementById("change-new-pw") as HTMLInputElement;
const changeConfirmPw = document.getElementById("change-confirm-pw") as HTMLInputElement;

let wasm: WasmVault | null = null;
let vault: WasmStandaloneVaultHandle | null = null;
let selectedItemId: string | null = null;
let currentDetail: ItemDetailDto | null = null;
let idleLockMinutes = DEFAULT_IDLE_LOCK_MINUTES;
let idleTimer: ReturnType<typeof setTimeout> | null = null;
let totpTimer: ReturnType<typeof setInterval> | null = null;
let joinController: ActiveJoinController | null = null;
let pendingJoinPassword: string | null = null;
let joinFinishing = false;
let syncAbortController: AbortController | null = null;

function setStatus(kind: "none" | "ok" | "error", text: string) {
  statusEl.dataset.kind = kind;
  statusEl.textContent = text;
}

function showView(active: HTMLElement) {
  for (const el of [viewUnavailable, viewSetup, viewLocked, viewUnlocked]) {
    el.hidden = el !== active;
  }
  const unlocked = active === viewUnlocked;
  lockNowBtn.hidden = !unlocked;
  idleInfoEl.hidden = !unlocked;
}

function stopTimers() {
  if (idleTimer !== null) { clearTimeout(idleTimer); idleTimer = null; }
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
}

function clearAllInputsAndSecrets() {
  for (const input of Array.from(document.querySelectorAll<HTMLInputElement>("input"))) {
    if (input.type === "checkbox" || input.type === "radio") continue;
    input.value = "";
  }
  for (const area of Array.from(document.querySelectorAll<HTMLTextAreaElement>("textarea"))) {
    area.value = "";
  }
  recoveryKeyText.textContent = "";
  detailBodyEl.textContent = "";
  itemListEl.textContent = "";
  trashListEl.textContent = "";
  healthBodyEl.textContent = "";
  syncMetaEl.textContent = "";
  syncResultText.textContent = "";
  joinSasCode.textContent = "";
  joinProgressBox.hidden = true;
  importPreviewBox.hidden = true;
}

function disposeJoinSession() {
  pendingJoinPassword = null;
  joinFinishing = false;
  if (joinController) {
    joinController.dispose();
    joinController = null;
  }
  joinStartBtn.disabled = false;
  joinProgressBox.hidden = true;
  joinSasBox.hidden = true;
  joinSasCode.textContent = "";
  joinConfirmSasBtn.hidden = true;
  joinConfirmSasBtn.disabled = false;
}

function abortActiveSync() {
  if (syncAbortController) {
    syncAbortController.abort();
    syncAbortController = null;
  }
}

function wipeHandle() {
  stopTimers();
  abortActiveSync();
  disposeJoinSession();
  if (vault) {
    try { vault.lock(); } catch { /* already locked */ }
    try { vault.free(); } catch { /* already freed */ }
    vault = null;
  }
  selectedItemId = null;
  currentDetail = null;
}

function resetIdleTimer() {
  if (!vault || !vault.is_unlocked()) return;
  if (idleTimer !== null) clearTimeout(idleTimer);
  idleInfoEl.textContent = msg("vaultAutoLockInfo", "Auto-lock: $1 min", String(idleLockMinutes));
  idleTimer = setTimeout(() => {
    void lockAndReload(msg("vaultAutoLockedNotice", "Vault locked after inactivity."));
  }, idleLockMinutes * 60_000);
}

for (const evt of ["pointerdown", "keydown", "input", "change"]) {
  window.addEventListener(evt, () => resetIdleTimer(), { passive: true });
}

window.addEventListener("pagehide", () => {
  wipeHandle();
  clearAllInputsAndSecrets();
});
window.addEventListener("beforeunload", () => {
  wipeHandle();
  clearAllInputsAndSecrets();
});

async function persistVault() {
  if (!vault) return;
  await saveStandaloneSnapshotBytes(vault.export_snapshot());
}

async function lockAndReload(notice?: string) {
  wipeHandle();
  clearAllInputsAndSecrets();
  await loadLockedOrSetup();
  if (notice) setStatus("ok", notice);
}

openOptionsBtn.addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
});
lockNowBtn.addEventListener("click", () => {
  void lockAndReload(msg("vaultLockedNotice", "Vault locked and keys wiped from memory."));
});

function selectTab(panelId: string) {
  for (const btn of tabButtons) {
    const active = btn.dataset.panel === panelId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    const panel = panels.get(btn.dataset.panel!);
    if (panel) panel.hidden = !active;
  }
  if (panelId === "panel-trash") renderTrash();
  else if (panelId === "panel-health") renderHealth();
  else if (panelId === "panel-sync") renderSyncPanel();
  else if (panelId === "panel-security") renderSecurityPanel();
  else if (panelId === "panel-generator" && !genOutputInput.value) runGeneratePassword();
}

for (const btn of tabButtons) {
  btn.addEventListener("click", () => selectTab(btn.dataset.panel!));
}

function toggleKindFields(kind: ItemKind) {
  fieldsLogin.hidden = kind !== "login";
  fieldsCard.hidden = kind !== "card";
  fieldsIdentity.hidden = kind !== "identity";
}
itemKindSelect.addEventListener("change", () => toggleKindFields(itemKindSelect.value as ItemKind));

function updateRecoveryBanner() {
  if (!vault || !vault.is_unlocked()) {
    recoveryBanner.hidden = true;
    return;
  }
  const unconfirmed = vault.unconfirmed_recovery_key();
  if (unconfirmed) {
    recoveryKeyText.textContent = unconfirmed;
    recoveryConfirmCheck.checked = false;
    recoveryConfirmBtn.disabled = true;
    recoveryBanner.hidden = false;
  } else {
    recoveryKeyText.textContent = "";
    recoveryBanner.hidden = true;
  }
}

recoveryConfirmCheck.addEventListener("change", () => {
  recoveryConfirmBtn.disabled = !recoveryConfirmCheck.checked;
});

recoveryConfirmBtn.addEventListener("click", () => {
  if (!vault || !recoveryConfirmCheck.checked) return;
  void (async () => {
    try {
      vault.confirm_recovery_key_stored();
      await persistVault();
      updateRecoveryBanner();
      setStatus("ok", msg("vaultRecoveryConfirmed", "Recovery key confirmed."));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Failed to confirm recovery key.");
    }
  })();
});

function renderItemList() {
  if (!vault || !vault.is_unlocked()) return;
  const query = searchInput.value.trim();
  const filter = kindFilter.value;
  const allItems = JSON.parse(vault.list_items_json()) as ItemSummaryDto[];
  if (sidebarItemsCountEl) {
    sidebarItemsCountEl.textContent = allItems.length > 0 ? String(allItems.length) : "";
  }
  let items = query ? (JSON.parse(vault.search_items_json(query)) as ItemSummaryDto[]) : allItems;
  if (filter !== "all") {
    items = items.filter((i) => i.kind === filter);
  }
  itemListEl.textContent = "";
  if (items.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.style.textAlign = "center";
    p.style.padding = "18px 8px";
    p.textContent = msg("vaultNoItems", "No items found.");
    itemListEl.appendChild(p);
    return;
  }
  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "item-row";
    btn.dataset.itemId = item.id;
    if (item.id === selectedItemId) btn.setAttribute("aria-current", "true");

    const avatar = document.createElement("span");
    avatar.className = `kind-avatar kind-${item.kind}`;
    avatar.setAttribute("aria-hidden", "true");
    avatar.textContent = avatarGlyphFor(item.kind, item.title);

    const copy = document.createElement("span");
    copy.className = "item-row-copy";
    const t = document.createElement("span");
    t.className = "item-row-title";
    t.textContent = item.title;
    const s = document.createElement("span");
    s.className = "item-row-sub";
    s.textContent = item.kind === "card"
      ? [item.brand, item.cardEnding ? `•••• ${item.cardEnding}` : ""].filter(Boolean).join(" · ")
      : item.username || item.url || item.kind;
    copy.append(t, s);

    btn.append(avatar, copy);

    if (item.favorite || item.hasTotp) {
      const meta = document.createElement("span");
      meta.className = "item-row-meta";
      if (item.hasTotp) {
        const totpTag = document.createElement("span");
        totpTag.className = "badge";
        totpTag.textContent = "2FA";
        meta.appendChild(totpTag);
      }
      if (item.favorite) {
        const star = document.createElement("span");
        star.className = "fav-star";
        star.setAttribute("aria-label", msg("vaultFieldFavorite", "Favorite"));
        star.textContent = "★";
        meta.appendChild(star);
      }
      btn.appendChild(meta);
    }

    btn.addEventListener("click", () => openItemDetail(item.id));
    itemListEl.appendChild(btn);
  }
}

itemListEl.addEventListener("keydown", (event) => {
  if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
  const rows = Array.from(itemListEl.querySelectorAll<HTMLButtonElement>(".item-row"));
  if (rows.length === 0) return;
  const idx = rows.indexOf(document.activeElement as HTMLButtonElement);
  let next = 0;
  if (event.key === "ArrowDown") next = idx < 0 ? 0 : (idx + 1) % rows.length;
  else if (event.key === "ArrowUp") next = idx <= 0 ? rows.length - 1 : idx - 1;
  else if (event.key === "Home") next = 0;
  else if (event.key === "End") next = rows.length - 1;
  event.preventDefault();
  rows[next]?.focus();
});

sidebarNewBtn?.addEventListener("click", () => {
  selectTab("panel-items");
  newItemBtn.click();
});

searchInput.addEventListener("input", renderItemList);
kindFilter.addEventListener("change", renderItemList);

function copyWithDisclosure(value: string, label: string) {
  void navigator.clipboard.writeText(value).then(
    () => setStatus("ok", msg("vaultCopiedWarning", "Copied $1 to clipboard (not concealed from OS clipboard history).", label)),
    () => setStatus("error", msg("vaultCopyFailed", "Could not copy to clipboard.")),
  );
}

function appendKvRow(container: HTMLElement, label: string, content: string | HTMLElement) {
  const k = document.createElement("div");
  k.className = "detail-k";
  k.textContent = label;
  const v = document.createElement("div");
  v.className = "detail-v";
  if (typeof content === "string") v.textContent = content;
  else v.appendChild(content);
  container.append(k, v);
}

function createSecretControl(itemId: string, fieldName: string, label: string): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = "row";
  const valSpan = document.createElement("span");
  valSpan.className = "mono";
  valSpan.textContent = "••••••••••••";
  let revealed = false;

  const revealBtn = document.createElement("button");
  revealBtn.type = "button";
  revealBtn.textContent = msg("vaultRevealBtn", "Reveal");
  revealBtn.addEventListener("click", () => {
    if (!vault || !vault.is_unlocked()) return;
    if (revealed) {
      valSpan.textContent = "••••••••••••";
      revealBtn.textContent = msg("vaultRevealBtn", "Reveal");
      revealed = false;
      return;
    }
    try {
      valSpan.textContent = vault.reveal_secret(itemId, fieldName);
      revealBtn.textContent = msg("vaultHideBtn", "Hide");
      revealed = true;
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not reveal secret.");
    }
  });

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.textContent = msg("vaultCopyBtn", "Copy");
  copyBtn.addEventListener("click", () => {
    if (!vault || !vault.is_unlocked()) return;
    try {
      copyWithDisclosure(vault.reveal_secret(itemId, fieldName), label);
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not read secret.");
    }
  });

  wrap.append(valSpan, revealBtn, copyBtn);
  return wrap;
}

function openItemDetail(itemId: string) {
  if (!vault || !vault.is_unlocked()) return;
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
  try {
    const detail = JSON.parse(vault.get_item_detail_json(itemId)) as ItemDetailDto;
    selectedItemId = itemId;
    currentDetail = detail;
    renderItemList();
    itemEmptyEl.hidden = true;
    itemForm.hidden = true;
    itemDetailEl.hidden = false;
    if (detailAvatarEl) {
      detailAvatarEl.className = `kind-avatar kind-${detail.kind}`;
      detailAvatarEl.textContent = avatarGlyphFor(detail.kind, detail.title);
    }
    detailTitleEl.textContent = detail.title;
    detailBodyEl.textContent = "";

    const kv = document.createElement("div");
    kv.className = "detail-kv";
    appendKvRow(kv, msg("vaultFieldKind", "Type"), detail.kind);
    if (detail.username) appendKvRow(kv, msg("vaultFieldUsername", "Username"), detail.username);
    if (detail.hasPassword) appendKvRow(kv, msg("vaultFieldPassword", "Password"), createSecretControl(detail.id, "password", msg("vaultFieldPassword", "password")));
    if (detail.url) appendKvRow(kv, msg("vaultFieldUrl", "Website"), detail.url);

    if (detail.hasTotp) {
      const totpWrap = document.createElement("div");
      totpWrap.className = "row";
      const box = document.createElement("span");
      box.className = "totp-box";
      const codeSpan = document.createElement("span");
      const ttlSpan = document.createElement("span");
      ttlSpan.className = "totp-ttl";
      box.append(codeSpan, ttlSpan);
      const copyTotpBtn = document.createElement("button");
      copyTotpBtn.type = "button";
      copyTotpBtn.textContent = msg("vaultCopyBtn", "Copy");

      const refreshTotp = () => {
        if (!vault || !vault.is_unlocked() || selectedItemId !== detail.id) return;
        try {
          const t = JSON.parse(vault.totp_with_ttl_json(detail.id)) as TotpCodeDto;
          codeSpan.textContent = t.code;
          ttlSpan.textContent = `${t.remainingSeconds}s`;
        } catch { /* ignore */ }
      };
      refreshTotp();
      totpTimer = setInterval(refreshTotp, 1000);
      copyTotpBtn.addEventListener("click", () => {
        if (codeSpan.textContent) copyWithDisclosure(codeSpan.textContent, "TOTP");
      });
      totpWrap.append(box, copyTotpBtn);
      appendKvRow(kv, msg("vaultTotpLabel", "One-time code"), totpWrap);
    }

    if (detail.card) {
      if (detail.card.cardholder) appendKvRow(kv, msg("fieldCardholder", "Cardholder"), detail.card.cardholder);
      if (detail.card.brand) appendKvRow(kv, "Brand", detail.card.brand);
      if (detail.card.hasNumber) appendKvRow(kv, msg("vaultFieldCardNumber", "Card number"), createSecretControl(detail.id, "Number", msg("vaultFieldCardNumber", "card number")));
      if (detail.card.expiryMonth || detail.card.expiryYear) {
        appendKvRow(kv, msg("fieldExpiry", "Expiry"), `${detail.card.expiryMonth}/${detail.card.expiryYear}`);
      }
      if (detail.card.hasSecurityCode) appendKvRow(kv, msg("fieldSecurityCode", "Security code"), createSecretControl(detail.id, "Security code", msg("fieldSecurityCode", "security code")));
    }

    if (detail.identity) {
      const id = detail.identity;
      const fullName = [id.titlePrefix, id.firstName, id.middleName, id.lastName].filter(Boolean).join(" ");
      if (fullName) appendKvRow(kv, msg("fieldFullName", "Full name"), fullName);
      if (id.company) appendKvRow(kv, msg("fieldCompany", "Company"), id.company);
      if (id.email) appendKvRow(kv, msg("fieldEmail", "Email"), id.email);
      if (id.phone) appendKvRow(kv, msg("fieldPhone", "Phone"), id.phone);
      const addr = [id.address1, id.address2, id.address3, id.city, id.state, id.postalCode, id.country].filter(Boolean).join(", ");
      if (addr) appendKvRow(kv, msg("fieldAddress1", "Address"), addr);
      if (id.hasSsn) appendKvRow(kv, msg("vaultFieldSsnShort", "SSN"), createSecretControl(detail.id, "Social security number", "SSN"));
      if (id.hasPassportNumber) appendKvRow(kv, "Passport", createSecretControl(detail.id, "Passport number", "Passport"));
      if (id.hasLicenseNumber) appendKvRow(kv, "License", createSecretControl(detail.id, "License number", "License"));
    }

    if (detail.passkeys.length > 0) {
      const pkText = detail.passkeys.map((pk) => `${pk.rpId} (${pk.userName || pk.userDisplayName})`).join(", ");
      appendKvRow(kv, msg("vaultPasskeysLabel", "Passkeys"), pkText);
    }

    if (detail.sshKey) {
      const ssh = detail.sshKey;
      const sshWrap = document.createElement("div");
      const meta = document.createElement("div");
      meta.textContent = `${ssh.keyType} · ${ssh.fingerprint}`;
      const pub = document.createElement("code");
      pub.style.display = "block";
      pub.style.wordBreak = "break-all";
      pub.style.margin = "4px 0";
      pub.textContent = ssh.publicKey;
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "secondary small";
      copyBtn.textContent = msg("vaultCopySshPublicKeyBtn", "Copy public key");
      copyBtn.addEventListener("click", () => {
        void navigator.clipboard.writeText(ssh.publicKey).then(
          () => setStatus("ok", msg("vaultSshPublicKeyCopied", "SSH public key copied.")),
          () => setStatus("error", msg("vaultCopyFailed", "Could not copy to clipboard.")),
        );
      });
      sshWrap.append(meta, pub, copyBtn);
      appendKvRow(kv, msg("vaultSshKeyLabel", "SSH key"), sshWrap);
    }

    if (detail.attachments && detail.attachments.length > 0) {
      const attWrap = document.createElement("div");
      const list = document.createElement("div");
      list.textContent = detail.attachments
        .map((att) => {
          const size =
            att.plaintextSize < 1024
              ? `${att.plaintextSize} B`
              : att.plaintextSize < 1024 * 1024
                ? `${(att.plaintextSize / 1024).toFixed(att.plaintextSize < 10 * 1024 ? 1 : 0)} KiB`
                : `${(att.plaintextSize / (1024 * 1024)).toFixed(1)} MiB`;
          return `${att.filename} (${size})`;
        })
        .join(", ");
      const note = document.createElement("div");
      note.className = "muted";
      note.textContent = msg(
        "vaultAttachmentsDesktopOnlyNote",
        "Files stay encrypted on your desktop and mobile apps. Open Desktop or Mobile to save or copy.",
      );
      attWrap.append(list, note);
      appendKvRow(kv, msg("vaultAttachmentsLabel", "Attachments"), attWrap);
    }

    for (const cfName of detail.customFieldNames) {
      appendKvRow(kv, cfName, createSecretControl(detail.id, cfName, cfName));
    }
    if (detail.tags.length > 0) appendKvRow(kv, msg("vaultFieldTags", "Tags"), detail.tags.join(", "));
    if (detail.notes) appendKvRow(kv, msg("vaultFieldNotes", "Notes"), detail.notes);

    detailBodyEl.appendChild(kv);
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : "Could not open item.");
  }
}

function openItemForm(existing: ItemDetailDto | null) {
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
  itemEmptyEl.hidden = true;
  itemDetailEl.hidden = true;
  itemForm.hidden = false;

  formHeadingEl.textContent = existing ? msg("vaultEditItemHeading", "Edit item") : msg("vaultNewItemHeading", "New item");
  itemIdInput.value = existing?.id ?? "";
  itemRevisionInput.value = existing?.revision ?? "";
  itemKindSelect.value = existing?.kind ?? "login";
  toggleKindFields(itemKindSelect.value as ItemKind);
  itemTitleInput.value = existing?.title ?? "";
  itemUsernameInput.value = existing?.username ?? "";
  itemPasswordInput.value = "";
  itemPasswordInput.placeholder = existing?.hasPassword ? msg("vaultLeaveBlankKeep", "Leave blank to keep stored secret") : "";
  itemUrlInput.value = existing?.url ?? "";
  itemTotpInput.value = "";
  itemTotpInput.placeholder = existing?.hasTotp ? msg("vaultLeaveBlankKeep", "Leave blank to keep stored secret") : "";

  cardHolderInput.value = existing?.card?.cardholder ?? "";
  cardNumberInput.value = "";
  cardNumberInput.placeholder = existing?.card?.hasNumber ? msg("vaultLeaveBlankKeep", "Leave blank to keep stored secret") : "";
  cardExpMonthInput.value = existing?.card?.expiryMonth ?? "";
  cardExpYearInput.value = existing?.card?.expiryYear ?? "";
  cardCvvInput.value = "";
  cardCvvInput.placeholder = existing?.card?.hasSecurityCode ? msg("vaultLeaveBlankKeep", "Leave blank to keep stored secret") : "";

  idFirstInput.value = existing?.identity?.firstName ?? "";
  idLastInput.value = existing?.identity?.lastName ?? "";
  idEmailInput.value = existing?.identity?.email ?? "";
  idPhoneInput.value = existing?.identity?.phone ?? "";
  idCompanyInput.value = existing?.identity?.company ?? "";
  idAddress1Input.value = existing?.identity?.address1 ?? "";
  idCityInput.value = existing?.identity?.city ?? "";
  idStateInput.value = existing?.identity?.state ?? "";
  idPostalInput.value = existing?.identity?.postalCode ?? "";
  idCountryInput.value = existing?.identity?.country ?? "";
  idSsnInput.value = "";
  idSsnInput.placeholder = existing?.identity?.hasSsn ? msg("vaultLeaveBlankKeep", "Leave blank to keep stored secret") : "";

  itemTagsInput.value = existing?.tags.join(", ") ?? "";
  itemNotesInput.value = existing?.notes ?? "";
  itemFavoriteInput.checked = existing?.favorite ?? false;
  itemTitleInput.focus();
}

newItemBtn.addEventListener("click", () => openItemForm(null));
detailEditBtn.addEventListener("click", () => { if (currentDetail) openItemForm(currentDetail); });
itemCancelBtn.addEventListener("click", () => {
  itemForm.hidden = true;
  if (selectedItemId) openItemDetail(selectedItemId);
  else itemEmptyEl.hidden = false;
});

itemGenPwBtn.addEventListener("click", () => {
  if (!wasm) return;
  itemPasswordInput.type = "text";
  itemPasswordInput.value = wasm.generate_password_json(JSON.stringify({
    length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_look_alike: true,
  }));
});

itemForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault || !vault.is_unlocked()) return;
  const kind = itemKindSelect.value as ItemKind;
  const isEdit = Boolean(itemIdInput.value);
  const draft: Record<string, unknown> = {
    title: itemTitleInput.value.trim(),
    kind,
    username: kind === "login" ? itemUsernameInput.value.trim() : "",
    url: kind === "login" ? itemUrlInput.value.trim() : "",
    notes: itemNotesInput.value,
    favorite: itemFavoriteInput.checked,
    tags: itemTagsInput.value.split(",").map((s) => s.trim()).filter(Boolean),
  };
  if (isEdit) {
    draft.id = itemIdInput.value;
    draft.expectedRevision = itemRevisionInput.value;
  }
  if (kind === "login") {
    if (!isEdit || itemPasswordInput.value.length > 0) draft.password = itemPasswordInput.value;
    if (!isEdit || itemTotpInput.value.trim().length > 0) draft.totpSecret = itemTotpInput.value.trim();
  } else if (kind === "card") {
    const card: Record<string, string> = {
      cardholder: cardHolderInput.value,
      expiryMonth: cardExpMonthInput.value,
      expiryYear: cardExpYearInput.value,
    };
    if (!isEdit || cardNumberInput.value.trim().length > 0) card.number = cardNumberInput.value;
    if (!isEdit || cardCvvInput.value.trim().length > 0) card.securityCode = cardCvvInput.value;
    draft.card = card;
  } else if (kind === "identity") {
    const identity: Record<string, string> = {
      firstName: idFirstInput.value,
      lastName: idLastInput.value,
      email: idEmailInput.value,
      phone: idPhoneInput.value,
      company: idCompanyInput.value,
      address1: idAddress1Input.value,
      city: idCityInput.value,
      state: idStateInput.value,
      postalCode: idPostalInput.value,
      country: idCountryInput.value,
    };
    if (!isEdit || idSsnInput.value.trim().length > 0) identity.ssn = idSsnInput.value;
    draft.identity = identity;
  }

  void (async () => {
    try {
      const saved = JSON.parse(vault!.put_item_json(JSON.stringify(draft))) as { item_id: string };
      await persistVault();
      itemPasswordInput.value = "";
      itemPasswordInput.type = "password";
      cardNumberInput.value = "";
      cardCvvInput.value = "";
      idSsnInput.value = "";
      setStatus("ok", msg("vaultItemSaved", "Item saved."));
      openItemDetail(saved.item_id);
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not save item.");
    }
  })();
});

detailDeleteBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked() || !currentDetail) return;
  const target = currentDetail;
  void (async () => {
    try {
      vault!.delete_item(target.id, target.revision);
      await persistVault();
      selectedItemId = null;
      currentDetail = null;
      itemDetailEl.hidden = true;
      itemEmptyEl.hidden = false;
      renderItemList();
      setStatus("ok", msg("vaultItemDeleted", "Item moved to Trash."));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not delete item.");
    }
  })();
});

function renderTrash() {
  if (!vault || !vault.is_unlocked()) return;
  const deleted = JSON.parse(vault.deleted_items_json()) as DeletedEntryDto[];
  trashListEl.textContent = "";
  emptyTrashBtn.disabled = deleted.length === 0;
  if (deleted.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = msg("vaultTrashEmpty", "Trash is empty.");
    trashListEl.appendChild(p);
    return;
  }
  for (const entry of deleted) {
    const row = document.createElement("div");
    row.className = "card row";
    row.style.justifyContent = "space-between";
    const info = document.createElement("div");
    const strong = document.createElement("strong");
    strong.textContent = entry.title;
    const sub = document.createElement("div");
    sub.className = "muted";
    sub.textContent = entry.username || entry.url || entry.kind;
    info.append(strong, sub);

    const restoreBtn = document.createElement("button");
    restoreBtn.type = "button";
    restoreBtn.textContent = msg("vaultRestoreItemBtn", "Restore");
    restoreBtn.addEventListener("click", () => {
      void (async () => {
        try {
          vault!.restore_version(entry.itemId, entry.restoreRevision, JSON.stringify(entry.heads));
          await persistVault();
          renderTrash();
          renderItemList();
          setStatus("ok", msg("vaultItemRestored", "Item restored."));
        } catch (err) {
          setStatus("error", err instanceof Error ? err.message : "Could not restore item.");
        }
      })();
    });
    row.append(info, restoreBtn);
    trashListEl.appendChild(row);
  }
}

emptyTrashBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked()) return;
  void (async () => {
    try {
      const purged = vault!.empty_trash();
      await persistVault();
      renderTrash();
      setStatus("ok", msg("vaultTrashEmptied", "Removed $1 item(s) from Trash.", String(purged)));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not empty trash.");
    }
  })();
});

function runGeneratePassword() {
  if (!wasm) return;
  const len = Math.max(8, Math.min(128, Number.parseInt(genLengthInput.value, 10) || 20));
  genOutputInput.value = wasm.generate_password_json(JSON.stringify({
    length: len, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_look_alike: true,
  }));
}

function runGeneratePassphrase() {
  if (!wasm) return;
  const words = Math.max(3, Math.min(12, Number.parseInt(genWordsInput.value, 10) || 5));
  genOutputInput.value = wasm.generate_passphrase_json(JSON.stringify({
    words, separator: "-", capitalize: false, include_number: true,
  }));
}

genRunPwBtn.addEventListener("click", runGeneratePassword);
genRunPhraseBtn.addEventListener("click", runGeneratePassphrase);
genCopyBtn.addEventListener("click", () => {
  if (genOutputInput.value) copyWithDisclosure(genOutputInput.value, msg("vaultFieldPassword", "password"));
});

function renderHealth() {
  if (!vault || !vault.is_unlocked()) return;
  const report = JSON.parse(vault.password_health_json()) as HealthReportDto;
  const itemsById = new Map((JSON.parse(vault.list_items_json()) as ItemSummaryDto[]).map((i) => [i.id, i]));
  healthBodyEl.textContent = "";

  if (report.weak.length === 0 && report.reused.length === 0) {
    const ok = document.createElement("p");
    ok.className = "card ok";
    ok.textContent = msg("vaultHealthAllGood", "No weak or reused passwords found.");
    healthBodyEl.appendChild(ok);
    return;
  }
  if (report.weak.length > 0) {
    const h = document.createElement("h3");
    h.textContent = msg("vaultHealthWeakHeading", "Weak passwords ($1)", String(report.weak.length));
    healthBodyEl.appendChild(h);
    for (const w of report.weak) {
      const p = document.createElement("p");
      const title = itemsById.get(w.id)?.title ?? w.id;
      p.textContent = `${title}: ${w.reasons.join(", ")}`;
      healthBodyEl.appendChild(p);
    }
  }
  if (report.reused.length > 0) {
    const h = document.createElement("h3");
    h.textContent = msg("vaultHealthReusedHeading", "Reused password groups ($1)", String(report.reused.length));
    healthBodyEl.appendChild(h);
    for (const group of report.reused) {
      const p = document.createElement("p");
      p.textContent = group.map((id) => itemsById.get(id)?.title ?? id).join(" · ");
      healthBodyEl.appendChild(p);
    }
  }
}

function downloadBlob(bytes: Uint8Array | string, filename: string, mime: string) {
  const part = typeof bytes === "string" ? bytes : new Uint8Array(bytes);
  const blob = new Blob([part], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

exportBackupBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked()) return;
  try {
    const bytes = vault.export_backup();
    const date = new Date().toISOString().slice(0, 10);
    downloadBlob(bytes, `open-secret-manager-${date}.osmbackup`, "application/octet-stream");
    setStatus("ok", msg("vaultBackupExported", "Encrypted .osmbackup downloaded."));
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : "Could not export backup.");
  }
});

cxfExportForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault || !vault.is_unlocked()) return;
  const pw = cxfPasswordInput.value;
  cxfPasswordInput.value = "";
  try {
    const out = JSON.parse(vault.export_fido_cxf(pw, cxfIncludePasskeys.checked)) as CxfExportOutDto;
    const date = new Date().toISOString().slice(0, 10);
    downloadBlob(out.json, `open-secret-manager-${date}.cxf.json`, "application/json");
    setStatus("ok", msg("vaultCxfExported", "Exported $1 item(s) to FIDO CXF JSON.", String(out.summary.items)));
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : "Could not export CXF.");
  }
});

importForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault || !vault.is_unlocked()) return;
  const file = importFileInput.files?.[0];
  if (!file) return;
  void (async () => {
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const preview = JSON.parse(vault!.preview_import_json(importFormatSelect.value, bytes)) as ImportPreviewDto;
      importPreviewSummary.textContent = msg(
        "vaultImportPreviewText",
        "Ready to import $1 item(s) ($2 warning(s)).",
        [String(preview.itemCount), String(preview.warnings.length)],
      );
      importPreviewBox.hidden = false;
    } catch (err) {
      importPreviewBox.hidden = true;
      setStatus("error", err instanceof Error ? err.message : "Could not parse import file.");
    }
  })();
});

importConfirmBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked()) return;
  void (async () => {
    try {
      const count = vault!.confirm_import();
      await persistVault();
      importPreviewBox.hidden = true;
      importFileInput.value = "";
      renderItemList();
      setStatus("ok", msg("vaultImportDone", "Imported $1 item(s).", String(count)));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not complete import.");
    }
  })();
});

importCancelBtn.addEventListener("click", () => {
  vault?.cancel_import();
  importPreviewBox.hidden = true;
});

function renderSyncPanel() {
  if (!vault || !vault.is_unlocked()) return;
  try {
    const overview = JSON.parse(vault.learner_sync_overview_json()) as LearnerSyncOverviewDto;
    syncRemovedBanner.hidden = !overview.removed;
    syncLocalOnlyNote.hidden = overview.enrolled;
    syncEnrolledBody.hidden = !overview.enrolled;
    if (!overview.enrolled) return;

    syncMetaEl.textContent = "";
    appendKvRow(
      syncMetaEl,
      msg("vaultSyncMetaRole", "Role"),
      msg("vaultSyncMetaRoleLearner", "Non-voting learner (unlocked-only)"),
    );
    appendKvRow(syncMetaEl, msg("vaultSyncMetaEpoch", "Key epoch"), String(overview.epoch));
    appendKvRow(syncMetaEl, msg("vaultSyncMetaMembers", "Active members"), String(overview.memberCount));
    const devSpan = document.createElement("span");
    devSpan.className = "mono";
    devSpan.dataset.deviceId = overview.deviceIdHex;
    devSpan.textContent = overview.deviceIdHex;
    appendKvRow(syncMetaEl, msg("vaultSyncMetaDeviceId", "Device ID"), devSpan);
    appendKvRow(
      syncMetaEl,
      msg("vaultSyncMetaLastSynced", "Last synced"),
      overview.lastSyncedAt
        ? new Date(overview.lastSyncedAt * 1000).toLocaleString()
        : msg("vaultSyncNever", "Not synced yet"),
    );

    syncRelayWsInput.value = overview.relayWsUrl ?? "";
    syncNowBtn.disabled = overview.removed || syncAbortController !== null;
    syncRelaySaveBtn.disabled = overview.removed;
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : "Could not read sync status.");
  }
}

async function runSyncNow() {
  if (!wasm || !vault || !vault.is_unlocked() || syncAbortController) return;
  const controller = new AbortController();
  syncAbortController = controller;
  syncNowBtn.disabled = true;
  syncNowBtn.textContent = msg("vaultSyncingBtn", "Syncing…");
  syncResultText.textContent = "";
  try {
    const result = await runUnlockedLearnerSync(wasm, vault, {
      signal: controller.signal,
    });
    if (!vault || !vault.is_unlocked()) return;
    await persistVault();
    renderItemList();
    renderSyncPanel();
    if (result.removed) {
      const removedMsg = msg(
        "vaultSyncRemovedDetected",
        "This browser has been removed from the vault by voting devices.",
      );
      syncResultText.textContent = removedMsg;
      setStatus("error", removedMsg);
    } else if (result.error) {
      syncResultText.textContent = result.error;
      setStatus("error", result.error);
    } else if (result.peersSynced === 0 && result.peersUnreachable > 0) {
      const offlineMsg = msg(
        "vaultSyncNoPeersReachable",
        "Sync finished: no peer devices were online on the relay.",
      );
      syncResultText.textContent = offlineMsg;
      setStatus("ok", offlineMsg);
    } else {
      const summary = msg(
        "vaultSyncDoneSummary",
        "Sync complete: sent $1, applied $2 (epoch $3).",
        [String(result.sync.sent), String(result.sync.applied), String(result.epoch)],
      );
      syncResultText.textContent = summary;
      setStatus("ok", summary);
    }
  } catch (err) {
    if (controller.signal.aborted) return;
    const text = err instanceof Error ? err.message : "Sync failed.";
    syncResultText.textContent = text;
    setStatus("error", text);
  } finally {
    if (syncAbortController === controller) {
      syncAbortController = null;
    }
    syncNowBtn.textContent = msg("vaultSyncNowBtn", "Sync now");
    if (vault && vault.is_unlocked()) {
      renderSyncPanel();
    }
  }
}

syncNowBtn.addEventListener("click", () => {
  void runSyncNow();
});

syncRelayForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault || !vault.is_unlocked()) return;
  const nextUrl = syncRelayWsInput.value.trim();
  void (async () => {
    try {
      vault!.set_learner_relay_ws_url(nextUrl);
      await persistVault();
      renderSyncPanel();
      setStatus(
        "ok",
        msg("vaultSyncRelaySaved", "Relay WebSocket URL updated inside encrypted vault state."),
      );
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Invalid relay WebSocket URL.");
    }
  })();
});

function renderSecurityPanel() {
  if (!vault || !vault.is_unlocked()) return;
  const enabled = vault.has_prf();
  prfStatusEl.textContent = enabled
    ? msg("vaultPrfStatusOn", "Passkey / biometric fast unlock (WebAuthn PRF) is enabled for this vault.")
    : msg("vaultPrfStatusOff", "Passkey / biometric fast unlock is off. Unlocking uses your master password.");
  prfEnableBtn.hidden = enabled;
  prfDisableBtn.hidden = !enabled;
}

prfEnableBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked() || !wasm) return;
  prfEnableBtn.disabled = true;
  void (async () => {
    let prfOutput: Uint8Array | null = null;
    try {
      const salt = wasm!.random_bytes(32);
      const enrolled = await enrollWebAuthnPrf({ salt });
      prfOutput = enrolled.prfOutput;
      vault!.enable_prf(enrolled.credentialId, enrolled.salt, enrolled.prfOutput);
      await persistVault();
      renderSecurityPanel();
      setStatus("ok", msg("vaultPrfEnabled", "WebAuthn PRF fast unlock enabled."));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : msg("errPrfFailed", "Could not complete WebAuthn PRF verification."));
    } finally {
      prfOutput?.fill(0);
      prfEnableBtn.disabled = false;
    }
  })();
});

prfDisableBtn.addEventListener("click", () => {
  if (!vault || !vault.is_unlocked()) return;
  void (async () => {
    try {
      vault!.disable_prf();
      await persistVault();
      renderSecurityPanel();
      setStatus("ok", msg("vaultPrfDisabled", "WebAuthn PRF fast unlock disabled."));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not disable PRF.");
    }
  })();
});

changePwForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault || !vault.is_unlocked()) return;
  const cur = changeCurrentPw.value;
  const next = changeNewPw.value;
  const conf = changeConfirmPw.value;
  changeCurrentPw.value = "";
  changeNewPw.value = "";
  changeConfirmPw.value = "";
  if (next.length < 8) {
    setStatus("error", msg("errVaultPasswordShort", "Master password must be at least 8 characters."));
    return;
  }
  if (next !== conf) {
    setStatus("error", msg("errVaultPasswordMismatch", "Passwords do not match."));
    return;
  }
  void (async () => {
    try {
      vault!.change_password(cur, next);
      await persistVault();
      setStatus("ok", msg("vaultPasswordChanged", "Master password updated."));
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : msg("errStandaloneWrongPassword", "Wrong master password. Try again."));
    }
  })();
});

function enterUnlockedWorkspace() {
  showView(viewUnlocked);
  updateRecoveryBanner();
  selectTab("panel-items");
  itemEmptyEl.hidden = false;
  itemDetailEl.hidden = true;
  itemForm.hidden = true;
  renderItemList();
  resetIdleTimer();
}

createForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!wasm) return;
  const pw = createPassword.value;
  const conf = createConfirm.value;
  createPassword.value = "";
  createConfirm.value = "";
  if (pw.length < 8) {
    setStatus("error", msg("errVaultPasswordShort", "Master password must be at least 8 characters."));
    return;
  }
  if (pw !== conf) {
    setStatus("error", msg("errVaultPasswordMismatch", "Passwords do not match."));
    return;
  }
  createSubmit.disabled = true;
  setStatus("none", msg("vaultCreating", "Creating encrypted vault…"));
  setTimeout(() => {
    void (async () => {
      try {
        const created = wasm!.WasmStandaloneVault.create(pw);
        const snap = created.snapshot();
        const handle = created.take_vault();
        created.free();
        await saveStandaloneSnapshotBytes(snap);
        wipeHandle();
        vault = handle;
        setStatus("ok", msg("vaultCreatedNotice", "Standalone vault created. Save your recovery key below."));
        enterUnlockedWorkspace();
      } catch (err) {
        setStatus("error", err instanceof Error ? err.message : "Could not create vault.");
      } finally {
        createSubmit.disabled = false;
      }
    })();
  }, 0);
});

restoreForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!wasm) return;
  const file = restoreFile.files?.[0];
  const rk = restoreRecoveryKey.value.trim();
  const pw = restorePassword.value;
  const conf = restoreConfirm.value;
  restorePassword.value = "";
  restoreConfirm.value = "";
  if (!file) return;
  if (pw.length < 8) {
    setStatus("error", msg("errVaultPasswordShort", "Master password must be at least 8 characters."));
    return;
  }
  if (pw !== conf) {
    setStatus("error", msg("errVaultPasswordMismatch", "Passwords do not match."));
    return;
  }
  restoreSubmit.disabled = true;
  setStatus("none", msg("vaultRestoring", "Restoring encrypted backup…"));
  void (async () => {
    try {
      const backupBytes = new Uint8Array(await file.arrayBuffer());
      const handle = wasm!.WasmStandaloneVault.restore_backup(backupBytes, rk, pw);
      restoreRecoveryKey.value = "";
      restoreFile.value = "";
      await saveStandaloneSnapshotBytes(handle.export_snapshot());
      wipeHandle();
      vault = handle;
      setStatus("ok", msg("vaultRestoredNotice", "Backup restored into standalone vault."));
      enterUnlockedWorkspace();
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not restore backup.");
    } finally {
      restoreSubmit.disabled = false;
    }
  })();
});

function describeJoinStage(st: JoinSessionStatusDto): string {
  switch (st.stage) {
    case "connecting_relay":
      return msg("vaultJoinStageConnecting", "Connecting to relay over post-quantum pinned mTLS…");
    case "dialing_inviter":
      return msg("vaultJoinStageDialing", "Reaching inviting device through relay…");
    case "pairing_handshake":
      return msg("vaultJoinStageHandshake", "Running Pairing Wire v3 handshake…");
    case "awaiting_approval":
      return msg("vaultJoinStageApproval", "Compare the 6-digit code on both devices, then confirm on both sides.");
    case "enrolling":
      return msg("vaultJoinStageEnrolling", "Confirmed! Replicating control plane and receiving hybrid OSK2 epoch keys…");
    case "ready_to_finish":
      return msg("vaultJoinStageFinishing", "Finalizing encrypted browser vault…");
    case "failed":
      return st.error ?? "Pairing failed.";
  }
}

function handleJoinStatusUpdate(st: JoinSessionStatusDto) {
  joinProgressBox.hidden = false;
  joinStageText.textContent = describeJoinStage(st);
  if (st.sas) {
    joinSasCode.textContent = st.sas;
    joinSasBox.hidden = false;
    joinConfirmSasBtn.hidden = st.ownerConfirmed;
    joinConfirmSasBtn.disabled = st.ownerConfirmed;
  }
  if (st.stage === "failed") {
    setStatus("error", st.error ?? "Pairing failed.");
    joinStartBtn.disabled = false;
    return;
  }
  if (st.readyToFinish && !joinFinishing && joinController && pendingJoinPassword) {
    joinFinishing = true;
    const pw = pendingJoinPassword;
    pendingJoinPassword = null;
    const ctrl = joinController;
    joinController = null;
    setTimeout(() => {
      void (async () => {
        try {
          const handle = ctrl.finish(pw);
          joinCodeInput.value = "";
          joinRelayWsInput.value = "";
          await saveStandaloneSnapshotBytes(handle.export_snapshot());
          wipeHandle();
          vault = handle;
          setStatus(
            "ok",
            msg("vaultJoinSuccessNotice", "Joined vault as a non-voting learner. Running initial sync…"),
          );
          enterUnlockedWorkspace();
          void runSyncNow();
        } catch (err) {
          ctrl.dispose();
          disposeJoinSession();
          setStatus("error", err instanceof Error ? err.message : "Could not finish enrollment.");
        }
      })();
    }, 0);
  }
}

joinForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!wasm) return;
  const code = joinCodeInput.value.trim();
  const relayWs = joinRelayWsInput.value.trim();
  const pw = joinPasswordInput.value;
  const conf = joinConfirmInput.value;
  joinPasswordInput.value = "";
  joinConfirmInput.value = "";
  if (pw.length < 8) {
    setStatus("error", msg("errVaultPasswordShort", "Master password must be at least 8 characters."));
    return;
  }
  if (pw !== conf) {
    setStatus("error", msg("errVaultPasswordMismatch", "Passwords do not match."));
    return;
  }
  disposeJoinSession();
  joinStartBtn.disabled = true;
  pendingJoinPassword = pw;
  setStatus("none", "");
  try {
    joinController = ActiveJoinController.start(wasm, code, relayWs, handleJoinStatusUpdate);
  } catch (err) {
    disposeJoinSession();
    setStatus("error", err instanceof Error ? err.message : "Could not start pairing.");
  }
});

joinConfirmSasBtn.addEventListener("click", () => {
  if (!joinController) return;
  try {
    joinController.confirmSas();
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : "Could not confirm verification code.");
  }
});

joinCancelBtn.addEventListener("click", () => {
  disposeJoinSession();
  setStatus("none", "");
});

unlockPrfBtn.addEventListener("click", () => {
  if (!vault) return;
  const descJson = vault.prf_descriptor_json();
  if (!descJson) return;
  const descriptor = JSON.parse(descJson) as WebAuthnPrfDescriptorDto;
  unlockPrfBtn.disabled = true;
  unlockSubmit.disabled = true;
  void (async () => {
    let prfOutput: Uint8Array | null = null;
    try {
      prfOutput = await evaluateWebAuthnPrf({ descriptor });
      vault!.unlock_with_prf(prfOutput);
      setStatus("none", "");
      enterUnlockedWorkspace();
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : msg("errPrfFailed", "Could not complete WebAuthn PRF verification."));
    } finally {
      prfOutput?.fill(0);
      unlockPrfBtn.disabled = false;
      unlockSubmit.disabled = false;
    }
  })();
});

unlockForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault) return;
  const pw = unlockPassword.value;
  unlockPassword.value = "";
  if (!pw) return;
  unlockSubmit.disabled = true;
  unlockPrfBtn.disabled = true;
  setStatus("none", msg("vaultUnlocking", "Unlocking…"));
  setTimeout(() => {
    try {
      vault!.unlock_with_password(pw);
      setStatus("none", "");
      enterUnlockedWorkspace();
    } catch {
      setStatus("error", msg("errStandaloneWrongPassword", "Wrong master password. Try again."));
      unlockPassword.focus();
    } finally {
      unlockSubmit.disabled = false;
      unlockPrfBtn.disabled = false;
    }
  }, 0);
});

resetForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!vault) return;
  const rk = resetRecoveryKey.value.trim();
  const next = resetNewPassword.value;
  const conf = resetConfirm.value;
  resetNewPassword.value = "";
  resetConfirm.value = "";
  if (next.length < 8) {
    setStatus("error", msg("errVaultPasswordShort", "Master password must be at least 8 characters."));
    return;
  }
  if (next !== conf) {
    setStatus("error", msg("errVaultPasswordMismatch", "Passwords do not match."));
    return;
  }
  void (async () => {
    try {
      vault!.reset_password(rk, next);
      resetRecoveryKey.value = "";
      await persistVault();
      setStatus("ok", msg("vaultPasswordChanged", "Master password updated."));
      enterUnlockedWorkspace();
    } catch (err) {
      setStatus("error", err instanceof Error ? err.message : "Could not reset password.");
    }
  })();
});

async function loadLockedOrSetup() {
  const [cfg, snapshot] = await Promise.all([loadStandaloneConfig(), loadStandaloneSnapshotBytes()]);
  idleLockMinutes = cfg.idleLockMinutes;
  setupNotEnabledBanner.hidden = cfg.enabled;

  if (!snapshot) {
    showView(viewSetup);
    return;
  }
  try {
    vault = wasm!.WasmStandaloneVault.from_snapshot(snapshot);
    unlockPrfBtn.hidden = !vault.has_prf();
    showView(viewLocked);
    if (vault.has_prf()) unlockPrfBtn.focus();
    else unlockPassword.focus();
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : msg("errStandaloneLoadFailed", "Could not load the local standalone vault."));
    showView(viewSetup);
  }
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "local" && STANDALONE_CONFIG_KEY in changes) {
    void loadStandaloneConfig().then((cfg) => {
      idleLockMinutes = cfg.idleLockMinutes;
      setupNotEnabledBanner.hidden = cfg.enabled;
      resetIdleTimer();
    });
  }
});

async function init() {
  if (!isWasmVaultAvailable()) {
    showView(viewUnavailable);
    return;
  }
  try {
    wasm = await loadWasmVault();
    await loadLockedOrSetup();
  } catch (err) {
    setStatus("error", err instanceof Error ? err.message : msg("errStandaloneLoadFailed", "Could not load the local standalone vault."));
    showView(viewUnavailable);
  }
}

void init();
