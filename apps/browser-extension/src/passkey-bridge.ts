// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Runs beside the page's script for passkeys (passkey-page.ts), in the
// extension's own world of the page itself, and only once the owner gave
// the extension access to all sites. It hands what the page's script asks
// to the background, over a connection of its own for each request, which
// the browser ties to this document: when the document goes, so does the
// request. It takes only messages the page's own window posted to its own
// origin, and answers only there. Whether the owner is using the page is
// asked here, of the browser, where the page cannot say otherwise.

import { CHANNEL, isAsk, isOutcome, isWithdraw, toBrowser, type Outcome } from "./passkey.ts";
import { MAX_PASSKEY_OPTIONS, MAX_SAVE_PASSWORD, MAX_SAVE_USERNAME } from "./protocol.ts";

(() => {
  if (window.top !== window || location.protocol !== "https:" || self.origin !== location.origin) return;
  const origin = self.origin;
  const getVisibilityState = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState")?.get;
  const docHasFocus = Document.prototype.hasFocus;
  const asking = new Map<string, { bg: chrome.runtime.Port; reply: MessagePort }>();
  const answer = (reply: MessagePort, id: string, outcome: Outcome) => {
    try { reply.postMessage({ channel: CHANNEL, type: "answer", id, outcome }); } catch { /* port closed */ }
    try { reply.close(); } catch { /* already closed */ }
  };

  // Single-use trusted user gesture token in the isolated world so one click
  // or key press cannot trigger a burst of background passkey queries.
  const GESTURE_TTL_MS = 5_000;
  let gestureAt = 0;
  const markGesture = (event: Event) => {
    if (event.isTrusted) gestureAt = Date.now();
  };
  for (const kind of ["pointerdown", "keydown", "click"] as const) {
    window.addEventListener(kind, markGesture, { capture: true, passive: true });
  }

  window.addEventListener("message", (event) => {
    // Only the page's own window, not a frame in it, and only to this origin.
    if (event.source !== window || event.origin !== origin) return;
    const message: unknown = event.data;
    if (!isAsk(message) || asking.has(message.id)) return;
    // Replies and withdrawals travel exclusively over the caller's private
    // MessagePort rather than broadcasting on `window`.
    const replyPort = event.ports?.[0];
    if (!(replyPort instanceof MessagePort)) return;
    const { id } = message;
    const now = Date.now();
    const freshGesture = gestureAt > 0 && now - gestureAt <= GESTURE_TTL_MS;
    const visibility = getVisibilityState ? getVisibilityState.call(document) : document.visibilityState;
    const focused = docHasFocus.call(document);
    // A call the owner did not just make in the visible, focused page is the
    // browser's own. Consume the gesture so one click serves at most one ask.
    if (
      visibility !== "visible"
      || !focused
      || !navigator.userActivation?.isActive
      || !freshGesture
      || message.options.length > MAX_PASSKEY_OPTIONS
    ) {
      answer(replyPort, id, toBrowser());
      return;
    }
    gestureAt = 0;
    let port: chrome.runtime.Port;
    try {
      port = chrome.runtime.connect({ name: "passkey" });
    } catch {
      answer(replyPort, id, toBrowser());
      return;
    }
    asking.set(id, { bg: port, reply: replyPort });
    replyPort.onmessage = (portEvent) => {
      if (isWithdraw(portEvent.data) && portEvent.data.id === id) {
        asking.get(id)?.bg.postMessage({ type: "withdraw" });
      }
    };
    port.onMessage.addListener((told: unknown) => {
      const entry = asking.get(id);
      if (!entry || !isOutcome(told)) return;
      asking.delete(id);
      port.disconnect();
      answer(entry.reply, id, told);
    });
    port.onDisconnect.addListener(() => {
      const entry = asking.get(id);
      if (entry) {
        asking.delete(id);
        answer(entry.reply, id, toBrowser());
      }
    });
    port.postMessage({ type: "ask", kind: message.kind, options: message.options, timeout: message.timeout });
  });

  // Non-intrusive form-submit capture (active only when all-sites access is
  // enabled; ZERO in-page DOM overlays). Captures credentials only when the
  // owner actually typed or pasted into a visible password field (trusted input
  // events), preventing page scripts from spoofing toolbar save badges.
  const docQuerySelectorAll = Document.prototype.querySelectorAll;
  const getFormElements = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements")?.get;
  const getInputForm = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;
  const trustedPasswords = new WeakSet<HTMLInputElement>();
  let lastCaptureSig = "";
  let lastCaptureAt = 0;

  const markTypedPassword = (event: Event) => {
    if (!event.isTrusted) return;
    const target = event.target;
    if (target instanceof HTMLInputElement && target.type === "password" && target.inputMode.toLowerCase() !== "numeric") {
      trustedPasswords.add(target);
    }
  };
  for (const kind of ["input", "paste", "keydown"] as const) {
    document.addEventListener(kind, markTypedPassword, { capture: true, passive: true });
  }

  const isVisibleInput = (input: HTMLInputElement): boolean => {
    if (input.disabled || input.readOnly) return false;
    const rect = input.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return false;
    const style = getComputedStyle(input);
    return style.display !== "none" && style.visibility === "visible" && Number(style.opacity) >= 0.1;
  };

  const isCurrentPasswordField = (input: HTMLInputElement): boolean => {
    const tokens = (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
    if (tokens.includes("current-password")) return true;
    const meta = `${input.name} ${input.id} ${input.placeholder}`.toLowerCase();
    return /\b(current|old)[-_]?pass|현재|기존/.test(meta);
  };

  const tryCaptureFromScope = (form: HTMLFormElement | null) => {
    const rawControls = form
      ? Array.from((getFormElements ? getFormElements.call(form) : form.elements) as HTMLFormControlsCollection)
      : Array.from(docQuerySelectorAll.call(document, "input") as NodeListOf<HTMLInputElement>);
    const inputs = rawControls.filter(
      (el): el is HTMLInputElement => el instanceof HTMLInputElement && isVisibleInput(el),
    );
    const passwords = inputs.filter(
      (input) => input.type === "password" && input.inputMode.toLowerCase() !== "numeric" && input.value.length > 0,
    );
    if (passwords.length === 0) return;
    if (!passwords.some((input) => trustedPasswords.has(input))) return;

    // Prefer the last non-current password (captures new password on change-password forms).
    const nonCurrent = passwords.filter((input) => !isCurrentPasswordField(input));
    const chosenPassword = nonCurrent[nonCurrent.length - 1] ?? passwords[passwords.length - 1];
    const password = chosenPassword.value;
    if (!password || password.length > MAX_SAVE_PASSWORD || password.includes("\0")) return;

    const firstPassword = passwords[0];
    const nameCandidates = inputs.filter(
      (input) =>
        (input.type === "text" || input.type === "email" || input.type === "tel")
        && (input.compareDocumentPosition(firstPassword) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0
        && input.value.trim().length > 0,
    );
    const rawUser = nameCandidates[nameCandidates.length - 1]?.value.trim() ?? "";
    const username = rawUser.length <= MAX_SAVE_USERNAME && !rawUser.includes("\0") ? rawUser : "";

    const sig = `${username.length}:${password.length}:${username}:${password}`;
    const now = Date.now();
    if (sig === lastCaptureSig && now - lastCaptureAt < 2_500) return;
    lastCaptureSig = sig;
    lastCaptureAt = now;

    try {
      void chrome.runtime.sendMessage({ type: "capture_login", username, password }).catch(() => {});
    } catch { /* extension context invalidated */ }
  };

  document.addEventListener("submit", (event) => {
    const form = event.target instanceof HTMLFormElement ? event.target : null;
    tryCaptureFromScope(form);
  }, { capture: true, passive: true });

  document.addEventListener("keydown", (event) => {
    if (!event.isTrusted || event.key !== "Enter") return;
    const target = event.target;
    if (!(target instanceof HTMLInputElement) || target.type !== "password") return;
    const form = (getInputForm ? getInputForm.call(target) : target.form) as HTMLFormElement | null;
    tryCaptureFromScope(form);
  }, { capture: true, passive: true });

  document.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    const target = event.target instanceof Element ? event.target.closest("button, input[type='submit'], input[type='button']") : null;
    if (!target) return;
    const form = target instanceof HTMLButtonElement || target instanceof HTMLInputElement ? target.form : null;
    tryCaptureFromScope(form);
  }, { capture: true, passive: true });

  // Registered before the page's own scripts run, so a page cannot keep it
  // from hearing that the document goes.
  window.addEventListener("pagehide", () => {
    for (const entry of asking.values()) {
      entry.bg.disconnect();
      try { entry.reply.close(); } catch { /* already closed */ }
    }
    asking.clear();
  }, { capture: true });
})();
