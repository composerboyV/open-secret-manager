// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Minimal WebExtension i18n wrapper with safe fallback outside browser contexts
// (such as Node unit tests).

export function msg(key: string, fallback: string, substitutions?: string | string[]): string {
  try {
    const translated = globalThis.chrome?.i18n?.getMessage?.(key, substitutions);
    if (translated) return translated;
  } catch {
    // Non-extension environment (e.g. Node unit tests).
  }
  if (substitutions === undefined) return fallback;
  const list = Array.isArray(substitutions) ? substitutions : [substitutions];
  return fallback.replace(/\$(\d+)/g, (_, idx: string) => list[Number(idx) - 1] ?? "");
}

export function applyDocumentI18n(): void {
  const uiLang = globalThis.chrome?.i18n?.getUILanguage?.();
  if (uiLang) document.documentElement.lang = uiLang;
  for (const el of Array.from(document.querySelectorAll<HTMLElement>("[data-i18n]"))) {
    const key = el.dataset.i18n;
    if (!key) continue;
    const translated = globalThis.chrome?.i18n?.getMessage?.(key);
    if (translated) el.textContent = translated;
  }
}
