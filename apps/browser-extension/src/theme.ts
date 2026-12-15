// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Extension-wide theme preference (`system` | `light` | `dark`) stored strictly
// in `chrome.storage.local` (never `chrome.storage.sync`) and synced live across
// open popup, options, and vault pages.

export const THEME_STORAGE_KEY = "osmTheme";
export type ThemePreference = "system" | "light" | "dark";

export function parseThemePreference(raw: unknown): ThemePreference {
  if (raw === "light" || raw === "dark" || raw === "system") return raw;
  return "system";
}

export function applyThemePreference(pref: ThemePreference, root: HTMLElement = document.documentElement): void {
  if (pref === "system") {
    delete root.dataset.theme;
  } else {
    root.dataset.theme = pref;
  }
}

export async function loadThemePreference(): Promise<ThemePreference> {
  try {
    const bag = await chrome.storage.local.get(THEME_STORAGE_KEY);
    return parseThemePreference(bag?.[THEME_STORAGE_KEY]);
  } catch {
    return "system";
  }
}

export async function saveThemePreference(pref: ThemePreference): Promise<void> {
  applyThemePreference(pref);
  try {
    await chrome.storage.local.set({ [THEME_STORAGE_KEY]: pref });
  } catch {
    // Storage unavailable in unit-test or restricted environments.
  }
}

/**
 * Loads the persisted theme preference, applies it to `document.documentElement`,
 * optionally binds a `<select>` control, and listens for live updates from other
 * extension views (e.g., changing theme in Options updates an open Vault tab).
 */
export function initExtensionTheme(selectEl?: HTMLSelectElement | null): void {
  void loadThemePreference().then((pref) => {
    applyThemePreference(pref);
    if (selectEl) selectEl.value = pref;
  });

  if (selectEl) {
    selectEl.addEventListener("change", () => {
      const next = parseThemePreference(selectEl.value);
      void saveThemePreference(next);
    });
  }

  try {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local" || !(THEME_STORAGE_KEY in changes)) return;
      const next = parseThemePreference(changes[THEME_STORAGE_KEY]?.newValue);
      applyThemePreference(next);
      if (selectEl && selectEl.value !== next) selectEl.value = next;
    });
  } catch {
    // Ignore outside browser extension runtime.
  }
}

/** Returns a compact visual avatar glyph matching OSM iOS/Android/Desktop. */
export function avatarGlyphFor(kind: string, title: string): string {
  if (kind === "card") return "▭";
  if (kind === "secure_note") return "≡";
  const trimmed = title.trim();
  if (!trimmed) return "•";
  return Array.from(trimmed)[0]?.toUpperCase() ?? "•";
}
