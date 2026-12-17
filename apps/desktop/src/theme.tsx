// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type ResolvedTheme = "light" | "dark";
export type ThemePreference = "system" | ResolvedTheme;

export const THEME_STORAGE_KEY = "osm.theme";

const THEME_COLOR: Record<ResolvedTheme, string> = {
  light: "#f6f6f5",
  dark: "#141414",
};

export function parseThemePreference(raw: string | null | undefined): ThemePreference {
  if (raw === "light" || raw === "dark" || raw === "system") return raw;
  return "system";
}

function queryThemeOverride(search: string): ResolvedTheme | null {
  if (!search) return null;
  try {
    const param = new URLSearchParams(search).get("theme")?.trim().toLowerCase();
    if (param === "light" || param === "dark") return param;
  } catch {
    // Ignore malformed query strings.
  }
  return null;
}

export function resolveTheme(options: {
  preference: ThemePreference;
  systemDark: boolean;
  search?: string;
}): ResolvedTheme {
  if (options.preference === "light" || options.preference === "dark") {
    return options.preference;
  }
  const fromQuery = queryThemeOverride(options.search ?? "");
  if (fromQuery) return fromQuery;
  return options.systemDark ? "dark" : "light";
}

function readStoredPreference(): ThemePreference {
  try {
    return parseThemePreference(window.localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return "system";
  }
}

function isSystemDark(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function applyResolvedTheme(theme: ResolvedTheme): void {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.theme = theme;
  const meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (meta) meta.content = THEME_COLOR[theme];
}

// Apply immediately on module load so the first paint matches stored/system theme
// without relying on an inline script (which Tauri's strict CSP disallows).
if (typeof window !== "undefined") {
  applyResolvedTheme(
    resolveTheme({
      preference: readStoredPreference(),
      systemDark: isSystemDark(),
      search: window.location.search,
    }),
  );
}

export type ThemeValue = {
  theme: ResolvedTheme;
  preference: ThemePreference;
  setPreference: (next: ThemePreference) => void;
  toggleTheme: () => void;
};

const ThemeContext = createContext<ThemeValue>({
  theme: "dark",
  preference: "system",
  setPreference: () => {},
  toggleTheme: () => {},
});

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreferenceState] = useState<ThemePreference>(() => readStoredPreference());
  const [systemDark, setSystemDark] = useState<boolean>(() => isSystemDark());

  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (event: MediaQueryListEvent) => setSystemDark(event.matches);
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const theme = useMemo(
    () =>
      resolveTheme({
        preference,
        systemDark,
        search: typeof window !== "undefined" ? window.location.search : "",
      }),
    [preference, systemDark],
  );

  useEffect(() => {
    applyResolvedTheme(theme);
  }, [theme]);

  const setPreference = (next: ThemePreference) => {
    setPreferenceState(next);
    const resolved = resolveTheme({
      preference: next,
      systemDark,
      search: typeof window !== "undefined" ? window.location.search : "",
    });
    applyResolvedTheme(resolved);
    try {
      if (next === "system") window.localStorage.removeItem(THEME_STORAGE_KEY);
      else window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage restrictions.
    }
  };

  const toggleTheme = () => {
    setPreference(theme === "dark" ? "light" : "dark");
  };

  const value = useMemo<ThemeValue>(
    () => ({ theme, preference, setPreference, toggleTheme }),
    [theme, preference, systemDark],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeValue {
  return useContext(ThemeContext);
}
