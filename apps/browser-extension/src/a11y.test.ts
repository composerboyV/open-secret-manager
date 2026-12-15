// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { avatarGlyphFor, parseThemePreference } from "./theme.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const themeCss = readFileSync(path.resolve(here, "../osm-theme.css"), "utf8");
const popupHtml = readFileSync(path.resolve(here, "../popup.html"), "utf8");
const optionsHtml = readFileSync(path.resolve(here, "../options.html"), "utf8");
const vaultHtml = readFileSync(path.resolve(here, "../vault.html"), "utf8");

type RGB = [number, number, number];
type RGBA = [number, number, number, number];

function parseColor(value: string): RGBA {
  const trimmed = value.trim();
  const hex = trimmed.match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/i);
  if (hex) {
    const raw = hex[1];
    const full = raw.length === 3 ? raw.split("").map((c) => c + c).join("") : raw;
    return [
      Number.parseInt(full.slice(0, 2), 16),
      Number.parseInt(full.slice(2, 4), 16),
      Number.parseInt(full.slice(4, 6), 16),
      1,
    ];
  }
  const rgba = trimmed.match(/^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i);
  if (rgba) {
    return [
      Number(rgba[1]),
      Number(rgba[2]),
      Number(rgba[3]),
      rgba[4] === undefined ? 1 : Number(rgba[4]),
    ];
  }
  throw new Error(`Unsupported color syntax: ${value}`);
}

function composite(fg: RGBA, bg: RGB): RGB {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  ];
}

function channelLuminance(c: number): number {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

function luminance([r, g, b]: RGB): number {
  return 0.2126 * channelLuminance(r) + 0.7152 * channelLuminance(g) + 0.0722 * channelLuminance(b);
}

function contrastRatio(a: RGB, b: RGB): number {
  const la = luminance(a);
  const lb = luminance(b);
  const lighter = Math.max(la, lb);
  const darker = Math.min(la, lb);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractVars(cssBlock: string): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const match of cssBlock.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    vars[match[1]] = match[2].trim();
  }
  return vars;
}

function extractSharedThemes(css: string): {
  light: Record<string, string>;
  dark: Record<string, string>;
  explicitLight: Record<string, string>;
  explicitDark: Record<string, string>;
} {
  const darkMediaMatch = css.match(/@media\s*\(\s*prefers-color-scheme:\s*dark\s*\)\s*\{[\s\S]*?:root\s*\{([\s\S]*?)\}/);
  assert.ok(darkMediaMatch, "expected dark-mode :root variables block in osm-theme.css");
  const explicitLightMatch = css.match(/:root\[data-theme="light"\]\s*\{([\s\S]*?)\}/);
  assert.ok(explicitLightMatch, "expected :root[data-theme='light'] block in osm-theme.css");
  const explicitDarkMatch = css.match(/:root\[data-theme="dark"\]\s*\{([\s\S]*?)\}/);
  assert.ok(explicitDarkMatch, "expected :root[data-theme='dark'] block in osm-theme.css");
  const withoutBlocks = css
    .replace(darkMediaMatch[0], "")
    .replace(explicitLightMatch[0], "")
    .replace(explicitDarkMatch[0], "");
  const lightMatch = withoutBlocks.match(/:root\s*\{([\s\S]*?)\}/);
  assert.ok(lightMatch, "expected light-mode :root variables block in osm-theme.css");
  return {
    light: extractVars(lightMatch[1]),
    dark: extractVars(darkMediaMatch[1]),
    explicitLight: extractVars(explicitLightMatch[1]),
    explicitDark: extractVars(explicitDarkMatch[1]),
  };
}

test("shared osm-theme.css provides focus rings, reduced-motion, and is linked by all extension pages", () => {
  assert.match(themeCss, /:focus-visible/);
  assert.match(themeCss, /prefers-reduced-motion:\s*reduce/);
  assert.doesNotMatch(themeCss, /GrayText/);
  for (const [name, html] of [
    ["popup.html", popupHtml],
    ["options.html", optionsHtml],
    ["vault.html", vaultHtml],
  ]) {
    assert.match(html, /<link\s+rel="stylesheet"\s+href="osm-theme\.css"/, `${name} must link osm-theme.css`);
    assert.doesNotMatch(html, /GrayText/, `${name} must not use GrayText`);
  }
});

test("popup.html exposes landmarks and live regions", () => {
  assert.match(popupHtml, /<html\s+lang="en">/);
  assert.match(popupHtml, /<header>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/header>/);
  assert.match(popupHtml, /<main>[\s\S]*?<\/main>/);
  assert.match(popupHtml, /id="badge"[^>]*aria-live="polite"/);
  assert.match(popupHtml, /id="message"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
});

test("options.html exposes main landmark, mode switcher, aria-describedby linkage, and live status", () => {
  assert.match(optionsHtml, /<html\s+lang="en">/);
  assert.match(optionsHtml, /<main>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/main>/);
  assert.match(optionsHtml, /id="mode-card-native"/);
  assert.match(optionsHtml, /id="mode-card-remote"/);
  assert.match(optionsHtml, /id="mode-card-standalone"/);
  const describedBy = optionsHtml.match(/id="all-sites"[^>]*aria-describedby="([^"]+)"/);
  assert.ok(describedBy, "expected #all-sites to declare aria-describedby");
  for (const refId of describedBy[1].trim().split(/\s+/)) {
    assert.match(optionsHtml, new RegExp(`id="${refId}"`), `missing referenced description #${refId}`);
  }
  assert.match(optionsHtml, /id="state"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
});

test("vault.html exposes landmarks, vertical tablist semantics, and live status", () => {
  assert.match(vaultHtml, /<html\s+lang="en">/);
  assert.match(vaultHtml, /<header>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/header>/);
  assert.match(vaultHtml, /<main>[\s\S]*?<\/main>/);
  assert.match(vaultHtml, /id="vault-status"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(vaultHtml, /role="tablist"/);
  assert.match(vaultHtml, /role="tabpanel"/);
});

test("osm-theme.css Warm Paper (light) and Warm Obsidian (dark) color tokens meet WCAG 2.1 AA (>= 4.5:1)", () => {
  const { light, dark, explicitLight, explicitDark } = extractSharedThemes(themeCss);

  // Explicit theme override blocks must match the media-query defaults.
  for (const token of ["--bg", "--surface", "--surface-card", "--ink", "--muted-fg", "--primary-bg", "--primary-fg", "--badge-bg", "--badge-fg", "--filled-bg", "--filled-fg", "--problem-bg", "--problem-fg"]) {
    assert.equal(explicitLight[token], light[token], `explicit light ${token} diverged from :root`);
    assert.equal(explicitDark[token], dark[token], `explicit dark ${token} diverged from prefers-color-scheme: dark`);
  }

  for (const [mode, vars] of [
    ["light", light],
    ["dark", dark],
  ] as const) {
    const surfaces: Array<[string, RGB]> = [
      ["--bg", composite(parseColor(vars["--bg"]), [255, 255, 255])],
      ["--surface", composite(parseColor(vars["--surface"]), [255, 255, 255])],
      ["--surface-card", composite(parseColor(vars["--surface-card"]), [255, 255, 255])],
    ];

    for (const [surfaceName, base] of surfaces) {
      const textTokens: Array<[string, string]> = [
        ["--ink", vars["--ink"]],
        ["--muted-fg", vars["--muted-fg"]],
        ["--accent", vars["--accent"]],
      ];
      for (const [label, fgRaw] of textTokens) {
        const fg = composite(parseColor(fgRaw), base);
        const ratio = contrastRatio(fg, base);
        assert.ok(
          ratio >= 4.5,
          `osm-theme.css ${mode} ${label} on ${surfaceName} contrast ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1`,
        );
      }
    }

    const baseBg = composite(parseColor(vars["--bg"]), [255, 255, 255]);
    const pairedTokens: Array<[string, string, string]> = [
      ["primary button", vars["--primary-fg"], vars["--primary-bg"]],
      ["primary hover", vars["--primary-fg"], vars["--primary-hover"]],
      ["badge", vars["--badge-fg"], vars["--badge-bg"]],
      ["filled", vars["--filled-fg"], vars["--filled-bg"]],
      ["problem", vars["--problem-fg"], vars["--problem-bg"]],
      ["kind-login avatar", vars["--kind-login-fg"], vars["--kind-login-bg"]],
      ["kind-note avatar", vars["--kind-note-fg"], vars["--kind-note-bg"]],
      ["kind-card avatar", vars["--kind-card-fg"], vars["--kind-card-bg"]],
      ["kind-identity avatar", vars["--kind-identity-fg"], vars["--kind-identity-bg"]],
    ];
    for (const [label, fgRaw, bgRaw] of pairedTokens) {
      const bg = composite(parseColor(bgRaw), baseBg);
      const fg = composite(parseColor(fgRaw), bg);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `osm-theme.css ${mode} ${label} contrast ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1`,
      );
    }
  }
});

test("theme helper validates preferences and generates kind avatar glyphs cleanly", () => {
  assert.equal(parseThemePreference("light"), "light");
  assert.equal(parseThemePreference("dark"), "dark");
  assert.equal(parseThemePreference("system"), "system");
  assert.equal(parseThemePreference("invalid"), "system");
  assert.equal(parseThemePreference(null), "system");

  assert.equal(avatarGlyphFor("login", "GitHub"), "G");
  assert.equal(avatarGlyphFor("login", "네이버"), "네");
  assert.equal(avatarGlyphFor("login", ""), "•");
  assert.equal(avatarGlyphFor("card", "Visa"), "▭");
  assert.equal(avatarGlyphFor("identity", "Alice"), "A");
  assert.equal(avatarGlyphFor("secure_note", "Recovery"), "≡");
});
