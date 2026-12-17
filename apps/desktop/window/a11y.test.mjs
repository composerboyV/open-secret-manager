// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Accessibility verification in the real WebKit window: landmarks, skip link,
// accessible names on every visible control, WAI-ARIA modal focus trap +
// Escape + focus restoration, keyboard list navigation, visible focus ring,
// and rendered WCAG 2.1 AA text contrast across key states and dialogs.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { FIRST_SIZE, start } from "./harness.mjs";

let window;
before(async () => {
  window = await start();
});
after(async () => {
  await window?.stop();
});

async function auditAccessibleNames(page, context) {
  const unnamed = await page.evaluate(() => {
    const isVisible = (el) => {
      const style = getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || Number.parseFloat(style.opacity) === 0) return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };
    const textOfIds = (ids) =>
      ids
        .trim()
        .split(/\s+/)
        .map((id) => document.getElementById(id)?.textContent?.trim() ?? "")
        .join(" ")
        .trim();
    const accessibleName = (el) => {
      const ariaLabel = el.getAttribute("aria-label")?.trim();
      if (ariaLabel) return ariaLabel;
      const labelledBy = el.getAttribute("aria-labelledby");
      if (labelledBy) {
        const text = textOfIds(labelledBy);
        if (text) return text;
      }
      if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
        if (el.labels && el.labels.length > 0) {
          const text = Array.from(el.labels).map((l) => l.textContent?.trim() ?? "").join(" ").trim();
          if (text) return text;
        }
        const wrap = el.closest("label");
        if (wrap?.textContent?.trim()) return wrap.textContent.trim();
        return "";
      }
      return el.textContent?.replace(/\s+/g, " ").trim() ?? "";
    };
    const controls = Array.from(document.querySelectorAll("button, a[href], input:not([type='hidden']), select, textarea"));
    const problems = [];
    for (const el of controls) {
      if (el.closest("[aria-hidden='true']")) continue;
      if (el.classList.contains("skip-link")) continue;
      if (!isVisible(el)) continue;
      const name = accessibleName(el);
      if (!name) {
        problems.push(`${el.tagName.toLowerCase()}.${Array.from(el.classList).join(".") || "no-class"}`);
      }
    }
    return problems;
  });
  assert.deepEqual(unnamed, [], `${context}: controls missing accessible names`);
}

async function auditContrast(page, context) {
  const failures = await page.evaluate(() => {
    const parseRgba = (raw) => {
      const m = raw.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
      if (!m) return null;
      return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
    };
    const composite = (fg, bg) => {
      const a = fg[3];
      return [
        fg[0] * a + bg[0] * (1 - a),
        fg[1] * a + bg[1] * (1 - a),
        fg[2] * a + bg[2] * (1 - a),
        1,
      ];
    };
    const channelLum = (c) => {
      const s = c / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    const lum = ([r, g, b]) => 0.2126 * channelLum(r) + 0.7152 * channelLum(g) + 0.0722 * channelLum(b);
    const ratio = (a, b) => {
      const la = lum(a);
      const lb = lum(b);
      return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    };
    const firstGradientColor = (bgImage) => {
      if (!bgImage || bgImage === "none") return null;
      const match = bgImage.match(/rgba?\([^)]+\)/i);
      return match ? parseRgba(match[0]) : null;
    };
    const resolveBg = (el) => {
      const layers = [];
      let cur = el;
      while (cur && cur.nodeType === Node.ELEMENT_NODE) {
        const st = getComputedStyle(cur);
        const c = parseRgba(st.backgroundColor);
        if (c && c[3] > 0) {
          layers.push(c);
          if (c[3] >= 0.999) break;
        } else {
          const g = firstGradientColor(st.backgroundImage);
          if (g && g[3] > 0) {
            layers.push(g);
            if (g[3] >= 0.999) break;
          }
        }
        cur = cur.parentElement;
      }
      let out = parseRgba(getComputedStyle(document.documentElement).backgroundColor) ?? [250, 247, 240, 1];
      for (let i = layers.length - 1; i >= 0; i -= 1) {
        out = composite(layers[i], out);
      }
      return out;
    };
    const isHidden = (el) => {
      let cur = el;
      while (cur && cur.nodeType === Node.ELEMENT_NODE) {
        if (cur.getAttribute("aria-hidden") === "true") return true;
        if (cur.classList.contains("skip-link")) return true;
        if (cur.hasAttribute("disabled") || cur.getAttribute("aria-disabled") === "true") return true;
        const st = getComputedStyle(cur);
        if (st.display === "none" || st.visibility === "hidden" || Number.parseFloat(st.opacity) < 0.99) return true;
        cur = cur.parentElement;
      }
      const rect = el.getBoundingClientRect();
      return rect.width === 0 || rect.height === 0;
    };

    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const seen = new Set();
    const bad = [];
    let node;
    while ((node = walker.nextNode())) {
      const text = node.textContent?.trim();
      if (!text) continue;
      const el = node.parentElement;
      if (!el || seen.has(el) || isHidden(el)) continue;
      seen.add(el);
      const st = getComputedStyle(el);
      const fgRaw = parseRgba(st.color);
      if (!fgRaw) continue;
      const bg = resolveBg(el);
      const fg = composite(fgRaw, bg);
      const cr = ratio(fg, bg);
      const fontSize = Number.parseFloat(st.fontSize);
      const fontWeight = Number.parseInt(st.fontWeight, 10) || 400;
      const isLarge = fontSize >= 24 || (fontWeight >= 700 && fontSize >= 18.66);
      const min = isLarge ? 3.0 : 4.5;
      if (cr < min) {
        const tag = `${el.tagName.toLowerCase()}${el.className && typeof el.className === "string" ? "." + el.className.trim().split(/\s+/).join(".") : ""}`;
        bad.push(`${tag} ("${text.slice(0, 32)}"): ${cr.toFixed(2)}:1 < ${min}:1 (fg=${st.color}, bg=rgb(${bg.slice(0, 3).map((v) => Math.round(v)).join(",")}))`);
      }
    }
    return bad;
  });
  assert.deepEqual(failures, [], `${context}: WCAG 2.1 AA contrast failures`);
}

test("landmarks, skip link, aria-current, and live regions are wired cleanly", async () => {
  const { page, errors } = await window.open("?conflict&rows-changed", FIRST_SIZE);

  assert.equal(await page.locator("aside[aria-label='Vault navigation']").count(), 1);
  assert.equal(await page.locator("main#main-content").count(), 1);
  assert.equal(await page.locator("nav[aria-label='Vault filters']").count(), 1);
  assert.equal(await page.locator("nav[aria-label='Breadcrumb']").count(), 1);
  assert.equal(await page.locator("[role='region'][aria-label='Vault items']").count(), 1);
  assert.equal(await page.locator(".nav-item[aria-current='page']").count(), 1);

  // Skip link becomes visible on focus and jumps to #main-content.
  const skipLink = page.locator("a.skip-link");
  await skipLink.focus();
  const skipRect = await skipLink.boundingBox();
  assert.ok(skipRect && skipRect.x >= 0 && skipRect.y >= 0, "skip link should be visible when focused");
  await skipLink.click();
  assert.equal(await page.evaluate(() => document.activeElement?.id), "main-content");

  // Conflict banner is announced as an alert.
  await page.locator(".entry-row", { hasText: "GitHub" }).click();
  assert.equal(await page.locator(".conflict-banner[role='alert']").count(), 1);

  // Copy action triggers polite status toast.
  await page.locator(".entry-row", { hasText: "Proton Mail" }).click();
  await page.locator(".detail-column").getByRole("button", { name: "Copy" }).first().click();
  const toast = page.locator(".toast[role='status'][aria-live='polite'][aria-atomic='true']");
  await toast.waitFor();

  // Post-unlock rows-changed warning carries role="alert".
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").fill("any password");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await page.locator(".recovery-overlay[role='alert'] .rows-changed-card").waitFor();

  assert.deepEqual(errors, []);
});

test("keyboard navigation moves across vault items and focus-visible draws a focus ring", async () => {
  const { page, errors } = await window.open("", FIRST_SIZE);

  // Keyboard Tab into the search input draws a visible focus ring on .search-box.
  await page.keyboard.press("Tab");
  const searchRing = await page.evaluate(() => {
    const box = document.querySelector(".search-box");
    if (!box) return null;
    const st = getComputedStyle(box);
    return {
      focusedInput: document.activeElement?.tagName,
      outlineStyle: st.outlineStyle,
      outlineWidth: Number.parseFloat(st.outlineWidth),
    };
  });
  assert.ok(
    searchRing && searchRing.focusedInput === "INPUT" && searchRing.outlineStyle !== "none" && searchRing.outlineWidth >= 2,
    `expected visible focus ring on .search-box, got ${JSON.stringify(searchRing)}`,
  );

  // Keyboard Tab inside a modal draws a visible :focus-visible outline on focused buttons.
  const generatorBtn = page.getByRole("button", { name: /Generator/ });
  await generatorBtn.focus();
  await page.keyboard.press("Enter");
  await page.locator(".generator-modal").waitFor();
  await page.keyboard.press("Tab");
  const buttonRing = await page.evaluate(() => {
    const active = document.activeElement;
    if (!active) return null;
    const st = getComputedStyle(active);
    return { tag: active.tagName, outlineStyle: st.outlineStyle, outlineWidth: Number.parseFloat(st.outlineWidth) };
  });
  assert.ok(
    buttonRing && buttonRing.tag === "BUTTON" && buttonRing.outlineStyle !== "none" && buttonRing.outlineWidth >= 2,
    `expected visible focus ring on button, got ${JSON.stringify(buttonRing)}`,
  );
  await page.keyboard.press("Escape");
  await page.locator(".generator-modal").waitFor({ state: "detached" });

  // ArrowDown / ArrowUp / End / Home navigate .entry-row items and update aria-current.
  const rows = page.locator(".entry-row");
  const total = await rows.count();
  assert.ok(total >= 3, "expected at least 3 preview entries");

  await rows.nth(0).click();
  assert.equal(await rows.nth(0).getAttribute("aria-current"), "true");
  await rows.nth(0).focus();

  await page.keyboard.press("ArrowDown");
  assert.equal(await rows.nth(1).getAttribute("aria-current"), "true");
  assert.equal(await rows.nth(1).evaluate((el) => el === document.activeElement), true);

  await page.keyboard.press("End");
  assert.equal(await rows.nth(total - 1).getAttribute("aria-current"), "true");

  await page.keyboard.press("Home");
  assert.equal(await rows.nth(0).getAttribute("aria-current"), "true");

  assert.deepEqual(errors, []);
});

test("modal dialogs expose WAI-ARIA attributes, trap Tab focus, dismiss on Escape, and restore focus", async () => {
  const { page, errors } = await window.open("?conflict&held", FIRST_SIZE);

  const cases = [
    ["Generator", () => page.getByRole("button", { name: /Generator/ })],
    ["Item history", () => page.getByRole("button", { name: /^History/ })],
    ["Held changes", () => page.locator(".held-banner").getByRole("button", { name: "Review" })],
    ["Conflict review", async () => {
      await page.locator(".entry-row", { hasText: "GitHub" }).click();
      return page.locator(".detail-column").getByRole("button", { name: "Review versions" });
    }],
  ];

  for (const [name, getTrigger] of cases) {
    const trigger = await getTrigger();
    await trigger.focus();
    await page.keyboard.press("Enter");

    const dialog = page.locator(".generator-modal[role='dialog'][aria-modal='true']");
    await dialog.waitFor();

    const hasLabel = await dialog.evaluate((el) => {
      const ariaLabel = el.getAttribute("aria-label")?.trim();
      if (ariaLabel) return true;
      const labelledBy = el.getAttribute("aria-labelledby");
      return Boolean(labelledBy && document.getElementById(labelledBy)?.textContent?.trim());
    });
    assert.equal(hasLabel, true, `${name}: dialog must have an accessible name`);

    // Initial focus moves inside the dialog.
    const focusedInside = await dialog.evaluate((el) => el.contains(document.activeElement));
    assert.equal(focusedInside, true, `${name}: focus did not move into dialog`);

    // Tabbing through all focusables + 2 extra steps must remain inside the dialog (focus trap).
    const focusableCount = await dialog.evaluate((el) =>
      el.querySelectorAll("button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex='-1'])").length,
    );
    for (let i = 0; i < Math.min(focusableCount + 2, 24); i += 1) {
      await page.keyboard.press("Tab");
      const stillInside = await dialog.evaluate((el) => el.contains(document.activeElement));
      assert.equal(stillInside, true, `${name}: Tab escaped dialog at step ${i + 1}`);
    }

    // Shift+Tab must also remain trapped inside the dialog.
    await page.keyboard.press("Shift+Tab");
    const stillInsideBack = await dialog.evaluate((el) => el.contains(document.activeElement));
    assert.equal(stillInsideBack, true, `${name}: Shift+Tab escaped dialog`);

    // Escape closes the dialog and restores focus to its trigger.
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "detached" });
    const restored = await trigger.evaluate((el) => el === document.activeElement);
    assert.equal(restored, true, `${name}: focus was not restored to trigger after Escape`);
  }

  assert.deepEqual(errors, []);
});

test("workspace views and inline editor expose accessible headings, dismiss on Escape, and restore focus", async () => {
  const { page, errors } = await window.open("?devices", FIRST_SIZE);

  const views = [
    ["Settings", ".workspace-view[data-view='settings']", () => page.getByRole("button", { name: /Settings/ })],
    ["Devices", ".workspace-view[data-view='devices']", () => page.locator(".footer-bar").getByRole("button", { name: /Devices/ })],
    ["Recently deleted", ".workspace-view[data-view='deleted']", () => page.getByRole("button", { name: /Recently deleted/ })],
    ["Import", ".workspace-view[data-view='import']", () => page.getByTitle("Import")],
    ["Export", ".workspace-view[data-view='export']", () => page.getByTitle("Export")],
    ["New item inline editor", ".inline-editor", () => page.getByRole("button", { name: /New item/ })],
  ];

  for (const [name, selector, getTrigger] of views) {
    const trigger = getTrigger();
    await trigger.focus();
    await page.keyboard.press("Enter");

    const panel = page.locator(selector);
    await panel.waitFor();
    const hasHeading = await panel.evaluate((el) => {
      const labelledBy = el.getAttribute("aria-labelledby");
      return Boolean(labelledBy && document.getElementById(labelledBy)?.textContent?.trim());
    });
    assert.equal(hasHeading, true, `${name}: section must be labelled by its heading`);

    const focusedInside = await panel.evaluate((el) => el.contains(document.activeElement));
    assert.equal(focusedInside, true, `${name}: focus did not move into panel`);

    await page.keyboard.press("Escape");
    await panel.waitFor({ state: "detached" });
    const restored = await trigger.evaluate((el) => el === document.activeElement);
    assert.equal(restored, true, `${name}: focus was not restored to trigger after Escape`);
  }

  assert.deepEqual(errors, []);
});

for (const theme of ["light", "dark"]) {
  test(`visible interactive controls have accessible names and meet WCAG 2.1 AA contrast across states (${theme} theme)`, async () => {
    const { page, errors } = await window.open(`?conflict&held&devices&theme=${theme}`, FIRST_SIZE);
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme);

    // Unlocked workspace + detail pane
    await page.locator(".entry-row", { hasText: "Proton Mail" }).click();
    await auditAccessibleNames(page, `${theme} unlocked workspace`);
    await auditContrast(page, `${theme} unlocked workspace`);

    // Conflict banner detail view
    await page.locator(".entry-row", { hasText: "GitHub" }).click();
    await auditContrast(page, `${theme} conflict item detail`);

    // Generator dialog
    await page.getByRole("button", { name: /Generator/ }).click();
    await page.locator(".generator-modal").waitFor();
    await auditAccessibleNames(page, `${theme} generator dialog`);
    await auditContrast(page, `${theme} generator dialog`);
    await page.keyboard.press("Escape");
    await page.locator(".generator-modal").waitFor({ state: "detached" });

    // Command palette dialog
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog", { name: "Quick search and commands" }).waitFor();
    await auditAccessibleNames(page, `${theme} command palette dialog`);
    await auditContrast(page, `${theme} command palette dialog`);
    await page.keyboard.press("Escape");
    await page.getByRole("dialog", { name: "Quick search and commands" }).waitFor({ state: "detached" });

    // Keyboard shortcuts dialog
    await page.keyboard.press("?");
    await page.getByRole("dialog", { name: "Keyboard shortcuts" }).waitFor();
    await auditAccessibleNames(page, `${theme} keyboard shortcuts dialog`);
    await auditContrast(page, `${theme} keyboard shortcuts dialog`);
    await page.keyboard.press("Escape");
    await page.getByRole("dialog", { name: "Keyboard shortcuts" }).waitFor({ state: "detached" });

    // Inline new item editor
    await page.getByRole("button", { name: /New item/ }).click();
    await page.locator(".inline-editor").waitFor();
    await auditAccessibleNames(page, `${theme} inline new item editor`);
    await auditContrast(page, `${theme} inline new item editor`);
    await page.keyboard.press("Escape");
    await page.locator(".inline-editor").waitFor({ state: "detached" });

    // Settings workspace view
    await page.getByRole("button", { name: /Settings/ }).click();
    await page.locator(".workspace-view[data-view='settings']").waitFor();
    await auditAccessibleNames(page, `${theme} settings view`);
    await auditContrast(page, `${theme} settings view`);
    await page.keyboard.press("Escape");
    await page.locator(".workspace-view[data-view='settings']").waitFor({ state: "detached" });

    // Devices workspace view
    await page.locator(".footer-bar").getByRole("button", { name: /Devices/ }).click();
    await page.locator(".workspace-view[data-view='devices']").waitFor();
    await auditAccessibleNames(page, `${theme} devices view`);
    await auditContrast(page, `${theme} devices view`);
    await page.keyboard.press("Escape");
    await page.locator(".workspace-view[data-view='devices']").waitFor({ state: "detached" });

    // Locked screen
    await page.getByTitle("Lock vault").click();
    await page.getByLabel("Vault password").waitFor();
    await auditAccessibleNames(page, `${theme} locked screen`);
    await auditContrast(page, `${theme} locked screen`);

    assert.deepEqual(errors, []);
  });
}

test("theme selector switches Warm Paper and Warm Obsidian, persists across reload, and works while locked", async () => {
  const { page, errors } = await window.open("?theme=light", FIRST_SIZE);
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "light");

  // Switch to Dark via Settings and verify persistence across reload.
  await page.getByRole("button", { name: /Settings/ }).click();
  const settings = page.locator(".workspace-view[data-view='settings']");
  await settings.waitFor();
  await settings.getByLabel("Theme").selectOption("dark");
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");

  await page.reload();
  await page.locator(".entry-row").first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");

  // Lock vault and switch back to Light directly from the topbar theme button.
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").waitFor();
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "light");
  await page.getByRole("button", { name: "Switch to dark theme" }).waitFor();

  assert.deepEqual(errors, []);
});
