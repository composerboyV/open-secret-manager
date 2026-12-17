// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Where things are drawn, at the window's first size and at its smallest:
// the cards shown after an unlock sit at the bottom right, inside the window
// and off the sidebar; every dialog fits the window; and nothing makes the
// page scroll sideways. Phase 10 found the card about records taken out of
// the file drawn over the sidebar, which only a look had caught. A vault of
// hundreds of items keeps the window's edges in it too: on the owner's, the
// page grew with the list, and the ways to Devices went below the window.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import {
  captureFailureScreenshot,
  containerHorizontalOverflows,
  controlLayoutIssues,
  edges,
  FIRST_SIZE,
  scrollsSideways,
  SMALLEST_SIZE,
  start,
} from "./harness.mjs";

let window;
before(async () => {
  window = await start();
});
after(async () => {
  await window?.stop();
});

const SIZES = [FIRST_SIZE, SMALLEST_SIZE];
const CORE_CONTAINERS = [
  ".sidebar",
  ".sidebar-scroll",
  ".vault-switcher",
  ".list-column",
  ".tag-bar",
  ".entry-list",
  ".detail-column",
  ".detail-inner",
  ".topbar",
  ".footer-bar",
];

async function assertAtBottomRight(page, card, size) {
  const drawn = await edges(card);
  const sidebar = await edges(page.locator(".sidebar"));
  const what = `${await card.locator("strong").first().textContent()} at ${size.width}×${size.height}`;
  assert.ok(drawn.left >= sidebar.right, `${what}: over the sidebar (${drawn.left} < ${sidebar.right})`);
  assert.ok(drawn.right <= size.width && drawn.bottom <= size.height, `${what}: outside the window`);
  assert.ok(drawn.left > size.width / 2, `${what}: not at the right`);
  assert.ok(drawn.top > size.height / 2, `${what}: not at the bottom`);
}

async function assertWithinBounds(locator, bounds, label) {
  const drawn = await edges(locator);
  assert.ok(
    drawn.left >= bounds.left - 1 &&
      drawn.top >= bounds.top - 1 &&
      drawn.right <= bounds.right + 1 &&
      drawn.bottom <= bounds.bottom + 1,
    `${label}: outside bounds (${Math.round(drawn.left)},${Math.round(drawn.top)}..${Math.round(drawn.right)},${Math.round(drawn.bottom)} vs ${Math.round(bounds.left)},${Math.round(bounds.top)}..${Math.round(bounds.right)},${Math.round(bounds.bottom)})`,
  );
  return drawn;
}

for (const size of SIZES) {
  test(`at ${size.width}×${size.height}, the cards after an unlock sit at the bottom right, one at a time`, async () => {
    const { page, errors } = await window.open("?rows-changed&recovery-key", size);
    // Both are asked for at an unlock; the preview starts unlocked.
    await page.getByTitle("Lock vault").click();
    await page.getByLabel("Vault password").fill("any password, in the preview");
    await page.getByRole("button", { name: /Unlock/ }).click();
    const rows = page.locator(".rows-changed-card");
    await assertAtBottomRight(page, rows, size);
    await rows.getByText("Something in this vault's file was taken out, changed, or set back").waitFor();
    // The warning comes first; the recovery key waits behind it.
    assert.equal(await page.locator(".recovery-card").count(), 1);
    await rows.getByRole("button", { name: "I understand" }).click();

    const key = page.locator(".recovery-card", { hasText: "Recovery key" });
    await assertAtBottomRight(page, key, size);
    await key.getByRole("button", { name: "I stored it" }).click();
    await key.waitFor({ state: "detached" });
    assert.equal(await scrollsSideways(page), false);
    assert.deepEqual(errors, []);
  });
}

for (const size of SIZES) {
  test(`at ${size.width}×${size.height}, a vault of hundreds of items scrolls its list, not the page`, async () => {
    const { page, errors } = await window.open("?many", size);
    const shown = [
      ["the device card", page.locator(".device-card")],
      ["the footer's Devices", page.locator(".footer-bar").getByRole("button", { name: /Devices/ })],
      ["the sync status", page.locator(".sync-status")],
      ["the search", page.getByLabel("Search vault")],
    ];
    for (const [name, locator] of shown) {
      const drawn = await edges(locator);
      assert.ok(drawn.top >= 0 && drawn.bottom <= size.height, `${name}: outside the window (${drawn.top} to ${drawn.bottom})`);
    }
    assert.equal(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight), false, "the page scrolls");
    // The last item is reached by scrolling the list, and the rest stays.
    const last = page.locator(".entry-row").last();
    await last.scrollIntoViewIfNeeded();
    const drawn = await edges(last);
    assert.ok(drawn.top >= 0 && drawn.bottom <= size.height, `the last item: outside the window (${drawn.top} to ${drawn.bottom})`);
    for (const [name, locator] of shown) {
      const still = await edges(locator);
      assert.ok(still.top >= 0 && still.bottom <= size.height, `${name}, with the list scrolled: outside the window`);
    }
    assert.equal(await scrollsSideways(page), false);
    assert.deepEqual(errors, []);
  });
}

/** Focused modal dialogs, as the owner opens each one. */
const DIALOGS = [
  ["the generator", "", (page) => page.getByRole("button", { name: /Generator/ }).click()],
  ["an item's history", "", async (page) => {
    await page.locator(".entry-row", { hasText: "Proton Mail" }).click();
    await page.getByRole("button", { name: /^History/ }).click();
  }],
  ["the held changes", "?held", (page) => page.locator(".held-banner").getByRole("button", { name: "Review" }).click()],
  ["an item's versions in conflict", "?conflict", async (page) => {
    await page.locator(".entry-row", { hasText: "GitHub" }).click();
    await page.locator(".detail-column").getByRole("button", { name: "Review versions" }).click();
  }],
];

/** Inline item editors inside `.detail-column`. */
const INLINE_EDITORS = [
  ["a new item", "", (page) => page.getByRole("button", { name: /New item/ }).click()],
  ["an item's editor", "", async (page) => {
    await page.locator(".entry-row", { hasText: "Proton Mail" }).click();
    await page.getByRole("button", { name: /Edit$/ }).click();
  }],
];

/** Spacious dedicated workspace views inside `.content-pane`. */
const WORKSPACE_VIEWS = [
  ["recently deleted", "", (page) => page.getByRole("button", { name: /Recently deleted/ }).click()],
  ["the settings", "", (page) => page.getByRole("button", { name: /Settings/ }).click()],
  ["an import's summary", "", async (page) => {
    await page.getByTitle("Import").click();
    await page.getByRole("button", { name: /Proton Pass \(JSON\)/ }).waitFor();
    await page.getByRole("button", { name: /Proton Pass \(CSV\)/ }).waitFor();
    await page.getByRole("button", { name: /1Password/ }).waitFor();
    await page.getByRole("button", { name: /KeePassXC/ }).waitFor();
    await page.getByRole("button", { name: /Bitwarden/ }).click();
    await page.getByLabel("What the import adds").waitFor();
  }],
  ["the FIDO CXF export", "", async (page) => {
    await page.getByTitle("Export").click();
    await page.getByLabel("Export vault as FIDO CXF").waitFor();
  }],
  ["the devices", "?devices", (page) => page.locator(".footer-bar").getByRole("button", { name: /Devices/ }).click()],
];

for (const size of SIZES) {
  test(`at ${size.width}×${size.height}, every dialog, inline editor, and workspace view fits the window`, async () => {
    for (const [name, query, openDialog] of DIALOGS) {
      const { page, errors } = await window.open(query, size);
      await openDialog(page);
      const dialog = page.locator(".generator-modal");
      await dialog.waitFor();
      const drawn = await edges(dialog);
      assert.ok(drawn.left >= 0 && drawn.top >= 0 && drawn.right <= size.width && drawn.bottom <= size.height, `${name}: outside the window`);
      assert.equal(await scrollsSideways(page), false, `${name}: the page scrolls sideways`);
      await dialog.getByRole("button", { name: "Close" }).click();
      await dialog.waitFor({ state: "detached" });
      assert.deepEqual(errors, [], name);
      await page.close();
    }

    for (const [name, query, openEditor] of INLINE_EDITORS) {
      const { page, errors } = await window.open(query, size);
      await openEditor(page);
      const editor = page.locator(".inline-editor");
      await editor.waitFor();
      const drawn = await edges(editor);
      const list = await edges(page.locator(".list-column"));
      assert.ok(drawn.left >= list.right, `${name}: overlaps list column (${drawn.left} < ${list.right})`);
      assert.ok(drawn.right <= size.width, `${name}: overflows right edge (${drawn.right} > ${size.width})`);
      assert.equal(await scrollsSideways(page), false, `${name}: the page scrolls sideways`);
      await editor.getByRole("button", { name: "Close" }).click();
      await editor.waitFor({ state: "detached" });
      assert.deepEqual(errors, [], name);
      await page.close();
    }

    for (const [name, query, openView] of WORKSPACE_VIEWS) {
      const { page, errors } = await window.open(query, size);
      await openView(page);
      const view = page.locator(".workspace-view");
      await view.waitFor();
      const drawn = await edges(view);
      const sidebar = await edges(page.locator(".sidebar"));
      assert.ok(drawn.left >= sidebar.right && drawn.top >= 0 && drawn.right <= size.width && drawn.bottom <= size.height, `${name}: outside the workspace bounds`);
      assert.equal(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight), false, `${name}: the page scrolls vertically`);
      assert.equal(await scrollsSideways(page), false, `${name}: the page scrolls sideways`);
      await view.getByRole("button", { name: "Close" }).click();
      await view.waitFor({ state: "detached" });
      assert.deepEqual(errors, [], name);
      await page.close();
    }
  });
}

for (const size of SIZES) {
  test(`at ${size.width}×${size.height}, a dialog's controls are not covered by the cards after an unlock`, async () => {
    const { page, errors } = await window.open("?held&recovery-key", size);
    await page.getByTitle("Lock vault").click();
    await page.getByLabel("Vault password").fill("any password, in the preview");
    await page.getByRole("button", { name: /Unlock/ }).click();
    await page.locator(".recovery-card").waitFor();
    await page.locator(".held-banner").getByRole("button", { name: "Review" }).click();
    const dialog = page.locator(".generator-modal");
    await dialog.waitFor();
    // Each corner of each button the dialog shows must be the dialog's to click.
    for (const button of await dialog.getByRole("button").all()) {
      const drawn = await edges(button);
      const corners = [[drawn.left + 2, drawn.top + 2], [drawn.right - 2, drawn.top + 2], [drawn.left + 2, drawn.bottom - 2], [drawn.right - 2, drawn.bottom - 2]];
      for (const corner of corners) {
        const owner = await page.evaluate(([x, y]) => document.elementFromPoint(x, y)?.closest(".generator-modal, .recovery-overlay, .toast")?.className, corner);
        assert.match(owner ?? "", /generator-modal/, `${await button.textContent()} at ${corner}: covered by ${owner}`);
      }
    }
    assert.deepEqual(errors, []);
  });
}

for (const size of SIZES) {
  test(`at ${size.width}×${size.height}, multi-vault expanded sidebar keeps the device card visible without clipping or overlap`, async () => {
    const { page, errors } = await window.open("?multi-vault&many", size);
    const viewport = { left: 0, top: 0, right: size.width, bottom: size.height };
    try {
      const sidebar = await assertWithinBounds(page.locator(".sidebar"), viewport, "sidebar");
      const switcher = page.locator(".vault-switcher");
      await switcher.waitFor();
      assert.equal(await switcher.locator(".vault-slot-row").count(), 3);

      // Device card and footer controls must remain completely visible inside the viewport
      // without requiring the user to scroll the sidebar past the bottom edge.
      const deviceCard = await assertWithinBounds(page.locator(".device-card"), viewport, "device card (viewport)");
      await assertWithinBounds(page.locator(".device-card"), sidebar, "device card (sidebar)");
      await assertWithinBounds(page.locator(".footer-bar"), viewport, "footer bar");
      await assertWithinBounds(page.locator(".topbar"), viewport, "topbar");

      // Scrollable navigation inside the sidebar must not overlap the pinned bottom device card.
      const navScroll = page.locator(".sidebar-scroll");
      assert.equal(await navScroll.count(), 1, "sidebar should have a dedicated internal .sidebar-scroll region");
      const scrollBox = await edges(navScroll);
      assert.ok(
        scrollBox.bottom <= deviceCard.top + 1,
        `sidebar scroll region (${Math.round(scrollBox.bottom)}) overlaps device card (${Math.round(deviceCard.top)})`,
      );

      // Every filter item and utility action remains reachable by scrolling inside `.sidebar-scroll`
      // while `.device-card` stays anchored inside the viewport.
      const settingsBtn = page.locator(".sidebar").getByRole("button", { name: /Settings/ });
      await settingsBtn.scrollIntoViewIfNeeded();
      await assertWithinBounds(settingsBtn, sidebar, "Settings button after internal scroll");
      await assertWithinBounds(page.locator(".device-card"), viewport, "device card after internal scroll");

      assert.equal(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight), false, "the page scrolls vertically");
      assert.equal(await scrollsSideways(page), false, "the page scrolls sideways");
      assert.deepEqual(await containerHorizontalOverflows(page, CORE_CONTAINERS), [], "container horizontal overflow");
      assert.deepEqual(await controlLayoutIssues(page, ".topbar"), [], "topbar control layout");
      assert.deepEqual(await controlLayoutIssues(page, ".vault-switcher"), [], "vault-switcher control layout");
      assert.deepEqual(await controlLayoutIssues(page, ".footer-bar"), [], "footer-bar control layout");
      assert.deepEqual(errors, []);
    } catch (error) {
      await captureFailureScreenshot(page, `multi-vault-sidebar-${size.width}x${size.height}`);
      throw error;
    } finally {
      await page.close();
    }
  });
}

const MATRIX_THEMES = ["light", "dark"];
const MATRIX_LOCALES = ["en", "ko"];

for (const theme of MATRIX_THEMES) {
  for (const lang of MATRIX_LOCALES) {
    for (const size of SIZES) {
      test(`layout matrix (${theme}, ${lang}, ${size.width}×${size.height}) has zero overflow, clipping, or overlapping controls`, async () => {
        const { page, errors } = await window.open(`?multi-vault&conflict&held&devices&theme=${theme}&lang=${lang}`, size);
        const viewport = { left: 0, top: 0, right: size.width, bottom: size.height };
        const tag = `matrix-${theme}-${lang}-${size.width}x${size.height}`;
        try {
          assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme);
          assert.equal(await page.evaluate(() => document.documentElement.lang), lang);

          // Select a non-conflict login so all detail action buttons (Edit, Copy password,
          // Copy one-time code, Attach file, Add SSH key, Move / Copy) render and wrap cleanly.
          await page.locator(".entry-row", { hasText: "Proton Mail" }).click();
          await page.locator(".detail-actions").waitFor();

          const sidebar = await assertWithinBounds(page.locator(".sidebar"), viewport, `${tag} sidebar`);
          await assertWithinBounds(page.locator(".device-card"), viewport, `${tag} device card`);
          await assertWithinBounds(page.locator(".device-card"), sidebar, `${tag} device card in sidebar`);
          await assertWithinBounds(page.locator(".topbar"), viewport, `${tag} topbar`);
          await assertWithinBounds(page.locator(".footer-bar"), viewport, `${tag} footer bar`);

          assert.equal(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight), false, `${tag}: page scrolls vertically`);
          assert.equal(await scrollsSideways(page), false, `${tag}: page scrolls sideways`);
          assert.deepEqual(await containerHorizontalOverflows(page, CORE_CONTAINERS), [], `${tag}: container horizontal overflow`);
          assert.deepEqual(await controlLayoutIssues(page, ".topbar"), [], `${tag}: topbar controls`);
          assert.deepEqual(await controlLayoutIssues(page, ".top-actions"), [], `${tag}: top-actions controls`);
          assert.deepEqual(await controlLayoutIssues(page, ".vault-switcher"), [], `${tag}: vault-switcher controls`);
          assert.deepEqual(await controlLayoutIssues(page, ".tag-bar"), [], `${tag}: tag-bar controls`);
          assert.deepEqual(await controlLayoutIssues(page, ".detail-actions"), [], `${tag}: detail-actions controls`);
          assert.deepEqual(await controlLayoutIssues(page, ".footer-bar"), [], `${tag}: footer-bar controls`);

          // Also open Settings workspace view in this theme/locale/size to catch localized control overflow.
          const settingsLabel = lang === "ko" ? /설정/ : /Settings/;
          const closeLabel = lang === "ko" ? "닫기" : "Close";
          const settingsBtn = page.locator(".sidebar").getByRole("button", { name: settingsLabel });
          await settingsBtn.scrollIntoViewIfNeeded();
          await settingsBtn.click();
          const settingsView = page.locator(".workspace-view[data-view='settings']");
          await settingsView.waitFor();
          await assertWithinBounds(settingsView, viewport, `${tag} settings view`);
          assert.equal(await scrollsSideways(page), false, `${tag}: settings scrolls sideways`);
          assert.deepEqual(
            await containerHorizontalOverflows(page, [".workspace-view", ".workspace-view-inner"]),
            [],
            `${tag}: settings horizontal overflow`,
          );
          await settingsView.getByRole("button", { name: closeLabel }).click();
          await settingsView.waitFor({ state: "detached" });

          // Verify locked state keeps unlock controls and sidebar device card inside bounds.
          const lockTitle = lang === "ko" ? "볼트 잠금" : "Lock vault";
          await page.getByTitle(lockTitle).click();
          await page.locator(".unlock-form").waitFor();
          await assertWithinBounds(page.locator(".unlock-form"), viewport, `${tag} unlock form`);
          await assertWithinBounds(page.locator(".device-card"), viewport, `${tag} locked device card`);
          assert.equal(await scrollsSideways(page), false, `${tag}: locked state scrolls sideways`);
          assert.deepEqual(await controlLayoutIssues(page, ".unlock-form"), [], `${tag}: unlock-form controls`);

          assert.deepEqual(errors, []);
        } catch (error) {
          await captureFailureScreenshot(page, tag);
          throw error;
        } finally {
          await page.close();
        }
      });
    }
  }
}
