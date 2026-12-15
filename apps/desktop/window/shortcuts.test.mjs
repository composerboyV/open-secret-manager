// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Desktop command palette, global keyboard shortcuts, and Settings encrypted
// attachment storage status verification in the real WebKit window.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("keyboard shortcuts, command palette, and storage status", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("opens the command palette with Ctrl+K, jumps to items and vaults, and locks with Ctrl+L", async () => {
    const { page, errors } = await app.open("?multi-vault");

    // Open Command Palette via Ctrl+K.
    await page.keyboard.press("Control+k");
    const dialog = page.getByRole("dialog", { name: "Quick search and commands" });
    await dialog.waitFor();
    const input = dialog.getByLabel("Search items, vaults, or actions");
    assert.equal(await input.evaluate((el) => el === document.activeElement), true);

    // Filter to a specific item and jump to it with Enter.
    await input.fill("Studio Wi-Fi");
    await page.keyboard.press("Enter");
    await dialog.waitFor({ state: "hidden" });
    await page.locator(".detail-head h2", { hasText: "Studio Wi-Fi" }).waitFor();

    // Switch directly to vault slot 2 (Work) via Ctrl+2.
    await page.keyboard.press("Control+2");
    await page.locator(".entry-row", { hasText: "Work GitHub" }).waitFor();

    // Switch back to Personal via Command Palette.
    await page.keyboard.press("Control+k");
    await dialog.waitFor();
    await dialog.getByLabel("Search items, vaults, or actions").fill("Personal");
    await page.keyboard.press("Enter");
    await page.locator(".entry-row", { hasText: "GitHub" }).first().waitFor();

    // Focus inline search with '/', and ensure typing '?' in the input does NOT open shortcuts.
    await page.keyboard.press("/");
    const searchInput = page.getByLabel("Search vault");
    assert.equal(await searchInput.evaluate((el) => el === document.activeElement), true);
    await searchInput.fill("?");
    assert.equal(await page.getByRole("dialog", { name: "Keyboard shortcuts" }).count(), 0);
    await searchInput.fill("");
    await searchInput.evaluate((el) => el.blur());

    // Open Keyboard shortcuts modal with '?' outside text inputs, then close with Escape.
    await page.keyboard.press("?");
    const shortcutsDialog = page.getByRole("dialog", { name: "Keyboard shortcuts" });
    await shortcutsDialog.waitFor();
    assert.equal(await scrollsSideways(page), false);
    await page.keyboard.press("Escape");
    await shortcutsDialog.waitFor({ state: "hidden" });

    // Lock active vault immediately with Ctrl+L.
    await page.keyboard.press("Control+l");
    await page.getByPlaceholder("Vault password").waitFor();

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("shows encrypted attachment storage usage in Settings and updates when attaching a file", async () => {
    const { page, errors } = await app.open();

    // Open Settings and check the encrypted attachment storage section.
    await page.getByRole("button", { name: "Settings" }).click();
    const card = page.getByTestId("settings-attachment-storage");
    await card.waitFor();
    const initialText = await card.innerText();
    assert.match(initialText, /of 512 MiB used/);
    assert.match(initialText, /Up to 10 MiB per file/);

    // Compact viewport fits without horizontal overflow.
    await page.setViewportSize(SMALLEST_SIZE);
    assert.equal(await scrollsSideways(page), false);

    // Open keyboard shortcuts from Settings too.
    await page.getByRole("button", { name: "View keyboard shortcuts…" }).click();
    const shortcutsDialog = page.getByRole("dialog", { name: "Keyboard shortcuts" });
    await shortcutsDialog.waitFor();
    await page.keyboard.press("Escape");
    await shortcutsDialog.waitFor({ state: "hidden" });

    // Attach a file to the first item and verify Settings storage updates.
    await page.getByRole("button", { name: "Close" }).click();
    await page.getByRole("button", { name: "Attach file" }).click();
    await page.locator(".toast", { hasText: "attached" }).waitFor();

    await page.getByRole("button", { name: "Settings" }).click();
    await card.waitFor();
    const afterAttachText = await card.innerText();
    assert.match(afterAttachText, /256 B of 512 MiB used|KiB of 512 MiB used/);

    // Lock vault and verify Settings shows the locked storage message without leaking usage.
    await page.getByRole("button", { name: "Lock vault" }).click();
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByText("Unlock the vault to view encrypted attachment storage.").waitFor();
    assert.equal(await card.count(), 0);

    assert.deepEqual(errors, []);
    await page.close();
  });
});
