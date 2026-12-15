// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Multi-vault workspace UI, simultaneous unlock switching, cross-vault Copy/Move,
// and unified multi-vault browser autofill (ADR-0005 M3).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { FIRST_SIZE, SMALLEST_SIZE, scrollsSideways, start, titles } from "./harness.mjs";

describe("multi-vault workspaces", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("switches between simultaneously unlocked vaults, locks one or all, and never overflows", async () => {
    const { page, errors } = await app.open("?multi-vault");

    // Sidebar switcher lists Personal (active, unlocked), Work (unlocked), Finance (locked).
    const switcher = page.locator(".vault-switcher");
    await switcher.waitFor();
    assert.equal(await switcher.locator(".vault-slot-row").count(), 3);
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), true);
    assert.equal(await scrollsSideways(page), false);

    // Switch to Work without locking Personal.
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.locator(".entry-row", { hasText: "Work GitHub" }).waitFor();
    const workTitles = await titles(page);
    assert.ok(workTitles.includes("Work GitHub"));
    assert.ok(workTitles.includes("Corp AWS"));
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), true);

    // Switch back to Personal: still unlocked immediately.
    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.locator(".entry-row", { hasText: "GitHub" }).first().waitFor();

    // Lock only the active vault (Personal) via Manage Personal -> Lock this vault.
    await page.getByRole("button", { name: "Manage Personal" }).click();
    await page.getByRole("button", { name: "Lock this vault" }).click();
    await page.getByPlaceholder("Vault password").waitFor();

    // Work is still unlocked: switching to Work via sidebar shows its items directly.
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.locator(".entry-row", { hasText: "Work GitHub" }).waitFor();
    // Only 1 vault unlocked now, so Lock all button is hidden.
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), false);

    // Unlock Personal again, then click Lock all to lock every vault.
    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.getByPlaceholder("Vault password").fill("test-unlock-pass");
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.locator(".entry-row", { hasText: "GitHub" }).first().waitFor();
    await page.getByRole("button", { name: "Lock all" }).click();
    await page.getByPlaceholder("Vault password").waitFor();

    // Check compact width too.
    await page.setViewportSize(SMALLEST_SIZE);
    assert.equal(await scrollsSideways(page), false);
    assert.deepEqual(errors, []);
    await page.close();
  });

  it("creates, renames, recolors, and removes vault slots", async () => {
    const { page, errors } = await app.open("?multi-vault");
    const switcher = page.locator(".vault-switcher");

    // Add a new slot ("Family").
    await page.getByRole("button", { name: "Add vault" }).click();
    await page.getByLabel("Vault name").fill("Family");
    await page.getByRole("radio", { name: "Color violet" }).click();
    await page.getByRole("button", { name: "Create slot" }).click();

    // New slot is active and missing a vault -> setup screen appears.
    assert.equal(await switcher.locator(".vault-slot-row").count(), 4);
    await page.getByRole("heading", { name: /Create|Set up|Welcome/i }).first().waitFor();

    // Rename & recolor Family -> Shared Family (coral).
    await page.getByRole("button", { name: "Manage Family" }).click();
    await page.getByLabel("Vault name").fill("Shared Family");
    await page.getByRole("radio", { name: "Color coral" }).click();
    await page.getByRole("button", { name: "Save changes" }).click();
    await switcher.locator(".vault-slot-row", { hasText: "Shared Family" }).waitFor();

    // Remove the Shared Family slot.
    await page.getByRole("button", { name: "Manage Shared Family" }).click();
    await page.getByRole("button", { name: "Remove vault" }).click();
    await page.getByRole("button", { name: "Confirm remove vault" }).click();
    assert.equal(await switcher.locator(".vault-slot-row").count(), 3);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("copies and moves an item across unlocked vaults", async () => {
    const { page, errors } = await app.open("?multi-vault");
    const switcher = page.locator(".vault-switcher");

    // Copy the first Personal item ("GitHub") into Work.
    await page.locator(".entry-row", { hasText: "GitHub" }).first().click();
    await page.getByRole("button", { name: "Move / Copy" }).click();
    // Default mode is Copy to vault, destination defaults to first unlocked other slot ("Work").
    await page.getByRole("button", { name: "Copy item" }).click();
    await page.locator(".toast", { hasText: "Copied" }).waitFor();

    // Switch to Work: copied GitHub item is present alongside Work GitHub.
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.locator(".entry-row", { hasText: "Corp AWS" }).waitFor();
    const workAfterCopy = await titles(page);
    assert.ok(workAfterCopy.includes("GitHub"), `expected GitHub in Work, got ${workAfterCopy}`);

    // Move "Corp AWS" from Work into Personal.
    await page.locator(".entry-row", { hasText: "Corp AWS" }).click();
    await page.getByRole("button", { name: "Move / Copy" }).click();
    await page.getByRole("button", { name: "Move to vault" }).click();
    await page.getByRole("button", { name: "Move item" }).click();
    await page.locator(".toast", { hasText: "Moved" }).waitFor();

    // Gone from Work...
    const workAfterMove = await titles(page);
    assert.ok(!workAfterMove.includes("Corp AWS"));

    // ...and present in Personal.
    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.locator(".entry-row", { hasText: "Corp AWS" }).waitFor();

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("shows unified multi-vault autofill badges, quiet locked-vault hint, and save target selector", async () => {
    // Unified login fill across Personal & Work + 1 locked vault (Finance).
    const fill = await app.open("?multi-vault&login-fill", FIRST_SIZE);
    const fillModal = fill.page.getByRole("dialog", { name: "Fill a login" });
    await fillModal.waitFor();
    const badges = await fillModal.locator(".vault-badge").allTextContents();
    assert.ok(badges.includes("Personal"), `expected Personal badge in ${badges}`);
    assert.ok(badges.includes("Work"), `expected Work badge in ${badges}`);
    await fillModal.locator(".locked-vault-hint", { hasText: "1 locked vault not searched" }).waitFor();
    await fillModal.getByRole("button", { name: "Deny" }).click();
    await fillModal.waitFor({ state: "detached" });
    assert.deepEqual(fill.errors, []);
    await fill.page.close();

    // Save-login modal offers an explicit "Save to vault" target selector.
    const save = await app.open("?multi-vault&save-login", FIRST_SIZE);
    const saveModal = save.page.getByRole("dialog", { name: "Save a login" });
    await saveModal.waitFor();
    const vaultSelect = saveModal.getByLabel("Save to vault");
    await vaultSelect.waitFor();
    await vaultSelect.selectOption("work000100020003");
    await save.page.waitForTimeout(550);
    await saveModal.getByRole("button", { name: "Save as new login" }).click();
    await saveModal.waitFor({ state: "detached" });

    // Confirm saved login landed in Work, not Personal.
    await save.page.locator(".vault-switcher .vault-slot-row", { hasText: "Work" }).click();
    await save.page.locator(".entry-row").first().waitFor();
    const savedWorkTitles = await titles(save.page);
    assert.ok(savedWorkTitles.length >= 3, `expected new login saved in Work, got ${savedWorkTitles}`);

    assert.deepEqual(save.errors, []);
    await save.page.close();
  });
});
