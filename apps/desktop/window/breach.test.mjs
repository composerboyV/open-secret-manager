// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Opt-in HIBP k-Anonymity breached password check UX and privacy confirmation
// verification in the real WebKit window.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("opt-in HIBP breached password check", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("requires explicit privacy confirmation, flags breached logins in memory, and clears on lock", async () => {
    const { page, errors } = await app.open("?breach");

    // Navigate to Needs attention: nothing has been queried automatically.
    await page.locator(".nav-list").getByRole("button", { name: /Needs attention/ }).click();
    const reminder = page.getByTestId("breach-reminder");
    await reminder.waitFor();
    assert.match(await reminder.innerText(), /Check against known breaches \(opt-in\)/);
    await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).click();
    assert.equal(await page.getByText(/known data breaches/).count(), 0);

    // Open privacy disclosure modal, cancel first -> still unchecked.
    await reminder.getByRole("button", { name: "Check…" }).click();
    const dialog = page.getByRole("dialog", { name: "Check for breached passwords" });
    await dialog.waitFor();
    assert.match(await dialog.innerText(), /api\.pwnedpasswords\.com/);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.equal(await page.getByText(/known data breaches/).count(), 0);

    // Confirm check -> flags Studio Wi-Fi with breach count in the attention banner.
    await reminder.getByRole("button", { name: "Check…" }).click();
    await dialog.waitFor();
    await dialog.getByRole("button", { name: "Check now" }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator(".attention-note", { hasText: /Found in 4,821 known data breaches\./ }).waitFor();
    assert.match(await reminder.innerText(), /1 breached/);

    // Settings card also reflects the in-memory summary and fits smallest viewport.
    await page.getByRole("button", { name: "Settings" }).click();
    const card = page.getByTestId("settings-breach-check");
    await card.waitFor();
    assert.match(await card.innerText(), /1 breached/);
    await page.setViewportSize(SMALLEST_SIZE);
    assert.equal(await scrollsSideways(page), false);

    // Locking clears results immediately and hides the check control behind the lock prompt.
    await page.getByRole("button", { name: "Lock vault" }).click();
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByText("Unlock the vault to check for breached passwords.").waitFor();
    assert.equal(await card.count(), 0);

    assert.deepEqual(errors, []);
    await page.close();
  });
});
