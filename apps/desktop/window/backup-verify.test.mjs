// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Desktop existing `.osmbackup` (v4/v5) integrity verification UI check.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("Desktop existing backup integrity check UI", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("verifies an existing backup with the active vault key or an offline recovery key", async () => {
    const { page, errors } = await app.open("?backup-panel");
    await page.setViewportSize(SMALLEST_SIZE);
    await page.getByRole("button", { name: "Back up" }).click();

    const card = page.getByTestId("backup-verify-card");
    await card.waitFor();
    assert.equal(await scrollsSideways(page), false);

    // 1) Verify using active unlocked vault recovery key.
    await card.getByRole("button", { name: "Verify a backup file…" }).click();
    const banner = page.getByTestId("backup-verified-banner");
    await banner.waitFor();
    const text1 = await banner.innerText();
    assert.match(text1, /Backup verified/);
    assert.match(text1, /Backup v5/);
    assert.match(text1, /2 attachments/);
    assert.match(text1, /Matches this vault/);

    // 2) Toggle offline recovery key mode -> test another vault's valid key.
    await card.getByRole("checkbox", { name: "Test a printed or offline recovery key" }).check();
    const keyInput = card.getByLabel("Recovery key (OSM-RK1-…)");
    await keyInput.fill("OSM-RK1-OTHER");
    await card.getByRole("button", { name: "Verify a backup file…" }).click();
    await banner.getByText(/Belongs to another vault/).waitFor();
    assert.equal(await keyInput.inputValue(), "");
    assert.equal(await scrollsSideways(page), false);

    assert.deepEqual(errors, []);
    await page.close();
  });
});
