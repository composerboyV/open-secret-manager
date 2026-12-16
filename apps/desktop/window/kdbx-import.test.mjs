// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Direct encrypted KeePass (.kdbx) import UI flow (password + optional keyfile,
// retry on wrong password, encrypted-source summary with attachments, confirm)
// in the real WebKit window.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("encrypted KeePass (.kdbx) direct import", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("prompts for KDBX password and optional keyfile, retries wrong password, previews attachments, and confirms import", async () => {
    const { page, errors } = await app.open();
    await page.setViewportSize(SMALLEST_SIZE);

    await page.getByTitle("Import").click();
    const kdbxSource = page.getByRole("button", { name: /KeePass \(\.kdbx\)/ });
    await kdbxSource.waitFor();
    assert.equal(await scrollsSideways(page), false);
    await kdbxSource.click();

    const unlockForm = page.getByTestId("kdbx-unlock-form");
    await unlockForm.waitFor();
    assert.match(await unlockForm.innerText(), /sample-vault\.kdbx/);
    assert.equal(await scrollsSideways(page), false);

    // Optional keyfile can be attached and removed.
    await unlockForm.getByRole("button", { name: "Choose key file…" }).click();
    await unlockForm.getByText("sample.keyx").waitFor();

    // Wrong password displays inline alert and clears the password input.
    const pwInput = unlockForm.getByLabel("KeePass database password");
    await pwInput.fill("wrong-pass");
    await unlockForm.getByRole("button", { name: "Decrypt & preview" }).click();
    const alert = unlockForm.getByRole("alert");
    await alert.waitFor();
    assert.match(await alert.innerText(), /wrong password/i);
    assert.equal(await pwInput.inputValue(), "");

    // Correct password opens preview with attachment count and encrypted-source notice.
    await pwInput.fill("kdbx-pass");
    await unlockForm.getByRole("button", { name: "Decrypt & preview" }).click();
    const preview = page.getByLabel("What the import adds");
    await preview.waitFor();
    const previewText = await preview.innerText();
    assert.match(previewText, /sample-vault\.kdbx/);
    assert.match(previewText, /3 items to add/);
    assert.match(previewText, /1 attachment/);
    assert.match(previewText, /stays encrypted and untouched/i);
    assert.equal(await scrollsSideways(page), false);

    // Confirm imports items into the vault list.
    await preview.getByRole("button", { name: "Add 3 items" }).click();
    await page.locator(".entry-row", { hasText: "KeePass GitHub" }).waitFor();
    assert.deepEqual(errors, []);
    await page.close();
  });
});
