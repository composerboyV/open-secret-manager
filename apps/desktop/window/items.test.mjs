// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// The window's items and the panels used every day, driven as the owner
// would, in the browser preview.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { edges, scrollsSideways, SMALLEST_SIZE, start, titles } from "./harness.mjs";

let window;
before(async () => {
  window = await start();
});
after(async () => {
  await window?.stop();
});

const toast = (page) => page.locator(".toast");

test("the list shows the vault's items, and the search and the filters narrow it", async () => {
  const { page, errors } = await window.open();
  assert.deepEqual(await titles(page), ["Proton Mail", "GitHub", "Banking — checking", "Recovery codes", "Studio Wi-Fi", "Everyday card"]);
  await page.getByLabel("Search vault").fill("git");
  assert.deepEqual(await titles(page), ["GitHub"]);
  await page.getByLabel("Search vault").fill("nothing like it");
  await page.getByText("No matching items").waitFor();
  await page.getByLabel("Search vault").fill("");
  await page.getByRole("navigation", { name: "Vault filters" }).getByRole("button", { name: /Favorites/ }).click();
  assert.deepEqual(await titles(page), ["Proton Mail", "GitHub"]);
  await page.getByRole("navigation", { name: "Vault filters" }).getByRole("button", { name: /Secure notes/ }).click();
  assert.deepEqual(await titles(page), ["Recovery codes"]);
  const cards = page.getByRole("navigation", { name: "Vault filters" }).getByRole("button", { name: /Cards/ });
  assert.equal(await cards.locator(".nav-count").textContent(), "1");
  await cards.click();
  assert.deepEqual(await titles(page), ["Everyday card"]);
  // A card is listed by its brand and the last four digits of its number.
  assert.equal(await page.locator(".entry-row .entry-copy span").first().textContent(), "Visa •••• 4242");
  assert.deepEqual(errors, []);
});

test("logins with a weak or shared password are marked, filtered, and told why", async () => {
  const { page, errors } = await window.open();
  const nav = page.getByRole("navigation", { name: "Vault filters" });
  const attention = nav.getByRole("button", { name: /Needs attention/ });
  await attention.locator(".nav-count").waitFor();
  assert.equal(await attention.locator(".nav-count").textContent(), "3");
  await attention.click();
  assert.deepEqual(await titles(page), ["Proton Mail", "GitHub", "Studio Wi-Fi"]);
  await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).click();
  const note = page.locator(".attention-note");
  await note.getByText("Worth changing this password").waitFor();
  assert.match(await note.textContent(), /is short and uses one kind of character/);
  await page.locator(".entry-row", { hasText: "GitHub" }).click();
  assert.match(await page.locator(".attention-note").textContent(), /also used by another login/);
  // An item that is fine has neither the mark nor the note.
  await nav.getByRole("button", { name: /All items/ }).click();
  await page.locator(".entry-row", { hasText: "Banking" }).click();
  assert.equal(await page.locator(".attention-note").count(), 0);
  assert.equal(await page.locator(".entry-row", { hasText: "Banking" }).locator(".attention").count(), 0);
  assert.equal(await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).locator(".attention").count(), 1);
  assert.deepEqual(errors, []);
});

test("a card is made with a card's fields, shown without its number, and edited keeping what was left blank", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("Travel card");
  await editor.getByLabel("Type").selectOption("card");
  // A card asks for a card's fields, not a login's.
  assert.equal(await editor.getByLabel("Username").count(), 0);
  await editor.getByLabel("Cardholder name").fill("Alex Northstar");
  await editor.getByLabel("Number").fill("5555 5555 5555 4440");
  await editor.getByText("This number fails a card number's check").waitFor();
  await editor.getByLabel("Number").fill("5555 5555 5555 4444");
  assert.equal(await editor.getByText("This number fails a card number's check").count(), 0);
  assert.equal(await editor.getByLabel("Brand").inputValue(), "Mastercard");
  await editor.getByLabel("Expiry month").selectOption("11");
  await editor.getByLabel("Expiry year").fill("2030");
  await editor.getByLabel("Security code").fill("987");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Travel card" }).waitFor();
  assert.equal(await page.locator(".entry-row.selected .entry-copy span").textContent(), "Mastercard •••• 4444");

  const record = page.locator(".detail-column .record-card");
  await record.getByText("•••• 4444").waitFor();
  await record.getByText("11 / 2030").waitFor();
  await record.getByText("Alex Northstar").waitFor();
  for (const label of ["Number", "Security code"]) await record.getByRole("button", { name: `Copy ${label}` }).waitFor();
  // Neither the number nor the code is in the window once saved.
  const shown = await page.locator(".detail-column").textContent();
  assert.ok(!shown.includes("5555") && !shown.includes("987"), shown);

  await page.getByRole("button", { name: /Edit$/ }).click();
  assert.equal(await editor.getByLabel("Number").inputValue(), "");
  assert.equal(await editor.getByLabel("Number").getAttribute("placeholder"), "Unchanged (•••• 4444)");
  await editor.getByLabel("Cardholder name").fill("A. Northstar");
  await editor.getByRole("button", { name: "Save changes" }).click();
  await record.getByText("A. Northstar").waitFor();
  await record.getByText("•••• 4444").waitFor();
  await record.getByRole("button", { name: "Copy Security code" }).waitFor();
  assert.deepEqual(errors, []);
});

test("an item is made and changed, and its history brings back the first version", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("Forum");
  await editor.getByLabel("Username").fill("first-name");
  await editor.getByLabel("Website").fill("forum.example");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Forum" }).waitFor();
  await page.locator(".detail-column").getByText("first-name").waitFor();

  await page.getByRole("button", { name: /Edit$/ }).click();
  await editor.getByLabel("Username").fill("second-name");
  await editor.getByRole("button", { name: "Save changes" }).click();
  await page.locator(".detail-column").getByText("second-name").waitFor();

  await page.getByRole("button", { name: /^History/ }).click();
  const versions = page.locator(".version-card");
  await versions.nth(1).waitFor();
  assert.equal(await versions.count(), 2);
  assert.match(await versions.nth(0).textContent(), /· current.*Changed username/);
  assert.match(await versions.nth(1).textContent(), /Made the item.*first-name/);
  // Each says when it was saved, as this computer writes dates.
  const year = String(new Date().getFullYear());
  for (const index of [0, 1]) assert.match(await versions.nth(index).locator(".history-time").textContent(), new RegExp(year));
  await versions.nth(1).getByRole("button", { name: "Restore this version…" }).click();
  await versions.nth(1).getByRole("button", { name: "Restore this version", exact: true }).click();
  await toast(page).filter({ hasText: "Version restored" }).waitFor();
  await page.locator(".detail-column").getByText("first-name").waitFor();
  assert.deepEqual(errors, []);
});

test("a login's passkeys are listed by site and account, and one is removed after saying what that does", async () => {
  const { page, errors } = await window.open();
  const github = page.locator(".entry-row", { hasText: "GitHub" });
  assert.equal(await github.locator(".entry-copy span").textContent(), "northstar-labs · passkey");
  await github.click();
  const passkeys = page.locator(".passkey-list");
  await passkeys.waitFor();
  assert.match(await passkeys.textContent(), /^Passkey for github\.comnorthstar-labs \(Northstar Labs\) · made /);
  const remove = passkeys.getByRole("button", { name: "Remove the passkey for github.com" });
  await remove.click();
  assert.match(await passkeys.textContent(), /You will no longer sign in to github\.com with it\. Its key stays in this item's history and in backups\./);
  await passkeys.getByRole("button", { name: "Keep" }).click();
  assert.equal(await passkeys.locator(".delete-confirm").count(), 0);
  await remove.click();
  await passkeys.getByRole("button", { name: "Remove passkey" }).click();
  await toast(page).filter({ hasText: "Passkey removed" }).waitFor();
  await passkeys.waitFor({ state: "detached" });
  assert.equal(await github.locator(".entry-copy span").textContent(), "northstar-labs");
  assert.deepEqual(errors, []);
});

test("a deleted item is listed under Recently deleted and comes back from there", async () => {
  const { page, errors } = await window.open();
  await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).click();
  // A sample item was saved before times were kept, as an item from an
  // older build was.
  await page.getByRole("button", { name: /^History/ }).click();
  assert.equal(await page.locator(".version-card .history-time").textContent(), "Time not recorded");
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: /Edit$/ }).click();
  await page.getByRole("button", { name: "Delete…" }).click();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).waitFor({ state: "detached" });

  await page.getByRole("button", { name: /Recently deleted/ }).click();
  const card = page.locator(".version-card", { hasText: "Studio Wi-Fi" });
  assert.match(await card.textContent(), new RegExp(`Deleted on this device · .*${new Date().getFullYear()}`));
  await card.getByRole("button", { name: "Restore" }).click();
  await toast(page).filter({ hasText: "Studio Wi-Fi restored" }).waitFor();
  await page.locator(".entry-row", { hasText: "Studio Wi-Fi" }).waitFor();
  assert.deepEqual(errors, []);
});

/** Waits until the shown text of `selector` matches `pattern`. */
async function shownMatches(page, selector, pattern) {
  await page.waitForFunction(([selector, source]) => {
    const element = document.querySelector(selector);
    return new RegExp(source).test(element?.value ?? element?.textContent ?? "");
  }, [selector, pattern.source]);
}

test("a kind unchecked while the length is still settling stays unchecked", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Generator/ }).click();
  const generator = page.locator(".generator-modal .generator");
  await generator.getByLabel("Length").focus();
  await page.keyboard.press("End");
  await generator.getByLabel("A–Z", { exact: true }).uncheck();
  // Longer than the length's own delay before it is kept.
  await page.waitForTimeout(800);
  assert.equal(await generator.getByLabel("A–Z", { exact: true }).isChecked(), false);
  await generator.locator(".range-label", { hasText: "64" }).waitFor();
  await page.locator(".generator-modal").getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: /Generator/ }).click();
  assert.equal(await generator.getByLabel("A–Z", { exact: true }).isChecked(), false);
  await generator.locator(".range-label", { hasText: "64" }).waitFor();
  assert.deepEqual(errors, []);
});

test("the generator makes a password of the length and kinds chosen, and keeps the choice", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Generator/ }).click();
  const generator = page.locator(".generator-modal .generator");
  const shown = ".generator-modal .generated-value code";
  // One is made as it opens: 20 characters, without look-alikes.
  await shownMatches(page, shown, /^[^lIO01]{20}$/);
  await generator.getByLabel("Length").focus();
  await page.keyboard.press("End");
  await generator.locator(".range-label", { hasText: "64" }).waitFor();
  await shownMatches(page, shown, /^[A-HJ-NP-Za-km-z2-9!@#$%^&*()\-_=+[\]{}:,.?]{64}$/);
  await generator.getByLabel(/Avoid look-alikes/).uncheck();
  await shownMatches(page, shown, /^[A-Za-z0-9!@#$%^&*()\-_=+[\]{}:,.?]{64}$/);

  // Digits alone, the last kind not to be turned off.
  for (const kind of ["A–Z", "a–z", "!@#$"]) await generator.getByLabel(kind, { exact: true }).uncheck();
  assert.equal(await generator.getByLabel("0–9").isDisabled(), true);
  await shownMatches(page, shown, /^[0-9]{64}$/);
  await page.getByRole("button", { name: /Generate new password/ }).click();
  await shownMatches(page, shown, /^[0-9]{64}$/);

  // Opened again, it is as it was left.
  await page.locator(".generator-modal").getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: /Generator/ }).click();
  await generator.locator(".range-label", { hasText: "64" }).waitFor();
  assert.equal(await generator.getByLabel("A–Z", { exact: true }).isChecked(), false);
  assert.equal(await generator.getByLabel("0–9").isChecked(), true);
  await shownMatches(page, shown, /^[0-9]{64}$/);
  // The preview has no clipboard to clear, so it copies nothing.
  await generator.getByRole("button", { name: "Copy" }).click();
  await toast(page).filter({ hasText: "Copying is not available in the browser preview" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a new login opens with a password made for it, which the owner types over, makes again, or clears", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  const field = ".entry-editor input[autocomplete=new-password]";
  await page.getByRole("button", { name: /New item/ }).click();
  await shownMatches(page, field, /^[^lIO01]{20}$/);
  assert.equal(await editor.getByLabel("Password").getAttribute("type"), "text");
  await editor.getByText("Made for this item with the generator's choice").waitFor();

  // Typed over, it is the owner's.
  await editor.getByLabel("Password").fill("my own password");
  assert.equal(await editor.getByText("Made for this item").count(), 0);

  // The generator's options, opened under the field, make one of 8 digits.
  await editor.getByRole("button", { name: "Generator options" }).click();
  for (const kind of ["A–Z", "a–z", "!@#$"]) await editor.getByLabel(kind, { exact: true }).uncheck();
  await editor.getByLabel("Length").focus();
  await page.keyboard.press("Home");
  await shownMatches(page, ".entry-editor .generated-value code", /^[0-9]{8}$/);
  await editor.getByRole("button", { name: "Use this password" }).click();
  await shownMatches(page, field, /^[0-9]{8}$/);
  assert.equal(await editor.locator(".generator").count(), 0);
  // The editor's own button uses the same choice, kept for the next time.
  await editor.getByRole("button", { name: "Generate" }).click();
  await shownMatches(page, field, /^[0-9]{8}$/);

  // Cleared, there is none.
  await editor.getByRole("button", { name: "Clear" }).click();
  assert.equal(await editor.getByLabel("Password").inputValue(), "");
  await editor.getByLabel("Title").fill("Router");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Router" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Copy password" }).count(), 0);
  assert.deepEqual(errors, []);
});

test("a new item made a note keeps none of the password made for it", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await shownMatches(page, ".entry-editor input[autocomplete=new-password]", /^.{20}$/);
  await editor.getByLabel("Title").fill("Door code");
  await editor.getByLabel("Type").selectOption("secure_note");
  await editor.getByLabel("Notes").fill("4711");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Door code" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Copy password" }).count(), 0);

  // A login made with it keeps it.
  await page.getByRole("button", { name: /New item/ }).click();
  await shownMatches(page, ".entry-editor input[autocomplete=new-password]", /^.{20}$/);
  await editor.getByLabel("Title").fill("Mail");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Mail" }).waitFor();
  await page.getByRole("button", { name: "Copy password", exact: true }).waitFor();
  assert.deepEqual(errors, []);
});

test("an import says what it would add, and adds it only when asked", async () => {
  const { page, errors } = await window.open();
  await page.getByTitle("Import").click();
  await page.getByRole("button", { name: /Chrome/ }).click();
  const summary = page.getByLabel("What the import adds");
  await summary.getByText("2 items to add: 2 logins").waitFor();
  await summary.getByText(/1 of them looks like an item you already have/).waitFor();
  await summary.getByText("1 entry was skipped").waitFor();
  assert.equal(await page.locator(".nav-item", { hasText: "All items" }).locator(".nav-count").textContent(), "6");
  await page.getByRole("button", { name: "Add 2 items" }).click();
  await page.locator(".entry-row", { hasText: "Sample import two" }).waitFor();
  assert.equal((await titles(page)).length, 8);
  assert.deepEqual(errors, []);
});

test("the time after which the vault locks is kept", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByLabel("Lock the vault after").selectOption("15");
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: /Settings/ }).click();
  assert.equal(await page.getByLabel("Lock the vault after").inputValue(), "15");
  assert.deepEqual(
    await page.getByLabel("Lock the vault after").locator("option").allTextContents(),
    ["a minute", "5 minutes", "15 minutes", "an hour", "4 hours"].map((time) => `${time} without activity`),
  );
  assert.deepEqual(errors, []);
});

/** Tells the window it was hidden or covered ("hidden"), or shown again ("visible"), as WebKit does. */
async function seen(page, state) {
  await page.evaluate((state) => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
    document.dispatchEvent(new Event("visibilitychange"));
  }, state);
}

/** Moves the window's clock on without running its timers, as a hidden window's can be held back. */
async function laterWithoutTimers(page, milliseconds) {
  await page.clock.setSystemTime(await page.evaluate(() => Date.now()) + milliseconds);
}

test("hidden or covered, the window leaves the vault unlocked for the time without input, and coming back checks it", async () => {
  const { page, errors } = await window.open();
  await page.clock.install();
  await page.reload();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  const password = page.getByLabel("Vault password");

  // Five minutes unless changed. Hidden, the window hands what is left of
  // them to the native side, and takes it back once shown.
  const handedOver = () => page.evaluate(() => globalThis.osmHandedOver);
  await seen(page, "hidden");
  const left = await handedOver();
  assert.ok(left > 4 * 60_000 && left <= 5 * 60_000, `${left}`);
  // Whole milliseconds: the native side takes no fraction.
  assert.ok(Number.isInteger(left), `${left}`);
  await seen(page, "visible");
  assert.equal(await handedOver(), null);
  // Hidden for four, it is still unlocked.
  await seen(page, "hidden");
  await page.clock.fastForward(4 * 60_000);
  assert.equal(await password.count(), 0);
  // Its timer runs out while hidden: locked.
  await page.clock.fastForward(61_000);
  await password.waitFor();
  await password.fill("any password, in the preview");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await seen(page, "visible");
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();

  // Shown again within the time, it is still unlocked, but being shown is
  // not input: the time still runs from the Unlock click.
  await seen(page, "hidden");
  await laterWithoutTimers(page, 4 * 60_000);
  await seen(page, "visible");
  assert.equal(await password.count(), 0);
  // Hidden past it while its timer was held back: coming back locks it.
  await seen(page, "hidden");
  await laterWithoutTimers(page, 2 * 60_000);
  assert.equal(await password.count(), 0);
  await seen(page, "visible");
  await password.waitFor();
  assert.deepEqual(await titles(page), []);
  assert.deepEqual(errors, []);
});

/** The shell's events, given to the preview as the shell gives them; with no way to call the shell, the window stays the preview. */
async function withShellEvents(page) {
  await page.addInitScript(() => {
    const listeners = {};
    globalThis.osmEmit = (event, payload) => { for (const handler of listeners[event] ?? []) handler({ payload }); };
    globalThis.__TAURI__ = { event: { listen: async (event, handler) => { (listeners[event] ??= []).push(handler); return () => {}; } } };
  });
}

test("the native side's lock for want of activity, while the window was hidden, shows it locked and says nothing", async () => {
  const { page, errors } = await window.open();
  await withShellEvents(page);
  await page.reload();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  await page.evaluate(() => globalThis.osmEmit("vault-locked", "idle"));
  await page.getByLabel("Vault password").waitFor();
  assert.deepEqual(await titles(page), []);
  assert.equal(await page.locator(".toast").count(), 0);
  assert.deepEqual(errors, []);
});

test("a browser's request to a hidden window whose time without activity ran out finds the vault locked", async () => {
  const { page, errors } = await window.open("?login-fill");
  await withShellEvents(page);
  await page.clock.install();
  await page.reload();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  await seen(page, "hidden");
  await laterWithoutTimers(page, 6 * 60_000);
  await page.evaluate(() => globalThis.osmEmit("fill-request"));
  await page.getByLabel("Vault password").waitFor();
  assert.deepEqual(await titles(page), []);
  assert.deepEqual(errors, []);
});

test("the settings change this device's password, given the current one", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Settings/ }).click();
  const current = page.getByLabel("Current device password");
  const next = page.getByLabel("New device password", { exact: true });
  const again = page.getByLabel("New device password again");
  const change = page.getByRole("button", { name: "Change this device's password" });
  await current.fill("the password of the preview");
  await next.fill("eleven char");
  await again.fill("eleven char");
  await change.click();
  await toast(page).filter({ hasText: "Use at least 12 characters for this device password" }).waitFor();
  await next.fill("a new password, long enough");
  await again.fill("a new password, long enouhg");
  await change.click();
  await toast(page).filter({ hasText: "The two passwords differ" }).waitFor();
  await again.fill("a new password, long enough");
  await change.click();
  await toast(page).filter({ hasText: "Password changed" }).waitFor();
  assert.deepEqual([await current.inputValue(), await next.inputValue(), await again.inputValue()], ["", "", ""]);
  // Locked, the settings say to unlock first.
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").waitFor();
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByText("Unlock the vault to change this device's password.").waitFor();
  assert.equal(await current.count(), 0);
  assert.deepEqual(errors, []);
});

test("the settings check for a newer desktop release only when asked", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByText("Updates · version 0.3.0").waitFor();
  assert.equal(await page.getByText("Up to date").count(), 0);
  await page.getByRole("button", { name: "Check for updates" }).click();
  await page.getByText("Up to date (0.3.0).").waitFor();
  assert.equal(await page.getByRole("button", { name: "Copy release link" }).count(), 0);
  assert.deepEqual(errors, []);

  const newer = await window.open("?update-available");
  await newer.page.getByRole("button", { name: /Settings/ }).click();
  await newer.page.getByRole("button", { name: "Check for updates" }).click();
  await newer.page.getByText("Desktop 0.3.1 is available (2026-12-10):").waitFor();
  await newer.page.getByRole("button", { name: "Copy release link" }).waitFor();
  assert.equal(await newer.page.getByRole("button", { name: "Download & verify installer" }).count(), 0);
  assert.deepEqual(newer.errors, []);

  // Opt-in periodic update check defaults to OFF, and a 2-of-2 verified release
  // supports verified download followed by locking the vault before installer handoff.
  const verified = await window.open("?update-verified");
  await verified.page.getByRole("button", { name: /Settings/ }).click();
  const periodicToggle = verified.page.getByLabel("Check periodically for new releases");
  assert.equal(await periodicToggle.isChecked(), false);
  await verified.page.getByRole("button", { name: "Check for updates" }).click();
  await verified.page.getByText("2-of-2 verified (key 5dd63d873a08b985 · Rekor #4359820615)").waitFor();
  await verified.page.getByRole("button", { name: "Download & verify installer" }).click();
  await verified.page.getByText("Verified installer ready (Open-Secret-Manager-0.4.0-macos-arm64.dmg)").waitFor();
  await verified.page.getByRole("button", { name: "Lock vault & open installer" }).click();
  await verified.page.getByLabel("Vault password").waitFor();
  assert.deepEqual(verified.errors, []);

  // Package-manager-aware update handoff: Homebrew Cask prioritizes `brew upgrade`,
  // keeps 2-of-2 verification + SHA-256 visible, and hides direct .dmg behind a Caskroom-drift warning.
  const homebrew = await window.open("?update-homebrew", SMALLEST_SIZE);
  await homebrew.page.getByRole("button", { name: /Settings/ }).click();
  await homebrew.page.getByRole("button", { name: "Check for updates" }).click();
  await homebrew.page.getByText("2-of-2 verified (key 5dd63d873a08b985 · Rekor #4359820615)").waitFor();
  await homebrew.page.getByText(/brew upgrade --cask open-secret-manager/).waitFor();
  await homebrew.page.getByText(/27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4/).waitFor();
  assert.equal(await homebrew.page.getByRole("button", { name: "Download & verify installer" }).count(), 0);
  await homebrew.page.getByRole("button", { name: "Copy upgrade command" }).click();
  await homebrew.page.getByText("Upgrade command copied").waitFor();
  await homebrew.page.getByRole("button", { name: "Download verified .dmg directly instead" }).click();
  await homebrew.page.getByText(/brew reinstall --cask open-secret-manager/).waitFor();
  assert.equal(await scrollsSideways(homebrew.page), false);
  await homebrew.page.getByRole("button", { name: "Download & verify installer" }).click();
  await homebrew.page.getByRole("button", { name: "Lock vault & open installer" }).waitFor();
  assert.deepEqual(homebrew.errors, []);
  await homebrew.page.close();

  // Flatpak keeps 2-of-2 verification proof and directs to `flatpak update` without offering a .deb download.
  const flatpak = await window.open("?update-flatpak", SMALLEST_SIZE);
  await flatpak.page.getByRole("button", { name: /Settings/ }).click();
  await flatpak.page.getByRole("button", { name: "Check for updates" }).click();
  await flatpak.page.getByText("2-of-2 verified (key 5dd63d873a08b985 · Rekor #4359820615)").waitFor();
  await flatpak.page.getByText(/flatpak update org\.opensecretmanager\.desktop/).waitFor();
  assert.equal(await flatpak.page.getByRole("button", { name: "Download & verify installer" }).count(), 0);
  assert.equal(await flatpak.page.getByRole("button", { name: /directly instead/ }).count(), 0);
  await flatpak.page.getByRole("button", { name: "Copy upgrade command" }).click();
  await flatpak.page.getByText("Upgrade command copied").waitFor();
  assert.equal(await scrollsSideways(flatpak.page), false);
  assert.deepEqual(flatpak.errors, []);
  await flatpak.page.close();

  // AppImage downloads and reveals the AppImage with a copyable chmod/run command.
  const appimage = await window.open("?update-appimage", SMALLEST_SIZE);
  await appimage.page.getByRole("button", { name: /Settings/ }).click();
  await appimage.page.getByRole("button", { name: "Check for updates" }).click();
  await appimage.page.getByRole("button", { name: "Download & verify installer" }).click();
  await appimage.page.getByRole("button", { name: "Lock vault & reveal AppImage" }).waitFor();
  await appimage.page.getByText(/chmod \+x/).waitFor();
  await appimage.page.getByRole("button", { name: "Copy install command" }).click();
  await appimage.page.getByText("Install command copied").waitFor();
  assert.equal(await scrollsSideways(appimage.page), false);
  assert.deepEqual(appimage.errors, []);
  await appimage.page.close();

  // WinGet directs to `winget upgrade` while allowing optional direct verified NSIS download.
  const winget = await window.open("?update-winget", SMALLEST_SIZE);
  await winget.page.getByRole("button", { name: /Settings/ }).click();
  await winget.page.getByRole("button", { name: "Check for updates" }).click();
  await winget.page.getByText(/winget upgrade --id tksuns12\.OpenSecretManager/).waitFor();
  await winget.page.getByRole("button", { name: "Copy upgrade command" }).click();
  await winget.page.getByText("Upgrade command copied").waitFor();
  await winget.page.getByRole("button", { name: "Download verified installer directly instead" }).click();
  await winget.page.getByRole("button", { name: "Download & verify installer" }).waitFor();
  assert.equal(await scrollsSideways(winget.page), false);
  assert.deepEqual(winget.errors, []);
  await winget.page.close();

  // Korean localization for Homebrew update handoff fits without horizontal overflow.
  const koHomebrew = await window.open("?update-homebrew&lang=ko", SMALLEST_SIZE);
  await koHomebrew.page.getByRole("button", { name: /설정/ }).click();
  await koHomebrew.page.getByRole("button", { name: "업데이트 확인" }).click();
  await koHomebrew.page.getByText(/Homebrew Cask로 설치되었습니다/).waitFor();
  await koHomebrew.page.getByRole("button", { name: "업그레이드 명령 복사" }).waitFor();
  await koHomebrew.page.getByRole("button", { name: "검증된 .dmg를 직접 다운로드하기" }).click();
  await koHomebrew.page.getByText(/brew reinstall --cask open-secret-manager/).waitFor();
  assert.equal(await scrollsSideways(koHomebrew.page), false);
  assert.deepEqual(koHomebrew.errors, []);
  await koHomebrew.page.close();
});

test("a vault without a recent backup says so in one quiet line", async () => {
  const { page, errors } = await window.open("?backup-due", SMALLEST_SIZE);
  const line = page.locator(".backup-reminder");
  await line.waitFor();
  assert.equal((await line.textContent()).trim(), "Last backup 45 days ago, from this computerBack up");
  // One line in the list's column, above the search.
  const drawn = await edges(line);
  const column = await edges(page.locator(".list-column"));
  const search = await edges(page.locator(".search-box"));
  assert.ok(drawn.bottom - drawn.top < 24, `${drawn.bottom - drawn.top} pixels high`);
  assert.ok(drawn.left >= column.left && drawn.right <= column.right, "outside the list's column");
  assert.ok(drawn.bottom <= search.top, "over the search");
  // Gone while locked.
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").waitFor();
  assert.equal(await line.count(), 0);
  assert.deepEqual(errors, []);

  // A vault never backed up says that instead.
  const none = await window.open("?no-backup", SMALLEST_SIZE);
  const first = none.page.locator(".backup-reminder");
  await first.waitFor();
  assert.equal((await first.textContent()).trim(), "No backup of this vault yetBack up");
  assert.deepEqual(none.errors, []);

  // A recent backup says nothing.
  const recent = await window.open();
  await recent.page.locator(".entry-row").first().waitFor();
  assert.equal(await recent.page.locator(".backup-reminder").count(), 0);
  assert.deepEqual(recent.errors, []);
});

test("locking hides the items until the vault is unlocked again", async () => {
  const { page, errors } = await window.open();
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").waitFor();
  assert.deepEqual(await titles(page), []);
  assert.equal(await page.getByRole("button", { name: /New item/ }).isDisabled(), true);
  await page.getByLabel("Vault password").fill("any password, in the preview");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  assert.equal((await titles(page)).length, 6);
  assert.deepEqual(errors, []);
});

test("an unlock says a password was rejected only when it was, and otherwise why it did not unlock", async () => {
  const { page, errors } = await window.open();
  await page.getByTitle("Lock vault").click();
  const password = page.getByLabel("Vault password");
  await password.waitFor();
  // The preview stands for the native side's refusals with these two.
  await password.fill("wrong");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await toast(page).filter({ hasText: "That unlock password was rejected" }).waitFor();
  await password.fill("damaged");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await toast(page).filter({ hasText: "The vault was not unlocked · cryptographic operation failed" }).waitFor();
  assert.deepEqual(await titles(page), []);
  assert.deepEqual(errors, []);
});

test("a vault that unlocks with items it cannot read leaves the locked view and says what its file shows", async () => {
  const { page, errors } = await window.open("?rows-changed");
  await page.getByRole("button", { name: "I understand" }).waitFor();
  await page.getByTitle("Lock vault").click();
  await page.getByLabel("Vault password").fill("unreadable");
  await page.getByRole("button", { name: /Unlock/ }).click();
  await toast(page).filter({ hasText: "Vault unlocked · its items could not be read · revision signature is invalid" }).waitFor();
  await page.getByText("Something in this vault's file was taken out, changed, or set back").waitFor();
  assert.equal(await page.getByLabel("Vault password").count(), 0);
  assert.deepEqual(errors, []);
});

test("a page's request offers the login saved for its address and sends the one chosen", async () => {
  const { page, errors } = await window.open("?login-fill");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  const choice = dialog.locator(".fill-choice");
  await choice.first().waitFor();
  // The only login for the address is chosen already.
  assert.equal(await choice.count(), 1);
  assert.equal(await choice.getAttribute("aria-pressed"), "true");
  await choice.getByText("northstar-labs").waitFor();
  await dialog.getByRole("button", { name: "Fill GitHub" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "GitHub was sent to the page · the form was not submitted" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a page with no exact login lets the owner pick a same-site or searched login after a mismatch warning", async () => {
  const { page, errors } = await window.open("?login-fill-none");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.getByText("No login is stored for this exact address").waitFor();
  await dialog.getByText("Same site, different address").waitFor();
  // Nothing is pre-selected when the address differs.
  assert.equal(await dialog.getByRole("button", { name: "Choose a login" }).isDisabled(), true);
  // Picking the same-site login shows the explicit address mismatch warning and requires clicking "Fill ... anyway".
  await dialog.locator(".fill-choice", { hasText: "GitHub" }).click();
  await dialog.getByText(/Different address/).waitFor();
  await dialog.getByText(/saved for https:\/\/github\.com, not https:\/\/auth\.github\.com/).waitFor();
  await dialog.getByRole("button", { name: "Fill GitHub anyway" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "GitHub was sent to the page · the form was not submitted" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a page with no exact login lets the owner create and fill a new login for its address", async () => {
  const { page, errors } = await window.open("?login-fill-none");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.getByRole("button", { name: /\+ Create a new login for https:\/\/auth\.github\.com/ }).click();
  await dialog.getByLabel("Title").waitFor();
  assert.equal(await dialog.getByLabel("Title").inputValue(), "auth.github.com");
  await dialog.getByLabel("User name").fill("new@northstar.dev");
  // Password is pre-generated automatically, and can switch to Passphrase mode inline.
  await page.waitForFunction(() => {
    const input = document.querySelector('[role="dialog"] input[aria-label="Password"]');
    return input && input.value.length >= 8;
  });
  await dialog.getByRole("button", { name: "Passphrase" }).click();
  await page.waitForFunction(() => {
    const input = document.querySelector('[role="dialog"] input[aria-label="Password"]');
    return input && input.value.split("-").length >= 4;
  });
  await dialog.getByRole("button", { name: "Save & fill" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "auth.github.com was saved and sent to the page · the form was not submitted" }).waitFor();
  await page.locator(".entry-row", { hasText: "auth.github.com" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a sign-up page opens directly to strong password generation and respects maxlength", async () => {
  const { page, errors } = await window.open("?signup-fill&max=14");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.getByRole("heading", { name: "Make a strong password for https://newsite.example" }).waitFor();
  await page.waitForFunction(() => {
    const input = document.querySelector('[role="dialog"] input[aria-label="Password"]');
    return input && input.value.length === 14;
  });
  await dialog.getByText(/This field takes at most 14 characters, so the password has 14\./).waitFor();
  await dialog.getByLabel("User name").fill("signup@newsite.example");
  await dialog.getByRole("button", { name: "Save & fill" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "newsite.example was saved and sent to the page · the form was not submitted" }).waitFor();
  await page.locator(".entry-row", { hasText: "newsite.example" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a sign-up field shorter than 8 characters refuses weak auto-generation", async () => {
  const { page, errors } = await window.open("?signup-fill&max=6");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.getByText("This field takes at most 6 characters").waitFor();
  await dialog.getByText(/will not generate a password shorter than 8 characters/).waitFor();
  assert.equal(await dialog.getByLabel("Password").inputValue(), "");
  assert.equal(await dialog.getByRole("button", { name: "Generate" }).count(), 0);
  assert.deepEqual(errors, []);
});

test("a change-password page lets the owner generate and update an existing login", async () => {
  const { page, errors } = await window.open("?signup-change-fill");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.getByText(/password change form/i).waitFor();
  await dialog.getByRole("button", { name: "Make a strong password for https://github.com" }).click();
  await page.waitForFunction(() => {
    const input = document.querySelector('[role="dialog"] input[aria-label="Password"]');
    return input && input.value.length >= 8;
  });
  await dialog.getByRole("button", { name: /Update password of GitHub \(northstar-labs\) & fill/ }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "Updated GitHub and sent the new password · the form was not submitted" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a card's fill says where each of its fields goes and sends the card chosen", async () => {
  const { page, errors } = await window.open("?card-fill");
  const dialog = page.getByRole("dialog", { name: "Fill a card" });
  await dialog.getByRole("heading", { name: "Fill a card into https://shop.example" }).waitFor();
  const documents = await dialog.locator(".card-document").allTextContents();
  assert.deepEqual(documents, [
    "The cardholder's name, the expiry month, and the expiry year go to https://shop.example, the page itself.",
    "The number and the security code go to https://pay.example.net, a frame in the page.",
  ]);
  // Every card, by its brand and the last four digits of its number; the
  // only one is chosen already.
  const choice = dialog.locator(".fill-choice");
  assert.equal(await choice.count(), 1);
  assert.equal(await choice.getAttribute("aria-pressed"), "true");
  await choice.getByText("Visa •••• 4242").waitFor();
  await dialog.getByRole("button", { name: "Fill Everyday card" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "Everyday card was sent to the page · the form was not submitted" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a page's new passkey is saved where the owner chooses, once the owner is verified", async () => {
  const { page, errors } = await window.open("?passkey-create", SMALLEST_SIZE);
  const dialog = page.getByRole("dialog", { name: "A passkey" });
  await dialog.getByRole("heading", { name: "Save a passkey for example.com" }).waitFor();
  assert.match(await dialog.textContent(), /The page https:\/\/login\.example\.com asks to make a passkey for example\.com, for the account hello@northstar\.dev \(Northstar\)\./);
  // A new login, unless the owner picks one of the site's.
  const choices = dialog.locator(".fill-choice");
  assert.deepEqual(await choices.allTextContents(), ["+A new login for example.comhello@northstar.dev", "PAdd to Proton Mailhello@northstar.dev"]);
  assert.equal(await choices.first().getAttribute("aria-pressed"), "true");
  await choices.nth(1).click();
  assert.equal(await choices.nth(1).getAttribute("aria-pressed"), "true");
  // The site asks to verify the owner: this Mac's check, or the password.
  assert.match(await dialog.textContent(), /The site asks to verify it is you\. This Mac checks it with Touch ID or its password when you go on/);
  await dialog.getByLabel("This device's password").fill("wrong");
  await dialog.getByRole("button", { name: "Save passkey" }).click();
  await toast(page).filter({ hasText: "That is not this device's password · nothing was sent" }).waitFor();
  await dialog.getByLabel("This device's password").fill("the right one");
  await dialog.getByRole("button", { name: "Save passkey" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "A passkey for example.com was saved and sent to the page" }).waitFor();
  assert.deepEqual(errors, []);
});

test("a page's sign-in offers the site's passkeys, or the browser's own", async () => {
  const { page, errors } = await window.open("?passkey-get", SMALLEST_SIZE);
  const dialog = page.getByRole("dialog", { name: "A passkey" });
  await dialog.getByRole("heading", { name: "Sign in to example.com with a passkey" }).waitFor();
  // The only one is chosen; the site does not ask to verify the owner.
  const choice = dialog.locator(".fill-choice");
  assert.equal(await choice.count(), 1);
  assert.equal(await choice.getAttribute("aria-pressed"), "true");
  assert.equal(await choice.textContent(), "Gnorthstar-labs (Northstar Labs)On GitHub");
  assert.equal(await dialog.getByLabel("This device's password").count(), 0);
  // It fits the smallest window.
  const drawn = await edges(page.locator(".generator-modal"));
  assert.ok(drawn.top >= 0 && drawn.bottom <= SMALLEST_SIZE.height && drawn.right <= SMALLEST_SIZE.width, JSON.stringify(drawn));
  await dialog.getByRole("button", { name: "Use the browser's passkeys" }).click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "The browser's own passkeys answer the page instead" }).waitFor();

  const again = await window.open("?passkey-get");
  await again.page.getByRole("dialog", { name: "A passkey" }).getByRole("button", { name: "Sign in" }).click();
  await toast(again.page).filter({ hasText: "You were signed in to example.com with your passkey" }).waitFor();
  assert.deepEqual([...errors, ...again.errors], []);
});


test("an unlock whose keystore did not answer says the file could not be checked, not that it changed", async () => {
  const { page, errors } = await window.open("?rows-unchecked");
  const card = page.locator(".rows-unchecked-card");
  await card.waitFor();
  assert.match(await card.textContent(), /could not be checked against an earlier copy/);
  assert.equal(await page.locator(".rows-changed-card").count(), 0);
  await card.getByRole("button", { name: "I understand" }).click();
  await card.waitFor({ state: "detached" });
  assert.deepEqual(errors, []);
});

test("input in a window in view starts the native idle backstop again, every few seconds at most", async () => {
  const { page, errors } = await window.open();
  await page.clock.install();
  await page.reload();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  const reports = () => page.evaluate(() => globalThis.osmHandOvers ?? 0);
  const before = await reports();
  // Within a few seconds of the last report, input reports nothing more.
  await page.keyboard.press("Shift");
  assert.equal(await reports(), before);
  await page.clock.fastForward(11_000);
  await page.keyboard.press("Shift");
  assert.equal(await reports(), before + 1);
  // As the full time from now, which is what an empty hand-over is.
  assert.equal(await page.evaluate(() => globalThis.osmHandedOver), null);
  assert.deepEqual(errors, []);
});

test("the generator switches to passphrase mode and respects separator, capitalization, and number options", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Generator/ }).click();
  await page.getByRole("button", { name: "Passphrase" }).click();
  const output = page.locator(".generated-value code");
  await output.waitFor();
  const initial = (await output.textContent()).trim();
  assert.equal(initial.split("-").length, 5, initial);

  await page.getByLabel("Separator").selectOption(".");
  await page.getByLabel("Capitalize").check();
  await page.getByLabel("Include a number").check();
  const updated = (await output.textContent()).trim();
  const parts = updated.split(".");
  assert.equal(parts.length, 5, updated);
  assert.ok(parts.every((word) => /^[A-Z][a-z]+[0-9]?$/.test(word)), updated);
  assert.equal((updated.match(/[0-9]/g) ?? []).length, 1, updated);
  assert.deepEqual(errors, []);
});

test("settings can toggle copying one-time codes after filling a login", async () => {
  const { page, errors } = await window.open();
  await page.getByRole("button", { name: /Settings/ }).click();
  const toggle = page.getByLabel("Copy one-time code after filling a login");
  await toggle.waitFor();
  assert.equal(await toggle.isChecked(), true);
  await toggle.uncheck();
  assert.equal(await toggle.isChecked(), false);
  await toggle.check();
  assert.equal(await toggle.isChecked(), true);
  assert.deepEqual(errors, []);
});

test("items can be tagged, filtered by tag chip, and found by tag in search", async () => {
  const { page, errors } = await window.open();
  const tagBar = page.getByRole("group", { name: "Filter by tag" });
  await tagBar.getByRole("button", { name: "#finance" }).click();
  assert.deepEqual(await titles(page), ["Banking — checking", "Everyday card"]);
  // Clicking the active tag chip clears the tag filter.
  await tagBar.getByRole("button", { name: "#finance" }).click();
  assert.equal((await titles(page)).length, 6);

  // Searching matches tags as well as titles/usernames/websites.
  await page.getByLabel("Search vault").fill("dev");
  assert.deepEqual(await titles(page), ["Proton Mail", "GitHub"]);
  await page.getByLabel("Search vault").fill("");

  // Creating an item with tags shows them in detail and adds them to the filter bar.
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("Cloud Console");
  await editor.getByLabel("Tags").fill("infra, work, INFRA");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "Cloud Console" }).waitFor();
  const detailTags = page.locator(".record-tags .tag-chip");
  assert.deepEqual(await detailTags.allTextContents(), ["#infra", "#work"]);
  await tagBar.getByRole("button", { name: "#infra" }).click();
  assert.deepEqual(await titles(page), ["Cloud Console"]);

  // Editing tags updates the item and removes unused tags from the filter bar.
  await page.getByRole("button", { name: /Edit$/ }).click();
  assert.equal(await editor.getByLabel("Tags").inputValue(), "infra, work");
  await editor.getByLabel("Tags").fill("ops");
  await editor.getByRole("button", { name: "Save changes" }).click();
  await page.locator(".record-tags .tag-chip", { hasText: "#ops" }).waitFor();
  assert.equal(await tagBar.getByRole("button", { name: "#infra" }).count(), 0);
  await tagBar.getByRole("button", { name: "#ops" }).click();
  assert.deepEqual(await titles(page), ["Cloud Console"]);
  assert.deepEqual(errors, []);
});

test("a login with a one-time code shows a live 6-digit code and countdown that ticks down", async () => {
  const { page, errors } = await window.open();
  await page.clock.install({ time: 1_700_000_015_000 });
  await page.reload();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();

  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("2FA Service");
  await editor.getByLabel("TOTP secret").fill("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  await editor.getByRole("button", { name: "Create item" }).click();
  await page.locator(".entry-row.selected", { hasText: "2FA Service" }).waitFor();

  const code = page.getByLabel("Current one-time code");
  const ttl = page.getByLabel("Seconds remaining");
  await code.waitFor();
  const initialCode = (await code.textContent()).trim();
  assert.match(initialCode, /^\d{3} \d{3}$/);
  const initialTtl = Number((await ttl.textContent()).trim().replace("s", ""));
  assert.ok(initialTtl >= 15 && initialTtl <= 25, `unexpected initial ttl: ${initialTtl}`);

  await page.clock.fastForward(5_000);
  const afterTtl = Number((await ttl.textContent()).trim().replace("s", ""));
  assert.ok(afterTtl <= initialTtl - 4 && afterTtl >= initialTtl - 6, `expected countdown from ${initialTtl} to drop by ~5s, got ${afterTtl}`);

  // Crossing the 30-second boundary rolls over to a new code and resets the countdown.
  await page.clock.fastForward((afterTtl + 2) * 1_000);
  await page.waitForFunction((prev) => {
    const el = document.querySelector('[aria-label="Current one-time code"]');
    return el && el.textContent && el.textContent.trim() !== prev;
  }, initialCode);
  assert.match((await code.textContent()).trim(), /^\d{3} \d{3}$/);
  assert.deepEqual(errors, []);
});

test("biometric unlock can be enabled in settings, unlocks from the lock screen, and resets on password change", async () => {
  const { page, errors } = await window.open("?biometric");

  // Enable Touch ID in Settings: wrong password is rejected, valid password enables it.
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByRole("heading", { name: "Touch ID unlock" }).waitFor();
  await page.getByLabel("Current device password for biometric unlock").fill("wrong");
  await page.getByRole("button", { name: "Enable Touch ID unlock" }).click();
  await page.locator(".toast", { hasText: "That is not this device's current password" }).waitFor();

  await page.getByLabel("Current device password for biometric unlock").fill("owner-device-password");
  await page.getByRole("button", { name: "Enable Touch ID unlock" }).click();
  await page.getByRole("button", { name: "Disable Touch ID unlock" }).waitFor();
  await page.getByRole("button", { name: "Close" }).click();

  // Locking shows the Touch ID unlock button and clicking it unlocks the vault.
  await page.getByRole("button", { name: "Lock vault" }).click();
  const bioButton = page.getByRole("button", { name: /Unlock with Touch ID/ });
  await bioButton.waitFor();
  await bioButton.click();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();

  // Changing this device's password automatically turns Touch ID unlock off.
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByRole("button", { name: "Disable Touch ID unlock" }).waitFor();
  await page.getByLabel("Current device password", { exact: true }).fill("owner-device-password");
  await page.getByLabel("New device password", { exact: true }).fill("brand-new-device-pass");
  await page.getByLabel("New device password again", { exact: true }).fill("brand-new-device-pass");
  await page.getByRole("button", { name: "Change this device's password" }).click();
  await page.getByRole("button", { name: "Enable Touch ID unlock" }).waitFor();
  assert.deepEqual(errors, []);
});

test("invalidated biometric unlock clears the lock-screen button and explains why", async () => {
  const { page, errors } = await window.open("?biometric-invalidated");
  await page.getByRole("button", { name: "Lock vault" }).click();
  const bioButton = page.getByRole("button", { name: /Unlock with Touch ID/ });
  await bioButton.waitFor();
  await bioButton.click();
  await page.locator(".toast", { hasText: "enrolled biometrics changed" }).waitFor();
  assert.equal(await bioButton.count(), 0);
  // Password unlock still works right away.
  await page.getByLabel("Vault password").fill("owner-device-password");
  await page.getByRole("button", { name: "Unlock" }).click();
  await page.locator(".entry-row", { hasText: "Proton Mail" }).waitFor();
  assert.deepEqual(errors, []);
});

test("Windows Hello label renders cleanly in Settings when available", async () => {
  const { page, errors } = await window.open("?biometric=windows");
  await page.getByRole("button", { name: /Settings/ }).click();
  await page.getByRole("heading", { name: "Windows Hello unlock" }).waitFor();
  await page.getByRole("button", { name: "Enable Windows Hello unlock" }).waitFor();
  assert.deepEqual(errors, []);
});

test("an identity is created and edited by its structured fields with government IDs kept masked", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("Passport");
  await editor.getByLabel("Type").selectOption("identity");
  await editor.getByLabel("First name").fill("Ada");
  await editor.getByLabel("Last name").fill("Lovelace");
  await editor.getByLabel("Email").fill("ada@example.test");
  await editor.getByLabel("City").fill("London");
  await editor.getByLabel("Passport number").fill("P-987654");
  await editor.getByRole("button", { name: "Create item" }).click();

  await page.locator(".entry-row.selected", { hasText: "Passport" }).waitFor();
  await page.locator(".record-card", { hasText: "Ada Lovelace" }).waitFor();
  await page.locator(".record-card", { hasText: "ada@example.test" }).waitFor();
  await page.locator(".record-card", { hasText: "Passport number" }).waitFor();
  // Government ID number is masked, never shown in plaintext.
  assert.equal(await page.locator(".record-card", { hasText: "P-987654" }).count(), 0);

  // Editing keeps the stored passport number when left blank and updates non-secret fields.
  await page.getByRole("button", { name: "Edit" }).click();
  assert.equal(await editor.getByLabel("Passport number", { exact: true }).getAttribute("placeholder"), "Unchanged");
  await editor.getByLabel("Phone").fill("+44-1234");
  await editor.getByRole("button", { name: "Save changes" }).click();
  await page.locator(".record-card", { hasText: "+44-1234" }).waitFor();
  await page.locator(".record-card", { hasText: "Passport number" }).waitFor();
  assert.deepEqual(errors, []);
});

test("an identity's fill lists requested non-secret fields and sends the identity chosen", async () => {
  const { page, errors } = await window.open("?identity-fill");
  const dialog = page.getByRole("dialog", { name: "Fill an identity" });
  await dialog.getByRole("heading", { name: "Fill an identity into https://shop.example" }).waitFor();
  await dialog.getByText(/government ID numbers \(SSN, passport, license\) are never autofilled/).waitFor();
  const asked = await dialog.locator(".card-document").textContent();
  assert.equal(asked, "Full name, email, address line 1, city, and postal code go to https://shop.example.");
  const fillButton = dialog.getByRole("button", { name: "Fill Home address" });
  await page.waitForFunction(() => {
    const button = document.querySelector('[role="dialog"] .generate-button');
    return Boolean(button && !button.hasAttribute("disabled"));
  });
  await fillButton.click();
  await dialog.waitFor({ state: "detached" });
  await toast(page).filter({ hasText: "Home address was sent to the page · the form was not submitted" }).waitFor();
  assert.deepEqual(errors, []);
});

test("custom fields can be added, kept masked, replaced, and removed in the editor", async () => {
  const { page, errors } = await window.open();
  const editor = page.locator(".entry-editor");
  await page.getByRole("button", { name: /New item/ }).click();
  await editor.getByLabel("Title").fill("Brokerage");
  await editor.getByRole("button", { name: /Add field/ }).click();
  await editor.getByLabel("Custom field name 1").fill("PIN");
  await editor.getByLabel("Custom field value 1").fill("2468");
  await editor.getByRole("button", { name: /Add field/ }).click();
  await editor.getByLabel("Custom field name 2").fill("Branch");
  await editor.getByLabel("Custom field value 2").fill("Seoul");
  await editor.getByRole("button", { name: "Create item" }).click();

  await page.locator(".entry-row.selected", { hasText: "Brokerage" }).waitFor();
  await page.locator(".record-card", { hasText: "PIN" }).waitFor();
  await page.locator(".record-card", { hasText: "Branch" }).waitFor();
  // Custom field values are masked, never sent to the detail view.
  assert.equal(await page.locator(".record-card", { hasText: "2468" }).count(), 0);
  assert.equal(await page.locator(".record-card", { hasText: "Seoul" }).count(), 0);

  // Editing shows existing fields with Unchanged placeholders, lets us remove one and add another.
  await page.getByRole("button", { name: "Edit" }).click();
  assert.equal(await editor.getByLabel("Replace PIN").getAttribute("placeholder"), "Unchanged");
  await editor.getByRole("button", { name: "Remove Branch" }).click();
  await editor.getByRole("button", { name: /Add field/ }).click();
  await editor.getByLabel("Custom field name 2").fill("Account ID");
  await editor.getByLabel("Custom field value 2").fill("ACC-77");
  await editor.getByRole("button", { name: "Save changes" }).click();

  await page.locator(".record-card", { hasText: "PIN" }).waitFor();
  await page.locator(".record-card", { hasText: "Account ID" }).waitFor();
  assert.equal(await page.locator(".record-card", { hasText: "Branch" }).count(), 0);
  assert.deepEqual(errors, []);
});

test("recently deleted supports removing one item or emptying trash with honest history notice", async () => {
  const { page, errors } = await window.open();
  // Delete two items so both appear in Recently deleted.
  for (const name of ["Studio Wi-Fi", "Recovery codes"]) {
    await page.locator(".entry-row", { hasText: name }).click();
    await page.getByRole("button", { name: /Edit$/ }).click();
    await page.getByRole("button", { name: "Delete…" }).click();
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    await page.locator(".entry-row", { hasText: name }).waitFor({ state: "detached" });
  }

  await page.getByRole("button", { name: /Recently deleted/ }).click();
  const wifiCard = page.locator(".version-card", { hasText: "Studio Wi-Fi" });
  await wifiCard.waitFor();
  await wifiCard.getByRole("button", { name: "Remove…" }).click();
  await wifiCard.getByText(/Signed history remains encrypted in the vault log and backups/).waitFor();
  await wifiCard.getByRole("button", { name: "Remove", exact: true }).click();
  await toast(page).filter({ hasText: "Studio Wi-Fi removed from Recently deleted" }).waitFor();
  assert.equal(await page.locator(".version-card", { hasText: "Studio Wi-Fi" }).count(), 0);
  await page.locator(".version-card", { hasText: "Recovery codes" }).waitFor();

  // Empty trash clears the remaining item after confirmation.
  await page.getByRole("button", { name: "Empty trash…" }).click();
  await page.locator(".delete-confirm").getByRole("button", { name: "Empty trash" }).click();
  await toast(page).filter({ hasText: "1 item removed from Recently deleted" }).waitFor();
  await page.getByText("Nothing has been deleted.").waitFor();
  assert.deepEqual(errors, []);
});

test("import dialog offers FIDO CXF alongside other password manager formats", async () => {
  const { page, errors } = await window.open();
  await page.getByTitle("Import").click();
  const cxfButton = page.getByRole("button", { name: /FIDO CXF/ });
  await cxfButton.waitFor();
  await cxfButton.click();
  await page.getByLabel("What the import adds").waitFor();
  await page.getByRole("button", { name: "Choose another" }).click();
  assert.deepEqual(errors, []);
});

test("FIDO CXF export warns about plaintext, requires password confirmation, and toggles passkeys", async () => {
  const { page, errors } = await window.open();
  await page.getByTitle("Export").click();
  const panel = page.getByLabel("Export vault as FIDO CXF");
  await panel.waitFor();
  await panel.getByText("Unencrypted file").waitFor();

  const submit = panel.getByRole("button", { name: /Choose where to export/ });
  assert.equal(await submit.isDisabled(), true);

  // Wrong password is refused with a clear notice and produces no exported banner.
  const passwordInput = panel.getByLabel("Current device password for export");
  await passwordInput.fill("wrong");
  await submit.click();
  await toast(page).filter({ hasText: "That is not this device's current password · nothing was exported" }).waitFor();
  assert.equal(await panel.locator(".saved-banner").count(), 0);

  // Existing destination path refuses to overwrite.
  await passwordInput.fill("exists");
  await submit.click();
  await toast(page).filter({ hasText: "A file of that name is already there" }).waitFor();

  // Valid password exports with passkeys included and clears the password input.
  await passwordInput.fill("correct horse battery staple");
  await submit.click();
  const saved = panel.locator(".saved-banner");
  await saved.waitFor();
  assert.match(await saved.textContent(), /6 items: 4 logins, 1 secure note, 1 card · 1 passkey/);
  assert.equal(await passwordInput.inputValue(), "");

  // Unchecking passkeys reports omitted passkey count.
  await panel.getByLabel("Include passkey private keys").uncheck();
  await passwordInput.fill("correct horse battery staple");
  await panel.getByRole("button", { name: "Export another copy" }).click();
  await saved.getByText(/1 passkey omitted/).waitFor();
  assert.equal(await passwordInput.inputValue(), "");

  assert.deepEqual(errors, []);
});

test("save-login prompt keeps captured password off the window and saves or updates cleanly", async () => {
  const { page, errors } = await window.open("?save-login");
  const dialog = page.getByRole("dialog", { name: "Save a login" });
  await dialog.waitFor();
  await dialog.getByText("https://signup.example.com", { exact: true }).waitFor();
  await dialog.getByText(/20 characters · kept inside the vault process/).waitFor();
  assert.equal(await dialog.getByLabel("Title").inputValue(), "signup.example.com");
  assert.equal(await dialog.getByLabel("User name").inputValue(), "new@signup.example.com");
  await dialog.getByRole("button", { name: /Update password of Example/ }).waitFor();

  await dialog.getByLabel("Title").fill("Signup Example");
  const saveBtn = dialog.getByRole("button", { name: "Save as new login" });
  await page.waitForTimeout(550);
  await saveBtn.click();
  await toast(page).filter({ hasText: "Signup Example was saved to your vault" }).waitFor();
  await page.locator(".entry-row", { hasText: "Signup Example" }).waitFor();
  assert.deepEqual(errors, []);
});

test("sign-up fill offers inline generator customization for site password rules", async () => {
  const { page, errors } = await window.open("?signup-fill");
  const dialog = page.getByRole("dialog", { name: "Fill a login" });
  await dialog.waitFor();
  const pwInput = dialog.getByLabel("Password", { exact: true });
  await pwInput.waitFor();
  await dialog.getByRole("button", { name: "Customize generator" }).click();
  const options = dialog.getByLabel("Generator options");
  await options.waitFor();
  // Turning off symbols regenerates a symbol-free password immediately.
  await options.getByLabel("!@#$").uncheck();
  await page.waitForTimeout(100);
  const generated = await pwInput.inputValue();
  assert.ok(generated.length >= 8);
  assert.match(generated, /^[A-Za-z0-9]+$/);
  await dialog.getByRole("button", { name: "Deny" }).click();
  assert.deepEqual(errors, []);
});

test("encrypted file attachments show metadata, support copy/save/attach/remove, and flag missing peer blobs", async () => {
  const { page, errors } = await window.open("?attachments&attachments-missing");
  const note = page.locator(".entry-row", { hasText: "Recovery codes" });
  assert.equal(await note.locator(".entry-copy span").textContent(), "Secure note · 2 files");
  await note.click();

  const card = page.locator(".attachment-list");
  await card.waitFor();
  await card.getByText("recovery-codes.txt").waitFor();
  await card.getByText("512 B · text/plain").waitFor();
  await card.getByText("passport-scan.pdf").waitFor();
  await card.getByText(/Not on this device yet/).waitFor();

  // Copy text works on copyable UTF-8 text attachment; missing PDF hides Save/Copy actions.
  assert.equal(await card.getByRole("button", { name: "Copy text of passport-scan.pdf" }).count(), 0);
  assert.equal(await card.getByRole("button", { name: "Save an unencrypted copy of passport-scan.pdf" }).count(), 0);
  await card.getByRole("button", { name: "Copy text of recovery-codes.txt" }).click();
  await toast(page).filter({ hasText: "recovery-codes.txt copied · cleared in 30 seconds" }).waitFor();

  // Save copy shows unencrypted copy reminder.
  await card.getByRole("button", { name: "Save an unencrypted copy of recovery-codes.txt" }).click();
  await toast(page).filter({ hasText: "Saved unencrypted copy of recovery-codes.txt · delete it when you are done" }).waitFor();

  // Attach file adds a new attachment and updates subtitle.
  await page.getByRole("button", { name: "Attach file" }).click();
  await toast(page).filter({ hasText: /sample-key-1\.txt attached/ }).waitFor();
  await card.getByText("sample-key-1.txt").waitFor();
  assert.equal(await note.locator(".entry-copy span").textContent(), "Secure note · 3 files");

  // Remove requires confirmation and updates list.
  await card.getByRole("button", { name: "Remove sample-key-1.txt" }).click();
  await card.getByText(/Remove sample-key-1\.txt on all your devices\?/).waitFor();
  await card.getByRole("button", { name: "Remove attachment" }).click();
  await toast(page).filter({ hasText: "Attachment removed" }).waitFor();
  assert.equal(await card.getByText("sample-key-1.txt").count(), 0);
  assert.equal(await note.locator(".entry-copy span").textContent(), "Secure note · 2 files");
  assert.deepEqual(errors, []);
});

test("conflict review shows each version's attachments so no file is dropped unknowingly", async () => {
  const { page, errors } = await window.open("?conflict&attachments");
  await page.locator(".entry-row", { hasText: "GitHub" }).click();
  await page.getByRole("button", { name: "Review versions" }).click();
  const dialog = page.getByRole("dialog", { name: "GitHub" });
  await dialog.waitFor();
  await dialog.getByText("recovery-codes.txt (512 B)").waitFor();
  await dialog.getByText("ssh-backup.pem (3.2 KiB)").waitFor();
  await dialog.getByRole("button", { name: "Close" }).click();
  assert.deepEqual(errors, []);
});

test("new item and edit item editors can stage, cancel, remove, and save file attachments", async () => {
  const { page, errors } = await window.open("?attachments");

  // Create a brand-new secure note with a staged attachment.
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("SSH Recovery");
  await page.getByLabel("Type").selectOption("secure_note");
  const editorAttachments = page.locator(".editor-attachments-section");
  await editorAttachments.getByText("Up to 10 MiB per file · 16 per item").waitFor();
  await editorAttachments.getByRole("button", { name: "Attach file" }).click();
  await editorAttachments.getByText("draft-file-1.txt").waitFor();
  await editorAttachments.getByText("512 B · Attached on save").waitFor();
  await page.getByRole("button", { name: "Create item" }).click();
  await toast(page).filter({ hasText: "Item created" }).waitFor();

  const createdRow = page.locator(".entry-row", { hasText: "SSH Recovery" });
  assert.equal(await createdRow.locator(".entry-copy span").textContent(), "Secure note · 1 file");
  await page.locator(".attachment-list").getByText("draft-file-1.txt").waitFor();

  // Edit an existing item: remove existing + stage new, Cancel leaves vault untouched.
  const note = page.locator(".entry-row", { hasText: "Recovery codes" });
  await note.click();
  await page.getByRole("button", { name: "Edit" }).click();
  await editorAttachments.getByText("recovery-codes.txt").waitFor();
  await editorAttachments.getByRole("button", { name: "Remove recovery-codes.txt" }).click();
  await editorAttachments.getByRole("button", { name: "Attach file" }).click();
  await editorAttachments.getByText("draft-file-2.txt").waitFor();
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.locator(".attachment-list").getByText("recovery-codes.txt").waitFor();
  assert.equal(await page.locator(".attachment-list").getByText("draft-file-2.txt").count(), 0);

  // Edit again and Save changes commits both removal and staged file.
  await page.getByRole("button", { name: "Edit" }).click();
  await editorAttachments.getByRole("button", { name: "Remove recovery-codes.txt" }).click();
  await editorAttachments.getByRole("button", { name: "Attach file" }).click();
  await editorAttachments.getByText("draft-file-3.txt").waitFor();
  await page.getByRole("button", { name: "Save changes" }).click();
  await toast(page).filter({ hasText: "Changes saved" }).waitFor();

  const list = page.locator(".attachment-list");
  await list.getByText("draft-file-3.txt").waitFor();
  await list.getByText("passport-scan.pdf").waitFor();
  assert.equal(await list.getByText("recovery-codes.txt").count(), 0);
  assert.deepEqual(errors, []);
});
