// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// An identity's contact/address fill, end to end in a real browser: the built
// extension, the real host, and the stand-in for the desktop app serving a
// real vault with an identity (including a secret passport number that must
// never be autofilled).

import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { BROWSER, start } from "./harness.mjs";

const HOME = [
  "Home",
  "Ada",
  "Lovelace",
  "ada@example.test",
  "+1-555-0100",
  "12 Oak St",
  "San Francisco",
  "CA",
  "94105",
  "US",
  "P-987654",
];

async function asked(browser) {
  const shown = await browser.app.expect("REQUEST");
  const [id, origin, kind, count, what, fields] = shown.split(" ");
  assert.equal(what, "identity", shown);
  const identities = [];
  for (let index = 0; index < Number(count || 0); index += 1) {
    identities.push((await browser.app.expect("IDENTITY")).split(" ")[0]);
  }
  return { id, origin, kind, count, fields: fields.split(","), identities };
}

describe(`an identity's fill in ${BROWSER}`, () => {
  let browser;
  before(async () => {
    browser = await start({
      logins: [["site", "https://login.test/login"]],
      identities: [HOME],
    });
  });
  after(() => browser?.close());

  test("a shipping form fills visible non-secret contact and address fields only, never hidden or government ID fields", async () => {
    const page = await browser.open("https://login.test/shipping");
    await browser.press(page);
    const request = await asked(browser);
    assert.deepEqual([request.origin, request.kind, request.identities], ["https://login.test", browser.kind, [browser.items.Home]]);
    assert.deepEqual(request.fields, ["full_name", "email", "phone", "address1", "city", "state", "postal_code", "country"]);
    await browser.until(page, "…", { says: /Choose an identity there/ });
    assert.equal((await page.identity()).name, "");

    // A login cannot answer an identity request.
    browser.app.say(`approve-identity ${browser.items.site}`);
    assert.equal(await browser.app.expect("REFUSED"), "not-for-this-page");

    browser.app.say(`approve-identity ${browser.items.Home}`);
    assert.equal(await browser.app.expect("FILLED"), `${request.id} ${browser.items.Home}`);
    await browser.until(page, "✓", { says: /Filled the identity's .*\. The form was not submitted\./ });
    assert.deepEqual(await page.identity(), {
      name: "Ada Lovelace",
      email: "ada@example.test",
      phone: "+1-555-0100",
      address1: "12 Oak St",
      hidden: "",
      city: "San Francisco",
      state: "CA",
      postal: "94105",
      country: "US",
      passport: "",
      submitted: false,
    });
    await page.close();
  });

  test("a single-field email login page still asks for a login, not an identity", async () => {
    const page = await browser.open("https://login.test/name-first");
    await browser.press(page);
    const shown = await browser.app.expect("REQUEST");
    assert.equal(shown.split(" ").length, 4, shown);
    browser.app.say("deny");
    await browser.app.expect("DENIED");
    await browser.until(page, "!", { says: /You denied this request/ });
    await page.close();
  });
});
