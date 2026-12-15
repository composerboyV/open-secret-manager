// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// The whole path in a real browser: the built extension in headless
// Chromium, the real native messaging host started by the browser, and the
// stand-in for the desktop app serving a real vault. The owner is played by
// commands to the stand-in; the toolbar button is pressed through the
// browser's debugging interface, which grants what a real press grants.

import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { BROWSER, start } from "./harness.mjs";

const EMPTY = { username: "", password: "" };
const fields = ({ username, password }) => ({ username, password });
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The request the stand-in shows next, with the logins it offers. */
async function asked(browser) {
  const shown = await browser.app.expect("REQUEST").catch(async (error) => {
    // Say how far the request got: what the pressed button shows.
    const status = await browser.pressedStatus().catch(() => null);
    throw new Error(`${error.message}; no request reached it, and the button shows ${JSON.stringify(status)}`);
  });
  const [id, origin, kind, count, extra, maxLength, mode] = shown.split(" ");
  const logins = [];
  for (let offered = 0; offered < Number(count || 0); offered += 1) logins.push((await browser.app.expect("LOGIN")).split(" ")[0]);
  return { id, origin, kind, count, logins, extra, maxLength, mode };
}

describe("with the desktop session and the real host", () => {
  let browser;
  before(async () => {
    browser = await start({
      logins: [
        ["site", "https://login.test/login"],
        ["rotate", "https://rotate.test/change-password"],
        ["framing", "https://framing.test/"],
      ],
    });
  });
  after(() => browser?.close());

  test("the owner's choice is filled into the page's own https form, which is not submitted", async () => {
    const page = await browser.open("https://login.test/login");
    assert.deepEqual(fields(await page.form()), EMPTY);
    await browser.press(page);

    const request = await asked(browser);
    assert.deepEqual([request.origin, request.kind, request.logins], ["https://login.test", browser.kind, [browser.items.site]]);
    await browser.until(page, "…", { says: /Waiting for you in Open Secret Manager/ });
    // Nothing reaches the page before the owner chooses.
    assert.deepEqual(fields(await page.form()), EMPTY);

    browser.app.say(`approve ${browser.items.site}`);
    assert.equal(await browser.app.expect("FILLED"), `${request.id} ${browser.items.site}`);
    await browser.until(page, "✓", { says: /Filled the user name and password\. The form was not submitted\./ });

    const form = await page.form();
    assert.deepEqual(fields(form), { username: "site@example.test", password: "site password" });
    // The page saw the values arrive as typing would deliver them, no key
    // presses, and no submission; it is still the same page.
    assert.deepEqual(form.events, ["input:username", "change:username", "input:password", "change:password"]);
    assert.equal(form.submitted, false);
    assert.equal(form.address, "https://login.test/login");
    await page.close();
  });

  test("a form that asks for the user name alone gets only that", async () => {
    const page = await browser.open("https://login.test/name-first");
    await browser.press(page);
    await asked(browser);
    browser.app.say(`approve ${browser.items.site}`);
    await browser.app.expect("FILLED");
    await browser.until(page, "✓", { says: /Filled the user name\./ });
    const form = await page.form();
    assert.deepEqual([form.username, form.submitted], ["site@example.test", false]);
    await page.close();
  });

  test("a sign-up form sends signup_request with maxlength and fills both password and confirmation", async () => {
    const page = await browser.open("https://signup.test/signup");
    await browser.press(page);
    const request = await asked(browser);
    assert.deepEqual([request.origin, request.extra, request.maxLength, request.mode], ["https://signup.test", "signup", "24", "new"]);
    browser.app.say("approve-new SignupSite signup@example.test Strong#NewPass!2026");
    assert.match(await browser.app.expect("FILLED-NEW"), new RegExp(`^${request.id} `));
    await browser.until(page, "✓", { says: /Filled the user name and password\. The form was not submitted\./ });
    const form = await page.form();
    assert.equal(form.username, "signup@example.test");
    assert.equal(form.password, "Strong#NewPass!2026");
    assert.equal(form.confirm, "Strong#NewPass!2026");
    assert.equal(form.submitted, false);
    assert.deepEqual(form.events, ["input:username", "change:username", "input:password", "change:password", "input:confirm", "change:confirm"]);
    await page.close();
  });

  test("a change-password form fills current-password with an existing login and new+confirm on password update", async () => {
    const page = await browser.open("https://rotate.test/change-password");
    // 1. Fill existing login -> fills current-password only.
    await browser.press(page);
    const first = await asked(browser);
    assert.deepEqual([first.origin, first.extra, first.maxLength, first.mode], ["https://rotate.test", "signup", "0", "change"]);
    browser.app.say(`approve ${browser.items.rotate}`);
    assert.equal(await browser.app.expect("FILLED"), `${first.id} ${browser.items.rotate}`);
    await browser.until(page, "✓");
    let form = await page.form();
    assert.deepEqual([form.current, form.password, form.confirm], ["rotate password", "", ""]);

    // 2. Generate & update password -> fills new + confirm without touching current-password.
    await browser.press(page);
    const second = await asked(browser);
    browser.app.say(`approve-update ${browser.items.rotate} Rotated#Strong!99`);
    assert.equal(await browser.app.expect("UPDATED"), `${second.id} ${browser.items.rotate}`);
    await browser.until(page, "✓");
    form = await page.form();
    assert.deepEqual([form.current, form.password, form.confirm, form.submitted], ["rotate password", "Rotated#Strong!99", "Rotated#Strong!99", false]);
    await page.close();
  });

  test("a page opened over http is refused by the extension itself", async () => {
    const page = await browser.open("http://plain.test/login");
    await browser.press(page);
    const status = await browser.until(page, "!");
    assert.match(status.title, /Only pages opened over https can be filled/);
    await browser.app.quiet();
    assert.deepEqual(fields(await page.form()), EMPTY);
    await page.close();
  });

  test("a page its site serves sandboxed is refused, though its address is the site's", async () => {
    // Its scripts run with an origin of their own, not the site's: a login
    // for the site filled here would be theirs to read.
    const page = await browser.open("https://login.test/sandboxed");
    await browser.press(page);
    const status = await browser.until(page, "!");
    assert.match(status.title, /sandboxed by its site/);
    await browser.app.quiet();
    assert.deepEqual(fields(await page.form()), EMPTY);
    await page.close();
  });

  test("a subdomain and another port are other origins, with no login to offer", async () => {
    for (const [address, origin] of [
      ["https://www.login.test/login", "https://www.login.test"],
      ["https://login.test:8443/login", "https://login.test:8443"],
    ]) {
      const page = await browser.open(address);
      await browser.press(page);
      const request = await asked(browser);
      assert.deepEqual([request.origin, request.count], [origin, "0"], address);
      // The login for the site itself cannot be sent there even if the
      // owner names it.
      browser.app.say(`approve ${browser.items.site}`);
      assert.equal(await browser.app.expect("REFUSED"), "not-for-this-page");
      browser.app.say("deny");
      await browser.app.expect("DENIED");
      await browser.until(page, "!", { says: /You denied this request/ });
      assert.deepEqual(fields(await page.form()), EMPTY, address);
      await page.close();
    }
  });

  test("a form in a frame from another site is not filled, whatever the page around it", async () => {
    // The page has no form of its own: nothing is even asked.
    const framing = await browser.open("https://framing.test/framing");
    assert.deepEqual(await framing.innerForm(), ["", ""]);
    await browser.press(framing);
    await browser.until(framing, "!", { says: /No login form or card form was found on this page/ });
    await browser.app.quiet();
    assert.deepEqual(await framing.innerForm(), ["", ""]);
    await framing.close();

    // The page has its own form: that one is filled, with the page's own
    // login, and the frame is left alone.
    const both = await browser.open("https://framing.test/both");
    assert.deepEqual(await both.innerForm(), ["", ""]);
    await browser.press(both);
    const request = await asked(browser);
    assert.deepEqual([request.origin, request.logins], ["https://framing.test", [browser.items.framing]]);
    browser.app.say(`approve ${browser.items.site}`);
    assert.equal(await browser.app.expect("REFUSED"), "not-for-this-page");
    browser.app.say(`approve ${browser.items.framing}`);
    await browser.app.expect("FILLED");
    await browser.until(both, "✓");
    assert.deepEqual(fields(await both.form()), { username: "framing@example.test", password: "framing password" });
    assert.deepEqual(await both.innerForm(), ["", ""]);
    await both.close();
  });

  test("a page that goes away takes its request with it", async () => {
    const leave = [
      // To another page of the same site, to another site, by reloading, and by closing the tab.
      ["a same-site navigation", (page) => page.goto("https://login.test/next")],
      ["a navigation elsewhere", (page) => page.goto("https://www.login.test/login")],
      ["a reload", (page) => page.reload()],
      // The browser may bring the very same document back.
      ["leaving and coming back", async (page) => { await page.goto("https://login.test/next"); await page.back(); }],
      ["closing the tab", (page) => page.close()],
    ];
    for (const [what, go] of leave) {
      const page = await browser.open("https://login.test/login");
      await browser.press(page);
      const request = await asked(browser);
      await go(page);
      assert.equal(await browser.app.expect("ENDED"), request.id, what);
      // The owner choosing now sends nothing anywhere.
      browser.app.say(`approve ${browser.items.site}`);
      assert.equal(await browser.app.expect("REFUSED"), "not-pending", what);
      if (!page.isClosed()) {
        await pause(300);
        assert.deepEqual(fields(await page.form()), EMPTY, what);
        assert.equal((await browser.status(page)).badge, "", what);
        await page.close();
      }
    }
  });

  test("a vault that locks before the owner's choice releases nothing", async () => {
    const page = await browser.open("https://login.test/login");
    await browser.press(page);
    await asked(browser);
    browser.app.say("lock");
    await browser.app.expect("LOCKED");
    assert.equal((await asked(browser)).count, "locked");
    browser.app.say(`approve ${browser.items.site}`);
    assert.equal(await browser.app.expect("REFUSED"), "locked");
    await pause(300);
    assert.deepEqual(fields(await page.form()), EMPTY);
    assert.equal((await browser.status(page)).badge, "…");

    // Unlocked again, a new choice is filled.
    browser.app.say("unlock");
    await browser.app.expect("UNLOCKED");
    await asked(browser);
    browser.app.say(`approve ${browser.items.site}`);
    await browser.app.expect("FILLED");
    await browser.until(page, "✓");
    assert.deepEqual(fields(await page.form()), { username: "site@example.test", password: "site password" });
    await page.close();
  });

  test("a request that waits longer than the extension's background stays idle is still filled", async () => {
    const page = await browser.open("https://login.test/login");
    await browser.press(page);
    const request = await asked(browser);
    // Browsers stop an extension's background after about thirty seconds
    // with nothing to do; the app's reminders are what it has to do.
    await pause(45_000);
    assert.equal((await browser.status(page)).badge, "…");
    browser.app.say(`approve ${browser.items.site}`);
    assert.equal(await browser.app.expect("FILLED"), `${request.id} ${browser.items.site}`);
    await browser.until(page, "✓");
    assert.deepEqual(fields(await page.form()), { username: "site@example.test", password: "site password" });
    await page.close();
  });

  test("one request waits at a time, and pressing again does not make another", async () => {
    const first = await browser.open("https://login.test/login?tab=first");
    const second = await browser.open("https://login.test/login?tab=second");
    await browser.press(first);
    const request = await asked(browser);
    // The same tab again: still the one request.
    await browser.press(first);
    await browser.app.quiet();
    // Another tab: turned away, and told why.
    await browser.press(second);
    await browser.until(second, "!", { says: /Another request is waiting in Open Secret Manager/ });
    await browser.app.quiet();

    browser.app.say(`approve ${browser.items.site}`);
    assert.equal(await browser.app.expect("FILLED"), `${request.id} ${browser.items.site}`);
    await browser.until(first, "✓");
    assert.deepEqual(fields(await first.form()), { username: "site@example.test", password: "site password" });
    assert.deepEqual(fields(await second.form()), EMPTY);
    await first.close();
    await second.close();
  });
});

describe("when the request cannot be decided", () => {
  test("a request the owner leaves alone expires", async () => {
    const browser = await start({ logins: [["site", "https://login.test/login"]], standIn: ["ask", "within=2"] });
    try {
      const page = await browser.open("https://login.test/login");
      await browser.press(page);
      const request = await asked(browser);
      assert.equal(await browser.app.expect("ENDED"), request.id);
      await browser.until(page, "!", { says: /ran out of time/ });
      assert.deepEqual(fields(await page.form()), EMPTY);
    } finally { await browser.close(); }
  });

  test("without the desktop app nothing is filled", async () => {
    const browser = await start({ standIn: null });
    try {
      const page = await browser.open("https://login.test/login");
      await browser.press(page);
      await browser.until(page, "!", { says: /Open Secret Manager is not running/ });
      assert.deepEqual(fields(await page.form()), EMPTY);
    } finally { await browser.close(); }
  });

  test("a browser that was not connected cannot start the host", async () => {
    const browser = await start({ logins: [["site", "https://login.test/login"]], registerHost: false });
    try {
      const page = await browser.open("https://login.test/login");
      await browser.press(page);
      await browser.until(page, "!", { says: /This browser is not connected to Open Secret Manager/ });
      await browser.app.quiet();
      assert.deepEqual(fields(await page.form()), EMPTY);
    } finally { await browser.close(); }
  });

  test("another extension is not let through to the host", async () => {
    const browser = await start({ logins: [["site", "https://login.test/login"]], forged: true });
    try {
      const page = await browser.open("https://login.test/login");
      // The same code under another extension's identity: the browser
      // refuses to start the host for it.
      await browser.press(page, { forged: true });
      await browser.until(page, "!", { forged: true, says: /not connected to Open Secret Manager/ });
      await browser.app.quiet();
      assert.deepEqual(fields(await page.form()), EMPTY);

      // The real one, in the same browser, still works.
      await browser.press(page);
      await asked(browser);
      browser.app.say(`approve ${browser.items.site}`);
      await browser.app.expect("FILLED");
      await browser.until(page, "✓");
      assert.deepEqual(fields(await page.form()), { username: "site@example.test", password: "site password" });
    } finally { await browser.close(); }
  });
});

describe("with a host that answers wrongly", () => {
  let browser;
  let tabs = 0;
  before(async () => { browser = await start({ fakeHost: true, standIn: null }); });
  after(() => browser?.close());

  /** Presses the button on a fresh page with the fake host told how to answer. */
  async function pressed(mode) {
    browser.plan(mode);
    tabs += 1;
    const page = await browser.open(`https://login.test/login?tab=${tabs}`);
    await browser.press(page);
    return page;
  }

  /** How many requests the fake host has been sent. */
  const asked = () => browser.hostLog().filter((line) => line.includes('"fill_request"')).length;
  /** Waits until the host has been sent a request more than `count`. */
  async function askedMoreThan(count) {
    for (const deadline = Date.now() + 90_000; asked() <= count; await pause(50)) {
      assert.ok(Date.now() < deadline, "the host was never sent the request");
    }
  }

  test("a right answer is filled once, however often it is repeated", async () => {
    const page = await pressed("twice");
    await browser.until(page, "✓");
    await pause(600);
    const form = await page.form();
    assert.deepEqual(fields(form), { username: "fake-user", password: "fake-password" });
    assert.deepEqual(form.events, ["input:username", "change:username", "input:password", "change:password"]);
    assert.equal(form.submitted, false);
    await page.close();
  });

  test("an answer for another tab, frame, document, or origin is not filled", async () => {
    for (const mode of ["other-tab", "other-frame", "other-document", "other-origin"]) {
      const page = await pressed(mode);
      await browser.until(page, "!", { says: /was not for this page\. Nothing was filled/ });
      assert.deepEqual(fields(await page.form()), EMPTY, mode);
      await page.close();
    }
  });

  test("an answer to a request never made, and a message that is not an answer, are ignored", async () => {
    for (const mode of ["other-request", "extra-field", "missing-field", "wrong-kind", "unknown-type"]) {
      const page = await pressed(mode);
      // The request keeps waiting until the fake host turns it down.
      await browser.until(page, "!", { says: /You denied this request/ });
      assert.deepEqual(fields(await page.form()), EMPTY, mode);
      await page.close();
    }
  });

  test("a host that ends without an answer, or sends bytes that are no message, fills nothing", async () => {
    const ended = await pressed("exit");
    await browser.until(ended, "!", { says: /connection to Open Secret Manager was lost/ });
    assert.deepEqual(fields(await ended.form()), EMPTY);
    await ended.close();

    // Chromium drops what it cannot read as a message and the request
    // stays unanswered; Firefox ends the connection. Neither fills.
    const garbled = await pressed("garbage");
    if (BROWSER === "firefox") {
      await browser.until(garbled, "!", { says: /connection to Open Secret Manager was lost/ });
    } else {
      await pause(1500);
      const status = await browser.status(garbled);
      assert.equal(status.badge, "…", JSON.stringify(status));
    }
    assert.deepEqual(fields(await garbled.form()), EMPTY);
    await garbled.close();
  });

  test("a reply that arrives after the tab moved on is not filled, even if the page hid its leaving", async (t) => {
    browser.plan("late");
    tabs += 1;
    const before = asked();
    const page = await browser.open(`https://login.test/sticky?tab=${tabs}`);
    await browser.press(page);
    await browser.until(page, "…");
    // The host has the request before the tab moves on.
    await askedMoreThan(before);
    // The tab now shows another document of the same site, and the page
    // kept the extension's script from hearing that it was left. Only then
    // does the host send the right reply.
    await page.goto("https://login.test/next");
    browser.letHostAnswer();
    // A browser that drops the document it left closes the script's
    // connection whatever the page does, which ended the request when the
    // tab moved on; the reply, if the host is still there to send it, meets
    // no request. Chromium always does that. Firefox may keep the document
    // and its connection: then the reply is stopped by asking the browser
    // which document the tab shows.
    let status;
    let stopped = false;
    for (const deadline = Date.now() + 4000; !stopped && Date.now() < deadline; await pause(100)) {
      status = await browser.status(page);
      assert.notEqual(status.badge, "✓", "the late reply was filled");
      stopped = status.badge === "!" && /The page changed before the login arrived\. Nothing was filled\./.test(status.title);
    }
    if (stopped) {
      assert.equal(BROWSER, "firefox");
      t.diagnostic("the left document was kept; the reply was stopped by asking which document the tab shows");
    } else {
      assert.deepEqual([status.badge, status.title.includes("\n")], ["", false], JSON.stringify(status));
      t.diagnostic("the left document was dropped; the request had ended when the reply came");
    }
    assert.deepEqual(fields(await page.form()), EMPTY);
    // Nor is it in the page that was left, should the browser show it again.
    await page.back();
    await pause(300);
    assert.deepEqual(fields(await page.form()), EMPTY);
    await page.close();
  });

  test("the extension asks for one page's origin, and withdraws when the page goes", async () => {
    const before = asked();
    const page = await pressed("silent");
    await browser.until(page, "…");
    await askedMoreThan(before);
    await page.goto("https://login.test/next");
    // What the host was sent for this page: the request, with nothing of
    // the vault and nothing chosen. Then the withdrawal: the message, or
    // the connection closed, which withdraws it just the same.
    const sentForThisPage = () => {
      const lines = browser.hostLog();
      const index = lines.findLastIndex((line) => line.includes('"fill_request"'));
      const request = JSON.parse(lines[index]);
      const after = lines.slice(index + 1);
      return { request, cancel: after.filter((line) => line !== "closed").map((line) => JSON.parse(line)).find((message) => message.requestId === request.requestId), closed: after.includes("closed") };
    };
    const deadline = Date.now() + 10_000;
    while (!(sentForThisPage().cancel || sentForThisPage().closed) && Date.now() < deadline) await pause(100);
    const { request, cancel, closed } = sentForThisPage();
    assert.deepEqual(Object.keys(request).sort(), ["documentId", "frameId", "origin", "requestId", "tabId", "type", "version"]);
    assert.deepEqual([request.version, request.frameId, request.origin], [1, 0, "https://login.test"]);
    if (cancel) assert.deepEqual(cancel, { type: "cancel", version: 1, requestId: request.requestId });
    else assert.ok(closed, "the request was neither withdrawn nor its connection closed");
    await pause(300);
    assert.equal((await browser.status(page)).badge, "");
    await page.close();
  });

  test("a sign-up page falls back seamlessly to fill_request v1 on an older desktop app", async () => {
    browser.plan("older-app");
    tabs += 1;
    const page = await browser.open(`https://login.test/signup?tab=${tabs}`);
    await browser.press(page);
    await browser.until(page, "✓");
    const form = await page.form();
    assert.equal(form.username, "fake-user");
    assert.equal(form.password, "fake-password");
    assert.equal(form.confirm, "fake-password");
    assert.equal(form.submitted, false);
    await page.close();
  });
});
