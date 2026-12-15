// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Track 2 end-to-end test in a real browser with ZERO desktop app, ZERO native
// messaging host, ZERO phone, and ZERO relay:
// loads the REAL built extension (`dist/chromium` or `dist/firefox`) bundled
// with `osm_wasm_vault_bg.wasm`, opts in to Tier 2 standalone mode in Options,
// creates a real 64 MiB Argon2id standalone vault in `vault.html`, adds a login,
// card, and identity (with SSN), verifies zero plaintext leakage in
// `chrome.storage.local`, verifies Zero Standing Key unlock-and-wipe in the
// real toolbar `popup.html`, verifies exact-origin enforcement against an evil
// subdomain, fills card & non-secret identity (SSN excluded), downloads a real
// `.osmbackup` v4 file, wipes local storage, restores the `.osmbackup` with
// the `OSM-RK1-` recovery key and a new password, and fills again.
//
// Prerequisites:
//   RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=83886080' \
//     cargo build --target wasm32-unknown-unknown --profile wasm-release -p osm-wasm-vault --locked
//   wasm-bindgen --target web --out-dir target/wasm-vault-pkg-web \
//     target/wasm32-unknown-unknown/wasm-release/osm_wasm_vault.wasm
//   (cd apps/browser-extension && OSM_REQUIRE_WASM_VAULT=1 npm run build)
//
// Run (from apps/browser-extension, with Node >= 22):
//   node --test e2e/standalone-fill.mjs
//   OSM_BROWSER=firefox node --test e2e/standalone-fill.mjs

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const BROWSER = process.env.OSM_BROWSER === "firefox" ? "firefox" : "chromium";
const CHROMIUM_EXTENSION_ID = "hjgekjgkjnakgmiopldddikdkcjhnmge";
const FIREFOX_EXTENSION_ID = "extension@opensecretmanager.org";
const EXT_DIR = path.resolve(here, "../dist", BROWSER);

function ensureArtifacts() {
  for (const required of [
    path.join(EXT_DIR, "manifest.json"),
    path.join(EXT_DIR, "vault.html"),
    path.join(EXT_DIR, "vault.js"),
    path.join(EXT_DIR, "osm_wasm_vault_bg.wasm"),
  ]) {
    if (!existsSync(required)) {
      throw new Error(`missing E2E artifact: ${required}`);
    }
  }
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

async function eventually(label, fn, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 90));
  }
  throw new Error(`timed out waiting for ${label}${lastError ? `: ${lastError}` : ""}`);
}

const LOGIN_HTML = `<!doctype html><meta charset="utf-8"><title>Standalone Sign in</title>
<form id="login" action="/submitted" method="post">
  <input id="username" name="username" type="text" autocomplete="username">
  <input id="password" name="password" type="password" autocomplete="current-password">
  <button id="submit" type="submit">Sign in</button>
</form>
<script>
  window.seen = { events: [], submitted: false };
  for (const input of document.querySelectorAll("input")) {
    for (const kind of ["input", "change", "keydown"]) input.addEventListener(kind, () => window.seen.events.push(kind + ":" + input.id));
  }
  document.getElementById("login").addEventListener("submit", () => { window.seen.submitted = true; });
</script>`;

const CARD_HTML = `<!doctype html><meta charset="utf-8"><title>Standalone Checkout</title>
<form id="pay">
  <input id="cc-name" autocomplete="cc-name" placeholder="Name on card">
  <input id="cc-number" autocomplete="cc-number" inputmode="numeric" placeholder="Card number">
  <select id="cc-month" autocomplete="cc-exp-month"><option value="">MM</option>${Array.from({ length: 12 }, (_, i) => `<option>${String(i + 1).padStart(2, "0")}</option>`).join("")}</select>
  <select id="cc-year" autocomplete="cc-exp-year"><option value="">YYYY</option>${[2026, 2027, 2028, 2029, 2030, 2031].map((y) => `<option>${y}</option>`).join("")}</select>
  <input id="cc-code" autocomplete="cc-csc" inputmode="numeric" placeholder="CVC">
</form>`;

const IDENTITY_HTML = `<!doctype html><meta charset="utf-8"><title>Standalone Shipping</title>
<form id="shipping">
  <input id="id-name" autocomplete="name" placeholder="Full name">
  <input id="id-email" type="email" autocomplete="email" placeholder="Email">
  <input id="id-city" autocomplete="address-level2" placeholder="City">
  <input id="id-ssn" name="ssn" placeholder="Social security number">
</form>`;

const FORM_EXPR = `({
  username: document.getElementById("username").value,
  password: document.getElementById("password").value,
  events: window.seen.events,
  submitted: window.seen.submitted,
})`;

const CARD_EXPR = `({
  holder: document.getElementById("cc-name").value,
  number: document.getElementById("cc-number").value,
  month: document.getElementById("cc-month").value,
  year: document.getElementById("cc-year").value,
  code: document.getElementById("cc-code").value,
})`;

const IDENTITY_EXPR = `({
  name: document.getElementById("id-name").value,
  email: document.getElementById("id-email").value,
  city: document.getElementById("id-city").value,
  ssn: document.getElementById("id-ssn").value,
})`;

async function proxyForFirefox(securePort) {
  const proxy = http.createServer((_req, res) => { res.destroy(); });
  proxy.on("connect", (req, socket, head) => {
    const name = req.url.split(":")[0];
    if (!name.endsWith(".test")) { socket.destroy(); return; }
    const upstream = net.connect(securePort, "127.0.0.1", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
  });
  const sockets = new Set();
  proxy.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  const port = await listen(proxy);
  return { port, close() { for (const s of sockets) s.destroy(); proxy.close(); } };
}

async function launchBrowser({ home, downloadsDir, securePort, closers }) {
  if (BROWSER === "chromium") {
    const { chromium } = await import("playwright");
    const profile = path.join(home, "chromium-profile");
    const extCopy = path.join(home, "ext-chromium");
    cpSync(EXT_DIR, extCopy, { recursive: true });
    const context = await chromium.launchPersistentContext(profile, {
      channel: "chromium",
      headless: true,
      acceptDownloads: true,
      ignoreHTTPSErrors: true,
      args: [
        "--lang=en-US",
        `--disable-extensions-except=${extCopy}`,
        `--load-extension=${extCopy}`,
        "--enable-unsafe-extension-debugging",
        `--host-resolver-rules=MAP *.test 127.0.0.1:${securePort}`,
      ],
    });
    closers.push(() => context.close());

    const worker = () => eventually("Chromium service worker starts", () =>
      context.serviceWorkers().find((sw) => sw.url().startsWith(`chrome-extension://${CHROMIUM_EXTENSION_ID}/`)),
    );
    await eventually("Chromium extension listens", async () => (await worker()).evaluate(() => chrome.action.onClicked.hasListeners()));

    const cdpEval = async (session, expression) => {
      const res = await session.send("Runtime.evaluate", {
        expression,
        awaitPromise: true,
        returnByValue: true,
      });
      if (res.exceptionDetails) {
        throw new Error(`CDP eval error: ${res.exceptionDetails.text ?? JSON.stringify(res.exceptionDetails)}`);
      }
      return res.result?.value;
    };

    return {
      async dumpLocalStorage() {
        return (await worker()).evaluate(() => chrome.storage.local.get(null));
      },
      async openOptions() {
        const page = await context.newPage();
        await page.goto(`chrome-extension://${CHROMIUM_EXTENSION_ID}/options.html`);
        return {
          async enableStandaloneWithConsent() {
            await page.waitForSelector("#standalone-consent-panel:not([hidden])");
            assert.equal(await page.isDisabled("#standalone-enable-btn"), true, "enable button must start disabled before consent");
            await page.check("#standalone-consent-check");
            assert.equal(await page.isDisabled("#standalone-enable-btn"), false);
            await page.click("#standalone-enable-btn");
            await eventually("standalone mode enabled", async () => {
              const hidden = await page.locator("#standalone-enabled-panel").evaluate((el) => el.hidden);
              return !hidden && await page.isChecked("#mode-standalone");
            });
          },
          async wipeStandalone() {
            await page.waitForSelector("#standalone-wipe-btn:not([hidden])");
            await page.click("#standalone-wipe-btn");
            await page.waitForSelector("#standalone-wipe-confirm-btn");
            await page.click("#standalone-wipe-confirm-btn");
            await eventually("standalone wiped back to consent panel", async () => {
              const hidden = await page.locator("#standalone-consent-panel").evaluate((el) => el.hidden);
              return !hidden;
            });
          },
          close: () => page.close(),
        };
      },
      async openVault() {
        const page = await context.newPage();
        await page.goto(`chrome-extension://${CHROMIUM_EXTENSION_ID}/vault.html`);
        return {
          async createVault(password) {
            await page.waitForSelector("#view-setup:not([hidden])");
            await page.fill("#create-password", password);
            await page.fill("#create-confirm", password);
            await page.click("#create-submit");
            await eventually("recovery banner shown", async () => {
              const hidden = await page.locator("#recovery-banner").evaluate((el) => el.hidden);
              if (hidden) return null;
              const txt = (await page.textContent("#recovery-key-text"))?.trim();
              return txt?.startsWith("OSM-RK1-") ? txt : null;
            });
            const recoveryKey = (await page.textContent("#recovery-key-text")).trim();
            await page.check("#recovery-confirm-check");
            await page.click("#recovery-confirm-btn");
            await eventually("recovery banner hidden after confirm", async () =>
              page.locator("#recovery-banner").evaluate((el) => el.hidden),
            );
            return recoveryKey;
          },
          async addLogin({ title, username, password, url }) {
            await page.click("#new-item-btn");
            await page.selectOption("#item-kind", "login");
            await page.fill("#item-title", title);
            await page.fill("#item-username", username);
            await page.fill("#item-password", password);
            await page.fill("#item-url", url);
            await page.click("#item-save-btn");
            await eventually(`login ${title} saved`, async () =>
              (await page.textContent("#detail-title")) === title,
            );
          },
          async addCard({ title, holder, number, month, year, cvv }) {
            await page.click("#new-item-btn");
            await page.selectOption("#item-kind", "card");
            await page.fill("#item-title", title);
            await page.fill("#card-holder", holder);
            await page.fill("#card-number", number);
            await page.fill("#card-exp-month", month);
            await page.fill("#card-exp-year", year);
            await page.fill("#card-cvv", cvv);
            await page.click("#item-save-btn");
            await eventually(`card ${title} saved`, async () =>
              (await page.textContent("#detail-title")) === title,
            );
          },
          async addIdentity({ title, first, last, email, city, ssn }) {
            await page.click("#new-item-btn");
            await page.selectOption("#item-kind", "identity");
            await page.fill("#item-title", title);
            await page.fill("#id-first", first);
            await page.fill("#id-last", last);
            await page.fill("#id-email", email);
            await page.fill("#id-city", city);
            await page.fill("#id-ssn", ssn);
            await page.click("#item-save-btn");
            await eventually(`identity ${title} saved`, async () =>
              (await page.textContent("#detail-title")) === title,
            );
          },
          async exportBackupFile() {
            await page.click("#tab-backup");
            const [download] = await Promise.all([
              page.waitForEvent("download"),
              page.click("#export-backup-btn"),
            ]);
            const outPath = path.join(downloadsDir, download.suggestedFilename());
            await download.saveAs(outPath);
            return outPath;
          },
          async restoreBackup(filePath, recoveryKey, newPassword) {
            await page.waitForSelector("#view-setup:not([hidden])");
            await page.setInputFiles("#restore-file", filePath);
            await page.fill("#restore-recovery-key", recoveryKey);
            await page.fill("#restore-password", newPassword);
            await page.fill("#restore-confirm", newPassword);
            await page.click("#restore-submit");
            await eventually("restored items listed", async () => {
              const unlockedHidden = await page.locator("#view-unlocked").evaluate((el) => el.hidden);
              if (unlockedHidden) return null;
              const count = await page.locator("#item-list .item-row").count();
              return count >= 3 ? count : null;
            });
          },
          close: () => page.close(),
        };
      },
      async openPage(url) {
        const page = await context.newPage();
        await page.goto(url);
        return {
          raw: page,
          form: () => page.evaluate(`(${FORM_EXPR})`),
          card: () => page.evaluate(`(${CARD_EXPR})`),
          identity: () => page.evaluate(`(${IDENTITY_EXPR})`),
          close: () => page.close(),
        };
      },
      async pressPopup({ raw: page }) {
        await page.bringToFront();
        const browserCdp = await context.browser().newBrowserCDPSession();
        const { targetInfos } = await browserCdp.send("Target.getTargets", { filter: [{ type: "tab" }, { type: "page" }] });
        for (const t of targetInfos.filter((x) => x.url.includes("/popup.html"))) {
          try { await browserCdp.send("Target.closeTarget", { targetId: t.targetId }); } catch { /* gone */ }
        }
        const tab = targetInfos.find((t) => t.type === "tab" && t.url === page.url());
        assert.ok(tab, `expected tab for ${page.url()}`);
        await browserCdp.send("Extensions.triggerAction", { id: CHROMIUM_EXTENSION_ID, targetId: tab.targetId });

        const popupTarget = await eventually("Chromium popup.html target", async () => {
          const { targetInfos: infos } = await browserCdp.send("Target.getTargets", { filter: [{ type: "page" }, { type: "other" }] });
          return infos.find((t) => t.url.endsWith("/popup.html")) ?? null;
        });

        const popupPage = context.pages().find((p) => p.url().endsWith("/popup.html")) ?? null;

        if (popupPage) {
          await browserCdp.detach();
          return {
            async waitLocked() {
              return eventually("popup unlock panel visible", async () => {
                const state = await popupPage.locator("#standalone-section").getAttribute("data-vault-state");
                const pwVisible = await popupPage.locator("#standalone-password").isVisible();
                return state === "locked" && pwVisible ? state : null;
              });
            },
            async unlock(password) {
              await popupPage.fill("#standalone-password", password);
              await popupPage.click("#standalone-unlock-btn");
              await eventually("popup unlocked picker", async () => {
                const state = await popupPage.locator("#standalone-section").getAttribute("data-vault-state");
                const hidden = await popupPage.locator("#standalone-picker-panel").evaluate((el) => el.hidden);
                return state === "unlocked" && !hidden;
              });
            },
            async exactMatchCount() {
              return popupPage.locator("#standalone-exact-matches .item-btn").count();
            },
            async pickFirstItem() {
              await popupPage.locator("#standalone-picker-body .item-btn").first().click();
            },
            async waitWiped() {
              return eventually("popup wiped after fill", async () => {
                if (popupPage.isClosed()) return "closed";
                const state = await popupPage.locator("#standalone-section").getAttribute("data-vault-state");
                return state === "wiped" ? state : null;
              });
            },
            async close() {
              if (!popupPage.isClosed()) await popupPage.close().catch(() => {});
            },
          };
        }

        // Attach directly to the extension popup target via standard CDP Target.sendMessageToTarget.
        const { sessionId } = await browserCdp.send("Target.attachToTarget", { targetId: popupTarget.targetId, flatten: false });
        let nextCdpId = 1;
        const pendingCdp = new Map();
        const onMsg = (evt) => {
          if (evt.sessionId !== sessionId) return;
          const payload = JSON.parse(evt.message);
          if (payload.id && pendingCdp.has(payload.id)) {
            const { resolve, reject } = pendingCdp.get(payload.id);
            pendingCdp.delete(payload.id);
            if (payload.error) reject(new Error(payload.error.message ?? JSON.stringify(payload.error)));
            else resolve(payload.result);
          }
        };
        browserCdp.on("Target.receivedMessageFromTarget", onMsg);
        const sendPopup = (method, params = {}) => new Promise((resolve, reject) => {
          const id = nextCdpId++;
          pendingCdp.set(id, { resolve, reject });
          void browserCdp.send("Target.sendMessageToTarget", {
            sessionId,
            message: JSON.stringify({ id, method, params }),
          }).catch((err) => {
            pendingCdp.delete(id);
            reject(err);
          });
        });
        const evalPopup = async (expr) => {
          const res = await sendPopup("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
          if (res.exceptionDetails) throw new Error(res.exceptionDetails.text ?? "popup eval error");
          return res.result?.value;
        };
        return {
          async waitLocked() {
            return eventually("popup locked (CDP)", () => evalPopup(`(() => {
              const sec = document.getElementById("standalone-section");
              const up = document.getElementById("standalone-unlock-panel");
              return sec && up && !up.hidden && sec.dataset.vaultState === "locked" ? "locked" : null;
            })()`));
          },
          async unlock(password) {
            await evalPopup(`(() => {
              const input = document.getElementById("standalone-password");
              input.value = ${JSON.stringify(password)};
              document.getElementById("standalone-unlock-form").requestSubmit();
            })()`);
            await eventually("popup unlocked (CDP)", () => evalPopup(`(() => {
              const sec = document.getElementById("standalone-section");
              const p = document.getElementById("standalone-picker-panel");
              return sec && p && !p.hidden && sec.dataset.vaultState === "unlocked";
            })()`));
          },
          async exactMatchCount() {
            return evalPopup(`document.querySelectorAll("#standalone-exact-matches .item-btn").length`);
          },
          async pickFirstItem() {
            await evalPopup(`document.querySelector("#standalone-picker-body .item-btn").click()`);
          },
          async waitWiped() {
            return eventually("popup wiped (CDP)", async () => {
              try {
                const st = await evalPopup(`document.getElementById("standalone-section")?.dataset?.vaultState`);
                return st === "wiped" ? "wiped" : null;
              } catch {
                return "closed";
              }
            });
          },
          async close() {
            browserCdp.off("Target.receivedMessageFromTarget", onMsg);
            try { await browserCdp.send("Target.closeTarget", { targetId: popupTarget.targetId }); } catch { /* gone */ }
            await browserCdp.detach().catch(() => {});
          },
        };
      },
    };
  }

  // Headless Firefox (Selenium) with ZERO native host, ZERO desktop, ZERO relay.
  const { Builder, By } = await import("selenium-webdriver");
  const firefox = (await import("selenium-webdriver/firefox.js")).default;
  const proxy = await proxyForFirefox(securePort);
  closers.push(() => proxy.close());

  const env = { ...process.env, HOME: home, CFFIXED_USER_HOME: home };
  delete env.XDG_DATA_HOME;
  const options = new firefox.Options()
    .setBinary(process.env.OSM_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox")
    .addArguments("-headless")
    .setAcceptInsecureCerts(true)
    .setPreference("network.proxy.type", 1)
    .setPreference("network.proxy.http", "127.0.0.1")
    .setPreference("network.proxy.http_port", proxy.port)
    .setPreference("network.proxy.ssl", "127.0.0.1")
    .setPreference("network.proxy.ssl_port", proxy.port)
    .setPreference("network.proxy.no_proxies_on", "127.0.0.1, localhost")
    .setPreference("network.proxy.allow_hijacking_localhost", false)
    .setPreference("dom.security.https_first", false)
    .setPreference("dom.security.https_only_mode", false)
    .setPreference("browser.download.folderList", 2)
    .setPreference("browser.download.dir", downloadsDir)
    .setPreference("browser.download.useDownloadDir", true)
    .setPreference("browser.helperApps.neverAsk.saveToDisk", "application/octet-stream,application/json")
    .setPreference("intl.locale.requested", "en-US");
  const service = new firefox.ServiceBuilder().setEnvironment(env).addArguments("--allow-system-access");
  const driver = await new Builder().forBrowser("firefox").setFirefoxOptions(options).setFirefoxService(service).build();
  closers.push(() => driver.quit());

  await driver.installAddon(EXT_DIR, true);
  const ACTION = ".unified-extensions-item-action-button";
  const buttonId = `${FIREFOX_EXTENSION_ID.toLowerCase().replace(/[^a-z0-9_-]/g, "_")}-browser-action`;
  const inChrome = async (action) => {
    await driver.setContext(firefox.Context.CHROME);
    try { return await action(); } finally { await driver.setContext(firefox.Context.CONTENT); }
  };
  await eventually("Firefox extension toolbar button", () =>
    inChrome(() => driver.executeScript("return document.getElementById(arguments[0]) !== null;", buttonId)),
  );
  const mozHostname = await inChrome(() =>
    driver.executeScript("return WebExtensionPolicy.getByID(arguments[0]).mozExtensionHostname;", FIREFOX_EXTENSION_ID),
  );
  const firstWindow = await driver.getWindowHandle();

  // Helper: evaluate script inside Firefox's active OOP WebExtension popup `<browser>` via messageManager frame script.
  const evalInFirefoxPopup = async (fnBody, arg = null) => {
    const res = await eventually("Firefox popup browser eval", () => inChrome(() => driver.executeAsyncScript(`
      const fnBody = arguments[0];
      const arg = arguments[1];
      const done = arguments[arguments.length - 1];
      const browsers = [...document.querySelectorAll("browser.webextension-popup-browser, panel browser")];
      const match = browsers.find((b) => (b.currentURI?.spec || b.getAttribute("src") || "").endsWith("/popup.html"));
      if (!match || !match.messageManager) {
        done({ ready: false });
        return;
      }
      const topic = "osm-e2e-popup-" + Math.random().toString(36).slice(2);
      const mm = match.messageManager;
      const timer = setTimeout(() => {
        try { mm.removeMessageListener(topic, listener); } catch {}
        done({ ready: false, error: "frame script timeout" });
      }, 5000);
      const listener = {
        receiveMessage(msg) {
          clearTimeout(timer);
          try { mm.removeMessageListener(topic, listener); } catch {}
          done({ ready: true, ...msg.data });
        },
      };
      mm.addMessageListener(topic, listener);
      const script = "(function(){ try { const doc = content.document; const val = (function(document, arg){ " + fnBody + " })(doc, " + JSON.stringify(arg) + "); sendAsyncMessage(" + JSON.stringify(topic) + ", { ok: true, value: val === undefined ? null : val }); } catch (e) { sendAsyncMessage(" + JSON.stringify(topic) + ", { ok: false, error: String(e) }); } })();";
      mm.loadFrameScript("data:application/javascript," + encodeURIComponent(script), false);
    `, fnBody, arg)));
    if (!res.ok) throw new Error(`Firefox popup eval error: ${res.error}`);
    return res.value;
  };

  return {
    async dumpLocalStorage() {
      await driver.switchTo().newWindow("tab");
      const h = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/options.html`);
      const data = await driver.executeAsyncScript(`
        const done = arguments[arguments.length - 1];
        chrome.storage.local.get(null).then(done, (e) => done({ __err: String(e) }));
      `);
      await driver.switchTo().window(h);
      await driver.close();
      await driver.switchTo().window(firstWindow);
      return data;
    },
    async openOptions() {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/options.html`);
      return {
        async enableStandaloneWithConsent() {
          await driver.switchTo().window(handle);
          await eventually("consent panel visible", () => driver.executeScript(
            "const el = document.getElementById('standalone-consent-panel'); return Boolean(el && !el.hidden);",
          ));
          assert.equal(await driver.executeScript("return document.getElementById('standalone-enable-btn').disabled;"), true);
          await driver.findElement(By.id("standalone-consent-check")).click();
          assert.equal(await driver.executeScript("return document.getElementById('standalone-enable-btn').disabled;"), false);
          await driver.findElement(By.id("standalone-enable-btn")).click();
          await eventually("standalone mode enabled", () => driver.executeScript(
            "const el = document.getElementById('standalone-enabled-panel'); return Boolean(el && !el.hidden && document.getElementById('mode-standalone').checked);",
          ));
        },
        async wipeStandalone() {
          await driver.switchTo().window(handle);
          await eventually("wipe button visible", () => driver.executeScript(
            "const el = document.getElementById('standalone-enabled-panel'); return Boolean(el && !el.hidden);",
          ));
          await driver.findElement(By.id("standalone-wipe-btn")).click();
          await driver.findElement(By.id("standalone-wipe-confirm-btn")).click();
          await eventually("consent panel back after wipe", () => driver.executeScript(
            "const el = document.getElementById('standalone-consent-panel'); return Boolean(el && !el.hidden);",
          ));
        },
        async close() {
          await driver.switchTo().window(handle);
          await driver.close();
          await driver.switchTo().window(firstWindow);
        },
      };
    },
    async openVault() {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/vault.html`);
      const fillById = async (id, val) => {
        const el = await driver.findElement(By.id(id));
        await el.clear();
        await el.sendKeys(val);
      };
      return {
        async createVault(password) {
          await driver.switchTo().window(handle);
          await eventually("setup view visible", () => driver.executeScript(
            "const el = document.getElementById('view-setup'); return Boolean(el && !el.hidden);",
          ));
          await fillById("create-password", password);
          await fillById("create-confirm", password);
          await driver.findElement(By.id("create-submit")).click();
          const recoveryKey = await eventually("recovery key shown", () => driver.executeScript(`
            const b = document.getElementById('recovery-banner');
            if (!b || b.hidden) return null;
            const txt = (document.getElementById('recovery-key-text').textContent || '').trim();
            return txt.startsWith('OSM-RK1-') ? txt : null;
          `));
          await driver.findElement(By.id("recovery-confirm-check")).click();
          await driver.findElement(By.id("recovery-confirm-btn")).click();
          await eventually("recovery banner hidden", () => driver.executeScript("return document.getElementById('recovery-banner').hidden;"));
          return recoveryKey;
        },
        async addLogin({ title, username, password, url }) {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("new-item-btn")).click();
          await driver.executeScript("const s = document.getElementById('item-kind'); s.value = 'login'; s.dispatchEvent(new Event('change'));");
          await fillById("item-title", title);
          await fillById("item-username", username);
          await fillById("item-password", password);
          await fillById("item-url", url);
          await driver.findElement(By.id("item-save-btn")).click();
          await eventually(`login ${title} saved`, () => driver.executeScript("return document.getElementById('detail-title').textContent === arguments[0];", title));
        },
        async addCard({ title, holder, number, month, year, cvv }) {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("new-item-btn")).click();
          await driver.executeScript("const s = document.getElementById('item-kind'); s.value = 'card'; s.dispatchEvent(new Event('change'));");
          await fillById("item-title", title);
          await fillById("card-holder", holder);
          await fillById("card-number", number);
          await fillById("card-exp-month", month);
          await fillById("card-exp-year", year);
          await fillById("card-cvv", cvv);
          await driver.findElement(By.id("item-save-btn")).click();
          await eventually(`card ${title} saved`, () => driver.executeScript("return document.getElementById('detail-title').textContent === arguments[0];", title));
        },
        async addIdentity({ title, first, last, email, city, ssn }) {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("new-item-btn")).click();
          await driver.executeScript("const s = document.getElementById('item-kind'); s.value = 'identity'; s.dispatchEvent(new Event('change'));");
          await fillById("item-title", title);
          await fillById("id-first", first);
          await fillById("id-last", last);
          await fillById("id-email", email);
          await fillById("id-city", city);
          await fillById("id-ssn", ssn);
          await driver.findElement(By.id("item-save-btn")).click();
          await eventually(`identity ${title} saved`, () => driver.executeScript("return document.getElementById('detail-title').textContent === arguments[0];", title));
        },
        async exportBackupFile() {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("tab-backup")).click();
          await driver.findElement(By.id("export-backup-btn")).click();
          return eventually("downloaded .osmbackup file", () => {
            const files = readdirSync(downloadsDir).filter((f) => f.endsWith(".osmbackup"));
            if (files.length === 0) return null;
            const full = path.join(downloadsDir, files[0]);
            return readFileSync(full).length > 0 ? full : null;
          });
        },
        async restoreBackup(filePath, recoveryKey, newPassword) {
          await driver.switchTo().window(handle);
          await eventually("setup view visible", () => driver.executeScript(
            "const el = document.getElementById('view-setup'); return Boolean(el && !el.hidden);",
          ));
          await driver.findElement(By.id("restore-file")).sendKeys(filePath);
          await fillById("restore-recovery-key", recoveryKey);
          await fillById("restore-password", newPassword);
          await fillById("restore-confirm", newPassword);
          await driver.findElement(By.id("restore-submit")).click();
          await eventually("restored items listed", () => driver.executeScript(`
            const u = document.getElementById('view-unlocked');
            if (!u || u.hidden) return null;
            const count = document.querySelectorAll('#item-list .item-row').length;
            return count >= 3 ? count : null;
          `));
        },
        async close() {
          await driver.switchTo().window(handle);
          await driver.close();
          await driver.switchTo().window(firstWindow);
        },
      };
    },
    async openPage(url) {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(url);
      return {
        handle,
        async form() { await driver.switchTo().window(handle); return driver.executeScript(`return ${FORM_EXPR};`); },
        async card() { await driver.switchTo().window(handle); return driver.executeScript(`return ${CARD_EXPR};`); },
        async identity() { await driver.switchTo().window(handle); return driver.executeScript(`return ${IDENTITY_EXPR};`); },
        async close() { await driver.switchTo().window(handle); await driver.close(); await driver.switchTo().window(firstWindow); },
      };
    },
    async pressPopup({ handle }) {
      await driver.switchTo().window(handle);
      await inChrome(async () => {
        await driver.executeScript("for (const panel of document.querySelectorAll('panel[panelopen=\"true\"], #customizationui-widget-panel')) { if (panel.state && panel.state !== 'closed') panel.hidePopup(); }");
      });
      await eventually("earlier popup closed", () => inChrome(() => driver.executeScript(
        "return [...document.querySelectorAll('panel[panelopen=\"true\"], #customizationui-widget-panel')].every((p) => !p.state || p.state === 'closed');",
      )));
      await inChrome(async () => {
        await driver.findElement(By.css(`#${buttonId} ${ACTION}`)).click();
      });

      return {
        async waitLocked() {
          return eventually("Firefox popup locked", () => evalInFirefoxPopup(`
            const sec = document.getElementById("standalone-section");
            const up = document.getElementById("standalone-unlock-panel");
            return sec && up && !up.hidden && sec.dataset.vaultState === "locked" ? "locked" : null;
          `));
        },
        async unlock(password) {
          await evalInFirefoxPopup(`
            const input = document.getElementById("standalone-password");
            input.value = arg;
            document.getElementById("standalone-unlock-form").requestSubmit();
          `, password);
          await eventually("Firefox popup unlocked", () => evalInFirefoxPopup(`
            const sec = document.getElementById("standalone-section");
            const p = document.getElementById("standalone-picker-panel");
            return Boolean(sec && p && !p.hidden && sec.dataset.vaultState === "unlocked");
          `));
        },
        async exactMatchCount() {
          return evalInFirefoxPopup(`return document.querySelectorAll("#standalone-exact-matches .item-btn").length;`);
        },
        async pickFirstItem() {
          await evalInFirefoxPopup(`document.querySelector("#standalone-picker-body .item-btn").click();`);
        },
        async waitWiped() {
          return eventually("Firefox popup wiped", async () => {
            try {
              const st = await evalInFirefoxPopup(`return document.getElementById("standalone-section")?.dataset?.vaultState || null;`);
              return st === "wiped" ? "wiped" : null;
            } catch {
              return "closed";
            }
          });
        },
        async close() {
          await inChrome(async () => {
            await driver.executeScript("for (const panel of document.querySelectorAll('panel[panelopen=\"true\"], #customizationui-widget-panel')) { if (panel.state && panel.state !== 'closed') panel.hidePopup(); }");
          }).catch(() => {});
        },
      };
    },
  };
}

describe(`Track 2 standalone vault E2E with zero desktop/phone/relay (${BROWSER})`, () => {
  const closers = [];
  let home;
  let downloadsDir;
  let browser;

  before(async () => {
    ensureArtifacts();
    home = mkdtempSync("/tmp/osm-t2-");
    downloadsDir = path.join(home, "downloads");
    mkdirSync(downloadsDir, { recursive: true });
    closers.push(() => {
      if (process.platform === "darwin") execFileSync("chmod", ["-RN", home], { stdio: "ignore" });
      rmSync(home, { recursive: true, force: true });
    });

    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
      "-subj", "/CN=standalone.test",
      "-addext", "subjectAltName=DNS:standalone.test,DNS:evil.standalone.test",
      "-keyout", path.join(home, "key.pem"),
      "-out", path.join(home, "cert.pem"),
    ], { stdio: "ignore" });

    const secure = https.createServer(
      { key: readFileSync(path.join(home, "key.pem")), cert: readFileSync(path.join(home, "cert.pem")) },
      (req, res) => {
        const pathname = new URL(req.url, "https://standalone.test").pathname;
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        if (pathname === "/card") res.end(CARD_HTML);
        else if (pathname === "/identity") res.end(IDENTITY_HTML);
        else res.end(LOGIN_HTML);
      },
    );
    const securePort = await listen(secure);
    closers.push(() => { secure.closeAllConnections?.(); secure.close(); });

    browser = await launchBrowser({ home, downloadsDir, securePort, closers });
  });

  after(async () => {
    for (const closer of closers.reverse()) {
      try { await closer(); } catch { /* best effort */ }
    }
  });

  test("Tier 2 opt-in, Zero Standing Key fill, exact-origin guard, card/identity, and .osmbackup v4 restore", async () => {
    const MASTER_PW = "BrowserStandalonePass!2026";
    const RESTORED_PW = "RestoredBrowserPass!9999";
    const LOGIN_SECRET = "STANDALONE-ULTRA-SECRET-77!";
    const CARD_NUMBER = "4242424242424242";
    const CARD_CVV = "777";
    const IDENTITY_SSN = "999-88-7777-TOP-SECRET";

    // 1. Explicit Tier 2 opt-in consent in Options.
    const opts = await browser.openOptions();
    await opts.enableStandaloneWithConsent();
    await opts.close();

    // 2. Create standalone vault in vault.html, add login/card/identity, export .osmbackup v4.
    const vaultPage = await browser.openVault();
    const recoveryKey = await vaultPage.createVault(MASTER_PW);
    assert.ok(recoveryKey.startsWith("OSM-RK1-"));

    await vaultPage.addLogin({
      title: "Standalone Bank",
      username: "alice@standalone.test",
      password: LOGIN_SECRET,
      url: "https://standalone.test/login",
    });
    await vaultPage.addCard({
      title: "Travel Visa",
      holder: "Alice Kim",
      number: "4242 4242 4242 4242",
      month: "08",
      year: "2030",
      cvv: CARD_CVV,
    });
    await vaultPage.addIdentity({
      title: "Home Profile",
      first: "Alice",
      last: "Kim",
      email: "alice@standalone.test",
      city: "Seoul",
      ssn: IDENTITY_SSN,
    });

    const backupFilePath = await vaultPage.exportBackupFile();
    assert.ok(existsSync(backupFilePath), "exported .osmbackup exists");
    await vaultPage.close();

    // 3. Verify zero plaintext leakage in chrome.storage.local!
    const rawStorage = JSON.stringify(await browser.dumpLocalStorage());
    for (const secret of [MASTER_PW, LOGIN_SECRET, CARD_NUMBER, IDENTITY_SSN, "Standalone Bank"]) {
      assert.equal(rawStorage.includes(secret), false, `chrome.storage.local leaked plaintext: ${secret}`);
    }

    // 4. Zero Standing Key login fill on https://standalone.test/login.
    const loginTab = await browser.openPage("https://standalone.test/login");
    const popup1 = await browser.pressPopup(loginTab);
    assert.equal(await popup1.waitLocked(), "locked", "popup must start locked (Zero Standing Key)");
    await popup1.unlock(MASTER_PW);
    assert.equal(await popup1.exactMatchCount(), 1);
    await popup1.pickFirstItem();
    await popup1.waitWiped();

    await eventually("login filled into page", async () => {
      const f = await loginTab.form();
      return f.username === "alice@standalone.test" && f.password === LOGIN_SECRET;
    });
    const filled = await loginTab.form();
    assert.equal(filled.submitted, false);
    assert.deepEqual(filled.events, ["input:username", "change:username", "input:password", "change:password"]);
    await popup1.close();
    await loginTab.close();

    // 5. Re-open on a fresh login tab -> prove Zero Standing Key (starts LOCKED again!).
    const loginTab2 = await browser.openPage("https://standalone.test/login");
    const popup2 = await browser.pressPopup(loginTab2);
    assert.equal(await popup2.waitLocked(), "locked", "subsequent popup must start locked again");
    await popup2.close();
    await loginTab2.close();

    // 6. Exact-origin guard: https://evil.standalone.test/login gets ZERO default login matches!
    const evilTab = await browser.openPage("https://evil.standalone.test/login");
    const evilPopup = await browser.pressPopup(evilTab);
    assert.equal(await evilPopup.waitLocked(), "locked");
    await evilPopup.unlock(MASTER_PW);
    assert.equal(await evilPopup.exactMatchCount(), 0, "evil subdomain must receive zero exact-origin logins");
    await evilPopup.close();
    const evilForm = await evilTab.form();
    assert.deepEqual([evilForm.username, evilForm.password], ["", ""]);
    await evilTab.close();

    // 7. Payment card fill.
    const cardTab = await browser.openPage("https://standalone.test/card");
    const cardPopup = await browser.pressPopup(cardTab);
    await cardPopup.waitLocked();
    await cardPopup.unlock(MASTER_PW);
    await cardPopup.pickFirstItem();
    await cardPopup.waitWiped();
    await eventually("card filled", async () => (await cardTab.card()).number === CARD_NUMBER);
    const cardFilled = await cardTab.card();
    assert.equal(cardFilled.holder, "Alice Kim");
    assert.equal(cardFilled.month, "08");
    assert.equal(cardFilled.year, "2030");
    assert.equal(cardFilled.code, CARD_CVV);
    await cardPopup.close();
    await cardTab.close();

    // 8. Non-secret identity fill (SSN MUST stay empty!).
    const idTab = await browser.openPage("https://standalone.test/identity");
    const idPopup = await browser.pressPopup(idTab);
    await idPopup.waitLocked();
    await idPopup.unlock(MASTER_PW);
    await idPopup.pickFirstItem();
    await idPopup.waitWiped();
    await eventually("identity filled", async () => (await idTab.identity()).email === "alice@standalone.test");
    const idFilled = await idTab.identity();
    assert.equal(idFilled.name, "Alice Kim");
    assert.equal(idFilled.city, "Seoul");
    assert.equal(idFilled.ssn, "", "SSN must never be autofilled");
    await idPopup.close();
    await idTab.close();

    // 9. Wipe local standalone vault in Options, re-enable, restore `.osmbackup` v4 with new password, and fill!
    const opts2 = await browser.openOptions();
    await opts2.wipeStandalone();
    const afterWipe = await browser.dumpLocalStorage();
    assert.equal("osmStandaloneVault" in afterWipe, false, "vault snapshot must be wiped from chrome.storage.local");
    await opts2.enableStandaloneWithConsent();
    await opts2.close();

    const restoreVaultPage = await browser.openVault();
    await restoreVaultPage.restoreBackup(backupFilePath, recoveryKey, RESTORED_PW);
    await restoreVaultPage.close();

    const loginTab3 = await browser.openPage("https://standalone.test/login");
    const popup3 = await browser.pressPopup(loginTab3);
    await popup3.waitLocked();
    await popup3.unlock(RESTORED_PW);
    await popup3.pickFirstItem();
    await popup3.waitWiped();
    await eventually("restored login filled", async () => {
      const f = await loginTab3.form();
      return f.username === "alice@standalone.test" && f.password === LOGIN_SECRET;
    });
    await popup3.close();
    await loginTab3.close();

    console.log(`[Track2 ${BROWSER}] standalone opt-in + ZSK fill + exact-origin guard + card + identity(no-SSN) + .osmbackup v4 restore PASSED`);
  });
});
