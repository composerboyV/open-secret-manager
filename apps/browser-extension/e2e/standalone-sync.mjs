// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Track 2 Phase T2-3 end-to-end test in a real browser against UNMODIFIED
// native `osm-peer` + `osm-relay --ws-listen`:
// loads the REAL built extension (`dist/chromium` or `dist/firefox`) bundled
// with `osm_wasm_vault_bg.wasm`, opts in to Tier 2 standalone mode in Options,
// joins a real native `osm-peer` vault as a non-voting Raft learner via an
// `OSM-PAIR1-` v2 away invitation + 6-digit SAS over PQ-mTLS (`X25519MLKEM768`)
// + `osm-relay --ws-listen`, receives hybrid `OSK2` (ML-KEM-768+X25519) epoch
// keys, syncs `"Desktop Synced Login"` from `osm-peer`, creates
// `"Browser Synced Entry"` in `vault.html` and syncs it back to `osm-peer`,
// verifies strictly non-voting membership (`voters=1`, `members=2`), verifies
// zero plaintext secret leakage in `chrome.storage.local`, removes the browser
// device from `osm-peer`, and verifies revocation detection on next Sync!
//
// Prerequisites:
//   RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=83886080' \
//     cargo build --target wasm32-unknown-unknown --profile wasm-release -p osm-wasm-vault --locked
//   wasm-bindgen --target web --out-dir target/wasm-vault-pkg-web \
//     target/wasm32-unknown-unknown/wasm-release/osm_wasm_vault.wasm
//   (cd apps/browser-extension && OSM_REQUIRE_WASM_VAULT=1 npm run build)
//   cargo build --locked -p osm-vault-peer --features relay-ws --bin osm-relay --bin osm-peer
//
// Run (from apps/browser-extension, with Node >= 22):
//   node --test e2e/standalone-sync.mjs
//   OSM_BROWSER=firefox node --test e2e/standalone-sync.mjs

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");
const BROWSER = process.env.OSM_BROWSER === "firefox" ? "firefox" : "chromium";

const CHROMIUM_EXTENSION_ID = "hjgekjgkjnakgmiopldddikdkcjhnmge";
const FIREFOX_EXTENSION_ID = "extension@opensecretmanager.org";
const PATIENCE_MS = 60_000;

const RELAY_BIN = path.join(repoRoot, "target/debug/osm-relay");
const PEER_BIN = path.join(repoRoot, "target/debug/osm-peer");
const EXT_DIR = path.resolve(here, "../dist", BROWSER);

function startable(program) {
  if (process.platform !== "darwin") return program;
  const name = path.basename(program);
  const folder = path.join(os.homedir(), "Library/Caches/OpenSecretManager-tests", name);
  const build = createHash("sha256").update(readFileSync(program)).digest("hex").slice(0, 16);
  const copy = path.join(folder, build, name);
  if (!existsSync(copy)) {
    mkdirSync(path.dirname(copy), { recursive: true });
    cpSync(program, `${copy}.partial`);
    chmodSync(`${copy}.partial`, 0o755);
    renameSync(`${copy}.partial`, copy);
  }
  for (const other of readdirSync(folder)) {
    if (other !== build) rmSync(path.join(folder, other), { recursive: true, force: true });
  }
  return copy;
}

function ensureArtifacts() {
  for (const required of [
    RELAY_BIN,
    PEER_BIN,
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

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function eventually(label, fn, timeoutMs = 30_000) {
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

function spawnLines(command, args, env = {}) {
  const child = spawn(command, args, {
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const lines = [];
  const stderr = [];
  let buf = "";
  const waiters = [];

  const notify = () => {
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const waiter = waiters[i];
      const idx = lines.findIndex((line) => line.startsWith(waiter.prefix));
      if (idx !== -1) {
        const [matched] = lines.splice(idx, 1);
        waiters.splice(i, 1);
        clearTimeout(waiter.timer);
        waiter.resolve(matched);
      }
    }
  };

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buf += chunk;
    for (;;) {
      const nl = buf.indexOf("\n");
      if (nl === -1) break;
      lines.push(buf.slice(0, nl).trim());
      buf = buf.slice(nl + 1);
    }
    notify();
  });
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => stderr.push(chunk));
  child.on("exit", (code, signal) => {
    for (const waiter of waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(
        new Error(
          `${path.basename(command)} exited (${code ?? signal}) before ${waiter.prefix}; stderr:\n${stderr.join("")}`,
        ),
      );
    }
  });

  return {
    child,
    send(line) { child.stdin.write(`${line}\n`); },
    expect(prefix, timeoutMs = PATIENCE_MS) {
      const existingIdx = lines.findIndex((line) => line.startsWith(prefix));
      if (existingIdx !== -1) return Promise.resolve(lines.splice(existingIdx, 1)[0]);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const pos = waiters.findIndex((w) => w.resolve === resolve);
          if (pos !== -1) waiters.splice(pos, 1);
          reject(
            new Error(
              `timed out waiting for ${path.basename(command)} line "${prefix}"; buffered=${JSON.stringify(lines)}; stderr=${stderr.join("")}`,
            ),
          );
        }, timeoutMs);
        waiters.push({ prefix, resolve, reject, timer });
      });
    },
    collectUntil(sentinel, timeoutMs = PATIENCE_MS) {
      return new Promise((resolve, reject) => {
        const collected = [];
        const pump = () => {
          while (lines.length > 0) {
            const next = lines.shift();
            if (next === sentinel) {
              clearTimeout(timer);
              resolve(collected);
              return true;
            }
            collected.push(next);
          }
          return false;
        };
        const timer = setTimeout(() => {
          reject(new Error(`timed out collecting until ${sentinel}; collected=${JSON.stringify(collected)}`));
        }, timeoutMs);
        if (pump()) return;
        const interval = setInterval(() => {
          if (pump()) clearInterval(interval);
        }, 40);
        child.once("exit", () => clearInterval(interval));
      });
    },
    kill() {
      try { child.kill("SIGKILL"); } catch { /* already dead */ }
    },
  };
}

async function launchBrowser({ home, closers }) {
  if (BROWSER === "chromium") {
    const { chromium } = await import("playwright");
    const profile = path.join(home, "chromium-profile");
    const extCopy = path.join(home, "ext-chromium");
    cpSync(EXT_DIR, extCopy, { recursive: true });
    const context = await chromium.launchPersistentContext(profile, {
      channel: "chromium",
      headless: true,
      ignoreHTTPSErrors: true,
      args: [
        "--lang=en-US",
        `--disable-extensions-except=${extCopy}`,
        `--load-extension=${extCopy}`,
        "--enable-unsafe-extension-debugging",
      ],
    });
    closers.push(() => context.close());

    const worker = () => eventually("Chromium service worker starts", () =>
      context.serviceWorkers().find((sw) => sw.url().startsWith(`chrome-extension://${CHROMIUM_EXTENSION_ID}/`)),
    );
    await eventually("Chromium extension listens", async () => (await worker()).evaluate(() => chrome.action.onClicked.hasListeners()));

    return {
      async dumpLocalStorage() {
        return (await worker()).evaluate(() => chrome.storage.local.get(null));
      },
      async enableStandaloneInOptions() {
        const page = await context.newPage();
        await page.goto(`chrome-extension://${CHROMIUM_EXTENSION_ID}/options.html`);
        await page.waitForSelector("#standalone-consent-panel:not([hidden])");
        await page.check("#standalone-consent-check");
        await page.click("#standalone-enable-btn");
        await eventually("standalone mode enabled", async () => {
          const hidden = await page.locator("#standalone-enabled-panel").evaluate((el) => el.hidden);
          return !hidden && await page.isChecked("#mode-standalone");
        });
        await page.close();
      },
      async openVault() {
        const page = await context.newPage();
        await page.goto(`chrome-extension://${CHROMIUM_EXTENSION_ID}/vault.html`);
        return {
          async startJoin(inviteCode, relayWsUrl, password) {
            await page.waitForSelector("#view-setup:not([hidden])");
            await page.fill("#join-code", inviteCode);
            await page.fill("#join-relay-ws", relayWsUrl);
            await page.fill("#join-password", password);
            await page.fill("#join-confirm", password);
            await page.click("#join-start-btn");
            return eventually("browser SAS displayed", async () => {
              const hidden = await page.locator("#join-sas-box").evaluate((el) => el.hidden);
              if (hidden) return null;
              const code = (await page.textContent("#join-sas-code"))?.trim();
              return /^\d{3} \d{3}$/.test(code ?? "") ? code : null;
            });
          },
          async confirmSasAndWaitUnlocked() {
            await page.click("#join-confirm-sas-btn");
            await eventually("browser unlocked after enrollment", async () => {
              const hidden = await page.locator("#view-unlocked").evaluate((el) => el.hidden);
              return !hidden;
            });
          },
          async waitForItemTitle(title) {
            await eventually(`item "${title}" visible`, async () => {
              const titles = await page.locator("#item-list .item-row-title").allTextContents();
              return titles.some((t) => t.includes(title));
            });
          },
          async addLogin({ title, username, password, url }) {
            await page.click("#tab-items");
            await page.click("#new-item-btn");
            await page.selectOption("#item-kind", "login");
            await page.fill("#item-title", title);
            await page.fill("#item-username", username);
            await page.fill("#item-password", password);
            await page.fill("#item-url", url);
            await page.click("#item-save-btn");
            await eventually(`login "${title}" saved`, async () => (await page.textContent("#detail-title")) === title);
          },
          async openSyncTab() {
            await page.click("#tab-sync");
            await page.waitForSelector("#sync-enrolled-body:not([hidden])");
          },
          async syncDeviceId() {
            return eventually("device ID in sync panel", async () =>
              page.locator("#sync-meta [data-device-id]").getAttribute("data-device-id"),
            );
          },
          async clickSyncNowAndWait() {
            await eventually("sync button ready", async () => !(await page.isDisabled("#sync-now-btn")));
            await page.click("#sync-now-btn");
            await eventually("sync completed", async () => {
              const txt = (await page.textContent("#sync-result-text"))?.trim() ?? "";
              return txt.length > 0 ? txt : null;
            });
            return (await page.textContent("#sync-result-text"))?.trim() ?? "";
          },
          async isRemovedBannerVisible() {
            const hidden = await page.locator("#sync-removed-banner").evaluate((el) => el.hidden);
            return !hidden;
          },
          async isSyncButtonDisabled() {
            return page.isDisabled("#sync-now-btn");
          },
          async lockAndUnlock(password) {
            await page.click("#lock-now-btn");
            await page.waitForSelector("#view-locked:not([hidden])");
            await page.fill("#unlock-password", password);
            await page.click("#unlock-submit");
            await page.waitForSelector("#view-unlocked:not([hidden])");
          },
          close: () => page.close(),
        };
      },
    };
  }

  // Headless Firefox (Selenium)
  const { Builder, By } = await import("selenium-webdriver");
  const firefox = (await import("selenium-webdriver/firefox.js")).default;
  const env = { ...process.env, HOME: home, CFFIXED_USER_HOME: home };
  delete env.XDG_DATA_HOME;
  const options = new firefox.Options()
    .setBinary(process.env.OSM_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox")
    .addArguments("-headless")
    .setAcceptInsecureCerts(true)
    .setPreference("intl.locale.requested", "en-US");
  const service = new firefox.ServiceBuilder().setEnvironment(env).addArguments("--allow-system-access");
  const driver = await new Builder().forBrowser("firefox").setFirefoxOptions(options).setFirefoxService(service).build();
  closers.push(() => driver.quit());

  await driver.installAddon(EXT_DIR, true);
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
    async enableStandaloneInOptions() {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/options.html`);
      await eventually("consent panel visible", () => driver.executeScript(
        "const el = document.getElementById('standalone-consent-panel'); return Boolean(el && !el.hidden);",
      ));
      await driver.findElement(By.id("standalone-consent-check")).click();
      await driver.findElement(By.id("standalone-enable-btn")).click();
      await eventually("standalone mode enabled", () => driver.executeScript(
        "const el = document.getElementById('standalone-enabled-panel'); return Boolean(el && !el.hidden && document.getElementById('mode-standalone').checked);",
      ));
      await driver.close();
      await driver.switchTo().window(firstWindow);
    },
    async openVault() {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/vault.html`);
      return {
        async startJoin(inviteCode, relayWsUrl, password) {
          await driver.switchTo().window(handle);
          await eventually("setup view visible", () => driver.executeScript(
            "const el = document.getElementById('view-setup'); return Boolean(el && !el.hidden);",
          ));
          await driver.findElement(By.id("join-code")).sendKeys(inviteCode);
          await driver.findElement(By.id("join-relay-ws")).sendKeys(relayWsUrl);
          await driver.findElement(By.id("join-password")).sendKeys(password);
          await driver.findElement(By.id("join-confirm")).sendKeys(password);
          await driver.findElement(By.id("join-start-btn")).click();
          return eventually("Firefox browser SAS displayed", () => driver.executeScript(`
            const box = document.getElementById('join-sas-box');
            if (!box || box.hidden) return null;
            const code = (document.getElementById('join-sas-code')?.textContent || '').trim();
            return /^\\d{3} \\d{3}$/.test(code) ? code : null;
          `));
        },
        async confirmSasAndWaitUnlocked() {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("join-confirm-sas-btn")).click();
          await eventually("Firefox browser unlocked", () => driver.executeScript(
            "const el = document.getElementById('view-unlocked'); return Boolean(el && !el.hidden);",
          ));
        },
        async waitForItemTitle(title) {
          await driver.switchTo().window(handle);
          await eventually(`Firefox item "${title}" visible`, () => driver.executeScript(
            "return [...document.querySelectorAll('#item-list .item-row-title')].some((el) => el.textContent.includes(arguments[0]));",
            title,
          ));
        },
        async addLogin({ title, username, password, url }) {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("tab-items")).click();
          await driver.findElement(By.id("new-item-btn")).click();
          await driver.executeScript("const s = document.getElementById('item-kind'); s.value = 'login'; s.dispatchEvent(new Event('change'));");
          await driver.findElement(By.id("item-title")).sendKeys(title);
          await driver.findElement(By.id("item-username")).sendKeys(username);
          await driver.findElement(By.id("item-password")).sendKeys(password);
          await driver.findElement(By.id("item-url")).sendKeys(url);
          await driver.findElement(By.id("item-save-btn")).click();
          await eventually(`Firefox login "${title}" saved`, () => driver.executeScript(
            "return document.getElementById('detail-title')?.textContent === arguments[0];",
            title,
          ));
        },
        async openSyncTab() {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("tab-sync")).click();
          await eventually("Firefox sync panel visible", () => driver.executeScript(
            "const el = document.getElementById('sync-enrolled-body'); return Boolean(el && !el.hidden);",
          ));
        },
        async syncDeviceId() {
          await driver.switchTo().window(handle);
          return eventually("Firefox device ID in sync panel", () => driver.executeScript(
            "return document.querySelector('#sync-meta [data-device-id]')?.getAttribute('data-device-id') || null;",
          ));
        },
        async clickSyncNowAndWait() {
          await driver.switchTo().window(handle);
          await eventually("Firefox sync button ready", () => driver.executeScript(
            "return !document.getElementById('sync-now-btn').disabled;",
          ));
          await driver.findElement(By.id("sync-now-btn")).click();
          return eventually("Firefox sync completed", () => driver.executeScript(
            "const t = (document.getElementById('sync-result-text')?.textContent || '').trim(); return t.length > 0 ? t : null;",
          ));
        },
        async isRemovedBannerVisible() {
          await driver.switchTo().window(handle);
          return driver.executeScript("const el = document.getElementById('sync-removed-banner'); return Boolean(el && !el.hidden);");
        },
        async isSyncButtonDisabled() {
          await driver.switchTo().window(handle);
          return driver.executeScript("return document.getElementById('sync-now-btn').disabled;");
        },
        async lockAndUnlock(password) {
          await driver.switchTo().window(handle);
          await driver.findElement(By.id("lock-now-btn")).click();
          await eventually("Firefox locked view", () => driver.executeScript(
            "const el = document.getElementById('view-locked'); return Boolean(el && !el.hidden);",
          ));
          await driver.findElement(By.id("unlock-password")).sendKeys(password);
          await driver.findElement(By.id("unlock-submit")).click();
          await eventually("Firefox unlocked again", () => driver.executeScript(
            "const el = document.getElementById('view-unlocked'); return Boolean(el && !el.hidden);",
          ));
        },
        async close() {
          await driver.switchTo().window(handle);
          await driver.close();
          await driver.switchTo().window(firstWindow);
        },
      };
    },
  };
}

describe(`Track 2 non-voting Raft learner E2E (${BROWSER}) against unmodified osm-peer`, () => {
  const closers = [];
  let home;
  let wsUrl;
  let peer;
  let browser;

  before(async () => {
    ensureArtifacts();
    home = mkdtempSync(path.join(os.tmpdir(), "osm-standalone-sync-e2e-"));
    closers.push(() => rmSync(home, { recursive: true, force: true }));

    // 1. Real osm-relay with --ws-listen
    const relayPort = await freePort();
    const wsPort = await freePort();
    const relayTcpAddr = `127.0.0.1:${relayPort}`;
    const relayWsAddr = `127.0.0.1:${wsPort}`;
    const relayData = path.join(home, "relay");
    mkdirSync(relayData, { recursive: true });
    const relayArgs = ["--print-code", "--ws-listen", relayWsAddr];
    if (BROWSER === "chromium") {
      relayArgs.push("--ws-allow-origin", `chrome-extension://${CHROMIUM_EXTENSION_ID}`);
    }
    relayArgs.push(relayData, relayTcpAddr, relayTcpAddr);
    const relay = spawnLines(startable(RELAY_BIN), relayArgs);
    closers.push(() => relay.kill());
    const relayCode = (await relay.expect("RELAY-CODE ")).slice("RELAY-CODE ".length).trim();
    wsUrl = `ws://${relayWsAddr}/osm-relay`;

    // 2. Unmodified native `osm-peer` vault + device connected to osm-relay
    const desktopDir = path.join(home, "desktop");
    mkdirSync(desktopDir, { recursive: true });
    const vaultPath = path.join(desktopDir, "desktop.osm");
    const peersPath = path.join(desktopDir, "peers.db");
    const controlPath = path.join(desktopDir, "control.db");
    const peerEnv = { OSM_PASSWORD: "desktop-e2e-password" };
    const peerBin = startable(PEER_BIN);
    execFileSync(peerBin, ["create", vaultPath], { env: { ...process.env, ...peerEnv }, stdio: "pipe" });

    peer = spawnLines(peerBin, ["device", vaultPath, peersPath, controlPath, "-"], peerEnv);
    closers.push(() => { peer.send("quit"); peer.kill(); });
    await peer.expect("READY ");
    peer.send("found");
    await peer.expect("FOUNDED");
    peer.send(`relay ${relayCode}`);
    await peer.expect("RELAY-CONNECTED");
    peer.send("add Desktop Synced Login");
    await peer.expect("ADDED");

    // 3. Real headless browser with built extension
    browser = await launchBrowser({ home, closers });
  });

  after(async () => {
    for (const closer of closers.reverse()) {
      try { await closer(); } catch { /* best effort */ }
    }
  });

  test("joins unmodified osm-peer as non-voting learner, syncs bidirectionally, keeps storage encrypted, and detects removal", async () => {
    const BROWSER_PASS = "browser-e2e-pass-999";
    const BROWSER_ITEM_PW = "BrowserSecret#42";

    await browser.enableStandaloneInOptions();
    const vaultPage = await browser.openVault();

    // 1. Desktop issues an away non-voting invitation.
    peer.send("invite without-vote away");
    const inviteCode = (await peer.expect("INVITE ")).slice("INVITE ".length).trim();
    assert.ok(inviteCode.startsWith("OSM-PAIR1-"), "expected OSM-PAIR1- invitation");

    // 2. Browser starts Pairing Wire v3 over PQ-mTLS + osm-relay --ws-listen.
    const browserSas = await vaultPage.startJoin(inviteCode, wsUrl, BROWSER_PASS);
    const desktopSas = (await peer.expect("SAS ")).slice("SAS ".length).trim();
    assert.equal(browserSas, desktopSas, "6-digit SAS must match between browser and osm-peer");

    // 3. Owner confirms on both devices -> live Raft learner catch-up + hybrid OSK2 grant!
    peer.send("y");
    await vaultPage.confirmSasAndWaitUnlocked();
    const enrolledLine = await peer.expect("ENROLLED ");
    const enrolledHex = enrolledLine.slice("ENROLLED ".length).trim();
    assert.match(enrolledHex, /^[0-9a-f]{32}$/);

    // 4. Initial Sync v2 pulls "Desktop Synced Login" into browser automatically!
    await vaultPage.waitForItemTitle("Desktop Synced Login");

    // 5. Browser creates a new login and pushes it back to unmodified osm-peer via Sync now!
    await vaultPage.addLogin({
      title: "Browser Synced Entry",
      username: "sync@example.test",
      password: BROWSER_ITEM_PW,
      url: "https://sync.example.test",
    });
    await vaultPage.openSyncTab();
    const uiDeviceId = await vaultPage.syncDeviceId();
    assert.equal(uiDeviceId, enrolledHex, "Sync tab must display matching enrolled device ID");

    const syncSummary = await vaultPage.clickSyncNowAndWait();
    assert.match(syncSummary, /Sync complete:/i, `unexpected sync summary: ${syncSummary}`);

    // Verify unmodified osm-peer received "Browser Synced Entry" and browser is non-voting!
    peer.send("list");
    const items = await peer.collectUntil("LISTED");
    assert.ok(items.includes("ITEM Desktop Synced Login"), `missing desktop item: ${JSON.stringify(items)}`);
    assert.ok(items.includes("ITEM Browser Synced Entry"), `missing browser item: ${JSON.stringify(items)}`);

    peer.send("status");
    const statusLine = await peer.expect("STATUS ");
    assert.match(statusLine, /\bmembers=2\b/, `expected 2 members: ${statusLine}`);
    assert.match(statusLine, /\bvoters=1\b/, `browser must remain non-voting: ${statusLine}`);

    // 6. Verify ZERO plaintext secrets in chrome.storage.local (including sealed transport/relay state).
    const storageDump = JSON.stringify(await browser.dumpLocalStorage());
    for (const secret of [
      BROWSER_PASS,
      BROWSER_ITEM_PW,
      "Desktop Synced Login",
      "Browser Synced Entry",
      "sync@example.test",
      inviteCode,
      "transport_seed",
      "relay_token",
    ]) {
      assert.equal(storageDump.includes(secret), false, `chrome.storage.local leaked "${secret}"`);
    }

    // 7. Desktop removes browser learner -> wait for epoch 2 rotation -> browser detects revocation on next Sync!
    peer.send(`remove ${enrolledHex}`);
    await peer.expect(`REMOVED ${enrolledHex}`);
    await peer.expect("EPOCH 2");

    const afterRemoveMsg = await vaultPage.clickSyncNowAndWait();
    assert.match(afterRemoveMsg, /removed/i, `expected removal notice, got: ${afterRemoveMsg}`);
    assert.equal(await vaultPage.isRemovedBannerVisible(), true, "removed banner must be visible");
    assert.equal(await vaultPage.isSyncButtonDisabled(), true, "Sync now must be disabled after removal");

    // 8. Lock & unlock persists the removed status safely inside encrypted_network_state.
    await vaultPage.lockAndUnlock(BROWSER_PASS);
    await vaultPage.openSyncTab();
    assert.equal(await vaultPage.isRemovedBannerVisible(), true, "removed status must persist across lock/unlock");
    assert.equal(await vaultPage.isSyncButtonDisabled(), true);

    await vaultPage.close();
  });
});
