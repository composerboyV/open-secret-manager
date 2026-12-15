// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Track 1 end-to-end test in a real browser with ZERO native messaging host:
// loads the REAL built extension (`dist/chromium` or `dist/firefox`) without
// registering `osm-native-host`, pairs it with a real `osm_mobile::Device`
// (`osm-remote-device`) via `options.html` (`OSM-BROWSER1-` + 6-digit SAS over
// `osm-relay --ws-listen` with `X25519MLKEM768` pinned mTLS 1.3), fills a real
// HTTPS login page (`https://login.test/login`), verifies revocation blocks
// subsequent fills immediately, and verifies no secret material leaks into
// Options DOM.
//
// Prerequisites:
//   RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=4194304' \
//     cargo build --target wasm32-unknown-unknown --profile wasm-release -p osm-wasm-bridge --locked
//   wasm-bindgen --target web --out-dir target/wasm-pkg-web \
//     target/wasm32-unknown-unknown/wasm-release/osm_wasm_bridge.wasm
//   (cd apps/browser-extension && OSM_REQUIRE_WASM=1 npm run build)
//   cargo build --locked -p osm-vault-peer --features relay-ws --bin osm-relay
//   cargo build --locked -p osm-mobile --example osm-remote-device
//
// Run (from apps/browser-extension, with Node >= 22):
//   node --test e2e/remote-fill.mjs
//   OSM_BROWSER=firefox node --test e2e/remote-fill.mjs

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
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
const DEVICE_BIN = path.join(repoRoot, "target/debug/examples/osm-remote-device");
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
    DEVICE_BIN,
    path.join(EXT_DIR, "manifest.json"),
    path.join(EXT_DIR, "osm_wasm_bridge_bg.wasm"),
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

async function eventually(label, fn, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 80));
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
      waiter.reject(new Error(`${path.basename(command)} exited (${code ?? signal}) before ${waiter.prefix}; stderr:\n${stderr.join("")}`));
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
          const idx = waiters.findIndex((w) => w.resolve === resolve);
          if (idx !== -1) waiters.splice(idx, 1);
          reject(new Error(`timed out waiting for "${prefix}" from ${path.basename(command)}; stderr:\n${stderr.join("")}`));
        }, timeoutMs);
        waiters.push({ prefix, resolve, reject, timer });
      });
    },
    kill() {
      try { child.kill("SIGTERM"); } catch { /* already gone */ }
    },
  };
}

const LOGIN_HTML = `<!doctype html><meta charset="utf-8"><title>Remote Sign in</title>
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

const FORM_EXPR = `({
  username: document.getElementById("username").value,
  password: document.getElementById("password").value,
  events: window.seen.events,
  submitted: window.seen.submitted,
  address: location.href,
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

async function launchBrowser({ home, securePort, closers }) {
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
        `--host-resolver-rules=MAP *.test 127.0.0.1:${securePort}`,
      ],
    });
    closers.push(() => context.close());

    const worker = () => eventually("Chromium service worker starts", () =>
      context.serviceWorkers().find((sw) => sw.url().startsWith(`chrome-extension://${CHROMIUM_EXTENSION_ID}/`)),
    );
    await eventually("Chromium extension listens", async () => (await worker()).evaluate(() => chrome.action.onClicked.hasListeners()));

    return {
      expectedBrowserName: "Chromium",
      expectedKind: "chromium",
      async openOptions() {
        const page = await context.newPage();
        await page.goto(`chrome-extension://${CHROMIUM_EXTENSION_ID}/options.html`);
        return {
          async fillPairing(code, label) {
            await page.waitForSelector("#remote-link-code:not([hidden])");
            await page.fill("#remote-link-code", code);
            await page.fill("#remote-browser-name", label);
            await page.click("#remote-pair-btn");
          },
          async waitSas() {
            return eventually("SAS code in Chromium Options", async () => {
              const hidden = await page.locator("#remote-sas-box").evaluate((el) => el.hidden);
              if (hidden) return null;
              return page.locator("#remote-sas-code").getAttribute("data-sas");
            });
          },
          async waitPaired() {
            await eventually("Paired card in Chromium Options", async () => {
              const hidden = await page.locator("#remote-paired-panel").evaluate((el) => el.hidden);
              return !hidden;
            });
            return {
              deviceLabel: await page.textContent("#remote-device-label"),
              meta: await page.textContent("#remote-paired-meta"),
              remoteChecked: await page.isChecked("#mode-remote"),
              html: await page.content(),
            };
          },
          async close() { await page.close(); },
        };
      },
      async openLogin(url) {
        const page = await context.newPage();
        await page.goto(url);
        return {
          raw: page,
          form: () => page.evaluate(`(${FORM_EXPR})`),
          close: () => page.close(),
        };
      },
      async press({ raw: page }) {
        await page.bringToFront();
        const session = await context.browser().newBrowserCDPSession();
        const { targetInfos } = await session.send("Target.getTargets", { filter: [{ type: "tab" }, { type: "page" }] });
        const popups = targetInfos.filter((t) => t.url.endsWith("/popup.html"));
        for (const p of popups) {
          try { await session.send("Target.closeTarget", { targetId: p.targetId }); } catch { /* already gone */ }
        }
        const tabs = targetInfos.filter((t) => t.type === "tab" && t.url === page.url());
        assert.equal(tabs.length, 1, `expected 1 tab at ${page.url()}, found ${tabs.length}`);
        await session.send("Extensions.triggerAction", { id: CHROMIUM_EXTENSION_ID, targetId: tabs[0].targetId });
        await session.detach();
      },
      async status() {
        return (await worker()).evaluate(async () => {
          const tabs = await chrome.tabs.query({});
          const active = tabs.find((t) => t.active && t.url?.startsWith("https://")) ?? tabs.find((t) => t.active);
          if (!active?.id) return { badge: "", title: "", tabs: tabs.map((t) => ({ id: t.id, active: t.active, url: t.url })) };
          return {
            badge: await chrome.action.getBadgeText({ tabId: active.id }),
            title: await chrome.action.getTitle({ tabId: active.id }),
          };
        });
      },
    };
  }

  // Headless Firefox (Selenium) with ZERO native messaging host registered.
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

  return {
    expectedBrowserName: "Firefox",
    expectedKind: "firefox",
    async openOptions() {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(`moz-extension://${mozHostname}/options.html`);
      return {
        async fillPairing(code, label) {
          await driver.switchTo().window(handle);
          await eventually("remote-link-code visible", () =>
            driver.executeScript("const el = document.getElementById('remote-link-code'); return el && !el.closest('form').hidden;"),
          );
          const codeEl = await driver.findElement(By.id("remote-link-code"));
          await codeEl.clear();
          await codeEl.sendKeys(code);
          const nameEl = await driver.findElement(By.id("remote-browser-name"));
          await nameEl.clear();
          await nameEl.sendKeys(label);
          await driver.findElement(By.id("remote-pair-btn")).click();
        },
        async waitSas() {
          await driver.switchTo().window(handle);
          return eventually("SAS code in Firefox Options", () =>
            driver.executeScript(
              "const box = document.getElementById('remote-sas-box'); if (!box || box.hidden) return null; return document.getElementById('remote-sas-code').getAttribute('data-sas');",
            ),
          );
        },
        async waitPaired() {
          await driver.switchTo().window(handle);
          await eventually("Paired card in Firefox Options", () =>
            driver.executeScript("const el = document.getElementById('remote-paired-panel'); return Boolean(el && !el.hidden);"),
          );
          return driver.executeScript(`return {
            deviceLabel: document.getElementById('remote-device-label').textContent,
            meta: document.getElementById('remote-paired-meta').textContent,
            remoteChecked: document.getElementById('mode-remote').checked,
            html: document.documentElement.outerHTML,
          };`);
        },
        async close() {
          await driver.switchTo().window(handle);
          await driver.close();
          await driver.switchTo().window(firstWindow);
        },
      };
    },
    async openLogin(url) {
      await driver.switchTo().newWindow("tab");
      const handle = await driver.getWindowHandle();
      await driver.get(url);
      return {
        handle,
        async form() {
          await driver.switchTo().window(handle);
          return driver.executeScript(`return ${FORM_EXPR};`);
        },
        async close() {
          await driver.switchTo().window(handle);
          await driver.close();
          await driver.switchTo().window(firstWindow);
        },
      };
    },
    async press({ handle }) {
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
    },
    async status({ handle }) {
      await driver.switchTo().window(handle);
      return inChrome(() => driver.executeScript(
        "const node = document.querySelector(arguments[0]); return { badge: node.getAttribute('badge') || '', title: node.getAttribute('tooltiptext') || '' };",
        `#${buttonId} ${ACTION}`,
      ));
    },
  };
}

describe(`Track 1 remote fill E2E without native host (${BROWSER})`, () => {
  const closers = [];
  let home;
  let device;
  let loginId;
  let browser;

  before(async () => {
    ensureArtifacts();
    home = mkdtempSync("/tmp/osm-t1-");
    closers.push(() => {
      if (process.platform === "darwin") execFileSync("chmod", ["-RN", home], { stdio: "ignore" });
      rmSync(home, { recursive: true, force: true });
    });

    // 1. HTTPS test server for https://login.test/login
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
      "-subj", "/CN=login.test",
      "-addext", "subjectAltName=DNS:login.test",
      "-keyout", path.join(home, "key.pem"),
      "-out", path.join(home, "cert.pem"),
    ], { stdio: "ignore" });
    const secure = https.createServer(
      { key: readFileSync(path.join(home, "key.pem")), cert: readFileSync(path.join(home, "cert.pem")) },
      (_req, res) => {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(LOGIN_HTML);
      },
    );
    const securePort = await listen(secure);
    closers.push(() => { secure.closeAllConnections?.(); secure.close(); });

    // 2. Real osm-relay with --ws-listen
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
    const relayCodeLine = (await relay.expect("RELAY-CODE ")).slice("RELAY-CODE ".length).trim();
    const wsUrl = `ws://${relayWsAddr}/osm-relay`;

    // 3. Real osm_mobile::Device connected to osm-relay
    const deviceDir = path.join(home, "phone");
    device = spawnLines(startable(DEVICE_BIN), [
      "--dir", deviceDir,
      "--relay-code", relayCodeLine,
      "--ws-url", wsUrl,
    ]);
    closers.push(() => { device.send("quit"); device.kill(); });
    const readyLine = await device.expect("READY ");
    loginId = readyLine.slice("READY ".length).trim();

    // 4. Real headless browser with built extension and NO native messaging host registered
    browser = await launchBrowser({ home, securePort, closers });
  });

  after(async () => {
    for (const closer of closers.reverse()) {
      try { await closer(); } catch { /* best effort */ }
    }
  });

  test("pairs via OSM-BROWSER1- + SAS, fills login with zero native host, and blocks after revocation", async () => {
    // Step 1: Phone starts browser pairing and issues OSM-BROWSER1- link code.
    device.send("pair-start Phone E2E");
    const linkCode = (await device.expect("PAIR_CODE ")).slice("PAIR_CODE ".length).trim();
    assert.ok(linkCode.startsWith("OSM-BROWSER1-"), `unexpected link code: ${linkCode}`);

    // Step 2: Extension Options page pairs via the real WASM PQ-mTLS relay bridge.
    const opts = await browser.openOptions();
    await opts.fillPairing(linkCode, "E2E Laptop");

    const [browserSas, promptLine] = await Promise.all([
      opts.waitSas(),
      device.expect("PAIR_PROMPT "),
    ]);
    const [, phoneSas, phoneKind, browserPinHex, ...labelParts] = promptLine.split(" ");
    assert.equal(browserSas, phoneSas, "6-digit SAS mismatch between extension Options and phone");
    assert.equal(phoneKind, browser.expectedKind);
    assert.equal(labelParts.join(" "), "E2E Laptop");

    // Step 3: Owner approves on phone -> Options shows paired card & remote mode active.
    device.send("pair-confirm yes");
    const pairedLine = await device.expect("PAIRED ");
    assert.equal(pairedLine.slice("PAIRED ".length).trim(), browserPinHex);

    const pairedView = await opts.waitPaired();
    assert.equal(pairedView.deviceLabel, "Phone E2E");
    assert.equal(pairedView.remoteChecked, true);
    assert.match(pairedView.meta, /E2E Laptop/);
    assert.ok(!pairedView.html.includes("browserSeedB64"), "secret field name appeared in Options DOM");
    await opts.close();

    // Step 4: Open https://login.test/login, press toolbar button -> phone receives request.
    const page = await browser.openLogin("https://login.test/login");
    const beforeForm = await page.form();
    assert.deepEqual([beforeForm.username, beforeForm.password], ["", ""]);

    device.send("poll-request");
    await browser.press(page);

    const reqLine = await device.expect("REQUEST ", 20_000).catch(async (err) => {
      const st = await browser.status(page).catch(() => null);
      throw new Error(`${err.message}; toolbar status=${JSON.stringify(st)}`);
    });
    const [, requestId, origin, browserName, loginCount, ...reqLabelParts] = reqLine.split(" ");
    assert.equal(origin, "https://login.test");
    assert.equal(browserName, browser.expectedBrowserName);
    assert.equal(loginCount, "1");
    assert.equal(reqLabelParts.join(" "), "E2E Laptop");

    // Nothing reached the page before owner approval on phone.
    const whileWaiting = await page.form();
    assert.deepEqual([whileWaiting.username, whileWaiting.password], ["", ""]);

    // Step 5: Owner approves login on phone -> page form fills without submitting.
    device.send(`approve ${requestId} ${loginId}`);
    assert.equal(await device.expect("APPROVED "), `APPROVED ${requestId}`);

    await eventually("login filled into page", async () => {
      const f = await page.form();
      return f.username === "remote@example.test" && f.password === "remote-phone-secret!";
    });
    const filled = await page.form();
    assert.equal(filled.submitted, false);
    assert.deepEqual(filled.events, ["input:username", "change:username", "input:password", "change:password"]);
    await page.close();

    // Step 6: Revoke paired browser on phone -> next fill immediately fails with nothing filled.
    device.send(`revoke ${browserPinHex}`);
    assert.equal(await device.expect("REVOKED "), `REVOKED ${browserPinHex}`);

    const afterRevoke = await browser.openLogin("https://login.test/login");
    await browser.press(afterRevoke);
    const errStatus = await eventually("error badge after revocation", async () => {
      const st = await browser.status(afterRevoke);
      return st.badge === "!" ? st : null;
    }).catch(async (err) => {
      const st = await browser.status(afterRevoke).catch(() => null);
      throw new Error(`${err.message}; toolbar status=${JSON.stringify(st)}`);
    });
    assert.match(errStatus.title, /refused this browser|connection.*lost/i);
    const afterForm = await afterRevoke.form();
    assert.deepEqual([afterForm.username, afterForm.password], ["", ""]);
    await afterRevoke.close();
    console.log(`[Track1 ${BROWSER}] paired SAS=${browserSas} filled=remote@example.test revoked_blocked=true`);
  });
});
