// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// M4 spike E2E test: loads the pure-Rust `osm-wasm-bridge` WebAssembly module
// inside a real MV3 extension background worker in headless Chromium and
// headless Firefox, connects over WebSocket to a live `osm-relay --ws-listen`
// process, and completes an RFC 10024 `X25519MLKEM768` + pinned Ed25519 mutual
// TLS 1.3 handshake with an unmodified native `osm-peer` process.
//
// Prerequisites:
//   RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=4194304' \
//     cargo build --target wasm32-unknown-unknown --profile wasm-release -p osm-wasm-bridge --locked
//   wasm-bindgen --target web --out-dir target/wasm-pkg-web \
//     target/wasm32-unknown-unknown/wasm-release/osm_wasm_bridge.wasm
//   cargo build --locked -p osm-vault-peer --features relay-ws --bin osm-relay --bin osm-peer
//
// Run (from apps/browser-extension, with Node >= 22):
//   node --test e2e/wasm-relay-spike.mjs
//   OSM_BROWSER=firefox node --test e2e/wasm-relay-spike.mjs

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");
const BROWSER = process.env.OSM_BROWSER === "firefox" ? "firefox" : "chromium";

const CHROMIUM_EXTENSION_ID = "hjgekjgkjnakgmiopldddikdkcjhnmge";
const FIREFOX_EXTENSION_ID = "wasm-spike@opensecretmanager.org";
const PASSWORD = "correct horse battery staple";
const PATIENCE_MS = 60_000;

const RELAY_BIN = path.join(repoRoot, "target/debug/osm-relay");
const PEER_BIN = path.join(repoRoot, "target/debug/osm-peer");
const WASM_PKG_DIR = path.join(repoRoot, "target/wasm-pkg-web");
const CHROMIUM_MANIFEST_PATH = path.resolve(here, "../manifest.chromium.json");

function ensureArtifacts() {
  for (const required of [
    RELAY_BIN,
    PEER_BIN,
    path.join(WASM_PKG_DIR, "osm_wasm_bridge.js"),
    path.join(WASM_PKG_DIR, "osm_wasm_bridge_bg.wasm"),
  ]) {
    if (!existsSync(required)) {
      throw new Error(`missing spike build artifact: ${required}`);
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

function decodeBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function parseRelayCode(code) {
  const trimmed = code.trim();
  assert.ok(trimmed.startsWith("OSM-RELAY1-"), `unexpected relay code: ${trimmed}`);
  const body = decodeBase64Url(trimmed.slice("OSM-RELAY1-".length));
  assert.ok(body.length >= 66, "relay code body too short");
  return {
    relayPin: body.subarray(body.length - 64, body.length - 32),
    relayToken: body.subarray(body.length - 32),
  };
}

function parseAwayInvite(code) {
  const trimmed = code.trim();
  assert.ok(trimmed.startsWith("OSM-PAIR1-"), `unexpected invite code: ${trimmed}`);
  const body = decodeBase64Url(trimmed.slice("OSM-PAIR1-".length));
  // InvitationBodyWithRelay layout (postcard):
  //   [0]: version (2)
  //   [1..33]: vault_id (32)
  //   [33..49]: inviter_device_id (16)
  //   [49..81]: inviter_public_key (32)
  //   [81..113]: inviter_transport_pin (32)
  //   ...
  //   [len-64..len-32]: relay_pin (32)
  //   [len-32..len]: relay_token (32)
  assert.equal(body[0], 2, "expected version-2 away invitation with relay");
  assert.ok(body.length >= 113 + 64, "invitation body too short");
  return {
    peerPin: body.subarray(81, 113),
    relayPin: body.subarray(body.length - 64, body.length - 32),
    relayToken: body.subarray(body.length - 32),
  };
}

function spawnLines(command, args, env) {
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
    send(line) {
      child.stdin.write(`${line}\n`);
    },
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
    async stop() {
      if (child.exitCode === null && !child.killed) {
        child.kill("SIGTERM");
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolve();
          }, 3000);
          child.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    },
  };
}

const BACKGROUND_JS = `
import init, {
  WasmIdentity,
  WasmTlsSession,
  WasmRelayDecoder,
  encode_relay_register,
  encode_relay_ping,
  encode_relay_dial,
  relay_control_byte,
  relay_join_byte,
  pairing_opening_byte,
  wasm_memory_bytes,
} from "./osm_wasm_bridge.js";

const ext = globalThis.browser ?? globalThis.chrome;
let initialized = false;

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function concat(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function openBinaryWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const queue = [];
    const waiters = [];
    let closed = false;
    let closeEvent = null;
    let protocolError = null;

    const wakeAll = () => {
      while (waiters.length > 0) {
        if (protocolError) {
          waiters.shift().reject(protocolError);
        } else if (queue.length > 0) {
          waiters.shift().resolve(queue.shift());
        } else if (closed) {
          waiters.shift().resolve(null);
        } else {
          break;
        }
      }
    };

    ws.addEventListener("message", (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) {
        protocolError = new Error("non-binary WebSocket message received");
        ws.close(1003, "binary only");
        wakeAll();
        return;
      }
      queue.push(new Uint8Array(ev.data));
      wakeAll();
    });

    ws.addEventListener("close", (ev) => {
      closed = true;
      closeEvent = { code: ev.code, reason: ev.reason };
      wakeAll();
    });

    const onOpen = () => {
      ws.removeEventListener("error", onConnectError);
      resolve({
        send(bytes) {
          ws.send(bytes);
        },
        read(timeoutMs = 15_000) {
          if (protocolError) return Promise.reject(protocolError);
          if (queue.length > 0) return Promise.resolve(queue.shift());
          if (closed) return Promise.resolve(null);
          return new Promise((res, rej) => {
            const timer = setTimeout(() => {
              const idx = waiters.findIndex((w) => w.resolve === res);
              if (idx !== -1) waiters.splice(idx, 1);
              rej(new Error("WebSocket read timed out"));
            }, timeoutMs);
            waiters.push({
              resolve(val) {
                clearTimeout(timer);
                res(val);
              },
              reject(err) {
                clearTimeout(timer);
                rej(err);
              },
            });
          });
        },
        close() {
          try { ws.close(1000, "done"); } catch {}
        },
        closeInfo() {
          return closeEvent;
        },
      });
    };

    const onConnectError = () => {
      reject(new Error(\`WebSocket failed to connect to \${url}\`));
    };

    ws.addEventListener("open", onOpen, { once: true });
    ws.addEventListener("error", onConnectError, { once: true });
  });
}

async function completeTlsHandshake(ws, tls, openingBytes) {
  ws.send(openingBytes);
  const plainChunks = [];
  while (!tls.handshake_done()) {
    const chunk = await ws.read();
    if (chunk === null) {
      throw new Error("WebSocket closed before TLS handshake completed");
    }
    const step = tls.feed_tls(chunk);
    try {
      const out = step.outbound_tls();
      if (out.length > 0) ws.send(out);
      const plain = step.inbound_plain();
      if (plain.length > 0) plainChunks.push(plain);
    } finally {
      step.free();
    }
  }
  return concat(...plainChunks);
}

async function readRelayEvent(ws, tls, decoder) {
  for (;;) {
    const ev = decoder.next_event();
    if (ev) return ev;
    const chunk = await ws.read();
    if (chunk === null) throw new Error("control WebSocket closed while awaiting relay event");
    const step = tls.feed_tls(chunk);
    try {
      const out = step.outbound_tls();
      if (out.length > 0) ws.send(out);
      const plain = step.inbound_plain();
      if (plain.length > 0) decoder.push(plain);
    } finally {
      step.free();
    }
  }
}

async function runWasmRelaySpike({ wsUrl, relayPinHex, relayTokenHex, peerPinHex }) {
  if (!initialized) {
    await init({ module_or_path: ext.runtime.getURL("osm_wasm_bridge_bg.wasm") });
    initialized = true;
  }

  const memoryBefore = wasm_memory_bytes();
  const relayPin = fromHex(relayPinHex);
  const relayToken = fromHex(relayTokenHex);
  const peerPin = fromHex(peerPinHex);

  const identity = WasmIdentity.generate();
  let ctrlWs = null;
  let joinWs = null;
  let ctrlTls = null;
  let peerTls = null;
  let decoder = null;

  try {
    // 1. CONTROL WebSocket -> osm-relay inner pinned X25519MLKEM768 mTLS 1.3.
    ctrlWs = await openBinaryWs(wsUrl);
    ctrlTls = WasmTlsSession.connect_client(identity, relayPin);
    const ctrlT0 = performance.now();
    const ctrlOpening = concat(
      new Uint8Array([relay_control_byte()]),
      ctrlTls.take_initial_outbound(),
    );
    const initialCtrlPlain = await completeTlsHandshake(ctrlWs, ctrlTls, ctrlOpening);
    const controlHandshakeMs = performance.now() - ctrlT0;
    const controlKxGroup = ctrlTls.negotiated_kx_group() ?? null;
    const controlPeerPinHex = toHex(ctrlTls.peer_pin() ?? new Uint8Array());

    decoder = new WasmRelayDecoder();
    if (initialCtrlPlain.length > 0) decoder.push(initialCtrlPlain);

    // Register inside inner TLS.
    ctrlWs.send(ctrlTls.write_plain(encode_relay_register(relayToken)));
    const regEv = await readRelayEvent(ctrlWs, ctrlTls, decoder);
    const registeredKind = regEv.kind();
    regEv.free();
    if (registeredKind !== "registered") {
      throw new Error(\`expected registered, got \${registeredKind}\`);
    }

    // Ping/Pong encrypted round-trip on CONTROL.
    ctrlWs.send(ctrlTls.write_plain(encode_relay_ping()));
    const pongEv = await readRelayEvent(ctrlWs, ctrlTls, decoder);
    const pongKind = pongEv.kind();
    pongEv.free();
    if (pongKind !== "pong") {
      throw new Error(\`expected pong, got \${pongKind}\`);
    }

    // Dial unmodified native osm-peer via its transport certificate pin.
    ctrlWs.send(ctrlTls.write_plain(encode_relay_dial(7, peerPin)));
    const dialEv = await readRelayEvent(ctrlWs, ctrlTls, decoder);
    const dialKind = dialEv.kind();
    const dialReq = dialEv.request();
    const ticket = dialEv.ticket();
    dialEv.free();
    if (dialKind !== "ticket" || dialReq !== 7 || !ticket || ticket.length !== 32) {
      throw new Error(\`expected ticket for request 7, got kind=\${dialKind} req=\${dialReq}\`);
    }

    // 2. JOIN WebSocket -> osm-relay bridge -> unmodified native osm-peer over b'P'.
    joinWs = await openBinaryWs(wsUrl);
    peerTls = WasmTlsSession.connect_client(identity, peerPin);
    const peerT0 = performance.now();
    const joinOpening = concat(
      new Uint8Array([relay_join_byte()]),
      ticket,
      new Uint8Array([pairing_opening_byte()]),
      peerTls.take_initial_outbound(),
    );
    await completeTlsHandshake(joinWs, peerTls, joinOpening);
    const peerHandshakeMs = performance.now() - peerT0;
    const peerKxGroup = peerTls.negotiated_kx_group() ?? null;
    const negotiatedPeerPinHex = toHex(peerTls.peer_pin() ?? new Uint8Array());

    // Send an encrypted TLS 1.3 application frame (1-byte invalid pairing
    // commit) so native osm-peer decrypts our application traffic under the
    // negotiated X25519MLKEM768 keys, verifies our client CertificateVerify,
    // rejects the malformed commit, and shuts down cleanly without any TLS
    // decryption or authentication alert.
    const probeFrame = new Uint8Array([0, 0, 0, 1, 0xff]);
    joinWs.send(peerTls.write_plain(probeFrame));
    let peerCleanClose = false;
    for (;;) {
      const chunk = await joinWs.read(10_000);
      if (chunk === null) {
        peerCleanClose = true;
        break;
      }
      const step = peerTls.feed_tls(chunk);
      step.free();
    }

    // Cleanly close CONTROL TLS.
    const ctrlClose = ctrlTls.close_notify();
    if (ctrlClose.length > 0) ctrlWs.send(ctrlClose);

    const memoryAfter = wasm_memory_bytes();
    return {
      ok: true,
      origin: self.location.origin,
      isServiceWorker:
        typeof ServiceWorkerGlobalScope !== "undefined" &&
        self instanceof ServiceWorkerGlobalScope,
      controlKxGroup,
      controlPeerPinHex,
      controlHandshakeMs,
      peerKxGroup,
      peerPinHex: negotiatedPeerPinHex,
      peerHandshakeMs,
      peerCleanClose,
      memoryBefore,
      memoryAfter,
      memoryGrew: memoryAfter !== memoryBefore,
    };
  } finally {
    if (decoder) decoder.free();
    if (peerTls) peerTls.free();
    if (ctrlTls) ctrlTls.free();
    identity.free();
    if (joinWs) joinWs.close();
    if (ctrlWs) ctrlWs.close();
  }
}

globalThis.runWasmRelaySpike = runWasmRelaySpike;

ext.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "run-spike") return false;
  runWasmRelaySpike(message.params).then(
    (result) => sendResponse(result),
    (error) => sendResponse({ ok: false, error: String(error?.stack ?? error) }),
  );
  return true;
});
`;

const PROBE_HTML = `<!doctype html>
<meta charset="utf-8">
<title>OSM WASM Relay Spike Probe</title>
<script type="module" src="probe.js"></script>
`;

const PROBE_JS = `
const ext = globalThis.browser ?? globalThis.chrome;

window.runSpikeViaBackground = async (params) => {
  const deadline = Date.now() + 10_000;
  for (;;) {
    try {
      return await ext.runtime.sendMessage({ type: "run-spike", params });
    } catch (err) {
      if (Date.now() > deadline) throw err;
      await new Promise((r) => setTimeout(r, 100));
    }
  }
};
window.__probeReady = true;
`;

function buildSpikeExtension(baseDir, browser) {
  const extDir = path.join(baseDir, `spike-ext-${browser}`);
  mkdirSync(extDir, { recursive: true });
  cpSync(path.join(WASM_PKG_DIR, "osm_wasm_bridge.js"), path.join(extDir, "osm_wasm_bridge.js"));
  cpSync(path.join(WASM_PKG_DIR, "osm_wasm_bridge_bg.wasm"), path.join(extDir, "osm_wasm_bridge_bg.wasm"));
  writeFileSync(path.join(extDir, "background.js"), BACKGROUND_JS);
  writeFileSync(path.join(extDir, "probe.html"), PROBE_HTML);
  writeFileSync(path.join(extDir, "probe.js"), PROBE_JS);

  const manifest = {
    manifest_version: 3,
    name: "OSM WASM PQ-mTLS Relay Spike",
    version: "0.0.1",
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
  };
  if (browser === "chromium") {
    const prodChromium = JSON.parse(readFileSync(CHROMIUM_MANIFEST_PATH, "utf8"));
    manifest.key = prodChromium.key;
    manifest.background = { service_worker: "background.js", type: "module" };
  } else {
    manifest.background = { scripts: ["background.js"], type: "module" };
    manifest.browser_specific_settings = {
      gecko: {
        id: FIREFOX_EXTENSION_ID,
        strict_min_version: "128.0",
      },
    };
  }
  writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(manifest, null, 2));
  return extDir;
}

function startEvilWebServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><meta charset='utf-8'><title>Untrusted Web Page</title>");
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}/`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

async function runInChromium({ tmpDir, extDir, params, evilPageUrl }) {
  const { chromium } = await import("playwright");
  const profileDir = path.join(tmpDir, "chromium-profile");
  const context = await chromium.launchPersistentContext(profileDir, {
    channel: "chromium",
    headless: true,
    args: [
      "--lang=en-US",
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
    ],
  });
  try {
    const deadline = Date.now() + PATIENCE_MS;
    let worker = null;
    while (!worker) {
      worker = context
        .serviceWorkers()
        .find((sw) => sw.url().startsWith(`chrome-extension://${CHROMIUM_EXTENSION_ID}/`));
      if (!worker) {
        if (Date.now() > deadline) throw new Error("Chromium MV3 service worker never started");
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    const readyDeadline = Date.now() + 15_000;
    for (;;) {
      const ready = await worker.evaluate(() => typeof globalThis.runWasmRelaySpike === "function");
      if (ready) break;
      if (Date.now() > readyDeadline) throw new Error("runWasmRelaySpike never registered in SW");
      await new Promise((r) => setTimeout(r, 50));
    }

    const spikeResult = await worker.evaluate((p) => globalThis.runWasmRelaySpike(p), params);

    // CSWSH check from a normal web page tab in the same browser.
    const webPage = await context.newPage();
    await webPage.goto(evilPageUrl);
    const webPageWsOpened = await webPage.evaluate(
      (wsUrl) =>
        new Promise((resolve) => {
          const ws = new WebSocket(wsUrl);
          ws.addEventListener("open", () => {
            ws.close();
            resolve(true);
          });
          ws.addEventListener("error", () => resolve(false));
          ws.addEventListener("close", () => resolve(false));
        }),
      params.wsUrl,
    );

    return { spikeResult, webPageWsOpened };
  } finally {
    await context.close();
  }
}

async function runInFirefox({ extDir, params, evilPageUrl }) {
  const { Builder } = await import("selenium-webdriver");
  const firefox = (await import("selenium-webdriver/firefox.js")).default;
  const options = new firefox.Options()
    .setBinary(process.env.OSM_FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox")
    .addArguments("-headless")
    .setPreference("dom.security.https_first", false)
    .setPreference("dom.security.https_only_mode", false)
    .setPreference("intl.locale.requested", "en-US");
  const service = new firefox.ServiceBuilder().addArguments("--allow-system-access");
  const driver = await new Builder()
    .forBrowser("firefox")
    .setFirefoxOptions(options)
    .setFirefoxService(service)
    .build();

  try {
    await driver.installAddon(extDir, true);
    await driver.setContext(firefox.Context.CHROME);
    const hostname = await driver.executeScript(
      "return WebExtensionPolicy.getByID(arguments[0]).mozExtensionHostname;",
      FIREFOX_EXTENSION_ID,
    );
    await driver.setContext(firefox.Context.CONTENT);
    assert.ok(typeof hostname === "string" && hostname.length === 36, `unexpected moz-extension host: ${hostname}`);

    await driver.get(`moz-extension://${hostname}/probe.html`);
    await driver.wait(() => driver.executeScript("return window.__probeReady === true;"), 15_000);
    const spikeResult = await driver.executeAsyncScript(
      `const params = arguments[0];
       const done = arguments[arguments.length - 1];
       window.runSpikeViaBackground(params).then(done, (err) => done({ ok: false, error: String(err?.stack ?? err) }));`,
      params,
    );

    // CSWSH check from a normal web page tab in Firefox.
    await driver.get(evilPageUrl);
    const webPageWsOpened = await driver.executeAsyncScript(
      `const wsUrl = arguments[0];
       const done = arguments[arguments.length - 1];
       const ws = new WebSocket(wsUrl);
       ws.addEventListener("open", () => { ws.close(); done(true); });
       ws.addEventListener("error", () => done(false));
       ws.addEventListener("close", () => done(false));`,
      params.wsUrl,
    );

    return { spikeResult, webPageWsOpened };
  } finally {
    await driver.quit();
  }
}

describe(`M4 WASM PQ-mTLS relay spike in headless ${BROWSER}`, () => {
  let tmpDir;
  let relay;
  let peer;
  let evilWeb;
  let params;
  let extDir;

  before(async () => {
    ensureArtifacts();
    tmpDir = mkdtempSync(path.join(os.tmpdir(), `osm-m4-${BROWSER}-`));
    const relayDir = path.join(tmpDir, "relay");
    const tcpPort = await freePort();
    const wsPort = await freePort();
    const relayTcpAddr = `127.0.0.1:${tcpPort}`;
    const relayWsAddr = `127.0.0.1:${wsPort}`;

    const relayArgs = ["--print-code", "--ws-listen", relayWsAddr];
    if (BROWSER === "chromium") {
      // Unpacked dev Chromium extension ID (Firefox moz-extension://<uuid> is allowed by default).
      relayArgs.push("--ws-allow-origin", `chrome-extension://${CHROMIUM_EXTENSION_ID}`);
    }
    relayArgs.push(relayDir, relayTcpAddr, relayTcpAddr);

    relay = spawnLines(RELAY_BIN, relayArgs, {});
    const relayCodeLine = await relay.expect("RELAY-CODE ");
    const relayCode = relayCodeLine.slice("RELAY-CODE ".length).trim();
    const parsedRelay = parseRelayCode(relayCode);

    const vaultDb = path.join(tmpDir, "vault.db");
    const peersDb = path.join(tmpDir, "peers.db");
    const controlDb = path.join(tmpDir, "control.db");
    const peerEnv = { OSM_PASSWORD: PASSWORD };
    execFileSync(PEER_BIN, ["create", vaultDb], { env: { ...process.env, ...peerEnv } });

    peer = spawnLines(PEER_BIN, ["device", vaultDb, peersDb, controlDb, "127.0.0.1:0"], peerEnv);
    await peer.expect("READY ");
    peer.send("found");
    await peer.expect("FOUNDED");
    peer.send(`relay ${relayCode}`);
    await peer.expect("RELAY-SET");
    await peer.expect("RELAY-CONNECTED");
    peer.send("invite away");
    const inviteLine = await peer.expect("INVITE ");
    const invite = parseAwayInvite(inviteLine.slice("INVITE ".length).trim());

    assert.deepEqual(invite.relayPin, parsedRelay.relayPin);
    assert.deepEqual(invite.relayToken, parsedRelay.relayToken);

    evilWeb = await startEvilWebServer();
    extDir = buildSpikeExtension(tmpDir, BROWSER);
    params = {
      wsUrl: `ws://${relayWsAddr}/osm-relay`,
      relayPinHex: invite.relayPin.toString("hex"),
      relayTokenHex: invite.relayToken.toString("hex"),
      peerPinHex: invite.peerPin.toString("hex"),
    };
  });

  after(async () => {
    if (evilWeb) await evilWeb.close();
    if (peer) {
      try { peer.send("quit"); } catch {}
      await peer.stop();
    }
    if (relay) await relay.stop();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  });

  test("MV3 background worker completes X25519MLKEM768 pinned mTLS 1.3 through osm-relay to native osm-peer while web pages are blocked", async () => {
    const { spikeResult, webPageWsOpened } =
      BROWSER === "firefox"
        ? await runInFirefox({ extDir, params, evilPageUrl: evilWeb.url })
        : await runInChromium({ tmpDir, extDir, params, evilPageUrl: evilWeb.url });

    assert.equal(spikeResult.ok, true, `spike failed: ${spikeResult.error}`);
    assert.equal(spikeResult.controlKxGroup, "X25519MLKEM768");
    assert.equal(spikeResult.controlPeerPinHex, params.relayPinHex);
    assert.equal(spikeResult.peerKxGroup, "X25519MLKEM768");
    assert.equal(spikeResult.peerPinHex, params.peerPinHex);
    assert.equal(spikeResult.peerCleanClose, true);
    assert.equal(spikeResult.memoryBefore, 4_194_304);
    assert.equal(spikeResult.memoryAfter, 4_194_304);
    assert.equal(spikeResult.memoryGrew, false);
    assert.equal(webPageWsOpened, false, "untrusted web page origin must be rejected by osm-relay");

    if (BROWSER === "chromium") {
      assert.equal(spikeResult.isServiceWorker, true);
      assert.equal(spikeResult.origin, `chrome-extension://${CHROMIUM_EXTENSION_ID}`);
    } else {
      assert.match(spikeResult.origin, /^moz-extension:\/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    }

    console.log(
      `[M4 ${BROWSER}] origin=${spikeResult.origin} control=${spikeResult.controlKxGroup} (${spikeResult.controlHandshakeMs.toFixed(2)} ms) peer=${spikeResult.peerKxGroup} (${spikeResult.peerHandshakeMs.toFixed(2)} ms) memory=${spikeResult.memoryBefore}->${spikeResult.memoryAfter}B (grew=${spikeResult.memoryGrew}) cswsh_blocked=${!webPageWsOpened}`,
    );
  });
});
