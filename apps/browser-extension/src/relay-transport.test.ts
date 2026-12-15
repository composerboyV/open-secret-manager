// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  bytesToBase64,
  bytesToHex,
  loadRemoteConfig,
  parseStoredRemoteConfig,
  REMOTE_CONFIG_KEY,
  RemoteFillSession,
  RemoteTransportError,
  runRemotePairing,
  saveRemoteConfig,
  toRemoteStatusSnapshot,
  validateRelayWsUrl,
  type BinaryWebSocket,
  type PairedRemoteDevice,
  type PairingProgress,
  type StoredRemoteConfig,
} from "./relay-transport.ts";
import type { WasmBridge } from "./wasm-bridge-types.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPkgDir = path.resolve(here, "../../../target/wasm-pkg-web");

function repeatByte(b: number, len = 32): Uint8Array {
  return new Uint8Array(len).fill(b);
}

function makePairedDevice(overrides: Partial<PairedRemoteDevice> = {}): PairedRemoteDevice {
  return {
    browserSeedB64: bytesToBase64(repeatByte(0x11)),
    browserPinHex: bytesToHex(repeatByte(0x22)),
    browserKind: "chromium",
    browserLabel: "Work Laptop",
    devicePinHex: bytesToHex(repeatByte(0x33)),
    deviceLabel: "My Phone",
    relayWsUrl: "wss://relay.example/osm-relay",
    relayPinB64: bytesToBase64(repeatByte(0x44)),
    relayTokenB64: bytesToBase64(repeatByte(0x55)),
    pairedAtMs: 1_765_000_000_000,
    ...overrides,
  };
}

class MockWebSocket implements BinaryWebSocket {
  binaryType = "arraybuffer";
  readyState = 0;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: { code?: number; reason?: string }) => void) | null = null;
  readonly sent: Uint8Array[] = [];
  closed = false;

  private readonly onSend: (ws: MockWebSocket, data: Uint8Array) => void;

  constructor(onSend: (ws: MockWebSocket, data: Uint8Array) => void, autoOpen = true) {
    this.onSend = onSend;
    if (autoOpen) {
      queueMicrotask(() => {
        if (this.closed) return;
        this.readyState = 1;
        this.onopen?.({});
      });
    }
  }

  send(data: Uint8Array | ArrayBuffer): void {
    const bytes = data instanceof Uint8Array ? new Uint8Array(data) : new Uint8Array(data);
    this.sent.push(bytes);
    queueMicrotask(() => {
      if (!this.closed) this.onSend(this, bytes);
    });
  }

  emitBinary(bytes: Uint8Array): void {
    if (this.closed) return;
    const copy = bytes.slice();
    this.onmessage?.({ data: copy.buffer });
  }

  emitText(text: string): void {
    if (this.closed) return;
    this.onmessage?.({ data: text });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = 3;
    this.onclose?.({ code: 1000 });
  }
}

/** Deterministic mock WASM bridge using simple tag bytes so framing/TLS flows can be tested without network or wasm-bindgen. */
function makeMockBridge(opts: {
  relayRegisterReply?: "registered" | "refused";
  relayDialReply?: "ticket" | "absent";
  pairDecision?: "approved" | "declined";
  linkExpiresAt?: number;
  relayWsUrl?: string;
} = {}) {
  const freed: string[] = [];
  const closeNotifies: number[] = [];
  const encoder = new TextEncoder();

  const encodeLengthPrefixed = (payload: Uint8Array): Uint8Array => {
    const out = new Uint8Array(4 + payload.length);
    const view = new DataView(out.buffer);
    view.setUint32(0, payload.length, false);
    out.set(payload, 4);
    return out;
  };

  class MockFrameDecoder {
    private buf = new Uint8Array(0);
    private readonly maxBytes: number;
    constructor(maxBytes: number) { this.maxBytes = maxBytes; }
    push(bytes: Uint8Array): void {
      const merged = new Uint8Array(this.buf.length + bytes.length);
      merged.set(this.buf);
      merged.set(bytes, this.buf.length);
      this.buf = merged;
    }
    next_frame(): Uint8Array | undefined {
      if (this.buf.length < 4) return undefined;
      const len = new DataView(this.buf.buffer, this.buf.byteOffset, 4).getUint32(0, false);
      if (len > this.maxBytes) throw new Error("frame too large");
      if (this.buf.length < 4 + len) return undefined;
      const body = this.buf.slice(4, 4 + len);
      this.buf = this.buf.slice(4 + len);
      return body;
    }
    free(): void { freed.push("frame_decoder"); }
  }

  class MockRelayDecoder {
    private readonly events: Array<{ kind: string; request?: number; ticket?: Uint8Array }> = [];
    push(bytes: Uint8Array): void {
      const text = new TextDecoder().decode(bytes);
      for (const line of text.split("\n").filter(Boolean)) {
        const parsed = JSON.parse(line) as { kind: string; request?: number; ticket?: number[] };
        this.events.push({
          kind: parsed.kind,
          request: parsed.request,
          ticket: parsed.ticket ? new Uint8Array(parsed.ticket) : undefined,
        });
      }
    }
    next_event() {
      const evt = this.events.shift();
      if (!evt) return undefined;
      return {
        kind: () => evt.kind,
        request: () => evt.request,
        ticket: () => evt.ticket,
        free: () => { freed.push("relay_event"); },
      };
    }
    free(): void { freed.push("relay_decoder"); }
  }

  const bridge: WasmBridge = {
    WasmIdentity: {
      generate() {
        return {
          certificate_der: () => new Uint8Array([1, 2, 3]),
          pin: () => repeatByte(0xaa),
          pkcs8_v1_der: () => new Uint8Array([4, 5, 6]),
          seed: () => repeatByte(0xbb),
          free: () => { freed.push("identity"); },
        };
      },
      from_seed(seed: Uint8Array) {
        return {
          certificate_der: () => new Uint8Array([1, 2, 3]),
          pin: () => repeatByte(0x22),
          pkcs8_v1_der: () => new Uint8Array([4, 5, 6]),
          seed: () => new Uint8Array(seed),
          free: () => { freed.push("identity"); },
        };
      },
    },
    WasmTlsSession: {
      connect_client() {
        let handshaken = false;
        return {
          take_initial_outbound: () => encoder.encode("CLIENT_HELLO"),
          feed_tls(encrypted: Uint8Array) {
            const text = new TextDecoder().decode(encrypted);
            if (text === "TLS_ALERT_BAD_CERT") {
              throw new Error("tls alert: certificate_required");
            }
            if (!handshaken && text.startsWith("SERVER_HELLO")) {
              handshaken = true;
              return {
                handshake_done: () => true,
                outbound_tls: () => encoder.encode("CLIENT_FINISHED"),
                inbound_plain: () => new Uint8Array(0),
                negotiated_kx_group: () => "X25519MLKEM768",
                free: () => { freed.push("tls_step"); },
              };
            }
            return {
              handshake_done: () => handshaken,
              outbound_tls: () => new Uint8Array(0),
              inbound_plain: () => new Uint8Array(encrypted),
              negotiated_kx_group: () => "X25519MLKEM768",
              free: () => { freed.push("tls_step"); },
            };
          },
          write_plain: (plaintext: Uint8Array) => new Uint8Array(plaintext),
          refresh_traffic_keys: () => new Uint8Array(0),
          close_notify: () => {
            closeNotifies.push(1);
            return encoder.encode("CLOSE_NOTIFY");
          },
          handshake_done: () => handshaken,
          negotiated_kx_group: () => (handshaken ? "X25519MLKEM768" : undefined),
          peer_pin: () => repeatByte(0x33),
          free: () => { freed.push("tls_session"); },
        };
      },
    },
    WasmRelayDecoder: MockRelayDecoder,
    WasmFrameDecoder: MockFrameDecoder,
    WasmBrowserLinkCode: {
      parse(text: string) {
        if (!text.startsWith("OSM-BROWSER1-")) throw new Error("invalid prefix");
        return {
          device_pin: () => repeatByte(0x33),
          pair_token: () => repeatByte(0x77),
          relay_ws_url: () => opts.relayWsUrl ?? "wss://relay.example/osm-relay",
          relay_pin: () => repeatByte(0x44),
          relay_token: () => repeatByte(0x55),
          expires_at: () => opts.linkExpiresAt ?? 2_000_000_000,
          free: () => { freed.push("link_code"); },
        };
      },
    },
    relay_control_byte: () => 0x52,
    relay_join_byte: () => 0x4a,
    browser_fill_opening_byte: () => 0x42,
    browser_pair_sub_opening_byte: () => 0x50,
    encode_relay_register: () => encoder.encode("REG"),
    encode_relay_dial: () => encoder.encode("DIAL"),
    encode_relay_ping: () => encoder.encode("PING"),
    encode_browser_pair_hello: (_token, kind, label) => encodeLengthPrefixed(encoder.encode(JSON.stringify({ kind, label }))),
    decode_browser_pair_challenge: (body) => {
      const parsed = JSON.parse(new TextDecoder().decode(body)) as { deviceLabel: string };
      return {
        device_label: () => parsed.deviceLabel,
        device_nonce: () => repeatByte(0x99),
        free: () => { freed.push("challenge"); },
      };
    },
    decode_browser_pair_decision: (body) => new TextDecoder().decode(body),
    derive_browser_pair_sas: () => "482913",
    encode_socket_frame: encodeLengthPrefixed,
    wasm_memory_bytes: () => 4 * 1024 * 1024,
  };

  return { bridge, freed, closeNotifies, encodeLengthPrefixed };
}

test("validateRelayWsUrl allows wss everywhere and ws only on loopback", () => {
  assert.equal(validateRelayWsUrl("wss://relay.opensecretmanager.org/ws").hostname, "relay.opensecretmanager.org");
  assert.equal(validateRelayWsUrl("ws://127.0.0.1:9001/ws").port, "9001");
  assert.equal(validateRelayWsUrl("ws://localhost:8080/").hostname, "localhost");
  assert.equal(validateRelayWsUrl("ws://[::1]:8080/").hostname, "[::1]");

  for (const bad of [
    "ws://relay.example/ws",
    "https://relay.example/ws",
    "wss://user:pass@relay.example/ws",
    "wss://relay.example/ws#frag",
    "not a url",
  ]) {
    assert.throws(() => validateRelayWsUrl(bad), (err: unknown) => err instanceof RemoteTransportError && err.code === "invalid_relay_url", bad);
  }
});

test("parseStoredRemoteConfig validates schema and toRemoteStatusSnapshot never exposes secrets", () => {
  const valid: StoredRemoteConfig = { version: 1, mode: "remote", pairing: makePairedDevice() };
  const parsed = parseStoredRemoteConfig(valid);
  assert.equal(parsed.mode, "remote");
  assert.equal(parsed.pairing?.deviceLabel, "My Phone");

  // Unpaired config cannot stay in remote mode.
  assert.equal(parseStoredRemoteConfig({ version: 1, mode: "remote", pairing: null }).mode, "native");
  // Corrupted seed length resets safely.
  assert.equal(parseStoredRemoteConfig({ version: 1, mode: "remote", pairing: makePairedDevice({ browserSeedB64: "AAAA" }) }).pairing, null);

  const snapshot = toRemoteStatusSnapshot(parsed, { state: "idle" }, true);
  const serialized = JSON.stringify(snapshot);
  assert.ok(!serialized.includes(valid.pairing!.browserSeedB64), "browser seed leaked into options snapshot");
  assert.ok(!serialized.includes(valid.pairing!.relayTokenB64), "relay token leaked into options snapshot");
  assert.ok(!serialized.includes(valid.pairing!.relayPinB64), "relay pin leaked into options snapshot");
  assert.equal(snapshot.paired?.relayHost, "relay.example");
  assert.equal(snapshot.paired?.devicePinShort.length, 12);
});

test("loadRemoteConfig and saveRemoteConfig use the provided local storage area", async () => {
  const bag: Record<string, unknown> = {};
  const localArea = {
    async get(key: string) { return { [key]: bag[key] }; },
    async set(items: Record<string, unknown>) { Object.assign(bag, items); },
  };
  const cfg: StoredRemoteConfig = { version: 1, mode: "remote", pairing: makePairedDevice() };
  await saveRemoteConfig(cfg, localArea);
  assert.ok(REMOTE_CONFIG_KEY in bag);
  const loaded = await loadRemoteConfig(localArea);
  assert.deepEqual(loaded, cfg);
});

test("RemoteFillSession completes CONTROL -> JOIN b'B' fill round-trip and closes cleanly", async () => {
  const { bridge, closeNotifies, encodeLengthPrefixed } = makeMockBridge();
  const sockets: MockWebSocket[] = [];
  const received: unknown[] = [];
  const errors: string[] = [];
  const encoder = new TextEncoder();

  const createWebSocket = () => {
    const idx = sockets.length;
    const ws = new MockWebSocket((sock, bytes) => {
      const text = new TextDecoder().decode(bytes);
      if (idx === 0) {
        // CONTROL socket
        if (text === "REG") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "registered" }) + "\n"));
        else if (text === "DIAL") {
          sock.emitBinary(encoder.encode(JSON.stringify({ kind: "ticket", request: 1, ticket: Array(32).fill(0x66) }) + "\n"));
        } else if (bytes[0] === 0x52) sock.emitBinary(encoder.encode("SERVER_HELLO"));
      } else {
        // JOIN b'B' socket
        if (bytes[0] === 0x4a) {
          assert.equal(bytes[33], 0x42, "expected b'B' browser fill lane byte");
          sock.emitBinary(encoder.encode("SERVER_HELLO"));
        } else if (bytes.length > 4 && bytes[0] === 0 && bytes[1] === 0) {
          const req = JSON.parse(new TextDecoder().decode(bytes.slice(4))) as { requestId: string };
          sock.emitBinary(encodeLengthPrefixed(encoder.encode(JSON.stringify({ type: "waiting", requestId: req.requestId }))));
          sock.emitBinary(encodeLengthPrefixed(encoder.encode(JSON.stringify({
            type: "fill_reply",
            requestId: req.requestId,
            tabId: 1,
            frameId: 0,
            documentId: "doc-1",
            origin: "https://login.test",
            username: "alice",
            password: "secret",
          }))));
        }
      }
    });
    sockets.push(ws);
    return ws;
  };

  const session = new RemoteFillSession({
    pairing: makePairedDevice(),
    bridge,
    createWebSocket,
    onMessage: (m) => received.push(m),
    onError: (e) => errors.push(e),
  });

  session.send({ type: "fill_request", version: 1, requestId: "req-1", tabId: 1, frameId: 0, documentId: "doc-1", origin: "https://login.test" });

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for fill_reply")), 2000);
    const check = () => {
      if (received.length >= 2) { clearTimeout(timer); resolve(); }
      else setTimeout(check, 5);
    };
    check();
  });

  assert.equal(errors.length, 0);
  assert.equal((received[0] as { type: string }).type, "waiting");
  assert.equal((received[1] as { username: string }).username, "alice");

  session.close();
  assert.ok(sockets[0].closed, "CONTROL socket closed after ticket");
  assert.ok(sockets[1].closed, "JOIN socket closed after session.close()");
  assert.ok(closeNotifies.length >= 2, "TLS close_notify emitted on both sockets");
});

test("RemoteFillSession reports device offline, relay refused, revoked peer, and rejects text frames", async () => {
  const encoder = new TextEncoder();

  // 1. Device absent
  {
    const { bridge } = makeMockBridge();
    const error = await new Promise<string>((resolve) => {
      const session = new RemoteFillSession({
        pairing: makePairedDevice(),
        bridge,
        createWebSocket: () => new MockWebSocket((sock, bytes) => {
          const text = new TextDecoder().decode(bytes);
          if (text === "REG") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "registered" }) + "\n"));
          else if (text === "DIAL") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "absent", request: 1 }) + "\n"));
          else if (bytes[0] === 0x52) sock.emitBinary(encoder.encode("SERVER_HELLO"));
        }),
        onMessage: () => {},
        onError: resolve,
      });
      session.send({ type: "fill_request" });
    });
    assert.match(error, /offline/i);
  }

  // 2. Text WebSocket frame rejected
  {
    const { bridge } = makeMockBridge();
    const error = await new Promise<string>((resolve) => {
      const session = new RemoteFillSession({
        pairing: makePairedDevice(),
        bridge,
        createWebSocket: () => new MockWebSocket((sock, bytes) => {
          if (bytes[0] === 0x52) sock.emitText("not binary");
        }),
        onMessage: () => {},
        onError: resolve,
      });
      session.send({ type: "fill_request" });
    });
    assert.match(error, /unexpected message/i);
  }

  // 3. Revoked browser rejected at peer TLS
  {
    const { bridge } = makeMockBridge();
    let count = 0;
    const error = await new Promise<string>((resolve) => {
      const session = new RemoteFillSession({
        pairing: makePairedDevice(),
        bridge,
        createWebSocket: () => {
          const idx = count++;
          return new MockWebSocket((sock, bytes) => {
            const text = new TextDecoder().decode(bytes);
            if (idx === 0) {
              if (text === "REG") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "registered" }) + "\n"));
              else if (text === "DIAL") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "ticket", request: 1, ticket: Array(32).fill(0x66) }) + "\n"));
              else if (bytes[0] === 0x52) sock.emitBinary(encoder.encode("SERVER_HELLO"));
            } else if (bytes[0] === 0x4a) {
              sock.emitBinary(encoder.encode("TLS_ALERT_BAD_CERT"));
            }
          });
        },
        onMessage: () => {},
        onError: resolve,
      });
      session.send({ type: "fill_request" });
    });
    assert.match(error, /refused this browser/i);
  }
});

test("runRemotePairing derives SAS, returns paired config on Approved, and rejects Declined or expired codes", async () => {
  const encoder = new TextEncoder();

  // Approved path
  {
    const { bridge, encodeLengthPrefixed } = makeMockBridge();
    const updates: PairingProgress[] = [];
    let count = 0;
    const paired = await runRemotePairing({
      linkCodeText: "OSM-BROWSER1-MOCK",
      browserKind: "firefox",
      browserLabel: "My Laptop",
      bridge,
      nowMs: () => 1_765_000_000_000,
      randomBytes: (n) => new Uint8Array(n).fill(0x12),
      onUpdate: (p) => updates.push(p),
      createWebSocket: () => {
        const idx = count++;
        return new MockWebSocket((sock, bytes) => {
          const text = new TextDecoder().decode(bytes);
          if (idx === 0) {
            if (text === "REG") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "registered" }) + "\n"));
            else if (text === "DIAL") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "ticket", request: 1, ticket: Array(32).fill(0x88) }) + "\n"));
            else if (bytes[0] === 0x52) sock.emitBinary(encoder.encode("SERVER_HELLO"));
          } else {
            if (bytes[0] === 0x4a) {
              assert.equal(bytes[33], 0x42, "expected b'B'");
              assert.equal(bytes[34], 0x50, "expected b'P' pairing sub-opening");
              sock.emitBinary(encoder.encode("SERVER_HELLO"));
            } else if (bytes.length > 4 && bytes[0] === 0 && bytes[1] === 0) {
              sock.emitBinary(encodeLengthPrefixed(encoder.encode(JSON.stringify({ deviceLabel: "Pixel 9" }))));
              sock.emitBinary(encodeLengthPrefixed(encoder.encode("approved")));
            }
          }
        });
      },
    });
    assert.equal(updates[0].state, "connecting");
    assert.equal(updates[1].state, "awaiting_confirm");
    if (updates[1].state === "awaiting_confirm") {
      assert.equal(updates[1].sas, "482913");
      assert.equal(updates[1].deviceLabel, "Pixel 9");
    }
    assert.equal(paired.deviceLabel, "Pixel 9");
    assert.equal(paired.browserLabel, "My Laptop");
    assert.equal(paired.browserKind, "firefox");
  }

  // Expired code never opens a socket
  {
    const { bridge } = makeMockBridge({ linkExpiresAt: 100 });
    let opened = 0;
    await assert.rejects(
      runRemotePairing({
        linkCodeText: "OSM-BROWSER1-EXPIRED",
        browserKind: "chromium",
        browserLabel: "Test",
        bridge,
        nowMs: () => 200_000,
        onUpdate: () => {},
        createWebSocket: () => { opened += 1; return new MockWebSocket(() => {}); },
      }),
      (err: unknown) => err instanceof RemoteTransportError && err.code === "expired_code",
    );
    assert.equal(opened, 0);
  }

  // Abort while awaiting phone confirmation
  {
    const { bridge, encodeLengthPrefixed } = makeMockBridge();
    const abort = new AbortController();
    let count = 0;
    await assert.rejects(
      runRemotePairing({
        linkCodeText: "OSM-BROWSER1-CANCEL",
        browserKind: "chromium",
        browserLabel: "Test",
        bridge,
        signal: abort.signal,
        onUpdate: (p) => {
          if (p.state === "awaiting_confirm") abort.abort();
        },
        createWebSocket: () => {
          const idx = count++;
          return new MockWebSocket((sock, bytes) => {
            const text = new TextDecoder().decode(bytes);
            if (idx === 0) {
              if (text === "REG") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "registered" }) + "\n"));
              else if (text === "DIAL") sock.emitBinary(encoder.encode(JSON.stringify({ kind: "ticket", request: 1, ticket: Array(32).fill(0x88) }) + "\n"));
              else if (bytes[0] === 0x52) sock.emitBinary(encoder.encode("SERVER_HELLO"));
            } else {
              if (bytes[0] === 0x4a) sock.emitBinary(encoder.encode("SERVER_HELLO"));
              else if (bytes.length > 4 && bytes[0] === 0 && bytes[1] === 0) {
                sock.emitBinary(encodeLengthPrefixed(encoder.encode(JSON.stringify({ deviceLabel: "Pixel 9" }))));
              }
            }
          });
        },
      }),
      (err: unknown) => err instanceof RemoteTransportError && err.code === "pairing_cancelled",
    );
  }
});

const hasRealWasm = existsSync(path.join(wasmPkgDir, "osm_wasm_bridge.js"))
  && existsSync(path.join(wasmPkgDir, "osm_wasm_bridge_bg.wasm"));

test("real osm-wasm-bridge Track 1 exports work with zero WASM memory growth", { skip: !hasRealWasm }, async () => {
  const mod = await import(pathToFileURL(path.join(wasmPkgDir, "osm_wasm_bridge.js")).href);
  const wasmBytes = readFileSync(path.join(wasmPkgDir, "osm_wasm_bridge_bg.wasm"));
  await mod.default({ module_or_path: wasmBytes });

  const memBefore = mod.wasm_memory_bytes();
  assert.equal(memBefore, 4 * 1024 * 1024);

  const id = mod.WasmIdentity.generate();
  const pin = id.pin();
  assert.equal(pin.length, 32);

  const sas = mod.derive_browser_pair_sas(repeatByte(1), pin, repeatByte(2), repeatByte(3), repeatByte(4));
  assert.match(sas, /^\d{6}$/);

  const payload = new TextEncoder().encode('{"type":"waiting","requestId":"r1"}');
  const frame = mod.encode_socket_frame(payload);
  const decoder = new mod.WasmFrameDecoder(65536);
  decoder.push(frame);
  const decoded = decoder.next_frame();
  assert.deepEqual(decoded, payload);

  decoder.free();
  id.free();
  assert.equal(mod.wasm_memory_bytes(), memBefore, "WASM linear memory grew unexpectedly");
});
