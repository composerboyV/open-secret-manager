// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// M2 verification and benchmark harness for `osm-wasm-bridge` in Node's V8
// WebAssembly runtime.
//
// Usage (after building wasm and running `wasm-bindgen --target nodejs`):
//   node crates/wasm-bridge/test-wasm.mjs <path-to-generated-pkg-dir>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { performance } from "node:perf_hooks";

const pkgDir = process.argv[2];
if (!pkgDir) {
  console.error("usage: node crates/wasm-bridge/test-wasm.mjs <pkg-dir>");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const wasm = require(path.resolve(pkgDir, "osm_wasm_bridge.js"));

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function driveHandshake(client, server) {
  let cOut = client.take_initial_outbound();
  for (let round = 0; round < 16; round += 1) {
    const sStep = server.feed_tls(cOut);
    const sOut = sStep.outbound_tls();
    sStep.free();
    const cStep = client.feed_tls(sOut);
    cOut = cStep.outbound_tls();
    cStep.free();
    if (client.handshake_done() && server.handshake_done() && cOut.length === 0) {
      return;
    }
  }
  throw new Error("TLS 1.3 handshake did not complete within 16 rounds");
}

const initialMemoryBytes = wasm.wasm_memory_bytes();
assert.equal(initialMemoryBytes, 4 * 1024 * 1024, "expected 4 MiB pre-allocated linear memory");

// 1. Identity generation via Web Crypto CSPRNG (`getrandom/wasm_js`) + determinism.
const clientId = wasm.WasmIdentity.generate();
const serverId = wasm.WasmIdentity.generate();
assert.equal(clientId.pin().length, 32);
assert.equal(serverId.pin().length, 32);
assert.ok(!bytesEqual(clientId.pin(), serverId.pin()));
const reconstructed = wasm.WasmIdentity.from_seed(clientId.seed());
assert.ok(bytesEqual(clientId.pin(), reconstructed.pin()));
reconstructed.free();

// 2. Full X25519MLKEM768 pinned mTLS 1.3 handshake, 40 KB fragmentation, KeyUpdate.
{
  const client = wasm.WasmTlsSession.connect_client(clientId, serverId.pin());
  const server = wasm.WasmTlsSession.accept_server(serverId, clientId.pin());
  driveHandshake(client, server);

  assert.equal(client.negotiated_kx_group(), "X25519MLKEM768");
  assert.equal(server.negotiated_kx_group(), "X25519MLKEM768");
  assert.ok(bytesEqual(client.peer_pin(), serverId.pin()));
  assert.ok(bytesEqual(server.peer_pin(), clientId.pin()));

  const big = new Uint8Array(40_000);
  for (let i = 0; i < big.length; i += 1) big[i] = i % 251;
  const wire = client.write_plain(big);
  const step = server.feed_tls(wire);
  assert.ok(bytesEqual(step.inbound_plain(), big));
  step.free();

  // TLS 1.3 KeyUpdate.
  const ku = client.refresh_traffic_keys();
  const sKu = server.feed_tls(ku);
  const cKu = client.feed_tls(sKu.outbound_tls());
  sKu.free();
  cKu.free();

  const postMsg = new TextEncoder().encode("post-key-update over wasm pq-mtls");
  const sPost = server.feed_tls(client.write_plain(postMsg));
  assert.ok(bytesEqual(sPost.inbound_plain(), postMsg));
  sPost.free();

  const closeRec = client.close_notify();
  assert.ok(closeRec.length > 0);
  client.free();
  server.free();
}

// 3. Pin mismatch fails closed.
{
  const wrongPin = new Uint8Array(32).fill(0xaa);
  const client = wasm.WasmTlsSession.connect_client(clientId, wrongPin);
  const server = wasm.WasmTlsSession.accept_server(serverId, clientId.pin());
  assert.throws(() => driveHandshake(client, server), /pin mismatch/i);
  client.free();
  server.free();
}

// 4. Relay control framing & bounds.
{
  assert.equal(wasm.relay_control_byte(), 0x43);
  assert.equal(wasm.relay_join_byte(), 0x4a);
  assert.equal(wasm.pairing_opening_byte(), 0x50);
  assert.equal(wasm.browser_fill_opening_byte(), 0x42);

  const reg = wasm.encode_relay_register(new Uint8Array(32).fill(0x5a));
  assert.ok(reg.length > 4 && reg.length <= 260);
  const dial = wasm.encode_relay_dial(7, serverId.pin());
  assert.ok(dial.length > 4 && dial.length <= 260);
  const ping = wasm.encode_relay_ping();
  assert.equal(ping.length, 5);

  const dec = new wasm.WasmRelayDecoder();
  // Decode canonical FromRelay::Registered (variant 0) and FromRelay::Ticket (variant 2, request=7).
  dec.push(new Uint8Array([0, 0, 0, 1, 0]));
  const regEv = dec.next_event();
  assert.equal(regEv.kind(), "registered");
  regEv.free();

  const ticketBytes = new Uint8Array(32).fill(0x33);
  const ticketFrame = new Uint8Array(4 + 1 + 1 + 32);
  ticketFrame.set([0, 0, 0, 34, 2, 7], 0);
  ticketFrame.set(ticketBytes, 6);
  dec.push(ticketFrame.subarray(0, 10));
  assert.equal(dec.next_event(), undefined);
  dec.push(ticketFrame.subarray(10));
  const ticketEv = dec.next_event();
  assert.equal(ticketEv.kind(), "ticket");
  assert.equal(ticketEv.request(), 7);
  assert.ok(bytesEqual(ticketEv.ticket(), ticketBytes));
  ticketEv.free();

  // Oversized declared length (257 > 256) rejected immediately.
  assert.throws(() => dec.push(new Uint8Array([0, 0, 1, 1])), /size limit/i);
  dec.free();
}

// 5. Handshake latency benchmark (client + server full round-trip in V8 WASM).
const WARMUP = 5;
const RUNS = 50;
const durations = [];
for (let i = 0; i < WARMUP + RUNS; i += 1) {
  const t0 = performance.now();
  const client = wasm.WasmTlsSession.connect_client(clientId, serverId.pin());
  const server = wasm.WasmTlsSession.accept_server(serverId, clientId.pin());
  driveHandshake(client, server);
  const elapsed = performance.now() - t0;
  assert.equal(client.negotiated_kx_group(), "X25519MLKEM768");
  client.free();
  server.free();
  if (i >= WARMUP) {
    durations.push(elapsed);
  }
}

durations.sort((a, b) => a - b);
const mean = durations.reduce((acc, x) => acc + x, 0) / durations.length;
const median = durations[Math.floor(durations.length / 2)];
const p95 = durations[Math.floor(durations.length * 0.95)];
const min = durations[0];
const max = durations[durations.length - 1];

clientId.free();
serverId.free();

const finalMemoryBytes = wasm.wasm_memory_bytes();
assert.equal(
  finalMemoryBytes,
  initialMemoryBytes,
  `WASM linear memory grew from ${initialMemoryBytes} to ${finalMemoryBytes}`,
);

console.log(
  JSON.stringify(
    {
      runs: RUNS,
      negotiated_group: "X25519MLKEM768",
      linear_memory_bytes: {
        initial: initialMemoryBytes,
        final: finalMemoryBytes,
        grew: finalMemoryBytes !== initialMemoryBytes,
      },
      both_sides_ms: {
        min: Number(min.toFixed(2)),
        median: Number(median.toFixed(2)),
        mean: Number(mean.toFixed(2)),
        p95: Number(p95.toFixed(2)),
        max: Number(max.toFixed(2)),
      },
      est_client_side_median_ms: Number((median / 2).toFixed(2)),
    },
    null,
    2,
  ),
);
