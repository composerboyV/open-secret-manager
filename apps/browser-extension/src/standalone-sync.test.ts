// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import test from "node:test";
import { RelayWsPool, type BinaryWebSocketLike } from "./standalone-sync.ts";
import type { WasmActionBatchHandle } from "./wasm-vault-types.ts";

class MockWebSocket implements BinaryWebSocketLike {
  binaryType = "blob";
  readyState = 0; // CONNECTING
  sent: Uint8Array[] = [];
  closeCodes: number[] = [];
  listeners = new Map<string, Array<(ev: { data: unknown }) => void>>();

  addEventListener(type: "open" | "close" | "error", listener: () => void): void;
  addEventListener(type: "message", listener: (ev: { data: unknown }) => void): void;
  addEventListener(type: string, listener: (ev: { data: unknown }) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  emit(type: string, ev: { data: unknown } = { data: undefined }): void {
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }

  open(): void {
    this.readyState = 1;
    this.emit("open");
  }

  send(data: Uint8Array): void {
    assert.equal(this.readyState, 1, "send only allowed when OPEN");
    this.sent.push(new Uint8Array(data));
  }

  close(code = 1000): void {
    this.closeCodes.push(code);
    this.readyState = 3;
  }
}

function makeBatch(
  actions: Array<{ kind: "open" | "send" | "close"; socketId: number; bytes?: Uint8Array }>,
): WasmActionBatchHandle & { freed: boolean } {
  const handle = {
    freed: false,
    len: () => actions.length,
    is_empty: () => actions.length === 0,
    kind: (i: number) => actions[i]?.kind ?? "",
    socket_id: (i: number) => actions[i]?.socketId ?? 0,
    bytes: (i: number) => actions[i]?.bytes ?? new Uint8Array(),
    free: () => { handle.freed = true; },
  };
  return handle;
}

test("RelayWsPool queues binary frames before open, flushes in order, and frees WASM batch", () => {
  const sockets: MockWebSocket[] = [];
  const received: Array<{ id: number; bytes: number[] }> = [];
  const closed: number[] = [];

  const pool = new RelayWsPool(
    "ws://127.0.0.1:47831/osm-relay",
    (id, bytes) => received.push({ id, bytes: Array.from(bytes) }),
    (id) => closed.push(id),
    () => {
      const ws = new MockWebSocket();
      sockets.push(ws);
      return ws;
    },
  );

  const b1 = makeBatch([
    { kind: "open", socketId: 1, bytes: new Uint8Array([0x43, 0x16]) },
    { kind: "send", socketId: 1, bytes: new Uint8Array([0x03, 0x03]) },
  ]);
  pool.applyBatch(b1);
  assert.equal(b1.freed, true);
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].binaryType, "arraybuffer");
  assert.equal(sockets[0].sent.length, 0);

  sockets[0].open();
  assert.deepEqual(
    sockets[0].sent.map((u) => Array.from(u)),
    [[0x43, 0x16], [0x03, 0x03]],
  );

  sockets[0].emit("message", { data: new Uint8Array([9, 8, 7]).buffer });
  assert.deepEqual(received, [{ id: 1, bytes: [9, 8, 7] }]);

  pool.closeAll();
  assert.equal(pool.activeCount, 0);
  assert.deepEqual(sockets[0].closeCodes, [1000]);
  assert.deepEqual(closed, []);
});

test("RelayWsPool rejects text WebSocket frames fail-closed with code 1003", () => {
  const sockets: MockWebSocket[] = [];
  const closed: number[] = [];
  const pool = new RelayWsPool(
    "wss://relay.example.test/osm-relay",
    () => { assert.fail("text frame must not reach WASM byte handler"); },
    (id) => closed.push(id),
    () => {
      const ws = new MockWebSocket();
      sockets.push(ws);
      return ws;
    },
  );

  pool.applyBatch(makeBatch([{ kind: "open", socketId: 7, bytes: new Uint8Array([0x43]) }]));
  sockets[0].open();
  sockets[0].emit("message", { data: "unexpected text frame" });
  assert.deepEqual(sockets[0].closeCodes, [1003]);
  assert.deepEqual(closed, [7]);
  assert.equal(pool.activeCount, 0);
});
