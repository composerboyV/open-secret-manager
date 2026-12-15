// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Ephemeral, unlocked-only WebSocket relay multiplexer for Track 2 standalone
// non-voting Raft learner enrollment and Sync v2 (`vault.html`).
//
// Security invariants:
// - NEVER imported by `background.ts`; zero background sockets exist while locked.
// - Strictly binary WebSocket frames (`binaryType = "arraybuffer"`); receiving a
//   text frame immediately closes the socket fail-closed with code 1003.
// - Never holds `transport_seed`, `relay_token`, `recipient_secret`, or epoch
//   keys in JS: only opaque encrypted PQ-mTLS / relay frames cross the WASM boundary.
// - Every `WebSocket` is closed immediately on `Lock now`, idle timeout,
//   `pagehide`, `beforeunload`, abort, or session completion.

import type {
  JoinSessionStatusDto,
  LearnerSyncStatusDto,
  WasmActionBatchHandle,
  WasmLearnerJoinSessionHandle,
  WasmLearnerSyncSessionHandle,
  WasmStandaloneVaultHandle,
  WasmVault,
} from "./wasm-vault-types.ts";

export interface BinaryWebSocketLike {
  binaryType: string;
  readonly readyState: number;
  send(data: Uint8Array): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (ev: { data: unknown }) => void): void;
  addEventListener(type: "close", listener: () => void): void;
  addEventListener(type: "error", listener: () => void): void;
}

export type WebSocketFactory = (url: string) => BinaryWebSocketLike;

const WS_OPEN = 1;
const WS_CLOSING = 2;
const WS_CLOSED = 3;

interface SocketEntry {
  ws: BinaryWebSocketLike;
  pending: Uint8Array[];
  closed: boolean;
}

/**
 * Multiplexes binary-only WebSocket connections to `osm-relay --ws-listen` for
 * one active join or unlocked sync session.
 */
export class RelayWsPool {
  readonly #url: string;
  readonly #factory: WebSocketFactory;
  readonly #onBytes: (socketId: number, bytes: Uint8Array) => void;
  readonly #onClosed: (socketId: number) => void;
  readonly #sockets = new Map<number, SocketEntry>();
  #disposed = false;

  constructor(
    url: string,
    onBytes: (socketId: number, bytes: Uint8Array) => void,
    onClosed: (socketId: number) => void,
    factory: WebSocketFactory = (u) => new WebSocket(u) as unknown as BinaryWebSocketLike,
  ) {
    this.#url = url;
    this.#onBytes = onBytes;
    this.#onClosed = onClosed;
    this.#factory = factory;
  }

  get activeCount(): number {
    return this.#sockets.size;
  }

  applyBatch(batch: WasmActionBatchHandle): void {
    try {
      const n = batch.len();
      for (let i = 0; i < n; i += 1) {
        if (this.#disposed) return;
        const kind = batch.kind(i);
        const socketId = batch.socket_id(i);
        if (kind === "open") {
          this.#open(socketId, batch.bytes(i));
        } else if (kind === "send") {
          this.#send(socketId, batch.bytes(i));
        } else if (kind === "close") {
          this.#close(socketId);
        }
      }
    } finally {
      try { batch.free(); } catch { /* already freed */ }
    }
  }

  #open(socketId: number, initialBytes: Uint8Array): void {
    this.#close(socketId);
    const ws = this.#factory(this.#url);
    ws.binaryType = "arraybuffer";
    const entry: SocketEntry = {
      ws,
      pending: initialBytes.length > 0 ? [initialBytes] : [],
      closed: false,
    };
    this.#sockets.set(socketId, entry);

    const handleClose = () => {
      if (entry.closed) return;
      entry.closed = true;
      entry.pending.length = 0;
      if (this.#sockets.get(socketId) === entry) {
        this.#sockets.delete(socketId);
      }
      if (!this.#disposed) {
        this.#onClosed(socketId);
      }
    };

    ws.addEventListener("open", () => {
      if (this.#disposed || entry.closed) {
        try { ws.close(1000); } catch { /* ignore */ }
        return;
      }
      while (entry.pending.length > 0 && ws.readyState === WS_OPEN) {
        const chunk = entry.pending.shift()!;
        ws.send(chunk);
      }
    });

    ws.addEventListener("message", (ev) => {
      if (this.#disposed || entry.closed) return;
      if (typeof ev.data === "string") {
        // Text frames are forbidden on the osm-relay binary protocol: abort fail-closed.
        try { ws.close(1003, "binary frames only"); } catch { /* ignore */ }
        handleClose();
        return;
      }
      if (ev.data instanceof ArrayBuffer) {
        this.#onBytes(socketId, new Uint8Array(ev.data));
      } else if (ArrayBuffer.isView(ev.data)) {
        const view = ev.data as ArrayBufferView;
        this.#onBytes(socketId, new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
      } else if (typeof Blob !== "undefined" && ev.data instanceof Blob) {
        void ev.data.arrayBuffer().then((buf) => {
          if (!this.#disposed && !entry.closed) {
            this.#onBytes(socketId, new Uint8Array(buf));
          }
        });
      }
    });

    ws.addEventListener("close", handleClose);
    ws.addEventListener("error", handleClose);
  }

  #send(socketId: number, bytes: Uint8Array): void {
    const entry = this.#sockets.get(socketId);
    if (!entry || entry.closed || bytes.length === 0) return;
    if (entry.ws.readyState === WS_OPEN && entry.pending.length === 0) {
      entry.ws.send(bytes);
    } else if (entry.ws.readyState < WS_CLOSING) {
      entry.pending.push(bytes);
    }
  }

  #close(socketId: number): void {
    const entry = this.#sockets.get(socketId);
    if (!entry) return;
    entry.closed = true;
    entry.pending.length = 0;
    this.#sockets.delete(socketId);
    if (entry.ws.readyState !== WS_CLOSED) {
      try { entry.ws.close(1000); } catch { /* ignore */ }
    }
  }

  closeAll(): void {
    this.#disposed = true;
    for (const id of Array.from(this.#sockets.keys())) {
      this.#close(id);
    }
  }
}

/**
 * Manages an interactive Pairing Wire v3 + non-voting Raft learner enrollment
 * session in `vault.html`.
 */
export class ActiveJoinController {
  #session: WasmLearnerJoinSessionHandle | null;
  #pool: RelayWsPool | null;
  #pingTimer: ReturnType<typeof setInterval> | null = null;
  readonly #onStatus: (status: JoinSessionStatusDto) => void;

  private constructor(
    session: WasmLearnerJoinSessionHandle,
    onStatus: (status: JoinSessionStatusDto) => void,
    factory?: WebSocketFactory,
  ) {
    this.#session = session;
    this.#onStatus = onStatus;
    const url = session.relay_ws_url();
    this.#pool = new RelayWsPool(
      url,
      (socketId, bytes) => this.#handleBytes(socketId, bytes),
      (socketId) => this.#handleClosed(socketId),
      factory,
    );
    this.#pool.applyBatch(session.take_initial_actions());
    this.#emitStatus();
    this.#pingTimer = setInterval(() => {
      if (!this.#session || !this.#pool) return;
      try {
        this.#pool.applyBatch(this.#session.ping_relay());
      } catch { /* ignore */ }
    }, 25_000);
  }

  static start(
    wasm: WasmVault,
    invitationCode: string,
    relayWsUrl: string,
    onStatus: (status: JoinSessionStatusDto) => void,
    factory?: WebSocketFactory,
  ): ActiveJoinController {
    const session = wasm.WasmLearnerJoinSession.start(invitationCode, relayWsUrl);
    return new ActiveJoinController(session, onStatus, factory);
  }

  status(): JoinSessionStatusDto | null {
    if (!this.#session) return null;
    return JSON.parse(this.#session.status_json()) as JoinSessionStatusDto;
  }

  confirmSas(): void {
    if (!this.#session) return;
    this.#session.confirm_sas();
    this.#emitStatus();
  }

  finish(password: string): WasmStandaloneVaultHandle {
    if (!this.#session) {
      throw new Error("Join session is no longer active.");
    }
    const vault = this.#session.finish(password);
    this.dispose();
    return vault;
  }

  dispose(): void {
    if (this.#pingTimer !== null) {
      clearInterval(this.#pingTimer);
      this.#pingTimer = null;
    }
    if (this.#session && this.#pool) {
      try { this.#pool.applyBatch(this.#session.close_all()); } catch { /* ignore */ }
    }
    if (this.#pool) {
      this.#pool.closeAll();
      this.#pool = null;
    }
    if (this.#session) {
      try { this.#session.free(); } catch { /* ignore */ }
      this.#session = null;
    }
  }

  #handleBytes(socketId: number, bytes: Uint8Array): void {
    if (!this.#session || !this.#pool) return;
    try {
      const batch = this.#session.on_socket_bytes(socketId, bytes);
      this.#pool.applyBatch(batch);
    } catch {
      // Error is recorded inside session.status_json()
    }
    this.#emitStatus();
  }

  #handleClosed(socketId: number): void {
    if (!this.#session) return;
    this.#session.on_socket_closed(socketId);
    this.#emitStatus();
  }

  #emitStatus(): void {
    const st = this.status();
    if (st) this.#onStatus(st);
  }
}

export interface UnlockedSyncOptions {
  signal?: AbortSignal;
  catchupWaitMs?: number;
  timeoutMs?: number;
  onProgress?: (status: LearnerSyncStatusDto) => void;
  wsFactory?: WebSocketFactory;
}

/**
 * Runs one ephemeral unlocked-only Raft learner catch-up + bidirectional Sync v2
 * session over `osm-relay --ws-listen`, then saves updated encrypted learner
 * state back into `vault` and closes all sockets.
 */
export async function runUnlockedLearnerSync(
  wasm: WasmVault,
  vault: WasmStandaloneVaultHandle,
  options: UnlockedSyncOptions = {},
): Promise<LearnerSyncStatusDto> {
  if (!vault.is_unlocked()) {
    throw new Error("Standalone vault must be unlocked to sync.");
  }
  const catchupWaitMs = options.catchupWaitMs ?? 800;
  const timeoutMs = options.timeoutMs ?? 25_000;
  const session: WasmLearnerSyncSessionHandle = wasm.WasmLearnerSyncSession.start(vault);
  let pool: RelayWsPool | null = null;
  let catchupTimer: ReturnType<typeof setTimeout> | null = null;
  let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
  let settled = false;
  let freed = false;

  const cleanup = () => {
    if (catchupTimer !== null) { clearTimeout(catchupTimer); catchupTimer = null; }
    if (deadlineTimer !== null) { clearTimeout(deadlineTimer); deadlineTimer = null; }
    if (!freed) {
      if (pool) {
        try { pool.applyBatch(session.close_all()); } catch { /* ignore */ }
      }
      if (pool) {
        pool.closeAll();
        pool = null;
      }
      try { session.free(); } catch { /* ignore */ }
      freed = true;
    }
  };

  return await new Promise<LearnerSyncStatusDto>((resolve, reject) => {
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      options.signal?.removeEventListener("abort", onAbort);
      cleanup();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const succeed = (status: LearnerSyncStatusDto) => {
      if (settled) return;
      settled = true;
      options.signal?.removeEventListener("abort", onAbort);
      try {
        if (vault.is_unlocked()) {
          session.save_state(vault);
        }
      } catch (err) {
        cleanup();
        reject(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      cleanup();
      resolve(status);
    };

    const onAbort = () => fail(new Error("Sync cancelled because the vault was locked."));
    if (options.signal?.aborted) {
      onAbort();
      return;
    }
    options.signal?.addEventListener("abort", onAbort, { once: true });

    const maybeAdvance = () => {
      if (settled || freed || !pool) return;
      if (!vault.is_unlocked()) {
        onAbort();
        return;
      }
      const st = JSON.parse(session.status_json()) as LearnerSyncStatusDto;
      options.onProgress?.(st);
      if (st.done) {
        succeed(st);
        return;
      }
      if (st.relayRegistered && !st.peersDialed) {
        const triggerDial = () => {
          if (settled || freed || !pool || !vault.is_unlocked()) return;
          try {
            pool.applyBatch(session.dial_peers(vault));
            const next = JSON.parse(session.status_json()) as LearnerSyncStatusDto;
            options.onProgress?.(next);
            if (next.done) succeed(next);
          } catch (err) {
            fail(err);
          }
        };
        if (st.controlHeartbeatReceived) {
          if (catchupTimer !== null) { clearTimeout(catchupTimer); catchupTimer = null; }
          triggerDial();
        } else if (catchupTimer === null) {
          catchupTimer = setTimeout(() => {
            catchupTimer = null;
            triggerDial();
          }, catchupWaitMs);
        }
      }
    };

    deadlineTimer = setTimeout(() => {
      fail(new Error("Sync timed out waiting for the relay or peer devices."));
    }, timeoutMs);

    try {
      pool = new RelayWsPool(
        session.relay_ws_url(),
        (socketId, bytes) => {
          if (settled || freed || !pool) return;
          if (!vault.is_unlocked()) { onAbort(); return; }
          try {
            const batch = session.on_socket_bytes(vault, socketId, bytes);
            pool.applyBatch(batch);
          } catch (err) {
            fail(err);
            return;
          }
          maybeAdvance();
        },
        (socketId) => {
          if (settled || freed) return;
          session.on_socket_closed(socketId);
          maybeAdvance();
        },
        options.wsFactory,
      );
      pool.applyBatch(session.take_initial_actions());
      maybeAdvance();
    } catch (err) {
      fail(err);
    }
  });
}
