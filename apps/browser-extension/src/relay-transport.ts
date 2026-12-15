// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Track 1 remote-device transport for the browser extension: dials an
// `osm-relay --ws-listen` endpoint on demand over ephemeral WebSockets,
// runs RFC 10024 `X25519MLKEM768` + Ed25519 pinned mutual TLS 1.3 inside the
// pure-Rust `osm-wasm-bridge` WebAssembly module, and exchanges standard
// `osm-browser-link` JSON frames with a paired phone or desktop over the
// dedicated `b'B'` browser fill lane.
//
// Invariants:
// - Zero standing connections when idle: `CONTROL` and `JOIN` WebSockets open
//   only during an active pairing or fill request and close as soon as it ends.
// - Credentials (`browserSeedB64`, `relayTokenB64`) live only in
//   `chrome.storage.local` (never `chrome.storage.sync`) and are never sent to
//   Options, Popup, or any page script.
// - Only binary WebSocket frames are accepted; text frames abort the session.

import { msg } from "./i18n.ts";
import { MAX_MESSAGE_BYTES } from "./protocol.ts";
import type { WasmBridge, WasmDisposable, WasmFrameDecoderHandle, WasmIdentityHandle, WasmTlsSessionHandle } from "./wasm-bridge-types.ts";

export const REMOTE_CONFIG_KEY = "osmRemoteConfig";

const MAX_PAIR_FRAME_BYTES = 4096;
const CONTROL_TIMEOUT_MS = 15_000;
const HANDSHAKE_TIMEOUT_MS = 15_000;
const PAIR_WAIT_TIMEOUT_MS = 180_000;
const MAX_BROWSER_LABEL_LEN = 64;

export type TransportMode = "native" | "remote";
export type BrowserKind = "chromium" | "firefox";

export type PairedRemoteDevice = {
  /** Base64 of the 32-byte Ed25519 transport seed generated for this browser profile. */
  browserSeedB64: string;
  /** Lowercase 64-char hex SHA-256 certificate pin of this browser profile. */
  browserPinHex: string;
  browserKind: BrowserKind;
  browserLabel: string;
  /** Lowercase 64-char hex SHA-256 certificate pin of the paired phone/desktop. */
  devicePinHex: string;
  deviceLabel: string;
  relayWsUrl: string;
  /** Base64 of the 32-byte relay SHA-256 certificate pin. */
  relayPinB64: string;
  /** Base64 of the 32-byte relay authorization token. */
  relayTokenB64: string;
  pairedAtMs: number;
};

export type StoredRemoteConfig = {
  version: 1;
  mode: TransportMode;
  pairing: PairedRemoteDevice | null;
};

export type PairingProgress =
  | { state: "idle" }
  | { state: "connecting" }
  | { state: "awaiting_confirm"; sas: string; deviceLabel: string; browserLabel: string }
  | { state: "error"; message: string };

export type RemoteStatusSnapshot = {
  wasmAvailable: boolean;
  mode: TransportMode;
  paired: {
    deviceLabel: string;
    devicePinShort: string;
    browserLabel: string;
    relayHost: string;
    pairedAtMs: number;
  } | null;
  pairing: PairingProgress;
};

export type RemoteErrorCode =
  | "wasm_unavailable"
  | "invalid_code"
  | "expired_code"
  | "invalid_relay_url"
  | "relay_unreachable"
  | "relay_refused"
  | "device_offline"
  | "pairing_declined"
  | "pairing_cancelled"
  | "pairing_timeout"
  | "peer_rejected"
  | "protocol_error"
  | "connection_lost";

export class RemoteTransportError extends Error {
  readonly code: RemoteErrorCode;
  constructor(code: RemoteErrorCode, message: string) {
    super(message);
    this.name = "RemoteTransportError";
    this.code = code;
  }
}

/** Minimal WebSocket subset needed by the transport (injectable for tests). */
export interface BinaryWebSocket {
  binaryType: string;
  readonly readyState: number;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: { code?: number; reason?: string }) => void) | null;
  send(data: Uint8Array | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => BinaryWebSocket;

const WS_OPEN = 1;

export function defaultWebSocketFactory(url: string): BinaryWebSocket {
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  return ws as unknown as BinaryWebSocket;
}

export function detectBrowserKind(): BrowserKind {
  try {
    const base = globalThis.chrome?.runtime?.getURL?.("") ?? "";
    if (base.startsWith("moz-extension://")) return "firefox";
  } catch { /* fall through */ }
  return "chromium";
}

export function defaultBrowserLabel(kind: BrowserKind = detectBrowserKind()): string {
  return kind === "firefox" ? "Firefox" : "Chromium";
}

/** Validates a relay WebSocket URL: `wss://` everywhere, `ws://` only on loopback. */
export function validateRelayWsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new RemoteTransportError(
      "invalid_relay_url",
      msg("errRemoteInvalidUrl", "The relay address in the pairing code is not valid."),
    );
  }
  if (url.username || url.password || url.hash) {
    throw new RemoteTransportError(
      "invalid_relay_url",
      msg("errRemoteInvalidUrl", "The relay address in the pairing code is not valid."),
    );
  }
  if (url.protocol === "wss:") {
    if (!url.hostname) {
      throw new RemoteTransportError(
        "invalid_relay_url",
        msg("errRemoteInvalidUrl", "The relay address in the pairing code is not valid."),
      );
    }
    return url;
  }
  if (url.protocol === "ws:") {
    const host = url.hostname.toLowerCase();
    if (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1") {
      return url;
    }
  }
  throw new RemoteTransportError(
    "invalid_relay_url",
    msg("errRemoteInvalidUrl", "The relay address in the pairing code is not valid."),
  );
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array | null {
  if (typeof b64 !== "string" || b64.length === 0) return null;
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function freeQuietly(handle: WasmDisposable | null | undefined): void {
  if (!handle) return;
  try { handle.free(); } catch { /* already freed */ }
}

function defaultConfig(): StoredRemoteConfig {
  return { version: 1, mode: "native", pairing: null };
}

function parsePairedDevice(raw: unknown): PairedRemoteDevice | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (
    typeof rec.browserSeedB64 !== "string"
    || typeof rec.browserPinHex !== "string"
    || (rec.browserKind !== "chromium" && rec.browserKind !== "firefox")
    || typeof rec.browserLabel !== "string"
    || typeof rec.devicePinHex !== "string"
    || typeof rec.deviceLabel !== "string"
    || typeof rec.relayWsUrl !== "string"
    || typeof rec.relayPinB64 !== "string"
    || typeof rec.relayTokenB64 !== "string"
    || typeof rec.pairedAtMs !== "number"
  ) {
    return null;
  }
  const seed = base64ToBytes(rec.browserSeedB64);
  const relayPin = base64ToBytes(rec.relayPinB64);
  const relayToken = base64ToBytes(rec.relayTokenB64);
  const browserPin = hexToBytes(rec.browserPinHex);
  const devicePin = hexToBytes(rec.devicePinHex);
  if (!seed || seed.length !== 32 || !relayPin || relayPin.length !== 32 || !relayToken || relayToken.length !== 32) {
    return null;
  }
  if (!browserPin || browserPin.length !== 32 || !devicePin || devicePin.length !== 32) {
    return null;
  }
  try {
    validateRelayWsUrl(rec.relayWsUrl);
  } catch {
    return null;
  }
  return {
    browserSeedB64: rec.browserSeedB64,
    browserPinHex: rec.browserPinHex.toLowerCase(),
    browserKind: rec.browserKind,
    browserLabel: rec.browserLabel.trim() || defaultBrowserLabel(rec.browserKind),
    devicePinHex: rec.devicePinHex.toLowerCase(),
    deviceLabel: rec.deviceLabel.trim() || "Open Secret Manager",
    relayWsUrl: rec.relayWsUrl,
    relayPinB64: rec.relayPinB64,
    relayTokenB64: rec.relayTokenB64,
    pairedAtMs: rec.pairedAtMs,
  };
}

/** Validates raw data loaded from `chrome.storage.local`. */
export function parseStoredRemoteConfig(raw: unknown): StoredRemoteConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return defaultConfig();
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1) return defaultConfig();
  const pairing = parsePairedDevice(rec.pairing);
  const mode: TransportMode = rec.mode === "remote" && pairing !== null ? "remote" : "native";
  return { version: 1, mode, pairing };
}

/** Projects the stored config into a secret-free status snapshot for Options UI. */
export function toRemoteStatusSnapshot(
  config: StoredRemoteConfig,
  pairing: PairingProgress,
  wasmAvailable: boolean,
): RemoteStatusSnapshot {
  let paired: RemoteStatusSnapshot["paired"] = null;
  if (config.pairing) {
    let relayHost = config.pairing.relayWsUrl;
    try {
      relayHost = new URL(config.pairing.relayWsUrl).host;
    } catch { /* fallback to raw string */ }
    paired = {
      deviceLabel: config.pairing.deviceLabel,
      devicePinShort: config.pairing.devicePinHex.slice(0, 12),
      browserLabel: config.pairing.browserLabel,
      relayHost,
      pairedAtMs: config.pairing.pairedAtMs,
    };
  }
  return {
    wasmAvailable,
    mode: config.pairing ? config.mode : "native",
    paired,
    pairing,
  };
}

export interface RemoteStorageArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

/** Loads Track 1 remote config strictly from `chrome.storage.local`. */
export async function loadRemoteConfig(
  storage: RemoteStorageArea = chrome.storage.local as unknown as RemoteStorageArea,
): Promise<StoredRemoteConfig> {
  try {
    const stored = await storage.get(REMOTE_CONFIG_KEY);
    return parseStoredRemoteConfig(stored?.[REMOTE_CONFIG_KEY]);
  } catch {
    return defaultConfig();
  }
}

/** Persists Track 1 remote config strictly to `chrome.storage.local` (never `sync`). */
export async function saveRemoteConfig(
  config: StoredRemoteConfig,
  storage: RemoteStorageArea = chrome.storage.local as unknown as RemoteStorageArea,
): Promise<void> {
  await storage.set({ [REMOTE_CONFIG_KEY]: config });
}

/** Queued binary WebSocket reader that rejects any non-binary frame immediately. */
class BinaryChannel {
  readonly ws: BinaryWebSocket;
  private readonly queue: Uint8Array[] = [];
  private readonly waiters: Array<{
    resolve: (value: Uint8Array) => void;
    reject: (reason: Error) => void;
  }> = [];
  private failure: Error | null = null;
  private closed = false;
  readonly opened: Promise<void>;

  constructor(url: string, createWebSocket: WebSocketFactory) {
    this.ws = createWebSocket(url);
    this.ws.binaryType = "arraybuffer";
    let resolveOpen!: () => void;
    let rejectOpen!: (err: Error) => void;
    this.opened = new Promise<void>((resolve, reject) => {
      resolveOpen = resolve;
      rejectOpen = reject;
    });
    // Prevent unhandled rejection if caller fails before awaiting `opened`.
    this.opened.catch(() => {});

    let didOpen = false;
    this.ws.onopen = () => {
      didOpen = true;
      resolveOpen();
    };
    this.ws.onmessage = (event) => {
      const data = event.data;
      let bytes: Uint8Array;
      if (data instanceof ArrayBuffer) {
        bytes = new Uint8Array(data);
      } else if (ArrayBuffer.isView(data)) {
        bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      } else {
        const err = new RemoteTransportError(
          "protocol_error",
          msg("errRemoteProtocol", "Received an unexpected message from the relay. Nothing was filled."),
        );
        this.fail(err);
        this.close(1003);
        return;
      }
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(bytes);
      else this.queue.push(bytes);
    };
    this.ws.onerror = () => {
      const err = new RemoteTransportError(
        "relay_unreachable",
        msg("errRemoteUnreachable", "Could not reach the relay server. Check your connection and try again."),
      );
      if (!didOpen) rejectOpen(err);
      this.fail(err);
    };
    this.ws.onclose = () => {
      const err = new RemoteTransportError(
        didOpen ? "connection_lost" : "relay_unreachable",
        didOpen
          ? msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled.")
          : msg("errRemoteUnreachable", "Could not reach the relay server. Check your connection and try again."),
      );
      if (!didOpen) rejectOpen(err);
      this.fail(err);
    };
  }

  private fail(err: Error): void {
    if (this.failure) return;
    this.failure = err;
    this.closed = true;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(err);
    }
  }

  send(bytes: Uint8Array): void {
    if (bytes.length === 0) return;
    if (this.closed) {
      throw this.failure ?? new RemoteTransportError(
        "connection_lost",
        msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled."),
      );
    }
    this.ws.send(bytes);
  }

  async waitOpen(timeoutMs: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw new RemoteTransportError("pairing_cancelled", msg("remotePairingCancelled", "Pairing cancelled."));
    }
    await withTimeoutAndAbort(this.opened, timeoutMs, signal, () => new RemoteTransportError(
      "relay_unreachable",
      msg("errRemoteUnreachable", "Could not reach the relay server. Check your connection and try again."),
    ));
  }

  read(timeoutMs: number, signal?: AbortSignal, timeoutError?: () => Error): Promise<Uint8Array> {
    if (this.queue.length > 0) return Promise.resolve(this.queue.shift()!);
    if (this.failure) return Promise.reject(this.failure);
    if (signal?.aborted) {
      return Promise.reject(new RemoteTransportError("pairing_cancelled", msg("remotePairingCancelled", "Pairing cancelled.")));
    }
    let entry!: { resolve: (value: Uint8Array) => void; reject: (reason: Error) => void };
    const pending = new Promise<Uint8Array>((resolve, reject) => {
      entry = { resolve, reject };
      this.waiters.push(entry);
    });
    return withTimeoutAndAbort(
      pending,
      timeoutMs,
      signal,
      timeoutError ?? (() => new RemoteTransportError(
        "connection_lost",
        msg("errNoAnswer", "Open Secret Manager did not answer. Nothing was filled."),
      )),
      () => {
        const idx = this.waiters.indexOf(entry);
        if (idx >= 0) this.waiters.splice(idx, 1);
      },
    );
  }

  close(code = 1000): void {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.ws.readyState === WS_OPEN || this.ws.readyState === 0) {
        this.ws.close(code);
      }
    } catch { /* ignore */ }
    this.fail(new RemoteTransportError(
      "connection_lost",
      msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled."),
    ));
  }
}

function withTimeoutAndAbort<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal: AbortSignal | undefined,
  onTimeout: () => Error,
  onCancel?: () => void,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", handleAbort);
      fn();
    };
    const handleAbort = () => {
      onCancel?.();
      finish(() => reject(new RemoteTransportError("pairing_cancelled", msg("remotePairingCancelled", "Pairing cancelled."))));
    };
    const timer = setTimeout(() => {
      onCancel?.();
      finish(() => reject(onTimeout()));
    }, timeoutMs);
    if (signal) {
      if (signal.aborted) {
        handleAbort();
        return;
      }
      signal.addEventListener("abort", handleAbort, { once: true });
    }
    promise.then(
      (value) => finish(() => resolve(value)),
      (err) => finish(() => reject(err)),
    );
  });
}

function sendCloseNotify(channel: BinaryChannel, tls: WasmTlsSessionHandle | null): void {
  if (!tls) return;
  try {
    const alert = tls.close_notify();
    if (alert.length > 0 && channel.ws.readyState === WS_OPEN) {
      channel.send(alert);
    }
  } catch { /* best effort */ }
}

/** Completes a pinned PQ-mTLS 1.3 client handshake over `channel`, returning any piggybacked plaintext. */
async function finishTlsHandshake(
  channel: BinaryChannel,
  tls: WasmTlsSessionHandle,
  openingPrefix: Uint8Array,
  timeoutMs: number,
  signal: AbortSignal | undefined,
  onTlsError: (err: unknown) => Error,
): Promise<Uint8Array> {
  const initialHello = tls.take_initial_outbound();
  channel.send(concatBytes(openingPrefix, initialHello));

  const plainChunks: Uint8Array[] = [];
  while (!tls.handshake_done()) {
    const encrypted = await channel.read(timeoutMs, signal, () => new RemoteTransportError(
      "relay_unreachable",
      msg("errRemoteUnreachable", "Could not reach the relay server. Check your connection and try again."),
    ));
    let step;
    try {
      step = tls.feed_tls(encrypted);
    } catch (err) {
      throw onTlsError(err);
    }
    try {
      const outbound = step.outbound_tls();
      if (outbound.length > 0) channel.send(outbound);
      const inbound = step.inbound_plain();
      if (inbound.length > 0) plainChunks.push(inbound);
    } finally {
      freeQuietly(step);
    }
  }
  return concatBytes(...plainChunks);
}

/** Reads encrypted bytes from `channel` until `decoder` yields one frame body. */
async function readTlsFrame(
  channel: BinaryChannel,
  tls: WasmTlsSessionHandle,
  decoder: WasmFrameDecoderHandle,
  timeoutMs: number,
  signal: AbortSignal | undefined,
  timeoutError?: () => Error,
): Promise<Uint8Array> {
  for (;;) {
    const ready = decoder.next_frame();
    if (ready !== undefined) return ready;
    const encrypted = await channel.read(timeoutMs, signal, timeoutError);
    const step = tls.feed_tls(encrypted);
    try {
      const outbound = step.outbound_tls();
      if (outbound.length > 0) channel.send(outbound);
      const inbound = step.inbound_plain();
      if (inbound.length > 0) decoder.push(inbound);
    } finally {
      freeQuietly(step);
    }
  }
}

/** Opens an ephemeral `CONTROL` WebSocket to `osm-relay`, registers, and dials a 32-byte rendezvous ticket. */
async function dialRelayTicket(params: {
  bridge: WasmBridge;
  identity: WasmIdentityHandle;
  relayWsUrl: string;
  relayPin: Uint8Array;
  relayToken: Uint8Array;
  targetDevicePin: Uint8Array;
  createWebSocket: WebSocketFactory;
  signal?: AbortSignal;
}): Promise<Uint8Array> {
  const { bridge, identity, relayWsUrl, relayPin, relayToken, targetDevicePin, createWebSocket, signal } = params;
  const channel = new BinaryChannel(relayWsUrl, createWebSocket);
  let tls: WasmTlsSessionHandle | null = null;
  let decoder: ReturnType<typeof createRelayDecoder> | null = null;
  function createRelayDecoder() {
    return new bridge.WasmRelayDecoder();
  }
  try {
    await channel.waitOpen(CONTROL_TIMEOUT_MS, signal);
    tls = bridge.WasmTlsSession.connect_client(identity, relayPin);
    const initialPlain = await finishTlsHandshake(
      channel,
      tls,
      new Uint8Array([bridge.relay_control_byte()]),
      CONTROL_TIMEOUT_MS,
      signal,
      () => new RemoteTransportError(
        "relay_refused",
        msg("errRemoteRelayPin", "The relay server did not match its pinned identity. Nothing was sent."),
      ),
    );

    decoder = createRelayDecoder();
    if (initialPlain.length > 0) decoder.push(initialPlain);

    const nextEvent = async () => {
      for (;;) {
        const evt = decoder!.next_event();
        if (evt) return evt;
        const encrypted = await channel.read(CONTROL_TIMEOUT_MS, signal);
        const step = tls!.feed_tls(encrypted);
        try {
          const outbound = step.outbound_tls();
          if (outbound.length > 0) channel.send(outbound);
          const inbound = step.inbound_plain();
          if (inbound.length > 0) decoder!.push(inbound);
        } finally {
          freeQuietly(step);
        }
      }
    };

    const registerFrame = bridge.encode_relay_register(relayToken);
    channel.send(tls.write_plain(registerFrame));
    const regEvt = await nextEvent();
    try {
      const kind = regEvt.kind();
      if (kind === "refused") {
        throw new RemoteTransportError(
          "relay_refused",
          msg("errRemoteRelayRefused", "The relay refused this browser's token. Pair this browser again in Options."),
        );
      }
      if (kind !== "registered") {
        throw new RemoteTransportError(
          "protocol_error",
          msg("errRemoteProtocol", "Received an unexpected message from the relay. Nothing was filled."),
        );
      }
    } finally {
      freeQuietly(regEvt);
    }

    const dialFrame = bridge.encode_relay_dial(1, targetDevicePin);
    channel.send(tls.write_plain(dialFrame));
    for (;;) {
      const evt = await nextEvent();
      try {
        const kind = evt.kind();
        if (kind === "ticket" && evt.request() === 1) {
          const ticket = evt.ticket();
          if (!ticket || ticket.length !== 32) {
            throw new RemoteTransportError(
              "protocol_error",
              msg("errRemoteProtocol", "Received an unexpected message from the relay. Nothing was filled."),
            );
          }
          return ticket;
        }
        if (kind === "absent" && evt.request() === 1) {
          throw new RemoteTransportError(
            "device_offline",
            msg("errRemoteDeviceOffline", "Your paired Open Secret Manager device is offline. Open the app on your phone and try again."),
          );
        }
        if (kind === "refused") {
          throw new RemoteTransportError(
            "relay_refused",
            msg("errRemoteRelayRefused", "The relay refused this browser's token. Pair this browser again in Options."),
          );
        }
        if (kind === "pong") continue;
      } finally {
        freeQuietly(evt);
      }
    }
  } finally {
    sendCloseNotify(channel, tls);
    channel.close(1000);
    freeQuietly(decoder);
    freeQuietly(tls);
  }
}

/** Runs the full Track 1 `OSM-BROWSER1-` + 6-digit SAS pairing ceremony. */
export async function runRemotePairing(params: {
  linkCodeText: string;
  browserKind: BrowserKind;
  browserLabel: string;
  bridge: WasmBridge;
  createWebSocket?: WebSocketFactory;
  nowMs?: () => number;
  randomBytes?: (length: number) => Uint8Array;
  onUpdate: (progress: PairingProgress) => void;
  signal?: AbortSignal;
}): Promise<PairedRemoteDevice> {
  const {
    linkCodeText,
    browserKind,
    bridge,
    createWebSocket = defaultWebSocketFactory,
    nowMs = () => Date.now(),
    randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n)),
    onUpdate,
    signal,
  } = params;

  const trimmedLabel = params.browserLabel.trim().slice(0, MAX_BROWSER_LABEL_LEN) || defaultBrowserLabel(browserKind);
  let parsed;
  try {
    parsed = bridge.WasmBrowserLinkCode.parse(linkCodeText.trim());
  } catch {
    throw new RemoteTransportError(
      "invalid_code",
      msg("errRemoteInvalidCode", "That pairing code is not valid. Copy the full OSM-BROWSER1- code from your device."),
    );
  }

  let devicePin: Uint8Array;
  let pairToken: Uint8Array;
  let relayWsUrl: string;
  let relayPin: Uint8Array;
  let relayToken: Uint8Array;
  let expiresAtSec: number;
  try {
    devicePin = parsed.device_pin();
    pairToken = parsed.pair_token();
    relayWsUrl = parsed.relay_ws_url();
    relayPin = parsed.relay_pin();
    relayToken = parsed.relay_token();
    expiresAtSec = parsed.expires_at();
  } finally {
    freeQuietly(parsed);
  }

  validateRelayWsUrl(relayWsUrl);
  if (Math.floor(nowMs() / 1000) > expiresAtSec) {
    throw new RemoteTransportError(
      "expired_code",
      msg("errRemoteCodeExpired", "That pairing code has expired. Generate a new code on your device and try again."),
    );
  }

  onUpdate({ state: "connecting" });

  let identity: WasmIdentityHandle | null = null;
  let channel: BinaryChannel | null = null;
  let tls: WasmTlsSessionHandle | null = null;
  let decoder: WasmFrameDecoderHandle | null = null;
  const browserNonce = randomBytes(32);

  try {
    identity = bridge.WasmIdentity.generate();
    const browserPin = identity.pin();
    const browserSeed = identity.seed();

    const ticket = await dialRelayTicket({
      bridge,
      identity,
      relayWsUrl,
      relayPin,
      relayToken,
      targetDevicePin: devicePin,
      createWebSocket,
      signal,
    });

    channel = new BinaryChannel(relayWsUrl, createWebSocket);
    await channel.waitOpen(HANDSHAKE_TIMEOUT_MS, signal);
    tls = bridge.WasmTlsSession.connect_client(identity, devicePin);

    const prefix = concatBytes(
      new Uint8Array([bridge.relay_join_byte()]),
      ticket,
      new Uint8Array([bridge.browser_fill_opening_byte(), bridge.browser_pair_sub_opening_byte()]),
    );
    const initialPlain = await finishTlsHandshake(
      channel,
      tls,
      prefix,
      HANDSHAKE_TIMEOUT_MS,
      signal,
      () => new RemoteTransportError(
        "peer_rejected",
        msg("errRemotePairRejected", "Your device did not accept the pairing handshake. Keep its pairing screen open and try again."),
      ),
    );

    decoder = new bridge.WasmFrameDecoder(MAX_PAIR_FRAME_BYTES);
    if (initialPlain.length > 0) decoder.push(initialPlain);

    const helloFrame = bridge.encode_browser_pair_hello(pairToken, browserKind, trimmedLabel, browserNonce);
    channel.send(tls.write_plain(helloFrame));

    const challengeBody = await readTlsFrame(
      channel,
      tls,
      decoder,
      HANDSHAKE_TIMEOUT_MS,
      signal,
      () => new RemoteTransportError(
        "pairing_timeout",
        msg("errRemotePairTimeout", "Pairing timed out before your device responded. Start a new pairing code and try again."),
      ),
    );
    let deviceNonce: Uint8Array;
    let deviceLabel: string;
    const challenge = bridge.decode_browser_pair_challenge(challengeBody);
    try {
      deviceNonce = challenge.device_nonce();
      deviceLabel = challenge.device_label().trim() || "Open Secret Manager";
    } finally {
      freeQuietly(challenge);
    }

    const sas = bridge.derive_browser_pair_sas(devicePin, browserPin, pairToken, deviceNonce, browserNonce);
    onUpdate({ state: "awaiting_confirm", sas, deviceLabel, browserLabel: trimmedLabel });

    const decisionBody = await readTlsFrame(
      channel,
      tls,
      decoder,
      PAIR_WAIT_TIMEOUT_MS,
      signal,
      () => new RemoteTransportError(
        "pairing_timeout",
        msg("errRemotePairTimeout", "Pairing timed out before your device responded. Start a new pairing code and try again."),
      ),
    );
    const decision = bridge.decode_browser_pair_decision(decisionBody);
    if (decision !== "approved") {
      throw new RemoteTransportError(
        "pairing_declined",
        msg("errRemotePairDeclined", "Pairing was declined on your device."),
      );
    }

    return {
      browserSeedB64: bytesToBase64(browserSeed),
      browserPinHex: bytesToHex(browserPin),
      browserKind,
      browserLabel: trimmedLabel,
      devicePinHex: bytesToHex(devicePin),
      deviceLabel,
      relayWsUrl,
      relayPinB64: bytesToBase64(relayPin),
      relayTokenB64: bytesToBase64(relayToken),
      pairedAtMs: nowMs(),
    };
  } catch (err) {
    if (err instanceof RemoteTransportError) throw err;
    throw new RemoteTransportError(
      "peer_rejected",
      msg("errRemotePairRejected", "Your device did not accept the pairing handshake. Keep its pairing screen open and try again."),
    );
  } finally {
    if (channel) {
      sendCloseNotify(channel, tls);
      channel.close(1000);
    }
    freeQuietly(decoder);
    freeQuietly(tls);
    freeQuietly(identity);
    browserNonce.fill(0);
    pairToken.fill(0);
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/**
 * Ephemeral Track 1 remote fill session opened on demand when a fill/card/
 * signup/identity/passkey request is made and torn down as soon as nothing is
 * waiting.
 */
export class RemoteFillSession {
  private readonly pairing: PairedRemoteDevice;
  private readonly bridge: WasmBridge;
  private readonly createWebSocket: WebSocketFactory;
  private readonly onMessage: (message: unknown) => void;
  private readonly onError: (message: string) => void;

  private readonly abortController = new AbortController();
  private identity: WasmIdentityHandle | null = null;
  private channel: BinaryChannel | null = null;
  private tls: WasmTlsSessionHandle | null = null;
  private decoder: WasmFrameDecoderHandle | null = null;
  private ready: Promise<void> | null = null;
  private closed = false;
  private receivedAnyFrame = false;

  constructor(params: {
    pairing: PairedRemoteDevice;
    bridge: WasmBridge;
    createWebSocket?: WebSocketFactory;
    onMessage: (message: unknown) => void;
    onError: (message: string) => void;
  }) {
    this.pairing = params.pairing;
    this.bridge = params.bridge;
    this.createWebSocket = params.createWebSocket ?? defaultWebSocketFactory;
    this.onMessage = params.onMessage;
    this.onError = params.onError;
  }

  /** Queues and sends one `osm-browser-link` JSON message over the pinned `b'B'` TLS stream. */
  send(message: unknown): void {
    if (this.closed) return;
    if (!this.ready) {
      this.ready = this.connect();
      this.ready.catch(() => {});
    }
    void this.ready
      .then(() => {
        if (this.closed || !this.tls || !this.channel) return;
        const jsonBytes = textEncoder.encode(JSON.stringify(message));
        const framed = this.bridge.encode_socket_frame(jsonBytes);
        const encrypted = this.tls.write_plain(framed);
        this.channel.send(encrypted);
      })
      .catch((err) => {
        this.failAndClose(err);
      });
  }

  /** Best-effort cancel message followed by tearing down the ephemeral session. */
  cancelAndClose(cancelMessage: unknown): void {
    if (this.closed) return;
    if (this.tls && this.channel && this.tls.handshake_done()) {
      try {
        const jsonBytes = textEncoder.encode(JSON.stringify(cancelMessage));
        const framed = this.bridge.encode_socket_frame(jsonBytes);
        const encrypted = this.tls.write_plain(framed);
        this.channel.send(encrypted);
      } catch { /* closing anyway */ }
    }
    this.close();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.abortController.abort();
    if (this.channel) {
      sendCloseNotify(this.channel, this.tls);
      this.channel.close(1000);
      this.channel = null;
    }
    freeQuietly(this.decoder);
    this.decoder = null;
    freeQuietly(this.tls);
    this.tls = null;
    freeQuietly(this.identity);
    this.identity = null;
  }

  private async connect(): Promise<void> {
    const seed = base64ToBytes(this.pairing.browserSeedB64);
    const relayPin = base64ToBytes(this.pairing.relayPinB64);
    const relayToken = base64ToBytes(this.pairing.relayTokenB64);
    const devicePin = hexToBytes(this.pairing.devicePinHex);
    if (!seed || !relayPin || !relayToken || !devicePin) {
      throw new RemoteTransportError(
        "peer_rejected",
        msg("errRemoteNotPaired", "No paired remote device is configured. Open Options to pair your phone."),
      );
    }

    this.identity = this.bridge.WasmIdentity.from_seed(seed);
    const ticket = await dialRelayTicket({
      bridge: this.bridge,
      identity: this.identity,
      relayWsUrl: this.pairing.relayWsUrl,
      relayPin,
      relayToken,
      targetDevicePin: devicePin,
      createWebSocket: this.createWebSocket,
      signal: this.abortController.signal,
    });
    if (this.closed) return;

    const channel = new BinaryChannel(this.pairing.relayWsUrl, this.createWebSocket);
    this.channel = channel;
    await channel.waitOpen(HANDSHAKE_TIMEOUT_MS, this.abortController.signal);
    if (this.closed) return;

    const tls = this.bridge.WasmTlsSession.connect_client(this.identity, devicePin);
    this.tls = tls;
    const prefix = concatBytes(
      new Uint8Array([this.bridge.relay_join_byte()]),
      ticket,
      new Uint8Array([this.bridge.browser_fill_opening_byte()]),
    );
    const initialPlain = await finishTlsHandshake(
      channel,
      tls,
      prefix,
      HANDSHAKE_TIMEOUT_MS,
      this.abortController.signal,
      () => new RemoteTransportError(
        "peer_rejected",
        msg("errRemoteRevoked", "Your paired device refused this browser. Pair it again in Options."),
      ),
    );
    if (this.closed) return;

    const decoder = new this.bridge.WasmFrameDecoder(MAX_MESSAGE_BYTES);
    this.decoder = decoder;
    if (initialPlain.length > 0) {
      decoder.push(initialPlain);
      this.drainDecodedFrames();
    }
    void this.readLoop();
  }

  private async readLoop(): Promise<void> {
    try {
      while (!this.closed && this.channel && this.tls && this.decoder) {
        const encrypted = await this.channel.read(PAIR_WAIT_TIMEOUT_MS, this.abortController.signal);
        if (this.closed || !this.tls || !this.decoder || !this.channel) return;
        let step;
        try {
          step = this.tls.feed_tls(encrypted);
        } catch {
          throw new RemoteTransportError(
            this.receivedAnyFrame ? "connection_lost" : "peer_rejected",
            this.receivedAnyFrame
              ? msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled.")
              : msg("errRemoteRevoked", "Your paired device refused this browser. Pair it again in Options."),
          );
        }
        try {
          const outbound = step.outbound_tls();
          if (outbound.length > 0) this.channel.send(outbound);
          const inbound = step.inbound_plain();
          if (inbound.length > 0) {
            this.decoder.push(inbound);
            this.drainDecodedFrames();
          }
        } finally {
          freeQuietly(step);
        }
      }
    } catch (err) {
      if (!this.receivedAnyFrame && err instanceof RemoteTransportError && err.code === "connection_lost") {
        this.failAndClose(new RemoteTransportError(
          "peer_rejected",
          msg("errRemoteRevoked", "Your paired device refused this browser. Pair it again in Options."),
        ));
        return;
      }
      this.failAndClose(err);
    }
  }

  private drainDecodedFrames(): void {
    while (!this.closed && this.decoder) {
      const body = this.decoder.next_frame();
      if (body === undefined) return;
      this.receivedAnyFrame = true;
      let parsed: unknown;
      try {
        parsed = JSON.parse(textDecoder.decode(body));
      } catch {
        throw new RemoteTransportError(
          "protocol_error",
          msg("errRemoteProtocol", "Received an unexpected message from the relay. Nothing was filled."),
        );
      }
      this.onMessage(parsed);
    }
  }

  private failAndClose(err: unknown): void {
    if (this.closed) return;
    const message = err instanceof RemoteTransportError
      ? err.message
      : msg("errConnectionLost", "The connection to Open Secret Manager was lost. Nothing was filled.");
    this.close();
    this.onError(message);
  }
}
