// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Default stub used by `tsc`, unit tests, and extension builds when the
// compiled `osm-wasm-bridge` package (`target/wasm-pkg-web`) is absent.
// When `target/wasm-pkg-web` is present, `build.mjs` replaces this import
// with the real wasm-bindgen bindings.

import type {
  WasmBrowserLinkCodeHandle,
  WasmBrowserPairChallengeHandle,
  WasmFrameDecoderHandle,
  WasmIdentityHandle,
  WasmRelayDecoderHandle,
  WasmTlsSessionHandle,
} from "./wasm-bridge-types.ts";

export const WASM_BRIDGE_AVAILABLE = false;

function unavailable(): never {
  throw new Error("Remote relay transport is not included in this build (WebAssembly crypto bridge missing).");
}

export default async function init(): Promise<unknown> {
  unavailable();
}

export const WasmIdentity = {
  generate(): WasmIdentityHandle { unavailable(); },
  from_seed(): WasmIdentityHandle { unavailable(); },
};

export const WasmTlsSession = {
  connect_client(): WasmTlsSessionHandle { unavailable(); },
};

export class WasmRelayDecoder implements WasmRelayDecoderHandle {
  constructor() { unavailable(); }
  free(): void { /* noop */ }
  next_event(): undefined { unavailable(); }
  push(): void { unavailable(); }
}

export class WasmFrameDecoder implements WasmFrameDecoderHandle {
  constructor(_maxBytes: number) { unavailable(); }
  free(): void { /* noop */ }
  next_frame(): undefined { unavailable(); }
  push(): void { unavailable(); }
}

export const WasmBrowserLinkCode = {
  parse(): WasmBrowserLinkCodeHandle { unavailable(); },
};

export function encode_relay_register(): Uint8Array { unavailable(); }
export function encode_relay_dial(): Uint8Array { unavailable(); }
export function encode_relay_ping(): Uint8Array { unavailable(); }
export function relay_control_byte(): number { unavailable(); }
export function relay_join_byte(): number { unavailable(); }
export function browser_fill_opening_byte(): number { unavailable(); }
export function browser_pair_sub_opening_byte(): number { unavailable(); }
export function encode_browser_pair_hello(): Uint8Array { unavailable(); }
export function decode_browser_pair_challenge(): WasmBrowserPairChallengeHandle { unavailable(); }
export function decode_browser_pair_decision(): string { unavailable(); }
export function derive_browser_pair_sas(): string { unavailable(); }
export function encode_socket_frame(): Uint8Array { unavailable(); }
export function wasm_memory_bytes(): number { return 0; }
