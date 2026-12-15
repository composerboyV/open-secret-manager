// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// TypeScript definitions matching the wasm-bindgen exports of
// `crates/wasm-bridge/src/lib.rs` so the extension typechecks and tests even
// in environments where `target/wasm-pkg-web` has not been built.

export interface WasmDisposable {
  free(): void;
}

export interface WasmIdentityHandle extends WasmDisposable {
  certificate_der(): Uint8Array;
  pin(): Uint8Array;
  pkcs8_v1_der(): Uint8Array;
  seed(): Uint8Array;
}

export interface WasmTlsStepHandle extends WasmDisposable {
  handshake_done(): boolean;
  inbound_plain(): Uint8Array;
  negotiated_kx_group(): string | undefined;
  outbound_tls(): Uint8Array;
}

export interface WasmTlsSessionHandle extends WasmDisposable {
  close_notify(): Uint8Array;
  feed_tls(encrypted: Uint8Array): WasmTlsStepHandle;
  handshake_done(): boolean;
  negotiated_kx_group(): string | undefined;
  peer_pin(): Uint8Array | undefined;
  refresh_traffic_keys(): Uint8Array;
  take_initial_outbound(): Uint8Array;
  write_plain(plaintext: Uint8Array): Uint8Array;
}

export interface WasmRelayEventHandle extends WasmDisposable {
  kind(): string;
  request(): number | undefined;
  ticket(): Uint8Array | undefined;
}

export interface WasmRelayDecoderHandle extends WasmDisposable {
  next_event(): WasmRelayEventHandle | undefined;
  push(bytes: Uint8Array): void;
}

export interface WasmFrameDecoderHandle extends WasmDisposable {
  next_frame(): Uint8Array | undefined;
  push(bytes: Uint8Array): void;
}

export interface WasmBrowserLinkCodeHandle extends WasmDisposable {
  device_pin(): Uint8Array;
  expires_at(): number;
  pair_token(): Uint8Array;
  relay_pin(): Uint8Array;
  relay_token(): Uint8Array;
  relay_ws_url(): string;
}

export interface WasmBrowserPairChallengeHandle extends WasmDisposable {
  device_label(): string;
  device_nonce(): Uint8Array;
}

export interface WasmBridge {
  readonly WasmIdentity: {
    generate(): WasmIdentityHandle;
    from_seed(seed: Uint8Array): WasmIdentityHandle;
  };
  readonly WasmTlsSession: {
    connect_client(identity: WasmIdentityHandle, server_pin: Uint8Array): WasmTlsSessionHandle;
  };
  readonly WasmRelayDecoder: new () => WasmRelayDecoderHandle;
  readonly WasmFrameDecoder: new (max_bytes: number) => WasmFrameDecoderHandle;
  readonly WasmBrowserLinkCode: {
    parse(text: string): WasmBrowserLinkCodeHandle;
  };
  encode_relay_register(token: Uint8Array): Uint8Array;
  encode_relay_dial(request: number, target_pin: Uint8Array): Uint8Array;
  encode_relay_ping(): Uint8Array;
  relay_control_byte(): number;
  relay_join_byte(): number;
  browser_fill_opening_byte(): number;
  browser_pair_sub_opening_byte(): number;
  encode_browser_pair_hello(
    pair_token: Uint8Array,
    browser_kind: string,
    label: string,
    browser_nonce: Uint8Array,
  ): Uint8Array;
  decode_browser_pair_challenge(body: Uint8Array): WasmBrowserPairChallengeHandle;
  decode_browser_pair_decision(body: Uint8Array): string;
  derive_browser_pair_sas(
    device_pin: Uint8Array,
    browser_pin: Uint8Array,
    pair_token: Uint8Array,
    device_nonce: Uint8Array,
    browser_nonce: Uint8Array,
  ): string;
  encode_socket_frame(payload: Uint8Array): Uint8Array;
  wasm_memory_bytes(): number;
}

export interface WasmBridgeModule extends WasmBridge {
  readonly WASM_BRIDGE_AVAILABLE: boolean;
  default(module_or_path?: { module_or_path: RequestInfo | URL | Response | BufferSource | WebAssembly.Module }): Promise<unknown>;
}
