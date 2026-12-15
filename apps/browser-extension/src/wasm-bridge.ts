// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Singleton lazy loader for the pure-Rust `osm-wasm-bridge` WebAssembly module.
// Initialized on demand only when Track 1 remote mode or pairing is used, so
// local native-host users pay zero startup or memory cost.

import * as impl from "./wasm-bridge-impl.ts";
import type { WasmBridge, WasmBridgeModule } from "./wasm-bridge-types.ts";

const mod = impl as unknown as WasmBridgeModule;

let initialized: Promise<WasmBridge> | null = null;

/** Whether this build bundles the pure-Rust PQ-mTLS WebAssembly bridge. */
export function isWasmBridgeAvailable(): boolean {
  return mod.WASM_BRIDGE_AVAILABLE;
}

/** Instantiates the WebAssembly module once and returns its typed bindings. */
export function loadWasmBridge(): Promise<WasmBridge> {
  if (!mod.WASM_BRIDGE_AVAILABLE) {
    return Promise.reject(
      new Error("Remote relay transport is not included in this build (WebAssembly crypto bridge missing)."),
    );
  }
  if (!initialized) {
    initialized = (async () => {
      const wasmUrl = chrome.runtime.getURL("osm_wasm_bridge_bg.wasm");
      await mod.default({ module_or_path: wasmUrl });
      return mod;
    })().catch((err) => {
      initialized = null;
      throw err;
    });
  }
  return initialized;
}
