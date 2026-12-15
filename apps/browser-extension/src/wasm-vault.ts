// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Singleton lazy loader for the pure-Rust `osm-wasm-vault` WebAssembly module.
// Imported ONLY by `popup.ts` (when Tier 2 standalone mode is active) and
// `vault.ts` (dedicated standalone vault window). NEVER imported by
// `background.ts`, so Tier 1 (Desktop / Track 1 remote phone) users never load
// Argon2id or allocate the standalone 80 MiB linear memory.

import * as impl from "./wasm-vault-impl.ts";
import { WASM_VAULT_AVAILABLE } from "./wasm-vault-avail.ts";
import type { WasmVault, WasmVaultModule } from "./wasm-vault-types.ts";

const mod = impl as unknown as WasmVaultModule;

let initialized: Promise<WasmVault> | null = null;

/** Whether this build bundles the pure-Rust standalone vault WebAssembly module. */
export function isWasmVaultAvailable(): boolean {
  return WASM_VAULT_AVAILABLE && mod.WASM_VAULT_AVAILABLE;
}

/** Instantiates the standalone WebAssembly vault module once per extension document. */
export function loadWasmVault(): Promise<WasmVault> {
  if (!mod.WASM_VAULT_AVAILABLE) {
    return Promise.reject(
      new Error("Standalone vault is not included in this build (WebAssembly vault module missing)."),
    );
  }
  if (!initialized) {
    initialized = (async () => {
      const wasmUrl = chrome.runtime.getURL("osm_wasm_vault_bg.wasm");
      await mod.default({ module_or_path: wasmUrl });
      return mod;
    })().catch((err) => {
      initialized = null;
      throw err;
    });
  }
  return initialized;
}
