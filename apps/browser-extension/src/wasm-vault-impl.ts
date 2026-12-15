// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Default stub used by `tsc`, unit tests, and extension builds when the
// compiled `osm-wasm-vault` package (`target/wasm-vault-pkg-web`) is absent.
// When `target/wasm-vault-pkg-web` is present, `build.mjs` replaces this
// import with the real wasm-bindgen bindings.

import type {
  WasmLearnerJoinSessionHandle,
  WasmLearnerSyncSessionHandle,
  WasmStandaloneVaultHandle,
  WasmVaultCreatedHandle,
} from "./wasm-vault-types.ts";

export const WASM_VAULT_AVAILABLE = false;

function unavailable(): never {
  throw new Error("Standalone vault is not included in this build (WebAssembly vault module missing).");
}

export default async function init(): Promise<unknown> {
  unavailable();
}

export const WasmStandaloneVault = {
  create(): WasmVaultCreatedHandle { unavailable(); },
  from_snapshot(): WasmStandaloneVaultHandle { unavailable(); },
  restore_backup(): WasmStandaloneVaultHandle { unavailable(); },
};

export const WasmLearnerJoinSession = {
  start(): WasmLearnerJoinSessionHandle { unavailable(); },
};

export const WasmLearnerSyncSession = {
  start(): WasmLearnerSyncSessionHandle { unavailable(); },
};

export function generate_password_json(): string { unavailable(); }
export function generate_passphrase_json(): string { unavailable(); }
export function random_bytes(): Uint8Array { unavailable(); }
export function wasm_linear_memory_bytes(): bigint { return 0n; }
