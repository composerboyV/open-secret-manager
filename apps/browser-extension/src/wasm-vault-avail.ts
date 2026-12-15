// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Tiny availability flag separated from `wasm-vault-impl.ts` so `background.ts`
// and `options.ts` can check whether `osm-wasm-vault` is bundled without pulling
// any wasm-bindgen glue into their bundles. Replaced by `build.mjs` when
// `target/wasm-vault-pkg-web` is present.

export const WASM_VAULT_AVAILABLE = false;
