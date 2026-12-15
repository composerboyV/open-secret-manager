// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Generates the Kotlin and Swift bindings from the built library; see
//! `scripts/mobile-bindings.sh`.

fn main() {
    uniffi::uniffi_bindgen_main()
}
