#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Builds the browser extension's two WebAssembly modules from the workspace
# into target/wasm-pkg-web and target/wasm-vault-pkg-web:
#
#   1. osm-wasm-bridge (Track 1 PQ-mTLS relay transport, 4 MiB fixed memory)
#   2. osm-wasm-vault  (Track 2 standalone vault + learner, 80 MiB fixed memory)
#
# Works both from the repository root and from an unpacked AMO reviewer source
# archive (open-secret-manager-extension-<version>-source.zip).
#
#   sh scripts/build-extension-wasm.sh
#
# Environment overrides:
#   CARGO_TARGET_DIR          Cargo target directory (default: ./target)
#   OSM_WASM_PKG_DIR          output for osm-wasm-bridge (default: $CARGO_TARGET_DIR/wasm-pkg-web)
#   OSM_WASM_VAULT_PKG_DIR    output for osm-wasm-vault (default: $CARGO_TARGET_DIR/wasm-vault-pkg-web)
#   OSM_CARGO_OFFLINE=1       pass --offline to cargo build
set -eu
cd "$(dirname "$0")/.."
root=$PWD

if [ ! -f Cargo.lock ] || [ ! -f Cargo.toml ]; then
    echo "Run scripts/build-extension-wasm.sh from the repository or unpacked source archive root." >&2
    exit 1
fi

expected_bindgen=$(awk '
    /^name = "wasm-bindgen"$/ { found = 1; next }
    found && /^version = / { gsub(/"/, "", $3); print $3; exit }
    /^$/ { found = 0 }
' Cargo.lock)

if [ -z "$expected_bindgen" ]; then
    echo "Could not read wasm-bindgen version from Cargo.lock." >&2
    exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
    echo "wasm-bindgen CLI is required: cargo install --locked wasm-bindgen-cli --version $expected_bindgen" >&2
    exit 1
fi

actual_bindgen=$(wasm-bindgen --version | awk '{print $2}')
if [ "$actual_bindgen" != "$expected_bindgen" ]; then
    echo "wasm-bindgen CLI version mismatch: found $actual_bindgen, Cargo.lock pins $expected_bindgen." >&2
    echo "Install the matching version: cargo install --locked wasm-bindgen-cli --version $expected_bindgen" >&2
    exit 1
fi

target_dir="${CARGO_TARGET_DIR:-$root/target}"
bridge_out="${OSM_WASM_PKG_DIR:-$target_dir/wasm-pkg-web}"
vault_out="${OSM_WASM_VAULT_PKG_DIR:-$target_dir/wasm-vault-pkg-web}"

offline_flag=""
if [ "${OSM_CARGO_OFFLINE:-0}" = 1 ]; then
    offline_flag="--offline"
fi

echo "Building osm-wasm-bridge (wasm32-unknown-unknown, wasm-release, 4 MiB fixed memory)..."
# shellcheck disable=SC2086
RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=4194304' \
    CARGO_TARGET_DIR="$target_dir" \
    cargo build $offline_flag --profile wasm-release --target wasm32-unknown-unknown --locked -p osm-wasm-bridge

rm -rf "$bridge_out"
wasm-bindgen --target web --out-dir "$bridge_out" \
    "$target_dir/wasm32-unknown-unknown/wasm-release/osm_wasm_bridge.wasm"

echo "Building osm-wasm-vault (wasm32-unknown-unknown, wasm-release, 80 MiB fixed memory)..."
# shellcheck disable=SC2086
RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=--initial-memory=83886080' \
    CARGO_TARGET_DIR="$target_dir" \
    cargo build $offline_flag --profile wasm-release --target wasm32-unknown-unknown --locked -p osm-wasm-vault

rm -rf "$vault_out"
wasm-bindgen --target web --out-dir "$vault_out" \
    "$target_dir/wasm32-unknown-unknown/wasm-release/osm_wasm_vault.wasm"

for required in \
    "$bridge_out/osm_wasm_bridge.js" \
    "$bridge_out/osm_wasm_bridge_bg.wasm" \
    "$vault_out/osm_wasm_vault.js" \
    "$vault_out/osm_wasm_vault_bg.wasm"
do
    if [ ! -s "$required" ]; then
        echo "Expected WASM artifact missing or empty: $required" >&2
        exit 1
    fi
done

echo "WASM packages ready:"
echo "  bridge: $bridge_out"
echo "  vault:  $vault_out"
