#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Measures Rust statement/line/region coverage across the core security crates
# using rustc's built-in `-C instrument-coverage` and the `llvm-tools` rustup
# component (zero extra crates).
#
#   rustup component add llvm-tools
#   scripts/coverage.sh [crate ...]
set -eu
cd "$(dirname "$0")/.."

toolchain_arg=""
if [ -n "${RUSTUP_TOOLCHAIN:-}" ]; then
    toolchain_arg="+$RUSTUP_TOOLCHAIN"
fi

# shellcheck disable=SC2086
host=$(rustc $toolchain_arg -vV | sed -n 's/^host: //p')
# shellcheck disable=SC2086
sysroot=$(rustc $toolchain_arg --print sysroot)
llvm_bin="$sysroot/lib/rustlib/$host/bin"
if [ ! -x "$llvm_bin/llvm-profdata" ] || [ ! -x "$llvm_bin/llvm-cov" ]; then
    echo "llvm-tools component is missing; install with: rustup component add llvm-tools" >&2
    exit 1
fi

crates=${*:-osm-origin osm-browser-link osm-update-verify osm-vault-core osm-vault-sync osm-vault-membership osm-peer-tls}
cov_target=${OSM_COV_TARGET_DIR:-target/coverage}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pkg_flags=""
for crate in $crates; do
    pkg_flags="$pkg_flags -p $crate"
done

export CARGO_TARGET_DIR="$cov_target"
export RUSTFLAGS="-C instrument-coverage"
export LLVM_PROFILE_FILE="$work/osm-%p-%m.profraw"

# Build test binaries and capture their exact paths via Cargo JSON output.
# shellcheck disable=SC2086
cargo $toolchain_arg test --locked --offline --no-run --lib $pkg_flags --message-format=json \
    >"$work/build.json"

binaries=$(python3 - "$work/build.json" <<'EOF'
import json, sys
seen = []
for line in open(sys.argv[1]):
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("profile", {}).get("test"):
        exe = msg.get("executable")
        if exe and exe not in seen:
            seen.append(exe)
for exe in seen:
    print(exe)
EOF
)

if [ -z "$binaries" ]; then
    echo "no instrumented test binaries produced" >&2
    exit 1
fi

# Run the instrumented test suites.
# shellcheck disable=SC2086
cargo $toolchain_arg test --locked --offline --lib $pkg_flags >/dev/null

"$llvm_bin/llvm-profdata" merge -sparse "$work"/*.profraw -o "$work/merged.profdata"

set --
while IFS= read -r bin; do
    [ -n "$bin" ] || continue
    if [ "$#" -eq 0 ]; then
        set -- "$bin"
    else
        set -- "$@" --object "$bin"
    fi
done <<EOF
$binaries
EOF

ignore_re='(/\.cargo/|/rustc/|/tests/|/tests\.rs$|_tests\.rs$|/properties\.rs$|/fixtures\.rs$)'
if [ "${OSM_COV_SHOW_FILES:-0}" = 1 ]; then
    "$llvm_bin/llvm-cov" report \
        --instr-profile="$work/merged.profdata" \
        --ignore-filename-regex="$ignore_re" \
        "$@"
else
    "$llvm_bin/llvm-cov" report \
        --instr-profile="$work/merged.profdata" \
        --ignore-filename-regex="$ignore_re" \
        --summary-only \
        "$@"
fi
