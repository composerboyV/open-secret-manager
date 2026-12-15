#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Builds the browser extension (including both pure-Rust WebAssembly modules:
# osm-wasm-bridge for Track 1 and osm-wasm-vault for Track 2) from the current
# commit and puts in dist/extension/<commit>/ what the browsers' stores take:
# the Firefox add-on for addons.mozilla.org, the Chromium extension for the
# Chrome Web Store, and the self-contained source archive AMO's reviewers
# rebuild both WASM modules and the extension from. See
# apps/browser-extension/README.md.
#
#   scripts/package-extension.sh
#
# The Chrome Web Store gives an extension an ID of its own and takes no
# `key` in its manifest, so the package for it leaves the key out; the
# extension loaded unpacked keeps the ID the key gives it.
# OSM_ALLOW_CHANGES=1 builds although the working tree has changes; the
# source archive is still the commit's.
# OSM_CARGO_OFFLINE=1 passes --offline to cargo build.
set -eu
cd "$(dirname "$0")/.."
root=$PWD

if [ -n "$(git status --porcelain)" ] && [ "${OSM_ALLOW_CHANGES:-}" != 1 ]; then
    echo "The working tree has changes: the extension is packaged from a commit." >&2
    exit 1
fi
commit=$(git rev-parse HEAD)
short=$(git rev-parse --short HEAD)
version=$(node -p 'require("./apps/browser-extension/manifest.firefox.json").version')
chromium_version=$(node -p 'require("./apps/browser-extension/manifest.chromium.json").version')
pkg_version=$(node -p 'require("./apps/browser-extension/package.json").version')
if [ "$version" != "$chromium_version" ] || [ "$version" != "$pkg_version" ]; then
    echo "The extension versions disagree (Firefox $version, Chromium $chromium_version, package.json $pkg_version): make them one." >&2
    exit 1
fi
out="$root/dist/extension/$short"
rm -rf "$out"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "${OSM_ALLOW_CHANGES:-}" = 1 ]; then
    src_dir="$root"
    build_dir="$root/apps/browser-extension"
    target_dir="${CARGO_TARGET_DIR:-$root/target}"
    bridge_pkg="$target_dir/wasm-pkg-web"
    vault_pkg="$target_dir/wasm-vault-pkg-web"
else
    # Export a clean commit snapshot so untracked files or stale dist/target
    # artifacts in the working tree cannot leak into release store archives.
    mkdir -p "$work/src"
    git archive "$commit" \
        Cargo.toml Cargo.lock LICENSE crates apps/native-host apps/browser-extension scripts/build-extension-wasm.sh |
        tar -x -C "$work/src"
    src_dir="$work/src"
    build_dir="$work/src/apps/browser-extension"
    target_dir="${OSM_CARGO_TARGET_DIR:-$work/target}"
    bridge_pkg="$work/wasm-pkg-web"
    vault_pkg="$work/wasm-vault-pkg-web"
fi

(
    cd "$src_dir"
    CARGO_TARGET_DIR="$target_dir" \
        OSM_WASM_PKG_DIR="$bridge_pkg" \
        OSM_WASM_VAULT_PKG_DIR="$vault_pkg" \
        sh scripts/build-extension-wasm.sh
)

(
    cd "$build_dir"
    npm ci --no-audit --no-fund >/dev/null
    OSM_WASM_PKG_DIR="$bridge_pkg" \
        OSM_WASM_VAULT_PKG_DIR="$vault_pkg" \
        OSM_REQUIRE_WASM=1 \
        OSM_REQUIRE_WASM_VAULT=1 \
        npm run -s build
)

# Fail-closed verification: both WASM binaries must be bundled, and Tier 1's
# background script must never import the standalone vault module.
for browser in firefox chromium; do
    dist_dir="$build_dir/dist/$browser"
    for wasm_file in osm_wasm_bridge_bg.wasm osm_wasm_vault_bg.wasm; do
        if [ ! -s "$dist_dir/$wasm_file" ]; then
            echo "Packaged $browser extension is missing $wasm_file." >&2
            exit 1
        fi
    done
    if grep -qE 'osm_wasm_vault_bg\.wasm|WasmStandaloneVault' "$dist_dir/background.js"; then
        echo "Tier 1 isolation violation: $browser background.js references osm-wasm-vault." >&2
        exit 1
    fi
done

# One file, its entries in a fixed order and without the Mac's metadata.
pack() {
    (cd "$1" && find . -type f ! -name .DS_Store | LC_ALL=C sort | sed 's|^\./||' |
        COPYFILE_DISABLE=1 zip -q -X -@ "$2")
}
pack "$build_dir/dist/firefox" "$out/open-secret-manager-firefox-$version.zip"
cp -R "$build_dir/dist/chromium" "$work/chromium"
node -e '
const fs = require("fs");
const path = process.argv[1];
const manifest = JSON.parse(fs.readFileSync(path, "utf8"));
delete manifest.key;
fs.writeFileSync(path, JSON.stringify(manifest, null, 2) + "\n");
' "$work/chromium/manifest.json"
pack "$work/chromium" "$out/open-secret-manager-chromium-$version.zip"
source_paths="Cargo.toml Cargo.lock LICENSE crates apps/native-host apps/browser-extension"
if git cat-file -e "$commit:scripts/build-extension-wasm.sh" 2>/dev/null; then
    source_paths="$source_paths scripts/build-extension-wasm.sh"
fi
# shellcheck disable=SC2086
git archive --format=zip --prefix=open-secret-manager-extension/ \
    -o "$out/open-secret-manager-extension-$version-source.zip" \
    "$commit" $source_paths

(cd "$out" && shasum -a 256 -- *.zip > SHA256SUMS)
{
    echo "commit $commit"
    if [ -n "$(git status --porcelain)" ]; then echo "with uncommitted changes: not a release"; fi
    echo "version $version"
    echo "$(rustc --version)"
    echo "$(cargo --version)"
    echo "$(wasm-bindgen --version)"
    echo "node $(node --version), npm $(npm --version)"
    echo "osm_wasm_bridge_bg.wasm $(shasum -a 256 "$build_dir/dist/firefox/osm_wasm_bridge_bg.wasm" | awk '{print $1}')"
    echo "osm_wasm_vault_bg.wasm $(shasum -a 256 "$build_dir/dist/firefox/osm_wasm_vault_bg.wasm" | awk '{print $1}')"
} > "$out/build-info.txt"
echo "Packaged into $out"
cat "$out/SHA256SUMS"
