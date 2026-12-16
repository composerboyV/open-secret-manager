#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Validates and builds the Linux Flatpak bundle (org.opensecretmanager.desktop)
# from the current repository commit into dist/flatpak/<short-commit>/.
#
#   scripts/package-flatpak.sh                    Build bundle (requires generated offline sources)
#   scripts/package-flatpak.sh --validate-only    Validate AppStream XML, desktop entry, and icons
#   scripts/package-flatpak.sh --generate-sources Generate cargo-sources.json and node-sources.json
#
# Set OSM_ALLOW_CHANGES=1 to build even when the working tree has uncommitted edits.
# Set OSM_FLATPAK_ARCH to override the target Flatpak arch (default: host uname -m).
set -eu
cd "$(dirname "$0")/.."

APP_ID="org.opensecretmanager.desktop"
FLATPAK_DIR="packaging/flatpak"
MANIFEST="$FLATPAK_DIR/$APP_ID.yml"
METAINFO="$FLATPAK_DIR/$APP_ID.metainfo.xml"
DESKTOP_FILE="$FLATPAK_DIR/$APP_ID.desktop"

mode="build"
for arg in "$@"; do
    case "$arg" in
        --validate-only) mode="validate" ;;
        --generate-sources) mode="generate" ;;
        -h|--help)
            sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

validate_metadata() {
    for required in \
        "$MANIFEST" \
        "$METAINFO" \
        "$DESKTOP_FILE" \
        "apps/desktop/src-tauri/icons/32x32.png" \
        "apps/desktop/src-tauri/icons/128x128.png" \
        "apps/desktop/src-tauri/icons/128x128@2x.png" \
        "apps/desktop/src-tauri/icons/icon.png" \
        "packaging/icon/icon.svg"
    do
        if [ ! -f "$required" ]; then
            echo "Missing required Flatpak packaging file: $required" >&2
            exit 1
        fi
    done

    if command -v appstreamcli >/dev/null 2>&1; then
        appstreamcli validate --pedantic --no-net "$METAINFO"
    elif command -v xmllint >/dev/null 2>&1; then
        xmllint --noout "$METAINFO"
        echo "Note: appstreamcli not installed; verified XML well-formedness with xmllint."
    else
        echo "Neither appstreamcli nor xmllint is installed to validate $METAINFO." >&2
        exit 1
    fi

    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$DESKTOP_FILE"
    else
        echo "Note: desktop-file-validate not installed; skipped Freedesktop entry lint."
    fi

    # Guard against accidental blanket sandbox escapes in active manifest lines.
    if grep -v '^[[:space:]]*#' "$MANIFEST" | grep -Eq -- '--filesystem=(host|home)|--socket=(session|system)-bus|--talk-name=org\.freedesktop\.Flatpak'; then
        echo "Refusing manifest with overly broad Flatpak sandbox permissions." >&2
        exit 1
    fi
    echo "Flatpak metadata and sandbox guard checks passed."
}

generate_sources() {
    if ! command -v flatpak-cargo-generator >/dev/null 2>&1; then
        echo "flatpak-cargo-generator is required (from flatpak/flatpak-builder-tools)." >&2
        exit 1
    fi
    if ! command -v flatpak-node-generator >/dev/null 2>&1; then
        echo "flatpak-node-generator is required (from flatpak/flatpak-builder-tools)." >&2
        exit 1
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        echo "python3 is required to merge root and desktop Cargo offline source manifests." >&2
        exit 1
    fi

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT

    flatpak-cargo-generator Cargo.lock -o "$work/cargo-root.json"
    flatpak-cargo-generator apps/desktop/src-tauri/Cargo.lock -o "$work/cargo-desktop.json"

    # Merge the two Cargo source lists while deduplicating identical vendored entries.
    python3 - "$work/cargo-root.json" "$work/cargo-desktop.json" "$FLATPAK_DIR/cargo-sources.json" <<'PY'
import json, sys

root_path, desktop_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
merged = []
seen = set()
for src in (root_path, desktop_path):
    with open(src, "r", encoding="utf-8") as fh:
        entries = json.load(fh)
    for entry in entries:
        key = json.dumps(entry, sort_keys=True)
        if key not in seen:
            seen.add(key)
            merged.append(entry)
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(merged, fh, indent=2)
    fh.write("\n")
PY

    flatpak-node-generator npm apps/desktop/package-lock.json -o "$FLATPAK_DIR/node-sources.json"
    echo "Generated $FLATPAK_DIR/cargo-sources.json and $FLATPAK_DIR/node-sources.json."
}

validate_metadata
if [ "$mode" = "validate" ]; then
    exit 0
fi
if [ "$mode" = "generate" ]; then
    generate_sources
    exit 0
fi

if [ -n "$(git status --porcelain)" ] && [ "${OSM_ALLOW_CHANGES:-}" != 1 ]; then
    echo "The working tree has changes: a package is built from a commit (set OSM_ALLOW_CHANGES=1 to override)." >&2
    exit 1
fi

for cmd in flatpak flatpak-builder; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "$cmd is required on Linux to build the Flatpak bundle." >&2
        exit 1
    fi
done

for generated in "$FLATPAK_DIR/cargo-sources.json" "$FLATPAK_DIR/node-sources.json"; do
    if [ ! -f "$generated" ]; then
        echo "Missing offline source manifest $generated. Run 'scripts/package-flatpak.sh --generate-sources' first." >&2
        exit 1
    fi
done

commit=$(git rev-parse HEAD)
short=$(git rev-parse --short "$commit")
arch=${OSM_FLATPAK_ARCH:-$(uname -m)}
version=$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    apps/desktop/src-tauri/tauri.conf.json | head -n 1)
if [ -z "$version" ]; then
    echo "Could not read desktop version from apps/desktop/src-tauri/tauri.conf.json." >&2
    exit 1
fi

out="dist/flatpak/$short"
rm -rf "$out"
mkdir -p "$out"

work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

flatpak-builder \
    --force-clean \
    --sandbox \
    --user \
    --arch="$arch" \
    --state-dir="$work/state" \
    --repo="$work/repo" \
    "$work/build-dir" \
    "$MANIFEST"

bundle_name="Open-Secret-Manager-$version-linux-$arch.flatpak"
flatpak build-bundle \
    --arch="$arch" \
    "$work/repo" \
    "$out/$bundle_name" \
    "$APP_ID"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$out" && sha256sum -- "$bundle_name" > SHA256SUMS)
else
    (cd "$out" && shasum -a 256 -- "$bundle_name" > SHA256SUMS)
fi

{
    printf 'commit %s\n' "$commit"
    printf 'version %s\n' "$version"
    printf 'arch %s\n' "$arch"
    printf 'app_id %s\n' "$APP_ID"
    printf 'bundle flatpak\n'
    printf 'built %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out/build-info.txt"

echo "Built Flatpak bundle into $out (unverified: no Linux desktop has run it)."
cat "$out/SHA256SUMS"
