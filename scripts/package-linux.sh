#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Builds the Linux packages (.deb and .AppImage) of the desktop app from the
# current commit, in a container, and puts them in dist/linux/. Linux is built
# but not verified; see docs/release.md.
#
#   scripts/package-linux.sh
#
# OSM_DOCKER_CONTEXT names the Docker context to build in (default: the
# current one), and OSM_LINUX_PLATFORM the system to build for (default:
# linux/amd64; linux/arm64 also works). OSM_ALLOW_CHANGES=1 builds the last
# commit even though the working tree has changes, which are left out.
set -eu
cd "$(dirname "$0")/.."

platform=${OSM_LINUX_PLATFORM:-linux/amd64}
case "$platform" in
    linux/amd64) arch=amd64 ;;
    linux/arm64) arch=arm64 ;;
    *) arch=${platform##*/} ;;
esac
docker() { command docker ${OSM_DOCKER_CONTEXT:+--context "$OSM_DOCKER_CONTEXT"} "$@"; }

if [ -n "$(git status --porcelain)" ] && [ "${OSM_ALLOW_CHANGES:-}" != 1 ]; then
    echo "The working tree has changes: a package is built from a commit." >&2
    exit 1
fi
commit=$(git rev-parse HEAD)
epoch=$(git log -1 --format=%ct)
version=$(git show "$commit:apps/desktop/src-tauri/tauri.conf.json" \
    | sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)
if [ -z "$version" ]; then
    echo "Could not read desktop version from apps/desktop/src-tauri/tauri.conf.json." >&2
    exit 1
fi
out="dist/linux/$(git rev-parse --short "$commit")"
rm -rf "$out"
mkdir -p "$out"

container=""
work=$(mktemp -d)
trap '[ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true; chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

docker build --platform "$platform" -t osm-linux-build packaging/linux
container=$(docker create --platform "$platform" -e SOURCE_DATE_EPOCH="$epoch" osm-linux-build)

# Only what the commit holds goes in.
git archive --format=tar "$commit" | docker cp - "$container:/src"
docker start --attach "$container"

mkdir -p "$work/deb" "$work/appimage"
docker cp "$container:/src/apps/desktop/src-tauri/target/release/bundle/deb/." - | tar -x -C "$work/deb"
docker cp "$container:/src/apps/desktop/src-tauri/target/release/bundle/appimage/." - | tar -x -C "$work/appimage"

deb=$(find "$work/deb" -maxdepth 2 -type f -name '*.deb' -print)
deb_count=$(printf '%s\n' "$deb" | grep -c . || true)
if [ "$deb_count" -ne 1 ]; then
    echo "expected one .deb, found $deb_count" >&2
    exit 1
fi

appimage=$(find "$work/appimage" -maxdepth 2 -type f -name '*.AppImage' -print)
appimage_count=$(printf '%s\n' "$appimage" | grep -c . || true)
if [ "$appimage_count" -ne 1 ]; then
    echo "expected one .AppImage, found $appimage_count" >&2
    exit 1
fi

deb_name="Open-Secret-Manager-$version-linux-$arch.deb"
appimage_name="Open-Secret-Manager-$version-linux-$arch.AppImage"
cp "$deb" "$out/$deb_name"
cp "$appimage" "$out/$appimage_name"
chmod 0755 "$out/$appimage_name"

(cd "$out" && shasum -a 256 -- "$deb_name" "$appimage_name" > SHA256SUMS)
{
    printf 'commit %s\n' "$commit"
    printf 'version %s\n' "$version"
    printf 'platform %s\n' "$platform"
    printf 'bundles deb,appimage\n'
    printf 'built %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out/build-info.txt"
echo "Built into $out (unverified: no Linux desktop has run it)."
cat "$out/SHA256SUMS"
