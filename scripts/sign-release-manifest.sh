#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Wrapper around `osm-release-sign` (ADR-0003 offline release-manifest Ed25519
# key generation, manifest signing, and 2-of-2 Sigstore self-verification).
#
# Passphrases are read exclusively from `OSM_RELEASE_KEY_PASSWORD` in the
# environment (never command-line arguments).
#
# Examples:
#   OSM_RELEASE_KEY_PASSWORD=... scripts/sign-release-manifest.sh keygen --out ~/.osm-release/release-manifest.key
#   OSM_RELEASE_KEY_PASSWORD=... scripts/sign-release-manifest.sh sign-desktop \
#     --version 0.4.0 --commit <40-hex> --released-at 2026-12-12T03:00:00Z \
#     --dir dist/desktop/<short>/release --key ~/.osm-release/release-manifest.key
set -eu
cd "$(dirname "$0")/.."
exec cargo run --locked -p osm-update-verify --features cli --bin osm-release-sign -- "$@"
