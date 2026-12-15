#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Starts `osm-relay` on its persistent `/data` volume as the unprivileged `osm`
# user.
#
# Environment variables:
# - RELAY_PUBLIC (required): where native TCP devices reach it (`host:port`).
# - RELAY_LISTEN (optional): native TCP bind address (default `[::]:47830`).
# - RELAY_WS_LISTEN (optional): bind address for the browser WebSocket adapter
#   (e.g. `[::]:8080`, behind Caddy or Fly.io TLS termination on port 443).
# - RELAY_WS_TRUST_PROXY_HEADER (optional): `x-forwarded-for` or `fly-client-ip`.
# - RELAY_WS_ALLOW_ORIGINS (optional): comma-separated extra extension origins
#   beyond the built-in Chrome Web Store ID and `moz-extension://<uuid>`.
#
# Pass `--show-code` as the sole argument to print the existing `RELAY-CODE`
# and exit without binding ports or restarting a running relay.
set -eu

: "${RELAY_PUBLIC:?set RELAY_PUBLIC to host:port}"
RELAY_LISTEN="${RELAY_LISTEN:-[::]:47830}"

if [ "${1:-}" = "--show-code" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        exec setpriv --reuid=osm --regid=osm --clear-groups \
            /usr/local/bin/osm-relay --show-code /data "$RELAY_LISTEN" "$RELAY_PUBLIC"
    fi
    exec /usr/local/bin/osm-relay --show-code /data "$RELAY_LISTEN" "$RELAY_PUBLIC"
fi

if [ "$(id -u)" -eq 0 ] && [ "$(stat -c '%u:%g' /data)" != "$(id -u osm):$(id -g osm)" ]; then
    chown -R osm:osm /data
fi

set --
if [ -n "${RELAY_WS_LISTEN:-}" ]; then
    set -- "$@" --ws-listen "$RELAY_WS_LISTEN"
    if [ -n "${RELAY_WS_TRUST_PROXY_HEADER:-}" ]; then
        set -- "$@" --ws-trust-proxy-header "$RELAY_WS_TRUST_PROXY_HEADER"
    fi
    if [ -n "${RELAY_WS_ALLOW_ORIGINS:-}" ]; then
        old_ifs=$IFS
        IFS=,
        for origin in $RELAY_WS_ALLOW_ORIGINS; do
            if [ -n "$origin" ]; then
                set -- "$@" --ws-allow-origin "$origin"
            fi
        done
        IFS=$old_ifs
    fi
fi

if [ "$(id -u)" -eq 0 ]; then
    exec setpriv --reuid=osm --regid=osm --clear-groups \
        /usr/local/bin/osm-relay "$@" /data "$RELAY_LISTEN" "$RELAY_PUBLIC"
fi
exec /usr/local/bin/osm-relay "$@" /data "$RELAY_LISTEN" "$RELAY_PUBLIC"
