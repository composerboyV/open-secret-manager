# Minimal container image for `osm-relay` (with `--features relay-ws` for
# Track 1/2 browser extension WebSocket support alongside native TCP 47830).
#
# Build from the repository root:
#   docker build -f packaging/relay/Dockerfile -t osm-relay .
#
# See packaging/relay/README.md and docs/reaching-devices.md.

FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p osm-vault-peer --features relay-ws --bin osm-relay

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN useradd --system --home-dir /data --shell /usr/sbin/nologin osm \
 && install -d -o osm -g osm -m 0700 /data
COPY --from=build /src/target/release/osm-relay /usr/local/bin/osm-relay
COPY packaging/relay/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# Persistent state volume holding `relay.sqlite3` (TLS identity) and `token`.
# Losing this volume generates a new identity and code on next startup.
VOLUME /data
EXPOSE 47830 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
