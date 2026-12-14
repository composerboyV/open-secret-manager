# Self-hosting `osm-relay`

Run your own Open Secret Manager relay so your computers, phones, and remote
browser extensions can reach each other across networks without ever trusting a
third-party sync server.

`osm-relay` only forwards opaque pinned `X25519MLKEM768` + Ed25519 mutual TLS
1.3 byte streams between your devices. It cannot read vault items, keys, or
recovery material, and it stores only its own TLS identity (`relay.sqlite3`)
and bearer `token` on its `/data` volume. See
[`docs/reaching-devices.md`](../../docs/reaching-devices.md) for the protocol
and security model.

## Option A: Docker Compose + Caddy (any Linux VPS or home server)

This stack runs:

- **`osm-relay`** on TCP port `47830` for native desktop and mobile devices.
- **`caddy`** on ports `80` and `443` with automatic Let's Encrypt HTTPS,
  proxying `wss://<RELAY_HOST>/osm-relay` to `osm-relay`'s internal WebSocket
  adapter on port `8080` for remote browser extension connections (Track 1
  phone-backed fill and Track 2 opt-in standalone vault sync).

Port `8080` is never published to the host network—only Caddy reaches it over
Docker's private bridge, so `X-Forwarded-For` per-IP rate limiting cannot be
spoofed from the internet.

### Prerequisites

1. A Linux server (x86\_64 or ARM64; ~512 MB+ RAM for building, 256 MB RAM at
   runtime) with Docker and the Compose plugin (`docker compose`).
2. A DNS `A` and/or `AAAA` record pointing to the server (for example,
   `relay.example.com`).
3. Firewall ports open:
   - `47830/tcp` — native desktop & mobile relay connections
   - `443/tcp` — browser extension `wss://<RELAY_HOST>/osm-relay`
   - `80/tcp` — Let's Encrypt HTTP-01 certificate issuance and renewal

### 3-minute setup

From the repository root:

```sh
cd packaging/relay
cp .env.example .env
```

Edit `.env` and set `RELAY_HOST` to your domain:

```dotenv
RELAY_HOST=relay.example.com
```

Build and start both containers:

```sh
docker compose up -d --build
```

Read your one-time startup `RELAY-CODE` from the logs:

```sh
docker compose logs osm-relay
```

You will see a line like:

```text
RELAY-CODE OSM-RELAY1-...
```

> **Treat `RELAY-CODE` as a secret.** Anyone holding it can register through
> your relay (they still cannot read vault contents or join your vault).
> Subsequent restarts intentionally do not reprint the code into container logs.

### Connect your devices

1. **Desktop & phones:** In the unlocked desktop app, open **Devices → On
   different networks? Reach your devices through a relay you run…** and paste
   `OSM-RELAY1-...`. Other enrolled devices receive the relay configuration on
   their next sync.
2. **Remote browser extension (Track 1 or Track 2):** Use
   `wss://<RELAY_HOST>/osm-relay` as the relay WebSocket URL:
   - **Track 1 (phone-backed remote fill):** Enter
     `wss://<RELAY_HOST>/osm-relay` in the phone app's **Settings → Remote
     browsers** when generating an `OSM-BROWSER1-` pairing code.
   - **Track 2 (opt-in standalone sync):** Paste an away non-voting
     `OSM-PAIR1-` invitation and `wss://<RELAY_HOST>/osm-relay` into the
     extension's standalone vault workspace (`vault.html`).

### Day-2 operations

- **Print your relay code later without restarting:**
  ```sh
  docker compose exec -u osm osm-relay /usr/local/bin/entrypoint.sh --show-code
  ```
- **Rotate the relay token** (for example after removing a lost device or if a
  code leaked):
  ```sh
  docker compose exec -u osm osm-relay rm /data/token
  docker compose restart osm-relay
  docker compose logs --tail=20 osm-relay
  ```
  Paste the new `OSM-RELAY1-...` code in your desktop app.
- **Native TCP only (no WebSocket / no Caddy):** Set `RELAY_WS_LISTEN=` (empty)
  in `.env` and start only `osm-relay`:
  ```sh
  docker compose up -d --build osm-relay
  ```

### Already running Nginx or Caddy on ports 80/443?

Create `packaging/relay/compose.override.yml` (gitignored) to bind port `8080`
to host loopback only:

```yaml
services:
  osm-relay:
    ports:
      - "127.0.0.1:8080:8080/tcp"
```

Start only `osm-relay` (`docker compose up -d --build osm-relay`) and proxy
`/osm-relay` from your existing reverse proxy:

- **Caddy:**
  ```caddyfile
  handle /osm-relay {
      reverse_proxy 127.0.0.1:8080 {
          flush_interval -1
      }
  }
  ```
- **Nginx:**
  ```nginx
  location = /osm-relay {
      proxy_pass http://127.0.0.1:8080;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_buffering off;
      proxy_read_timeout 3600s;
  }
  ```

---

## Option B: Fly.io

If you prefer a small managed container instead of maintaining a VPS, copy
`packaging/relay/fly.toml` (or edit a local copy), replace `your-osm-relay` in
both `app` and `RELAY_PUBLIC`, pick a `primary_region` near you, and run from
the repository root:

```sh
fly apps create <name>
fly volumes create relay_data --size 1 --region <region> --config packaging/relay/fly.toml
fly deploy --config packaging/relay/fly.toml --dockerfile packaging/relay/Dockerfile --ha=false
fly logs
```

Notes for Fly.io:

- If IPv4-only devices cannot reach raw TCP port `47830` on Fly's shared IPv4
  address, allocate a dedicated IPv4 address (`fly ips allocate-v4`). IPv6 and
  port `443` (`wss://<name>.fly.dev/osm-relay`) require nothing extra.
- View your existing code later without restarting:
  `fly ssh console -C "/usr/local/bin/entrypoint.sh --show-code"`
- Rotate the token:
  `fly ssh console -C "rm /data/token"` followed by `fly machine restart` and
  `fly logs`.

---

## Security notes

- **Hardened container defaults:** In `compose.yml`, both containers run with
  `read_only: true`, `no-new-privileges:true`, dropped Linux capabilities, and
  explicit memory limits; `osm-relay` drops immediately to the unprivileged
  `osm` user.
- **Origin allowlist (anti-CSWSH):** `--ws-listen` rejects ordinary web pages
  with HTTP `403` by default, allowing only the published Chrome Web Store
  extension origin (`chrome-extension://pnjdoenkfffomcidikbkcegcpgipdjog`) and
  `moz-extension://<uuid>` origins. Set `RELAY_WS_ALLOW_ORIGINS` only for local
  unpacked extension development.
- **Inner PQ-mTLS inside `wss://`:** Caddy / Fly terminates outer WebPKI TLS so
  browsers can open a WebSocket, while the extension's WASM bridge and
  `osm-relay` / your devices run a second pinned `X25519MLKEM768` + Ed25519
  mutual TLS 1.3 tunnel inside binary WebSocket frames.
