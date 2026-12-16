# `osm-cli` (Read-Only CLI Utility)

`osm-cli` is a small, `#![forbid(unsafe_code)]`, read-only command-line utility
built directly on `osm-vault-core` for headless terminal workflows, automated
backup verification scripts, TOTP generation, and exporting stored SSH public
keys without launching the Desktop GUI.

## Building

```sh
cargo build --release --locked -p osm-cli
# Binary at: target/release/osm-cli
```

## Security model

- **Read-only commands:** `osm-cli` exposes only read-only query commands
  (it never creates, edits, or deletes vault items, modifies backup files, or
  syncs). When opening a local `vault.sqlite3` (`list`, `totp`, `ssh-pubkey`,
  or `verify-backup --vault`), `Vault::open` / `Vault::unlock` follows standard
  `osm-vault-core` behavior and opens SQLite read-write so SQLite can recover
  an unclean journal or migrate a pre-format-8 vault. Offline `verify-backup`
  with a recovery key does not open any vault database.
- **No secrets in command-line arguments:** `--password`, `-p` (including
  attached forms such as `-p<secret>`), `--recovery-key`, and `-k` (including
  `-k<key>`) are explicitly rejected (exit code `2`) so vault passwords and
  recovery keys never leak into process listings (`ps`) or shell history.
- **Hidden TTY or explicit stdin only:** Provide credentials at the hidden
  terminal prompt (on Unix) or explicitly via `--password-stdin` /
  `--recovery-key-stdin`. Secrets are read with a 4 KiB line bound into
  `Zeroizing<String>`, and vaults are locked immediately via an RAII drop guard.
- **Metadata-only listing:** `osm-cli list` prints only item IDs, kinds,
  titles, usernames, URLs, tags, and boolean flags—never passwords, TOTP seeds,
  card numbers, notes, custom field values, or SSH private keys.

## Vault path resolution

When `--vault <path>` is omitted, `osm-cli` checks:

1. The `OSM_VAULT_PATH` environment variable (a `vault.sqlite3` file or the
   folder containing it).
2. The default Desktop app data directory (`OpenSecretManager/vault.sqlite3`).

## Subcommands

### `verify-backup`

Cryptographically verifies a v4 or streaming v5 `.osmbackup` archive without
modifying any vault.

```sh
# Offline verification with a recovery key (prompted on TTY or via stdin):
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --recovery-key-stdin < /path/to/recovery.key

# Machine-readable JSON output for cron / monitoring scripts:
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --recovery-key-stdin --json < /path/to/recovery.key

# Verify against an existing unlocked vault instead of an offline recovery key:
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --vault /path/to/vault.sqlite3
```

### `list`

Lists live vault items (metadata only), optionally filtered by tag and/or kind.

```sh
osm-cli list --vault /path/to/vault.sqlite3
osm-cli list --tag work --kind login --json
```

### `totp`

Computes the current 6- or 8-digit RFC 6238 one-time code and remaining
validity window for an item matched by exact ID or case-insensitive title, then
immediately locks the vault. If multiple items share a title, `osm-cli` fails
closed and lists the matching IDs.

```sh
osm-cli totp "GitHub"
osm-cli totp <item-id> --json
```

### `ssh-pubkey`

Prints OpenSSH `authorized_keys`-formatted public key lines from the vault
(never private keys).

```sh
# All SSH public keys in the vault:
osm-cli ssh-pubkey

# One key by title or exact item ID (or JSON with SHA256 fingerprint):
osm-cli ssh-pubkey "Prod SSH Key"
osm-cli ssh-pubkey "Prod SSH Key" --json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or backup verified intact) |
| `1` | Verification, authentication, lookup, or vault error |
| `2` | CLI usage error or forbidden secret-in-argv flag |
