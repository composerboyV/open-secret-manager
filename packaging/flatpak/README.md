# Flatpak packaging (`org.opensecretmanager.desktop`)

> **Status:** Flatpak manifest, desktop entry, and AppStream MetaInfo are provided for
> building from source on Linux. As noted in [`docs/release.md`](../../docs/release.md),
> Linux packages have **not** yet been verified end-to-end on a physical Linux desktop
> session.

This folder packages the Open Secret Manager desktop app for Flatpak using minimal
sandbox permissions that follow [`docs/threat-model.md`](../../docs/threat-model.md).

## Files

- [`org.opensecretmanager.desktop.yml`](org.opensecretmanager.desktop.yml) — Flatpak
  manifest targeting `org.gnome.Platform//49` (`webkit2gtk-4.1` + `gtk+-3.0`) with
  offline `rust-stable` and `node24` SDK extensions.
- [`org.opensecretmanager.desktop.metainfo.xml`](org.opensecretmanager.desktop.metainfo.xml) —
  AppStream 1.0 MetaInfo for software centers and Flathub validation.
- [`org.opensecretmanager.desktop.desktop`](org.opensecretmanager.desktop.desktop) —
  Freedesktop desktop entry wiring the `open-secret-manager` binary and hicolor icons.

## Sandbox permissions & threat model

The manifest requests only the narrow permissions needed to run the local vault,
keystore, session-lock watcher, and peer-to-peer sync:

| Permission | Why it is requested |
| --- | --- |
| `--share=ipc` | Shared memory for Wayland/X11 GUI rendering. |
| `--socket=wayland`, `--socket=fallback-x11` | Native Wayland windowing and clipboard (with X11 fallback). |
| `--device=dri` | GPU-accelerated WebKitGTK 4.1 rendering. |
| `--share=network` | Direct peer-to-peer LAN/VPN sync, optional owner-hosted `osm-relay`, and explicit user-triggered 2-of-2 update or HIBP k-Anonymity checks. The app has no cloud backend or telemetry. |
| `--talk-name=org.freedesktop.secrets` | Desktop Secret Service keystore (`gnome-keyring` / KWallet) used to seal the peer TLS key and rollback counter. |
| `--system-talk-name=org.freedesktop.login1` | System `logind` `PrepareForSleep` and `Session.Lock` signals so the vault locks on sleep, screen lock, or seat switch. |

### Intentionally omitted permissions

The manifest deliberately does **not** request:

- `--filesystem=host` or `--filesystem=home`
- `--socket=session-bus` or `--socket=system-bus`
- `--talk-name=org.freedesktop.Flatpak` (host command spawning)

All file open/save dialogs (`.osmbackup`, `.kdbx`, FIDO CXF, CSV, encrypted file
attachments) route through the XDG `FileChooser` portal (`org.freedesktop.portal.Desktop`),
giving the app access only to the individual files you choose.

## Honest sandbox limits & workarounds

1. **Vault storage location:** Inside Flatpak, `$XDG_DATA_HOME` maps to
   `~/.var/app/org.opensecretmanager.desktop/data`, so the app stores its vault
   under `~/.var/app/org.opensecretmanager.desktop/data/OpenSecretManager` (matching
   `dirs::data_dir().join("OpenSecretManager")`). Vault files, attachments, and peer
   state stay isolated inside that directory (`0700`).
2. **Browser native messaging (`osm-native-host`):**
   An unsandboxed host browser (Chrome, Chromium, Brave, Edge, Firefox) reads native
   messaging host manifests from `~/.config/<browser>/NativeMessagingHosts/` or
   `~/.mozilla/native-messaging-hosts/` and executes the host binary on the host
   filesystem. Because this Flatpak deliberately omits `--filesystem=home` and
   `--talk-name=org.freedesktop.Flatpak`, automatic local native-messaging registration
   from inside the Flatpak sandbox will not reach a host-installed browser.
   - **Recommended sandbox-clean option:** Pair the browser extension via **Track 1
     Remote Browser** mode (WASM post-quantum mTLS over your own self-hosted
     `osm-relay`), which needs no host native-messaging binary or filesystem bridge.
   - **Host native-messaging option:** Install the host `.deb` or `.AppImage` package
     instead if you want local Unix-socket browser filling without a relay. Do **not**
     grant blanket `--filesystem=host` to a password manager.
3. **Opt-in Native SSH Agent (`agent.sock`):**
   When you explicitly enable the SSH Agent in Settings (off by default), Open Secret
   Manager binds its owner-only (`0600`, peer-UID-checked) Unix socket inside its data
   directory:
   ```sh
   export SSH_AUTH_SOCK="$HOME/.var/app/org.opensecretmanager.desktop/data/OpenSecretManager/agent.sock"
   ```
   Because Flatpak bind-mounts `~/.var/app/org.opensecretmanager.desktop/data` directly
   from the host home directory, host `ssh` and `git` processes running under your UID
   can connect to that socket path without adding any Flatpak filesystem overrides.
   *(Note: this Flatpak SSH socket path has not yet been verified on a physical Linux
   desktop; use `.deb` or `.AppImage` if your system uses nested user namespaces where
   peer UIDs differ.)*
4. **Clipboard history hints on Wayland:** As documented in
   [`docs/release.md`](../../docs/release.md), concealed clipboard hints work on
   wlroots compositors and KDE Klipper; GNOME Wayland falls back via Xwayland and
   remains untested on a physical desktop.

## Building & validating offline

### Prerequisites (Linux host)

```sh
flatpak install flathub \
  org.gnome.Platform//49 \
  org.gnome.Sdk//49 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08 \
  org.freedesktop.Sdk.Extension.node24//25.08
```

Install `flatpak-builder`, `appstream` (`appstreamcli`), `desktop-file-utils`
(`desktop-file-validate`), and the Flathub offline source generators
([`flatpak-cargo-generator`](https://github.com/flatpak/flatpak-builder-tools/tree/master/cargo)
and [`flatpak-node-generator`](https://github.com/flatpak/flatpak-builder-tools/tree/master/node)).

### 1. Validate AppStream & desktop metadata

```sh
scripts/package-flatpak.sh --validate-only
```

Or run the tools directly:

```sh
appstreamcli validate --pedantic packaging/flatpak/org.opensecretmanager.desktop.metainfo.xml
desktop-file-validate packaging/flatpak/org.opensecretmanager.desktop.desktop
```

### 2. Generate offline source manifests from lockfiles

Open Secret Manager has two Cargo lockfiles (`Cargo.lock` for `osm-native-host` and
`apps/desktop/src-tauri/Cargo.lock` for `open-secret-manager`) and one npm lockfile
(`apps/desktop/package-lock.json`). Generate the merged offline manifests once per
dependency update:

```sh
scripts/package-flatpak.sh --generate-sources
```

This creates the gitignored `packaging/flatpak/cargo-sources.json` and
`packaging/flatpak/node-sources.json` files so `flatpak-builder` compiles completely
offline without `--share=network` in `build-args`.

### 3. Build the `.flatpak` bundle

```sh
scripts/package-flatpak.sh
```

The bundle, `SHA256SUMS`, and `build-info.txt` are written to
`dist/flatpak/<short-commit>/`.
