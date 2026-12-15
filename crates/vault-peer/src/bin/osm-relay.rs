// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! A relay for a vault's devices, run by the owner on a machine their
//! devices can all reach: a rented server, or a computer at home with a port
//! forwarded to it. It passes bytes between devices that cannot reach each
//! other directly and can read none of them (see the relay module of
//! `osm-vault-peer`, and docs/reaching-devices.md).
//!
//! ```text
//! osm-relay [--print-code | --show-code] <folder> <listen-addr> <public-addr>
//! ```
//!
//! `folder` keeps the relay's TLS identity (`relay.sqlite3`) and its token
//! (`token`), made on the first run; `listen-addr` is where it listens, such
//! as `[::]:47830`; `public-addr` is where devices reach it, as `host:port`.
//! It prints `RELAY-CODE <code>` on the first run (when `token` is created)
//! or when `--print-code` is explicitly passed, so daemon restarts do not
//! repeatedly write the bearer token into logs. `--show-code` prints the
//! existing `RELAY-CODE <code>` without binding ports or creating new state
//! and exits, so operators can inspect the code while the relay is running.
//! Removing `token` and starting it again makes a new token and a new code,
//! which the devices then need; the old code stops working.

use std::{
    io::{ErrorKind, Write},
    path::Path,
    process::ExitCode,
    sync::Arc,
};

use osm_vault_peer::{serve_relay, NoKeystore, PeerStore, RelayCode};
#[cfg(feature = "relay-ws")]
use osm_vault_peer::{serve_relay_with_ws, ProxyIpHeader, RelayWsConfig};
use zeroize::Zeroizing;

struct CliArgs {
    print_code: bool,
    show_code: bool,
    ws_listen: Option<String>,
    #[cfg(feature = "relay-ws")]
    ws_allow_origins: Vec<String>,
    #[cfg(feature = "relay-ws")]
    ws_trust_proxy: Option<ProxyIpHeader>,
    folder: String,
    listen: String,
    public: String,
}

fn usage() -> &'static str {
    "usage: osm-relay [--print-code | --show-code] [--ws-listen <addr>] [--ws-allow-origin <origin>] [--ws-trust-proxy-header <fly-client-ip|x-forwarded-for>] <folder> <listen-addr> <public-addr>"
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut print_code = false;
    let mut show_code = false;
    let mut ws_listen = None;
    let mut ws_allow_origins: Vec<String> = Vec::new();
    let mut ws_trust_proxy_raw: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--print-code" => {
                print_code = true;
                i += 1;
            }
            "--show-code" => {
                show_code = true;
                i += 1;
            }
            "--ws-listen" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ws-listen".to_owned())?;
                ws_listen = Some(value.clone());
                i += 2;
            }
            "--ws-allow-origin" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ws-allow-origin".to_owned())?;
                ws_allow_origins.push(value.clone());
                i += 2;
            }
            "--ws-trust-proxy-header" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ws-trust-proxy-header".to_owned())?;
                ws_trust_proxy_raw = Some(value.clone());
                i += 2;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option: {flag}\n{}", usage()));
            }
            other => {
                positional.push(other.to_owned());
                i += 1;
            }
        }
    }

    #[cfg(not(feature = "relay-ws"))]
    {
        if ws_listen.is_some() || !ws_allow_origins.is_empty() || ws_trust_proxy_raw.is_some() {
            return Err(
                "WebSocket flags require building osm-relay with `--features relay-ws`".to_owned(),
            );
        }
    }

    #[cfg(feature = "relay-ws")]
    let ws_trust_proxy = match ws_trust_proxy_raw.as_deref() {
        None => None,
        Some("fly-client-ip") => Some(ProxyIpHeader::FlyClientIp),
        Some("x-forwarded-for") => Some(ProxyIpHeader::XForwardedFor),
        Some(other) => {
            return Err(format!(
                "unsupported --ws-trust-proxy-header `{other}` (expected fly-client-ip or x-forwarded-for)"
            ));
        }
    };

    #[cfg(feature = "relay-ws")]
    if ws_listen.is_none() && (!ws_allow_origins.is_empty() || ws_trust_proxy.is_some()) {
        return Err("--ws-allow-origin and --ws-trust-proxy-header require --ws-listen".to_owned());
    }

    let [folder, listen, public]: [String; 3] =
        positional.try_into().map_err(|_| usage().to_owned())?;
    Ok(CliArgs {
        print_code,
        show_code,
        ws_listen,
        #[cfg(feature = "relay-ws")]
        ws_allow_origins,
        #[cfg(feature = "relay-ws")]
        ws_trust_proxy,
        folder,
        listen,
        public,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match run(parsed).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("osm-relay: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: CliArgs) -> Result<(), Box<dyn std::error::Error>> {
    let folder = Path::new(&args.folder);
    if args.show_code {
        let encoded = existing_code(folder, &args.public)?;
        println!("RELAY-CODE {}", encoded.as_str());
        std::io::stdout().flush()?;
        return Ok(());
    }
    ensure_private_dir(folder)?;
    // Its TLS key is kept in the file, as on a device without a keystore:
    // the relay holds nothing of a vault, and the key only names it.
    let identity = PeerStore::open(folder.join("relay.sqlite3"), Arc::new(NoKeystore))?
        .transport_identity()?;
    let (token, created) = token(&folder.join("token"))?;
    let code = RelayCode::new(&args.public, identity.pin(), *token)?;
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    #[cfg(feature = "relay-ws")]
    let ws_listener = match args.ws_listen.as_deref() {
        Some(addr) => Some(tokio::net::TcpListener::bind(addr).await?),
        None => None,
    };
    if created || args.print_code {
        println!("RELAY-CODE {}", code.encode()?.as_str());
        std::io::stdout().flush()?;
    } else {
        eprintln!("osm-relay: listening on {}", args.listen);
        if let Some(ws_addr) = args.ws_listen.as_deref() {
            eprintln!("osm-relay: WebSocket listening on {ws_addr}");
        }
    }
    #[cfg(feature = "relay-ws")]
    {
        if ws_listener.is_some() {
            let ws_config = RelayWsConfig {
                allow_origins: args.ws_allow_origins,
                trust_proxy_header: args.ws_trust_proxy,
            };
            serve_relay_with_ws(listener, ws_listener, ws_config, identity, *token).await?;
            return Ok(());
        }
    }
    serve_relay(listener, identity, *token).await?;
    Ok(())
}

/// Reads the existing relay identity and token without modifying files or
/// binding sockets, returning the encoded `OSM-RELAY1-` code.
fn existing_code(
    folder: &Path,
    public: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let db_path = folder.join("relay.sqlite3");
    let token_path = folder.join("token");
    if !db_path.is_file() || !token_path.is_file() {
        return Err(
            "relay is not initialized yet (start osm-relay once to generate its identity and token)"
                .into(),
        );
    }
    let token = read_token(&token_path)?;
    let identity = PeerStore::open(db_path, Arc::new(NoKeystore))?.transport_identity()?;
    let code = RelayCode::new(public, identity.pin(), *token)?;
    Ok(code.encode()?)
}

fn ensure_private_dir(folder: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Reads an existing 32-byte hex token file without creating or modifying it.
fn read_token(path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    let mut token = Zeroizing::new([0u8; 32]);
    let text = match std::fs::read_to_string(path) {
        Ok(text) => Zeroizing::new(text),
        Err(error) if error.kind() == ErrorKind::InvalidData => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "the token file is not a token",
            ));
        }
        Err(error) => return Err(error),
    };
    let hex = text.trim();
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "the token file is not a token",
        ));
    }
    for (index, byte) in token.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| {
            std::io::Error::new(ErrorKind::InvalidData, "the token file is not a token")
        })?;
    }
    Ok(token)
}

/// The relay's token, made the first time and kept readable by its owner
/// only. Returns `(token, created)`.
fn token(path: &Path) -> std::io::Result<(Zeroizing<[u8; 32]>, bool)> {
    match read_token(path) {
        Ok(token) => return Ok((token, false)),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut token = Zeroizing::new([0u8; 32]);
    getrandom::fill(token.as_mut()).map_err(|_| std::io::Error::other("no randomness"))?;
    let hex: Zeroizing<String> =
        Zeroizing::new(token.iter().map(|byte| format!("{byte:02x}")).collect());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(hex.as_bytes())?;
    Ok((token, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_ascii_64_byte_token_file_errors_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        // 32 two-byte UTF-8 characters = 64 bytes, not valid hex.
        std::fs::write(&path, "é".repeat(32)).unwrap();
        let err = token(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // Invalid UTF-8 bytes also return InvalidData without trying to overwrite.
        std::fs::write(&path, [0xff_u8; 64]).unwrap();
        let err = token(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn token_reports_created_on_first_run_and_existing_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let (first, created_first) = token(&path).unwrap();
        assert!(created_first);
        let (second, created_second) = token(&path).unwrap();
        assert!(!created_second);
        assert_eq!(*first, *second);
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_args_accepts_existing_tcp_only_invocations() {
        let parsed = parse_args(&argv(&[
            "--print-code",
            "/data",
            "[::]:47830",
            "relay.example:47830",
        ]))
        .unwrap();
        assert!(parsed.print_code);
        assert!(!parsed.show_code);
        assert_eq!(parsed.ws_listen, None);
        assert_eq!(parsed.folder, "/data");
        assert_eq!(parsed.listen, "[::]:47830");
        assert_eq!(parsed.public, "relay.example:47830");
    }

    #[test]
    fn parse_args_accepts_show_code_flag() {
        let parsed = parse_args(&argv(&[
            "--show-code",
            "/data",
            "[::]:47830",
            "relay.example:47830",
        ]))
        .unwrap();
        assert!(parsed.show_code);
        assert!(!parsed.print_code);
        assert_eq!(parsed.public, "relay.example:47830");
    }

    #[test]
    fn existing_code_reads_initialized_folder_and_refuses_empty_folder() {
        let dir = tempfile::tempdir().unwrap();
        let err = existing_code(dir.path(), "relay.example:47830").unwrap_err();
        assert!(err.to_string().contains("not initialized"));
        assert!(!dir.path().join("relay.sqlite3").exists());
        assert!(!dir.path().join("token").exists());

        let identity = PeerStore::open(dir.path().join("relay.sqlite3"), Arc::new(NoKeystore))
            .unwrap()
            .transport_identity()
            .unwrap();
        let (tok, created) = token(&dir.path().join("token")).unwrap();
        assert!(created);
        let expected = RelayCode::new("relay.example:47830", identity.pin(), *tok)
            .unwrap()
            .encode()
            .unwrap();
        let shown = existing_code(dir.path(), "relay.example:47830").unwrap();
        assert_eq!(shown.as_str(), expected.as_str());
    }

    #[cfg(not(feature = "relay-ws"))]
    #[test]
    fn parse_args_rejects_ws_flags_without_relay_ws_feature() {
        let err = parse_args(&argv(&[
            "--ws-listen",
            "127.0.0.1:47831",
            "/data",
            "127.0.0.1:47830",
            "relay.example:47830",
        ]))
        .err()
        .unwrap();
        assert!(err.contains("relay-ws"));
    }

    #[cfg(feature = "relay-ws")]
    #[test]
    fn parse_args_parses_ws_flags_and_validates_dependencies() {
        let parsed = parse_args(&argv(&[
            "--ws-listen",
            "0.0.0.0:47831",
            "--ws-allow-origin",
            "chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge",
            "--ws-trust-proxy-header",
            "fly-client-ip",
            "/data",
            "[::]:47830",
            "relay.example:47830",
        ]))
        .unwrap();
        assert_eq!(parsed.ws_listen.as_deref(), Some("0.0.0.0:47831"));
        assert_eq!(
            parsed.ws_allow_origins,
            vec!["chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge"]
        );
        assert_eq!(parsed.ws_trust_proxy, Some(ProxyIpHeader::FlyClientIp));

        assert!(parse_args(&argv(&[
            "--ws-listen",
            "0.0.0.0:47831",
            "--ws-trust-proxy-header",
            "bogus-header",
            "/data",
            "[::]:47830",
            "relay.example:47830",
        ]))
        .is_err());

        assert!(parse_args(&argv(&[
            "--ws-trust-proxy-header",
            "x-forwarded-for",
            "/data",
            "[::]:47830",
            "relay.example:47830",
        ]))
        .is_err());
    }
}
