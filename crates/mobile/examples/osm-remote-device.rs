// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Stand-in mobile device driven over stdin/stdout for headless browser E2E
//! tests of Track 1 (remote browser fill over `osm-relay --ws-listen` with no
//! local native messaging host).
//!
//! Runs the real `osm_mobile::Device` API against a scratch directory
//! containing a real vault, peer store, Raft control store, and isolated
//! `browsers.sqlite3`.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use osm_mobile::Device;
use osm_vault_core::{Item, Vault};
use osm_vault_membership::{device_id_from_bytes, NodeOptions};
use osm_vault_peer::{control, start_node, AddressBook, MemberEndpoint, NoKeystore, PeerStore};

const PASSWORD: &str = "correct horse battery staple";

fn parse_args() -> Result<(PathBuf, String, String), String> {
    let mut args = std::env::args().skip(1);
    let mut dir: Option<PathBuf> = None;
    let mut relay_code: Option<String> = None;
    let mut ws_url: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dir" => {
                dir = Some(PathBuf::from(args.next().ok_or("--dir requires a path")?));
            }
            "--relay-code" => {
                relay_code = Some(args.next().ok_or("--relay-code requires a value")?);
            }
            "--ws-url" => {
                ws_url = Some(args.next().ok_or("--ws-url requires a value")?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok((
        dir.ok_or("--dir is required")?,
        relay_code.ok_or("--relay-code is required")?,
        ws_url.ok_or("--ws-url is required")?,
    ))
}

fn emit(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn main() {
    let (dir, relay_code, ws_url) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    std::fs::create_dir_all(&dir).expect("create device dir");

    let (mut vault, _) = Vault::create(dir.join("vault.sqlite3"), PASSWORD).expect("create vault");
    let mut login = Item::new("Remote Test Login");
    login.username = "remote@example.test".to_owned();
    login.password = "remote-phone-secret!".to_owned();
    login.url = "https://login.test/login".to_owned();
    let login_id = login.id.clone();
    vault.put(login).expect("put login");
    vault
        .set_relay_with_ws(Some(relay_code.as_str()), Some(ws_url.as_str()))
        .expect("set relay");

    let mut peers =
        PeerStore::open(dir.join("peers.sqlite3"), Arc::new(NoKeystore)).expect("open peers");
    peers
        .set_relay_code(Some(relay_code.as_str()))
        .expect("set peer relay code");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");
    rt.block_on(async {
        let endpoint = MemberEndpoint::new(
            vault.vault_id(),
            &mut peers,
            AddressBook::open_allowing_loopback(dir.join("peers.sqlite3")).expect("address book"),
        )
        .expect("endpoint");
        let node = start_node(
            dir.join("control.sqlite3"),
            device_id_from_bytes(vault.device_id().expect("device id")),
            &endpoint,
            NodeOptions::default(),
        )
        .await
        .expect("start control node");
        control::found(&vault, &mut peers, &node)
            .await
            .expect("found vault");
        node.shutdown().await;
    });
    drop(peers);
    drop(vault);
    drop(rt);

    let device = Arc::new(Device::open_listening_on(dir, 0).expect("open mobile device"));
    device.allow_loopback_for_tests();
    device.unlock(PASSWORD.to_owned()).expect("unlock device");

    // Wait briefly so the relay control connection registers on osm-relay.
    std::thread::sleep(Duration::from_millis(150));
    emit(&format!("READY {login_id}"));

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l.trim().to_owned(),
            Err(_) => break,
        };
        if line.is_empty() {
            continue;
        }
        let (cmd, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        let rest = rest.trim();
        match cmd {
            "pair-start" => {
                let device_label = if rest.is_empty() {
                    "Phone E2E".to_owned()
                } else {
                    rest.to_owned()
                };
                match device.start_browser_pairing(ws_url.clone(), device_label) {
                    Ok(start) => {
                        emit(&format!("PAIR_CODE {}", start.link_code));
                        let dev = device.clone();
                        std::thread::spawn(move || match dev.await_browser_pairing() {
                            Ok(prompt) => emit(&format!(
                                "PAIR_PROMPT {} {} {} {}",
                                prompt.sas,
                                prompt.browser_kind,
                                prompt.browser_pin_hex,
                                prompt.label
                            )),
                            Err(e) => emit(&format!("PAIR_ERR {e}")),
                        });
                    }
                    Err(e) => emit(&format!("PAIR_ERR {e}")),
                }
            }
            "pair-confirm" => {
                let approve = matches!(rest, "yes" | "true" | "1");
                match device.confirm_browser_pairing(approve) {
                    Ok(Some(paired)) => emit(&format!("PAIRED {}", paired.pin_hex)),
                    Ok(None) => emit("PAIR_DECLINED"),
                    Err(e) => emit(&format!("PAIR_ERR {e}")),
                }
            }
            "poll-request" => {
                let dev = device.clone();
                std::thread::spawn(move || {
                    for _ in 0..300 {
                        match dev.remote_browser_request() {
                            Ok(Some(req)) => {
                                emit(&format!(
                                    "REQUEST {} {} {} {} {}",
                                    req.request_id,
                                    req.origin,
                                    req.browser,
                                    req.logins.len(),
                                    req.browser_label
                                ));
                                return;
                            }
                            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                            Err(e) => {
                                emit(&format!("REQUEST_ERR {e}"));
                                return;
                            }
                        }
                    }
                    emit("REQUEST_TIMEOUT");
                });
            }
            "approve" => {
                let (req_id, item_id) = rest.split_once(' ').unwrap_or((rest, ""));
                match device.approve_remote_login(req_id.to_owned(), item_id.trim().to_owned()) {
                    Ok(()) => emit(&format!("APPROVED {req_id}")),
                    Err(e) => emit(&format!("APPROVE_ERR {e}")),
                }
            }
            "deny" => {
                let req_id = rest.to_owned();
                if device.deny_remote_browser_request(req_id.clone()) {
                    emit(&format!("DENIED {req_id}"));
                } else {
                    emit(&format!("DENY_MISSING {req_id}"));
                }
            }
            "revoke" => {
                let pin_hex = rest.to_owned();
                match device.remove_paired_browser(pin_hex.clone()) {
                    Ok(true) => emit(&format!("REVOKED {pin_hex}")),
                    Ok(false) => emit(&format!("REVOKE_MISSING {pin_hex}")),
                    Err(e) => emit(&format!("REVOKE_ERR {e}")),
                }
            }
            "quit" => {
                device.go_offline();
                emit("BYE");
                break;
            }
            other => emit(&format!("UNKNOWN_CMD {other}")),
        }
    }
}
