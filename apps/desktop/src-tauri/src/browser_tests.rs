// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The app's browser session through its real commands and events. The
//! mock runtime stands in for the window; a test plays the native messaging
//! host on the session's socket.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use osm_browser_link::{
    endpoint,
    frame::{self, Prefix},
    Caller, CardField, CardFrame, CardRequest, Ceremony, FillRequest, Forwarded, ForwardedCard,
    ForwardedIdentity, ForwardedPasskey, ForwardedSignup, IdentityField, IdentityRequest,
    PasskeyRequest, Refusal, Response, SignupRequest, Waiting, CARD_VERSION,
    CHROMIUM_EXTENSION_IDS, CHROMIUM_STORE_EXTENSION_ID, FIREFOX_EXTENSION_ID, IDENTITY_VERSION,
    PASSKEY_VERSION, SIGNUP_VERSION, VERSION,
};
use osm_vault_core::{Item, ItemKind, Vault};
use tauri::{
    test::{mock_builder, mock_context, noop_assets, MockRuntime},
    App, AppHandle, Listener, Manager,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

use crate::{browser, network, AppState};

const PASSWORD: &str = "device password";
const PATIENCE: Duration = Duration::from_secs(30);

/// A folder with a path short enough for a socket.
fn folder() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("osm")
        .tempdir_in("/tmp")
        .unwrap()
}

fn shell(dir: &Path, home: &Path, host: Option<PathBuf>) -> App<MockRuntime> {
    let path = dir.join("vault.sqlite3");
    let network =
        network::Network::open(&path, std::sync::Arc::new(osm_vault_peer::NoKeystore)).unwrap();
    let browser = browser::Browser::with(&path, Some(home.to_owned()), host);
    let rows_seen = crate::rows_seen::Checkpoint::new(std::sync::Arc::new(
        crate::rows_seen::MemoryRowsSeen::default(),
    ));
    mock_builder()
        .manage(AppState::for_single_slot_test(
            Vault::open(&path).ok(),
            path,
            network,
            browser,
            rows_seen,
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        ))
        .build(mock_context(noop_assets()))
        .unwrap()
}

fn login(title: &str, address: &str) -> Item {
    let mut item = Item::new(title);
    item.username = format!("{title}@example.test");
    item.password = format!("{title} password");
    item.url = address.into();
    item
}

async fn unlock(app: &AppHandle<MockRuntime>) {
    let state = app.state::<AppState>();
    let mut vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_mut().unwrap().unlock(PASSWORD).unwrap();
}

fn request(id: &str, origin: &str) -> Forwarded {
    Forwarded {
        caller: Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/")),
        request: FillRequest {
            version: VERSION,
            request_id: id.into(),
            tab_id: 4,
            frame_id: 0,
            document_id: format!("document-of-{id}"),
            origin: origin.into(),
        },
    }
}

/// The host's end of one connection to the app.
struct Host(UnixStream);

impl Host {
    /// Connects and brings one request: a login's, or a card's.
    async fn bring(dir: &Path, forwarded: &impl serde::Serialize) -> Self {
        let mut stream = UnixStream::connect(endpoint::socket_in(dir)).await.unwrap();
        let body = frame::encode(forwarded).unwrap();
        stream
            .write_all(&Prefix::Socket.frame(&body).unwrap())
            .await
            .unwrap();
        Self(stream)
    }

    /// The next response; `None` once the app closed the connection.
    async fn next(&mut self) -> Option<Response> {
        timeout(PATIENCE, async {
            let mut prefix = [0_u8; 4];
            self.0.read_exact(&mut prefix).await.ok()?;
            let mut body = vec![0_u8; Prefix::Socket.length(prefix).unwrap()];
            self.0.read_exact(&mut body).await.unwrap();
            Some(serde_json::from_slice(&body).unwrap())
        })
        .await
        .expect("the app answers or closes")
    }

    /// The next response besides the app's reminders that the request
    /// still waits; `None` once the app closed the connection.
    async fn answer(&mut self) -> Option<Response> {
        loop {
            match self.next().await {
                Some(Response::Waiting(_)) => continue,
                other => return other,
            }
        }
    }

    /// The app sends nothing for a while but its reminders, every 20
    /// seconds, that the request still waits.
    async fn is_quiet(&mut self) {
        let until = tokio::time::Instant::now() + Duration::from_millis(200);
        loop {
            let mut prefix = [0_u8; 4];
            let Ok(read) = tokio::time::timeout_at(until, self.0.read_exact(&mut prefix)).await
            else {
                return;
            };
            let said = match read {
                Ok(_) => {
                    let mut body = vec![0_u8; Prefix::Socket.length(prefix).unwrap_or(0)];
                    let _ = self.0.read_exact(&mut body).await;
                    match serde_json::from_slice::<Response>(&body) {
                        Ok(Response::Waiting(_)) => continue,
                        _ => String::from_utf8_lossy(&body).into_owned(),
                    }
                }
                Err(error) => format!("(the connection ended: {error})"),
            };
            panic!("the app said something: {said}");
        }
    }
}

fn waiting(id: &str) -> Option<Response> {
    Some(Response::Waiting(Waiting {
        request_id: id.into(),
    }))
}

/// What the window would be shown, once the request `id` waits.
async fn asked(app: &AppHandle<MockRuntime>, id: &str) -> browser::FillAsked {
    for _ in 0..300 {
        if let Some(asked) = browser::fill_request(app.state()).await.unwrap() {
            if asked.request_id == id {
                return asked;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{id} never arrived");
}

async fn until_idle(app: &AppHandle<MockRuntime>) {
    for _ in 0..300 {
        if browser::fill_request(app.state()).await.unwrap().is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the request never ended");
}

fn code<T>(result: Result<T, crate::CommandError>) -> &'static str {
    result.err().expect("a refusal").code
}

#[test]
fn a_request_from_the_browser_waits_in_the_app_for_the_owners_choice() {
    let dir = folder();
    let exact = login("exact", "https://example.com/login");
    let bare = login("bare", "example.com/login");
    let plain = login("plain", "http://example.com/");
    let mut note = login("note", "example.com");
    note.kind = ItemKind::SecureNote;
    let elsewhere = login("elsewhere", "https://www.example.com/");
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
        for item in [&exact, &bare, &plain, &note, &elsewhere] {
            vault.put(item.clone()).unwrap();
        }
    }
    // The app starts with its vault locked.
    let app = shell(dir.path(), dir.path(), None);
    let told = Arc::new(StdMutex::new(0_usize));
    let count = told.clone();
    app.listen_any("fill-request", move |_| *count.lock().unwrap() += 1);
    let handle = app.handle().clone();
    let folder = dir.path().to_owned();

    tauri::async_runtime::block_on(async move {
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert!(!status.listening);
        browser::start(&handle);
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert!(status.listening, "{:?}", status.problem);
        assert!(browser::fill_request(handle.state())
            .await
            .unwrap()
            .is_none());

        // A request arrives while the vault is locked: the window is told,
        // and shows the origin without any login.
        let wanted = request("first", "https://example.com");
        let mut host = Host::bring(&folder, &wanted).await;
        assert_eq!(host.next().await, waiting("first"));
        let shown = asked(&handle, "first").await;
        assert_eq!(shown.origin, "https://example.com");
        assert_eq!(shown.session, None);
        assert!(shown.logins.is_empty() && shown.not_offered.is_empty());
        // The window is told by a task of its own, which may run after the
        // request is already there to be read.
        for _ in 0..300 {
            if *told.lock().unwrap() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(*told.lock().unwrap() >= 2, "the window was told");
        // Nothing can be chosen while it is locked.
        assert_eq!(
            code(
                browser::approve_fill(
                    "first".into(),
                    exact.id.clone(),
                    "00".repeat(16),
                    None,
                    handle.state(),
                    handle.clone()
                )
                .await
            ),
            "locked"
        );

        // Unlocked, it offers the one login for exactly that origin and
        // says which others it cannot offer and why.
        unlock(&handle).await;
        let shown = asked(&handle, "first").await;
        let first_unlock = shown.session.clone().unwrap();
        assert_eq!(shown.logins.len(), 1);
        assert_eq!(
            (shown.logins[0].id.as_str(), shown.logins[0].title.as_str()),
            (exact.id.as_str(), "exact")
        );
        let mut hints: Vec<(&str, &str)> = shown
            .not_offered
            .iter()
            .map(|login| (login.title.as_str(), login.reason))
            .collect();
        hints.sort();
        assert_eq!(hints, [("bare", "no_scheme"), ("plain", "not_https")]);
        // What the window is given holds no password.
        let json = serde_json::to_string(&shown).unwrap();
        assert!(!json.contains("password"), "{json}");

        // An item that is not offered cannot be sent by naming it.
        for item in [&bare, &plain, &note, &elsewhere] {
            assert_eq!(
                code(
                    browser::approve_fill(
                        "first".into(),
                        item.id.clone(),
                        first_unlock.clone(),
                        None,
                        handle.state(),
                        handle.clone()
                    )
                    .await
                ),
                "not_for_this_page",
                "{}",
                item.title
            );
        }

        // The vault locks before the owner's choice arrives: nothing is
        // sent, also after unlocking again.
        crate::lock_vault(handle.state(), handle.clone())
            .await
            .unwrap();
        let choose = |session: String| {
            browser::approve_fill(
                "first".into(),
                exact.id.clone(),
                session,
                None,
                handle.state(),
                handle.clone(),
            )
        };
        assert_eq!(code(choose(first_unlock.clone()).await), "locked");
        unlock(&handle).await;
        assert_eq!(code(choose(first_unlock.clone()).await), "locked");
        assert_eq!(code(choose("not a session".into()).await), "locked");
        host.is_quiet().await;

        // Chosen under the unlock it is shown in, the login goes to the
        // host, bound to the request.
        let shown = asked(&handle, "first").await;
        let second_unlock = shown.session.unwrap();
        assert_ne!(second_unlock, first_unlock);
        choose(second_unlock.clone()).await.unwrap();
        let Some(Response::FillReply(reply)) = host.answer().await else {
            panic!("a reply")
        };
        assert!(reply.answers(&wanted.request));
        assert_eq!(reply.username, "exact@example.test");
        assert_eq!(reply.password, "exact password");
        assert_eq!(host.next().await, None);
        until_idle(&handle).await;
        assert_eq!(code(choose(second_unlock.clone()).await), "fill_ended");

        // The owner turns the next one down.
        let mut host = Host::bring(&folder, &request("second", "https://www.example.com")).await;
        assert_eq!(host.next().await, waiting("second"));
        let shown = asked(&handle, "second").await;
        assert_eq!(shown.logins.len(), 1);
        assert_eq!(shown.logins[0].id, elsewhere.id);
        browser::deny_fill("second".into(), handle.state(), handle.clone())
            .await
            .unwrap();
        assert_eq!(
            host.answer().await,
            Some(Response::refusal("second", Refusal::Denied))
        );
        assert_eq!(
            code(browser::deny_fill("second".into(), handle.state(), handle.clone()).await),
            "fill_ended"
        );

        // The page goes away while its request waits.
        let host = Host::bring(&folder, &request("third", "https://example.com")).await;
        asked(&handle, "third").await;
        drop(host);
        until_idle(&handle).await;
        assert_eq!(
            code(
                browser::approve_fill(
                    "third".into(),
                    exact.id.clone(),
                    second_unlock,
                    None,
                    handle.state(),
                    handle.clone()
                )
                .await
            ),
            "fill_ended"
        );

        // A request from anything but the allowed extension never waits.
        let mut forged = request("fourth", "https://example.com");
        forged.caller = Caller::Firefox("another@example.org".into());
        let mut host = Host::bring(&folder, &forged).await;
        assert_eq!(
            host.next().await,
            Some(Response::refusal("fourth", Refusal::ExtensionNotAllowed))
        );
        assert!(browser::fill_request(handle.state())
            .await
            .unwrap()
            .is_none());
    });
}

#[test]
fn a_card_request_shows_its_documents_and_cards_and_sends_the_card_chosen() {
    let dir = folder();
    let mut visa = Item::new("Visa");
    visa.kind = ItemKind::Card;
    osm_vault_core::card::CardChange {
        cardholder: Some("Owner".into()),
        number: Some("4111111111111111".into()),
        expiry_month: Some("03".into()),
        expiry_year: Some("2030".into()),
        security_code: Some("123".into()),
        brand: None,
    }
    .apply_to(&mut visa);
    let bank = login("bank", "https://shop.example/");
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
        vault.put(visa.clone()).unwrap();
        vault.put(bank.clone()).unwrap();
    }
    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();
    let folder = dir.path().to_owned();
    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;
        let wanted = ForwardedCard {
            caller: Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/")),
            card: CardRequest {
                version: CARD_VERSION,
                request_id: "card".into(),
                tab_id: 4,
                top_origin: "https://shop.example".into(),
                frames: vec![
                    CardFrame {
                        frame_id: 0,
                        document_id: "page".into(),
                        origin: "https://shop.example".into(),
                        fields: vec![CardField::Cardholder],
                    },
                    CardFrame {
                        frame_id: 5,
                        document_id: "frame".into(),
                        origin: "https://pay.example.net".into(),
                        fields: vec![CardField::Number, CardField::SecurityCode],
                    },
                ],
            },
        };
        let mut host = Host::bring(&folder, &wanted).await;
        assert_eq!(host.next().await, waiting("card"));
        let shown = asked(&handle, "card").await;
        assert!(shown.logins.is_empty());
        let card = shown.card.as_ref().unwrap();
        assert_eq!(card.cards.len(), 1);
        // The window learns each document, the brand, and the last four
        // digits, and nothing more of the card.
        let sent = serde_json::to_value(&shown).unwrap();
        assert_eq!(
            sent["card"]["documents"],
            serde_json::json!([
                { "origin": "https://shop.example", "page": true, "fields": ["cardholder"] },
                { "origin": "https://pay.example.net", "page": false, "fields": ["number", "security_code"] },
            ])
        );
        assert_eq!(
            sent["card"]["cards"],
            serde_json::json!([{
                "id": visa.id,
                "title": "Visa",
                "brand": "Visa",
                "ending": "1111",
                "slotId": "default",
                "vaultName": "Personal",
                "vaultColor": "cobalt",
                "session": shown.session.clone().unwrap(),
            }])
        );
        let text = sent.to_string();
        assert!(
            !text.contains("4111111111111111") && !text.contains("\"123\""),
            "{text}"
        );

        let unlock = shown.session.clone().unwrap();
        assert_eq!(
            code(
                browser::approve_card(
                    "card".into(),
                    bank.id.clone(),
                    unlock.clone(),
                    None,
                    handle.state(),
                    handle.clone()
                )
                .await
            ),
            "not_a_card"
        );
        browser::approve_card(
            "card".into(),
            visa.id.clone(),
            unlock,
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::CardReply(reply)) = host.answer().await else {
            panic!("a card")
        };
        assert!(reply.answers(&wanted.card));
        assert_eq!(
            (
                reply.card.cardholder.as_str(),
                reply.card.number.as_str(),
                reply.card.security_code.as_str(),
                reply.card.expiry_month.as_str()
            ),
            ("Owner", "4111111111111111", "123", "")
        );
        until_idle(&handle).await;
    });
}

/// A page's request for a passkey for example.com, from login.example.com.
fn passkey_request(id: &str, ceremony: Ceremony) -> ForwardedPasskey {
    let options = match ceremony {
        Ceremony::Create => serde_json::json!({
            "rp": { "id": "example.com", "name": "Example" },
            "user": { "id": "AQIDBA", "name": "owner@example.com", "displayName": "Owner" },
            "challenge": "Y2hhbGxlbmdlIG9mIGEgc2l0ZQ",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "authenticatorSelection": { "userVerification": "required" },
        }),
        Ceremony::Get => serde_json::json!({
            "challenge": "c2lnbi1pbi1jaGFsbGVuZ2U",
            "rpId": "example.com",
            "userVerification": "discouraged",
        }),
    };
    ForwardedPasskey {
        caller: Caller::Firefox(FIREFOX_EXTENSION_ID.into()),
        ceremony,
        passkey: PasskeyRequest {
            version: PASSKEY_VERSION,
            request_id: id.into(),
            tab_id: 4,
            origin: "https://login.example.com".into(),
            options: options.to_string(),
        },
    }
}

#[test]
fn a_pages_passkey_is_made_once_the_owner_is_verified_and_a_sign_in_without_one_is_the_browsers() {
    let dir = folder();
    let on_site = login("Example", "https://example.com/");
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
        vault.put(on_site.clone()).unwrap();
    }
    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();
    let folder = dir.path().to_owned();
    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;

        // The vault holds no passkey for the site: a sign-in is the
        // browser's, at once, and the window is asked nothing.
        let mut host = Host::bring(&folder, &passkey_request("none", Ceremony::Get)).await;
        assert_eq!(
            host.next().await,
            Some(Response::refusal("none", Refusal::NoPasskey))
        );
        assert!(browser::fill_request(handle.state())
            .await
            .unwrap()
            .is_none());

        let wanted = passkey_request("make", Ceremony::Create);
        let mut host = Host::bring(&folder, &wanted).await;
        assert_eq!(host.next().await, waiting("make"));
        let shown = asked(&handle, "make").await;
        let sent = serde_json::to_value(&shown).unwrap();
        assert_eq!(sent["passkey"]["ceremony"], "create");
        assert_eq!(sent["passkey"]["rpId"], "example.com");
        assert_eq!(sent["passkey"]["userName"], "owner@example.com");
        assert_eq!(sent["passkey"]["verification"], "required");
        assert_eq!(sent["passkey"]["logins"][0]["id"], on_site.id.as_str());
        assert_eq!(sent["origin"], "https://login.example.com");
        assert_eq!(sent["browser"], "Firefox");
        assert!(sent["logins"].as_array().unwrap().is_empty());
        let unlock = shown.session.clone().unwrap();
        let approve = |password: Option<&str>| {
            browser::approve_passkey(
                "make".into(),
                unlock.clone(),
                Some(on_site.id.clone()),
                None,
                None,
                password.map(Into::into),
                false,
                None,
                handle.state(),
                handle.clone(),
            )
        };
        // The site requires the owner verified: not without, nor with
        // another password.
        assert_eq!(code(approve(None).await), "not_verified");
        assert_eq!(
            code(approve(Some("not the password")).await),
            "wrong_password"
        );
        host.is_quiet().await;
        approve(Some(PASSWORD)).await.unwrap();
        let Some(Response::PasskeyReply(reply)) = host.answer().await else {
            panic!("a passkey")
        };
        assert!(reply.answers(&wanted.passkey));
        let credential: serde_json::Value = serde_json::from_str(&reply.credential).unwrap();
        assert_eq!(credential["type"], "public-key");
        until_idle(&handle).await;
        {
            let state = handle.state::<AppState>();
            let vault = state.active_slot().vault.clone().lock_owned().await;
            let held = vault
                .as_ref()
                .unwrap()
                .get(&on_site.id)
                .unwrap()
                .item
                .passkeys
                .len();
            assert_eq!(held, 1);
        }

        // Signed in with it; or the browser's own, as the owner chooses.
        let mut host = Host::bring(&folder, &passkey_request("sign", Ceremony::Get)).await;
        assert_eq!(host.next().await, waiting("sign"));
        let shown = asked(&handle, "sign").await;
        let passkeys = &shown.passkey.as_ref().unwrap().passkeys;
        assert_eq!(passkeys.len(), 1);
        let (item, chosen) = (
            passkeys[0].item_id.clone(),
            passkeys[0].credential_id.clone(),
        );
        assert_eq!(chosen, credential["id"].as_str().unwrap());
        browser::approve_passkey(
            "sign".into(),
            shown.session.clone().unwrap(),
            None,
            Some(item),
            Some(chosen),
            None,
            false,
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::PasskeyReply(_)) = host.answer().await else {
            panic!("a sign-in")
        };
        let mut host = Host::bring(&folder, &passkey_request("browser", Ceremony::Get)).await;
        assert_eq!(host.next().await, waiting("browser"));
        asked(&handle, "browser").await;
        browser::use_browser_passkey("browser".into(), handle.state(), handle.clone())
            .await
            .unwrap();
        assert_eq!(
            host.answer().await,
            Some(Response::refusal("browser", Refusal::UseBrowser))
        );
        assert_eq!(
            code(
                browser::use_browser_passkey("browser".into(), handle.state(), handle.clone())
                    .await
            ),
            "fill_ended"
        );
    });
}

#[test]
fn a_device_without_a_vault_shows_the_request_and_can_only_deny_it() {
    let dir = folder();
    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();
    let folder = dir.path().to_owned();
    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        let mut host = Host::bring(&folder, &request("first", "https://example.com")).await;
        assert_eq!(host.next().await, waiting("first"));
        let shown = asked(&handle, "first").await;
        assert_eq!((shown.session, shown.logins.len()), (None, 0));
        assert_eq!(
            code(
                browser::approve_fill(
                    "first".into(),
                    "anything".into(),
                    "00".repeat(16),
                    None,
                    handle.state(),
                    handle.clone()
                )
                .await
            ),
            "locked"
        );
        browser::deny_fill("first".into(), handle.state(), handle.clone())
            .await
            .unwrap();
        assert_eq!(
            host.answer().await,
            Some(Response::refusal("first", Refusal::Denied))
        );
    });
}

#[test]
fn a_second_copy_of_the_app_does_not_take_the_socket() {
    let dir = folder();
    let first = shell(dir.path(), dir.path(), None);
    let second = shell(dir.path(), dir.path(), None);
    let (first, second) = (first.handle().clone(), second.handle().clone());
    tauri::async_runtime::block_on(async move {
        browser::start(&first);
        browser::start(&second);
        assert!(
            browser::browser_status(first.state())
                .await
                .unwrap()
                .listening
        );
        let status = browser::browser_status(second.state()).await.unwrap();
        assert!(!status.listening);
        assert_eq!(
            status.problem.as_deref(),
            Some("another copy of this app is already listening")
        );
    });
}

/// The folders a browser has under a home folder on this system: its own,
/// and the one it reads host manifests from.
fn folders(home: &Path, browser: &str) -> (PathBuf, PathBuf) {
    let (own, hosts) = if cfg!(target_os = "macos") {
        let support = "Library/Application Support";
        match browser {
            "chrome" => (
                format!("{support}/Google/Chrome"),
                format!("{support}/Google/Chrome/NativeMessagingHosts"),
            ),
            "firefox" => (
                format!("{support}/Firefox"),
                format!("{support}/Mozilla/NativeMessagingHosts"),
            ),
            other => panic!("{other}"),
        }
    } else {
        match browser {
            "chrome" => (
                ".config/google-chrome".to_owned(),
                ".config/google-chrome/NativeMessagingHosts".to_owned(),
            ),
            "firefox" => (
                ".mozilla/firefox".to_owned(),
                ".mozilla/native-messaging-hosts".to_owned(),
            ),
            other => panic!("{other}"),
        }
    };
    (home.join(own), home.join(hosts))
}

#[test]
fn a_browser_is_connected_by_writing_the_hosts_manifest_into_its_folder() {
    let dir = folder();
    Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let home = dir.path().join("home");
    let host =
        PathBuf::from("/Applications/Open Secret Manager.app/Contents/MacOS/osm-native-host");
    for browser in ["chrome", "firefox"] {
        std::fs::create_dir_all(folders(&home, browser).0).unwrap();
    }
    let app = shell(dir.path(), &home, Some(host.clone()));
    let handle = app.handle().clone();

    tauri::async_runtime::block_on(async move {
        // Locked vault refuses browser manifest changes.
        assert_eq!(
            code(browser::connect_browser("chrome".into(), handle.state()).await),
            "locked"
        );
        assert_eq!(
            code(browser::disconnect_browser("chrome".into(), handle.state()).await),
            "locked"
        );
        unlock(&handle).await;

        let state_of = |status: &browser::BrowserStatus| -> Vec<(&'static str, &'static str)> {
            status
                .browsers
                .iter()
                .map(|browser| (browser.id, browser.state))
                .collect()
        };
        // Only the browsers found under the home folder are listed.
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert_eq!(status.host.as_deref(), host.to_str());
        assert!(!status.temporary_place);
        assert_eq!(
            state_of(&status),
            [("chrome", "not_connected"), ("firefox", "not_connected")]
        );
        let manifest_of = |browser: &str| {
            folders(&home, browser)
                .1
                .join("org.opensecretmanager.native.json")
        };
        assert_eq!(
            status.browsers[0].manifest,
            manifest_of("chrome").to_string_lossy()
        );
        assert!(!manifest_of("chrome").exists());

        // Connecting writes the manifest each kind of browser expects: the
        // host's place and the one extension that may start it.
        let status = browser::connect_browser("chrome".into(), handle.state())
            .await
            .unwrap();
        assert_eq!(
            state_of(&status),
            [("chrome", "connected"), ("firefox", "not_connected")]
        );
        let read = |browser: &str| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(manifest_of(browser)).unwrap()).unwrap()
        };
        assert_eq!(
            read("chrome"),
            serde_json::json!({
                "name": "org.opensecretmanager.native",
                "description": "Open Secret Manager native messaging host",
                "path": host,
                "type": "stdio",
                "allowed_origins": CHROMIUM_EXTENSION_IDS
                    .iter()
                    .map(|id| format!("chrome-extension://{id}/"))
                    .collect::<Vec<_>>(),
            })
        );
        browser::connect_browser("firefox".into(), handle.state())
            .await
            .unwrap();
        assert_eq!(
            read("firefox"),
            serde_json::json!({
                "name": "org.opensecretmanager.native",
                "description": "Open Secret Manager native messaging host",
                "path": host,
                "type": "stdio",
                "allowed_extensions": [FIREFOX_EXTENSION_ID],
            })
        );
        // Nothing but the manifest is left in the browser's folder.
        let left: Vec<_> = std::fs::read_dir(folders(&home, "chrome").1)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["org.opensecretmanager.native.json"]);

        // A manifest that names another program, or allows another
        // extension, is reported, and connecting again puts it right.
        let mut changed = read("chrome");
        changed["path"] = "/somewhere/else".into();
        std::fs::write(manifest_of("chrome"), changed.to_string()).unwrap();
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert_eq!(status.browsers[0].state, "other");
        assert_eq!(
            status.browsers[0].points_to.as_deref(),
            Some("/somewhere/else")
        );
        let mut widened = read("firefox");
        widened["allowed_extensions"] =
            serde_json::json!([FIREFOX_EXTENSION_ID, "another@example.org"]);
        std::fs::write(manifest_of("firefox"), widened.to_string()).unwrap();
        std::fs::write(manifest_of("chrome"), b"not json").unwrap();
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert_eq!(
            state_of(&status),
            [("chrome", "other"), ("firefox", "other")]
        );
        assert_eq!(status.browsers[0].points_to, None);
        for browser in ["chrome", "firefox"] {
            browser::connect_browser(browser.into(), handle.state())
                .await
                .unwrap();
        }
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert_eq!(
            state_of(&status),
            [("chrome", "connected"), ("firefox", "connected")]
        );

        // Disconnecting takes the manifest away, and doing it twice is fine.
        for _ in 0..2 {
            let status = browser::disconnect_browser("chrome".into(), handle.state())
                .await
                .unwrap();
            assert_eq!(
                state_of(&status),
                [("chrome", "not_connected"), ("firefox", "connected")]
            );
        }
        assert!(!manifest_of("chrome").exists());

        // A browser that is not on this account, or not a browser this app
        // knows, is refused.
        for browser in ["brave", "netscape", "../chrome", ""] {
            assert_eq!(
                code(browser::connect_browser(browser.into(), handle.state()).await),
                "no_browser",
                "{browser}"
            );
            assert_eq!(
                code(browser::disconnect_browser(browser.into(), handle.state()).await),
                "no_browser"
            );
        }
    });

    // Without the host program there is nothing to point a browser at.
    let app = shell(dir.path(), &dir.path().join("home"), None);
    let handle = app.handle().clone();
    tauri::async_runtime::block_on(async move {
        unlock(&handle).await;
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert_eq!(status.host, None);
        // The manifest that is still there is not this app's to vouch for.
        assert_eq!(status.browsers[1].state, "other");
        assert_eq!(
            code(browser::connect_browser("chrome".into(), handle.state()).await),
            "host_missing"
        );
    });
}

#[test]
fn a_packaged_app_finds_the_host_beside_its_own_program() {
    let dir = folder();
    let programs = dir.path().join("Open Secret Manager.app/Contents/MacOS");
    std::fs::create_dir_all(&programs).unwrap();
    let program = programs.join("open-secret-manager");
    std::fs::write(&program, b"").unwrap();
    assert_eq!(browser::host_beside(&program), None);
    // A folder of the host's name is not the host.
    std::fs::create_dir(programs.join("osm-native-host")).unwrap();
    assert_eq!(browser::host_beside(&program), None);
    std::fs::remove_dir(programs.join("osm-native-host")).unwrap();
    std::fs::write(programs.join("osm-native-host"), b"").unwrap();
    assert_eq!(
        browser::host_beside(&program),
        Some(programs.join("osm-native-host"))
    );
}

#[test]
fn a_browser_is_not_pointed_at_a_place_that_is_gone_when_the_app_quits() {
    let app_in = |folder: &str| {
        PathBuf::from(folder).join("Open Secret Manager.app/Contents/MacOS/osm-native-host")
    };
    for stays in [
        app_in("/Applications"),
        app_in("/Users/someone/Applications"),
        app_in("/Volumes/Another Disk/Apps"),
        PathBuf::from("/usr/bin/osm-native-host"),
    ] {
        assert!(!browser::is_passing(&stays), "{}", stays.display());
    }
    let passing = [
        app_in(
            "/private/var/folders/q7/x/T/AppTranslocation/9F0C7B6E-1E0B-4A7B-9C3D-1D2E3F4A5B6C/d",
        ),
        PathBuf::from("/tmp/.mount_Open SrT3k9/usr/bin/osm-native-host"),
        PathBuf::from("/tmp/osm-native-host"),
        PathBuf::from("/var/tmp/osm-native-host"),
    ];
    for passing in &passing {
        assert!(browser::is_passing(passing), "{}", passing.display());
    }

    // The app says so, and writes nothing into the browser's folder.
    let dir = folder();
    Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(folders(&home, "chrome").0).unwrap();
    let app = shell(dir.path(), &home, Some(passing[0].clone()));
    let handle = app.handle().clone();
    tauri::async_runtime::block_on(async move {
        unlock(&handle).await;
        let status = browser::browser_status(handle.state()).await.unwrap();
        assert!(status.temporary_place);
        assert_eq!(status.browsers[0].state, "not_connected");
        assert_eq!(
            code(browser::connect_browser("chrome".into(), handle.state()).await),
            "temporary_place"
        );
        assert!(!folders(&home, "chrome").1.exists());
    });
}

#[test]
fn browser_approval_cooldown_rejects_premature_clickjacking_approval() {
    let dir = folder();
    let mut vault = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD)
        .unwrap()
        .0;
    let item = login("GitHub", "https://github.com");
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    drop(vault);

    let path = dir.path().join("vault.sqlite3");
    let home = dir.path().join("home");
    let network =
        network::Network::open(&path, std::sync::Arc::new(osm_vault_peer::NoKeystore)).unwrap();
    let browser =
        browser::Browser::with(&path, Some(home), None).with_cooldown(Duration::from_millis(120));
    let rows_seen = crate::rows_seen::Checkpoint::new(std::sync::Arc::new(
        crate::rows_seen::MemoryRowsSeen::default(),
    ));
    let app = mock_builder()
        .manage(AppState::for_single_slot_test(
            Vault::open(&path).ok(),
            path,
            network,
            browser,
            rows_seen,
            crate::biometric::BiometricUnlock::disabled_for_tests(),
        ))
        .build(mock_context(noop_assets()))
        .unwrap();
    let handle = app.handle().clone();
    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;
        let mut host = Host::bring(dir.path(), &request("cooldown-1", "https://github.com")).await;
        assert!(matches!(host.next().await, Some(Response::Waiting(_))));
        let asked = browser::fill_request(handle.state())
            .await
            .unwrap()
            .expect("waiting request");
        let session = asked.session.unwrap();
        // Immediate approval is refused while cooldown is active.
        assert_eq!(
            code(
                browser::approve_fill(
                    "cooldown-1".into(),
                    item_id.clone(),
                    session.clone(),
                    None,
                    handle.state(),
                    handle.clone(),
                )
                .await
            ),
            "too_soon"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        browser::approve_fill(
            "cooldown-1".into(),
            item_id,
            session,
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(host.answer().await, Some(Response::FillReply(_))));
    });
}

#[test]
fn the_app_listens_where_the_host_looks() {
    let vault = crate::default_vault_path();
    assert_eq!(
        endpoint::socket_path().as_deref(),
        vault.parent().map(endpoint::socket_in).as_deref()
    );
}

#[test]
fn other_logins_are_grouped_by_site_and_can_be_filled_or_created_explicitly() {
    let dir = folder();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _) = Vault::create(&vault_path, PASSWORD).unwrap();
    let mut same_site = Item::new("Example Main");
    same_site.username = "alice".into();
    same_site.password = "same-site-secret".into();
    same_site.url = "https://www.example.com".into();
    let same_site_id = same_site.id.clone();
    vault.put(same_site).unwrap();

    let mut unrelated = Item::new("Alpha Unrelated");
    unrelated.username = "bob".into();
    unrelated.password = "other-secret".into();
    unrelated.url = "https://other.test".into();
    vault.put(unrelated).unwrap();

    let mut note = Item::new("Private Note");
    note.kind = ItemKind::SecureNote;
    note.notes = "not a login".into();
    let note_id = note.id.clone();
    vault.put(note).unwrap();
    drop(vault);

    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();
    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;

        let mut host = Host::bring(dir.path(), &request("sub-1", "https://auth.example.com")).await;
        assert_eq!(host.next().await, waiting("sub-1"));
        let shown = asked(&handle, "sub-1").await;
        assert!(shown.logins.is_empty());
        assert_eq!(shown.other_logins.len(), 2);
        // Same-site login comes first even though "Alpha" sorts earlier alphabetically.
        assert_eq!(shown.other_logins[0].id, same_site_id);
        assert!(shown.other_logins[0].same_site);
        assert_eq!(shown.other_logins[1].title, "Alpha Unrelated");
        assert!(!shown.other_logins[1].same_site);

        let session = shown.session.clone().unwrap();
        // Normal exact-origin approve_fill still refuses mismatched origins.
        assert_eq!(
            code(
                browser::approve_fill(
                    "sub-1".into(),
                    same_site_id.clone(),
                    session.clone(),
                    None,
                    handle.state(),
                    handle.clone(),
                )
                .await
            ),
            "not_for_this_page"
        );
        // Explicit approve_fill_other still refuses non-login items.
        assert_eq!(
            code(
                browser::approve_fill_other(
                    "sub-1".into(),
                    note_id,
                    session.clone(),
                    None,
                    handle.state(),
                    handle.clone(),
                )
                .await
            ),
            "not_for_this_page"
        );
        // Explicit owner confirmation fills the chosen login bound to the page's origin.
        browser::approve_fill_other(
            "sub-1".into(),
            same_site_id,
            session.clone(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::FillReply(reply)) = host.answer().await else {
            panic!("expected FillReply");
        };
        assert_eq!(reply.origin, "https://auth.example.com");
        assert_eq!(reply.username, "alice");
        assert_eq!(reply.password, "same-site-secret");

        // Creating a brand-new login for the waiting page saves it and fills it in one step.
        let mut host =
            Host::bring(dir.path(), &request("new-1", "https://signup.example.org")).await;
        assert_eq!(host.next().await, waiting("new-1"));
        let shown = asked(&handle, "new-1").await;
        let created_id = browser::approve_new_login(
            "new-1".into(),
            shown.session.clone().unwrap(),
            "Signup Site".into(),
            "new@example.org".into(),
            "FreshStrong#92!Pass".into(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::FillReply(reply)) = host.answer().await else {
            panic!("expected FillReply for new login");
        };
        assert_eq!(reply.origin, "https://signup.example.org");
        assert_eq!(reply.username, "new@example.org");
        assert_eq!(reply.password, "FreshStrong#92!Pass");

        // Next request to that exact origin now offers the saved login directly.
        let mut host =
            Host::bring(dir.path(), &request("new-2", "https://signup.example.org")).await;
        assert_eq!(host.next().await, waiting("new-2"));
        let shown = asked(&handle, "new-2").await;
        assert_eq!(shown.logins.len(), 1);
        assert_eq!(shown.logins[0].id, created_id);
        browser::deny_fill("new-2".into(), handle.state(), handle.clone())
            .await
            .unwrap();
    });
}

#[test]
fn fill_reports_totp_and_auto_copies_when_enabled() {
    let dir = folder();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _) = Vault::create(&vault_path, PASSWORD).unwrap();

    let mut with_totp = Item::new("With 2FA");
    with_totp.username = "alice".into();
    with_totp.password = "secret-2fa".into();
    with_totp.url = "https://2fa.example.com".into();
    with_totp.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    let with_totp_id = with_totp.id.clone();
    vault.put(with_totp).unwrap();

    let mut without_totp = Item::new("No 2FA");
    without_totp.username = "bob".into();
    without_totp.password = "secret-plain".into();
    without_totp.url = "https://plain.example.com".into();
    let without_totp_id = without_totp.id.clone();
    vault.put(without_totp).unwrap();
    drop(vault);

    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();

    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;

        // Default setting (copy_totp_on_fill = true): login with TOTP reports has_totp and copies code.
        let mut host = Host::bring(dir.path(), &request("totp-1", "https://2fa.example.com")).await;
        assert_eq!(host.next().await, waiting("totp-1"));
        let shown = asked(&handle, "totp-1").await;
        assert_eq!(shown.logins.len(), 1);
        assert!(shown.logins[0].has_totp);
        let copied = browser::approve_fill(
            "totp-1".into(),
            with_totp_id.clone(),
            shown.session.clone().unwrap(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(copied);
        assert!(matches!(host.answer().await, Some(Response::FillReply(_))));

        // Login without TOTP returns false.
        let mut host =
            Host::bring(dir.path(), &request("totp-2", "https://plain.example.com")).await;
        assert_eq!(host.next().await, waiting("totp-2"));
        let shown = asked(&handle, "totp-2").await;
        assert!(!shown.logins[0].has_totp);
        let copied = browser::approve_fill(
            "totp-2".into(),
            without_totp_id,
            shown.session.clone().unwrap(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(!copied);
        assert!(matches!(host.answer().await, Some(Response::FillReply(_))));

        // Turning off copy_totp_on_fill suppresses auto-copy.
        crate::settings::set_copy_totp_on_fill_at(&dir.path().join("vault.sqlite3"), false)
            .unwrap();
        let mut host = Host::bring(dir.path(), &request("totp-3", "https://2fa.example.com")).await;
        assert_eq!(host.next().await, waiting("totp-3"));
        let shown = asked(&handle, "totp-3").await;
        let copied = browser::approve_fill(
            "totp-3".into(),
            with_totp_id,
            shown.session.clone().unwrap(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(!copied);
        assert!(matches!(host.answer().await, Some(Response::FillReply(_))));
    });
}

#[test]
fn signup_request_creates_updates_and_preserves_origin_boundaries() {
    let dir = folder();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _) = Vault::create(&vault_path, PASSWORD).unwrap();

    let existing = login("Account", "https://signup.example.org/login");
    let existing_id = existing.id.clone();
    vault.put(existing).unwrap();
    let other_site = login("Other", "https://other.example.org/login");
    let other_id = other_site.id.clone();
    vault.put(other_site).unwrap();
    drop(vault);

    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();

    let signup_req =
        |id: &str, origin: &str, max_length: u32, has_current_password: bool| ForwardedSignup {
            caller: Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/")),
            signup: SignupRequest {
                version: SIGNUP_VERSION,
                request_id: id.into(),
                tab_id: 4,
                frame_id: 0,
                document_id: format!("document-of-{id}"),
                origin: origin.into(),
                max_length,
                has_current_password,
            },
        };

    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;

        // 1. Pure sign-up request exposes sign_up hints and sends SignupReply on approve_new_login.
        let mut host = Host::bring(
            dir.path(),
            &signup_req("su-1", "https://fresh.example.org", 20, false),
        )
        .await;
        assert_eq!(host.next().await, waiting("su-1"));
        let shown = asked(&handle, "su-1").await;
        assert!(shown.sign_up.is_some());
        let created_id = browser::approve_new_login(
            "su-1".into(),
            shown.session.clone().unwrap(),
            "Fresh".into(),
            "new@fresh.example".into(),
            "Generated!Pass#2026".into(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::SignupReply(reply)) = host.answer().await else {
            panic!("expected SignupReply for signup approve_new_login");
        };
        assert_eq!(reply.origin, "https://fresh.example.org");
        assert_eq!(reply.username, "new@fresh.example");
        assert_eq!(reply.password, "Generated!Pass#2026");

        // 2. Change-password request refuses updating a login from another origin,
        //    succeeds for the matching exact-origin login, preserves history, and sends SignupReply.
        let mut host = Host::bring(
            dir.path(),
            &signup_req("su-2", "https://signup.example.org", 0, true),
        )
        .await;
        assert_eq!(host.next().await, waiting("su-2"));
        let shown = asked(&handle, "su-2").await;
        assert_eq!(shown.logins.len(), 1);
        assert_eq!(shown.logins[0].id, existing_id);
        let refused = browser::approve_update_password(
            "su-2".into(),
            other_id,
            shown.session.clone().unwrap(),
            "Rotated!Pass#2026".into(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, "not_for_this_page");

        browser::approve_update_password(
            "su-2".into(),
            existing_id.clone(),
            shown.session.clone().unwrap(),
            "Rotated!Pass#2026".into(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::SignupReply(reply)) = host.answer().await else {
            panic!("expected SignupReply for approve_update_password");
        };
        assert_eq!(reply.username, "Account@example.test");
        assert_eq!(reply.password, "Rotated!Pass#2026");

        // Verify the vault stored both items and kept the old password in history.
        let state = handle.state::<AppState>();
        let vault = state.active_slot().vault.clone().lock_owned().await;
        let vault = vault.as_ref().unwrap();
        assert_eq!(
            vault.get(&created_id).unwrap().item.password,
            "Generated!Pass#2026"
        );
        assert_eq!(
            vault.get(&existing_id).unwrap().item.password,
            "Rotated!Pass#2026"
        );
        assert_eq!(vault.history(&existing_id).unwrap().len(), 2);
    });
}

#[test]
fn identity_request_releases_only_asked_non_secret_fields_and_never_government_ids() {
    let dir = folder();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _) = Vault::create(&vault_path, PASSWORD).unwrap();

    let site_login = login("Site", "https://shop.example.org/login");
    let login_id = site_login.id.clone();
    vault.put(site_login).unwrap();

    let mut home = Item::new("Home address");
    home.kind = ItemKind::Identity;
    let mut change = osm_vault_core::identity::IdentityChange::default();
    change.first_name = Some("Ada".into());
    change.last_name = Some("Lovelace".into());
    change.email = Some("ada@example.test".into());
    change.phone = Some("+44-1234".into());
    change.address1 = Some("12 Oak St".into());
    change.city = Some("London".into());
    change.postal_code = Some("SW1A 1AA".into());
    change.ssn = Some("123-45-6789".into());
    change.passport_number = Some("P-987654".into());
    change.license_number = Some("DL-55555".into());
    change.apply_to(&mut home);
    let identity_id = home.id.clone();
    vault.put(home).unwrap();
    drop(vault);

    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();

    let req = ForwardedIdentity {
        caller: Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/")),
        identity: IdentityRequest {
            version: IDENTITY_VERSION,
            request_id: "id-fill-1".into(),
            tab_id: 5,
            frame_id: 0,
            document_id: "doc-id-1".into(),
            origin: "https://shop.example.org".into(),
            fields: vec![
                IdentityField::FullName,
                IdentityField::Email,
                IdentityField::Address1,
                IdentityField::PostalCode,
            ],
        },
    };

    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        unlock(&handle).await;

        let mut host = Host::bring(dir.path(), &req).await;
        assert_eq!(host.next().await, waiting("id-fill-1"));
        let shown = asked(&handle, "id-fill-1").await;
        let offered = shown.identity.as_ref().expect("expected IdentityAsked");
        assert_eq!(offered.identities.len(), 1);
        assert_eq!(offered.identities[0].id, identity_id);

        // A login cannot answer an identity request.
        let refused = browser::approve_identity(
            "id-fill-1".into(),
            login_id,
            shown.session.clone().unwrap(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, "not_an_identity");

        // Approving the identity sends ONLY asked fields, leaves unasked empty, and never leaks government IDs.
        browser::approve_identity(
            "id-fill-1".into(),
            identity_id,
            shown.session.clone().unwrap(),
            None,
            handle.state(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::IdentityReply(reply)) = host.answer().await else {
            panic!("expected IdentityReply");
        };
        assert_eq!(reply.identity.full_name, "Ada Lovelace");
        assert_eq!(reply.identity.email, "ada@example.test");
        assert_eq!(reply.identity.address1, "12 Oak St");
        assert_eq!(reply.identity.postal_code, "SW1A 1AA");
        // Unasked fields stay empty.
        assert_eq!(reply.identity.phone, "");
        assert_eq!(reply.identity.city, "");
        let wire = serde_json::to_string(&reply).unwrap();
        assert!(!wire.contains("123-45-6789"));
        assert!(!wire.contains("P-987654"));
        assert!(!wire.contains("DL-55555"));
    });
}

#[test]
fn multi_vault_autofill_unifies_unlocked_slots_hints_locked_and_targets_explicit_slot() {
    let dir = folder();
    let app = shell(dir.path(), dir.path(), None);
    let handle = app.handle().clone();
    let folder = dir.path().to_owned();

    tauri::async_runtime::block_on(async move {
        browser::start(&handle);
        let state = handle.state::<AppState>();

        // Slot 1: Personal (default, unlocked) with a GitHub login.
        crate::create_vault(PASSWORD.into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let personal_login_id = {
            let slot = state.active_slot();
            let mut guard = slot.vault.lock().await;
            let mut item = login("Personal GH", "https://github.com");
            item.username = "personal@example.test".into();
            item.password = "personal-pw".into();
            let id = item.id.clone();
            guard.as_mut().unwrap().put(item).unwrap();
            id
        };

        // Slot 2: Work (unlocked) with its own GitHub login.
        let work = crate::workspaces::create_vault_slot(
            "Work".into(),
            Some("emerald".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        crate::create_vault("work-password-123".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        let work_login_id = {
            let slot = state.slot(&work.slot_id).unwrap();
            let mut guard = slot.vault.lock().await;
            let mut item = login("Work GH", "https://github.com");
            item.username = "work@corp.test".into();
            item.password = "work-pw-secret".into();
            let id = item.id.clone();
            guard.as_mut().unwrap().put(item).unwrap();
            id
        };

        // Slot 3: Finance (configured, then LOCKED) with its own GitHub login that must NOT be searched.
        let finance = crate::workspaces::create_vault_slot(
            "Finance".into(),
            Some("amber".into()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        crate::create_vault("finance-password-789".into(), state.clone(), handle.clone())
            .await
            .unwrap();
        {
            let slot = state.slot(&finance.slot_id).unwrap();
            let mut guard = slot.vault.lock().await;
            guard
                .as_mut()
                .unwrap()
                .put(login("Finance GH", "https://github.com"))
                .unwrap();
        }
        crate::workspaces::lock_vault_slot(finance.slot_id.clone(), state.clone(), handle.clone())
            .await
            .unwrap();

        // Switch active slot back to Personal while Work remains unlocked.
        crate::workspaces::select_vault_slot("default".into(), state.clone(), handle.clone())
            .await
            .unwrap();

        // Browser asks to fill https://github.com -> unified candidates from Personal + Work, locked_vault_count == 1.
        let mut host = Host::bring(&folder, &request("mv-fill-1", "https://github.com")).await;
        assert_eq!(host.next().await, waiting("mv-fill-1"));
        let shown = asked(&handle, "mv-fill-1").await;
        assert_eq!(shown.locked_vault_count, 1);
        assert_eq!(shown.unlocked_vaults.len(), 2);
        assert_eq!(shown.default_target_slot_id.as_deref(), Some("default"));
        assert_eq!(shown.logins.len(), 2);
        assert_eq!(shown.logins[0].id, personal_login_id);
        assert_eq!(shown.logins[0].vault_name, "Personal");
        assert_eq!(shown.logins[1].id, work_login_id);
        assert_eq!(shown.logins[1].vault_name, "Work");
        assert_eq!(shown.logins[1].vault_color, "emerald");

        // Approve Work's login directly while Personal is the active workspace.
        let work_candidate = &shown.logins[1];
        browser::approve_fill(
            "mv-fill-1".into(),
            work_candidate.id.clone(),
            work_candidate.session.clone(),
            Some(work_candidate.slot_id.clone()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        let Some(Response::FillReply(reply)) = host.answer().await else {
            panic!("expected FillReply");
        };
        assert_eq!(reply.username, "work@corp.test");
        assert_eq!(reply.password, "work-pw-secret");
        // Browser wire protocol must leak ZERO vault names or slot IDs.
        let wire = serde_json::to_string(&reply).unwrap();
        assert!(!wire.contains("Work"));
        assert!(!wire.contains("Personal"));
        assert!(!wire.contains(&work.slot_id));

        // Explicit target vault selection on approve_new_login saves into Work (not active Personal).
        let mut host =
            Host::bring(&folder, &request("mv-new-1", "https://jira.corp.example")).await;
        assert_eq!(host.next().await, waiting("mv-new-1"));
        let shown = asked(&handle, "mv-new-1").await;
        let work_choice = shown
            .unlocked_vaults
            .iter()
            .find(|v| v.slot_id == work.slot_id)
            .unwrap();
        let created_id = browser::approve_new_login(
            "mv-new-1".into(),
            work_choice.session.clone(),
            "Corp Jira".into(),
            "dev@corp.example".into(),
            "Jira!Strong#9922".into(),
            Some(work.slot_id.clone()),
            state.clone(),
            handle.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(host.answer().await, Some(Response::FillReply(_))));

        {
            let personal_guard = state
                .slot("default")
                .unwrap()
                .vault
                .clone()
                .lock_owned()
                .await;
            assert!(personal_guard.as_ref().unwrap().get(&created_id).is_err());
            let work_guard = state
                .slot(&work.slot_id)
                .unwrap()
                .vault
                .clone()
                .lock_owned()
                .await;
            assert_eq!(
                work_guard
                    .as_ref()
                    .unwrap()
                    .get(&created_id)
                    .unwrap()
                    .item
                    .title,
                "Corp Jira"
            );
        }

        network::close_all(&handle).await;
    });
}
