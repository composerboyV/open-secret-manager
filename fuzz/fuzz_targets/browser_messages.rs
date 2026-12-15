// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! What a browser extension sends the native host, and the frames it comes
//! in: a login's request, a card's or a passkey's (version 2), or a
//! withdrawal. A message is refused, naming its request only by an ID of
//! the allowed form, or is one whose every check passed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_browser_link::frame::Prefix;
use osm_browser_link::{Request, Response};

fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fuzz_target!(|data: &[u8]| {
    match Request::read(data) {
        Ok(Request::FillRequest(request)) => {
            let origin = request.check().expect("a request read is a valid one");
            assert_eq!(origin.to_string(), request.origin);
            assert!(is_id(&request.request_id) && is_id(&request.document_id));
            assert_eq!(request.frame_id, 0);
        }
        Ok(Request::SignupRequest(signup)) => {
            let origin = signup
                .check()
                .expect("a signup request read is a valid one");
            assert_eq!(origin.to_string(), signup.origin);
            assert!(is_id(&signup.request_id) && is_id(&signup.document_id));
            assert_eq!(signup.frame_id, 0);
            assert!(signup.max_length <= osm_browser_link::MAX_PASSWORD_LENGTH_HINT);
        }
        Ok(Request::SaveRequest(save)) => {
            let origin = save.check().expect("a save request read is a valid one");
            assert_eq!(origin.to_string(), save.origin);
            assert!(is_id(&save.request_id) && save.tab_id >= 0);
            assert!(save.username.len() <= osm_browser_link::MAX_SAVE_USERNAME);
            assert!((1..=osm_browser_link::MAX_SAVE_PASSWORD).contains(&save.password.len()));
            assert!(!save.username.contains('\0') && !save.password.contains('\0'));
        }
        Ok(Request::Cancel(cancel)) => assert!(is_id(&cancel.request_id)),
        Ok(Request::CardRequest(card)) => {
            let origin = card.check().expect("a request read is a valid one");
            assert_eq!(origin.to_string(), card.top_origin);
            assert!(is_id(&card.request_id));
            assert!((1..=8).contains(&card.frames.len()));
            for frame in &card.frames {
                assert!(is_id(&frame.document_id) && !frame.fields.is_empty());
                assert!(frame.frame_id != 0 || frame.origin == card.top_origin);
            }
        }
        Ok(Request::IdentityRequest(identity)) => {
            let origin = identity
                .check()
                .expect("an identity request read is a valid one");
            assert_eq!(origin.to_string(), identity.origin);
            assert!(is_id(&identity.request_id) && is_id(&identity.document_id));
            assert_eq!(identity.frame_id, 0);
            assert!(!identity.fields.is_empty());
        }
        Ok(Request::PasskeyCreate(passkey) | Request::PasskeyGet(passkey)) => {
            let origin = passkey.check().expect("a request read is a valid one");
            assert_eq!(origin.to_string(), passkey.origin);
            assert!(is_id(&passkey.request_id) && passkey.tab_id >= 0);
            assert!((1..=osm_browser_link::MAX_PASSKEY_OPTIONS).contains(&passkey.options.len()));
        }
        Err(failure) => {
            if let Some(id) = &failure.request_id {
                assert!(is_id(id));
            }
        }
    }
    if let Ok(response) = Response::read(data) {
        let encoded = serde_json::to_vec(&response).expect("parsed response serializes");
        let reparsed = Response::read(&encoded).expect("serialized response reparses");
        assert_eq!(response, reparsed);
    }
    for prefix in [Prefix::Browser, Prefix::Socket] {
        let _ = prefix.read(&mut &data[..]);
    }
});
