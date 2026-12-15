// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::{decode_body_within, encode_frame_within, Error};

#[test]
fn browser_kind_as_str_and_parse_cover_all_variants() {
    assert_eq!(BrowserKind::Chromium.as_str(), "chromium");
    assert_eq!(BrowserKind::Firefox.as_str(), "firefox");
    assert_eq!(BrowserKind::parse("chromium"), Some(BrowserKind::Chromium));
    assert_eq!(BrowserKind::parse("firefox"), Some(BrowserKind::Firefox));
    assert_eq!(BrowserKind::parse("Chromium"), None);
    assert_eq!(BrowserKind::parse("safari"), None);
    assert_eq!(BrowserKind::parse(""), None);
}

#[test]
fn browser_label_validation_enforces_bounds_trimming_and_controls() {
    assert!(is_valid_browser_label("Work Chrome"));
    assert!(is_valid_browser_label(&"a".repeat(MAX_BROWSER_LABEL_LEN)));

    assert!(!is_valid_browser_label(""));
    assert!(!is_valid_browser_label("   "));
    assert!(!is_valid_browser_label(" leading"));
    assert!(!is_valid_browser_label("trailing "));
    assert!(!is_valid_browser_label(
        &"a".repeat(MAX_BROWSER_LABEL_LEN + 1)
    ));
    assert!(!is_valid_browser_label("bad\nlabel"));
    assert!(!is_valid_browser_label("bad\0label"));
    assert!(!is_valid_browser_label("bad\x7flabel"));
}

#[test]
fn relay_ws_url_validation_rejects_control_chars_oversized_and_bad_loopback_ports() {
    assert!(!is_valid_relay_ws_url("wss:///osm-relay"));
    assert!(!is_valid_relay_ws_url("wss://relay.example/osm-relay "));
    assert!(!is_valid_relay_ws_url("wss://relay.example/\x7fosm-relay"));
    assert!(!is_valid_relay_ws_url("wss://relay.example/\nosm-relay"));
    assert!(!is_valid_relay_ws_url("ws://127.0.0.1:notaport/osm-relay"));
    assert!(!is_valid_relay_ws_url("ws://[::1]:0/osm-relay"));
    assert!(!is_valid_relay_ws_url("ws://[::1]:70000/osm-relay"));

    let oversized = format!(
        "wss://{}.example/osm-relay",
        "a".repeat(MAX_BROWSER_WS_URL_LEN)
    );
    assert!(oversized.len() > MAX_BROWSER_WS_URL_LEN);
    assert!(!is_valid_relay_ws_url(&oversized));
}

#[test]
fn browser_link_code_rejects_invalid_fields_and_oversized_or_corrupt_codes() {
    // Zero expiry rejected by new/check.
    assert!(matches!(
        BrowserLinkCode::new(
            [0x11; 32],
            [0x22; 32],
            "wss://relay.example/osm-relay".to_owned(),
            [0x33; 32],
            [0x44; 32],
            0,
        ),
        Err(Error::MalformedFrame)
    ));

    // Invalid relay URL rejected by new/check.
    assert!(matches!(
        BrowserLinkCode::new(
            [0x11; 32],
            [0x22; 32],
            "ws://relay.example/osm-relay".to_owned(),
            [0x33; 32],
            [0x44; 32],
            1_800_000_000,
        ),
        Err(Error::MalformedFrame)
    ));

    // Wrong version rejected by check and encode.
    let mut bad_version = BrowserLinkCode::new(
        [0x11; 32],
        [0x22; 32],
        "wss://relay.example/osm-relay".to_owned(),
        [0x33; 32],
        [0x44; 32],
        1_800_000_000,
    )
    .unwrap();
    bad_version.version = BROWSER_PAIR_VERSION + 1;
    assert!(matches!(bad_version.check(), Err(Error::MalformedFrame)));
    assert!(matches!(bad_version.encode(), Err(Error::MalformedFrame)));

    // Manually base64-encoded code with bad version is rejected by decode().
    let raw = postcard::to_allocvec(&bad_version).unwrap();
    let forged = format!(
        "{BROWSER_LINK_PREFIX}{}",
        Base64UrlUnpadded::encode_string(&raw)
    );
    assert!(matches!(
        BrowserLinkCode::decode(&forged),
        Err(Error::MalformedFrame)
    ));

    // Oversized link code text is rejected with FrameTooLarge.
    let too_long = format!(
        "{BROWSER_LINK_PREFIX}{}",
        "A".repeat(MAX_BROWSER_LINK_CODE_LEN)
    );
    assert!(matches!(
        BrowserLinkCode::decode(&too_long),
        Err(Error::FrameTooLarge)
    ));

    // Invalid base64 after valid prefix is rejected with MalformedFrame.
    assert!(matches!(
        BrowserLinkCode::decode(&format!("{BROWSER_LINK_PREFIX}!!!not-b64!!!")),
        Err(Error::MalformedFrame)
    ));
}

#[test]
fn browser_pair_hello_challenge_and_decision_validation_and_round_trip() {
    let valid_hello = BrowserPairHello {
        version: BROWSER_PAIR_VERSION,
        pair_token: [0x55; 32],
        browser_kind: BrowserKind::Firefox,
        label: "Personal Firefox".to_owned(),
        browser_nonce: [0x66; 32],
    };
    assert!(valid_hello.check().is_ok());

    let mut bad_ver_hello = valid_hello.clone();
    bad_ver_hello.version = 99;
    assert!(matches!(bad_ver_hello.check(), Err(Error::MalformedFrame)));

    let mut bad_label_hello = valid_hello;
    bad_label_hello.label = "  leading".to_owned();
    assert!(matches!(
        bad_label_hello.check(),
        Err(Error::MalformedFrame)
    ));

    let challenge = BrowserPairChallenge {
        version: BROWSER_PAIR_VERSION,
        device_nonce: [0x77; 32],
        device_label: "Pixel 9".to_owned(),
    };
    assert!(challenge.check().is_ok());
    let frame = encode_frame_within(&challenge, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
    let decoded: BrowserPairChallenge =
        decode_body_within(&frame[4..], MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
    assert_eq!(decoded, challenge);

    let mut bad_ver_challenge = challenge.clone();
    bad_ver_challenge.version = 0;
    assert!(matches!(
        bad_ver_challenge.check(),
        Err(Error::MalformedFrame)
    ));

    let mut bad_label_challenge = challenge;
    bad_label_challenge.device_label = String::new();
    assert!(matches!(
        bad_label_challenge.check(),
        Err(Error::MalformedFrame)
    ));

    for decision in [BrowserPairDecision::Approved, BrowserPairDecision::Declined] {
        let frame = encode_frame_within(&decision, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        let parsed: BrowserPairDecision =
            decode_body_within(&frame[4..], MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        assert_eq!(parsed, decision);
    }

    // SAS also binds pair_token, device_nonce, and browser_nonce.
    let base = browser_pair_sas_code(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32]);
    assert_ne!(
        base,
        browser_pair_sas_code(&[1; 32], &[2; 32], &[9; 32], &[4; 32], &[5; 32])
    );
    assert_ne!(
        base,
        browser_pair_sas_code(&[1; 32], &[2; 32], &[3; 32], &[9; 32], &[5; 32])
    );
    assert_ne!(
        base,
        browser_pair_sas_code(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[9; 32])
    );
}
