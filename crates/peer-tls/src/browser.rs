// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Track 1 remote browser pairing and framing protocol (`b'B'` channel).
//!
//! Shared by both native devices (`osm-vault-peer`) and the browser extension's
//! WebAssembly transport (`osm-wasm-bridge`) so the pairing code format
//! (`OSM-BROWSER1-`), wire structs, validation rules, and 6-digit SAS
//! derivation stay byte-for-byte identical.

use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{decode_body_within, Error, Result};

/// Prefix for an out-of-band Track 1 browser link code.
pub const BROWSER_LINK_PREFIX: &str = "OSM-BROWSER1-";
/// Protocol version for Track 1 browser pairing.
pub const BROWSER_PAIR_VERSION: u8 = 1;
/// Sub-opening byte immediately after [`crate::BROWSER_FILL_OPENING`] (`b'B'`)
/// identifying a new browser pairing handshake (`b'B' || b'P' || ClientHello`).
/// Already-paired browser fill requests send `b'B'` directly followed by TLS
/// `ClientHello` (`0x16`).
pub const BROWSER_PAIR_SUB_OPENING: u8 = b'P';

/// Upper bounds for Track 1 browser pairing inputs and frames.
pub const MAX_BROWSER_LINK_CODE_LEN: usize = 768;
pub const MAX_BROWSER_WS_URL_LEN: usize = 256;
pub const MAX_BROWSER_LABEL_LEN: usize = 64;
pub const MAX_BROWSER_PAIR_FRAME_BYTES: usize = 1024;
/// Matches `osm_browser_link::frame::MAX_FRAME` (64 KiB JSON frame over `b'B'`).
pub const MAX_BROWSER_JSON_FRAME_BYTES: usize = 64 * 1024;
/// Default validity window of a one-use browser link code (5 minutes).
pub const MAX_BROWSER_LINK_TTL_SECS: u64 = 5 * 60;

/// Browser family reported during pairing and stored alongside the browser's
/// transport certificate pin on the phone/desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserKind {
    Chromium,
    Firefox,
}

impl BrowserKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "chromium" => Some(Self::Chromium),
            "firefox" => Some(Self::Firefox),
            _ => None,
        }
    }
}

/// Validates a browser-facing `osm-relay` WebSocket URL.
///
/// Requires `wss://<host>[:<port>]/osm-relay`, or explicit loopback
/// `ws://127.0.0.1:<port>/osm-relay` / `ws://[::1]:<port>/osm-relay` for local
/// development and tests. Rejects arbitrary `ws://`, query strings, fragments,
/// userinfo, whitespace, and control characters.
pub fn is_valid_relay_ws_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_BROWSER_WS_URL_LEN
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || url.contains('?')
        || url.contains('#')
        || url.contains('@')
    {
        return false;
    }
    let Some(rest) = url.strip_suffix("/osm-relay") else {
        return false;
    };
    if let Some(authority) = rest.strip_prefix("wss://") {
        return !authority.is_empty() && !authority.contains('/');
    }
    if let Some(authority) = rest.strip_prefix("ws://") {
        if let Some(port) = authority
            .strip_prefix("127.0.0.1:")
            .or_else(|| authority.strip_prefix("[::1]:"))
        {
            return port.parse::<u16>().is_ok_and(|p| p != 0);
        }
    }
    false
}

/// Validates a human-readable browser or device label (1..=64 bytes after
/// trimming, no control characters).
pub fn is_valid_browser_label(label: &str) -> bool {
    let trimmed = label.trim();
    !trimmed.is_empty()
        && label == trimmed
        && trimmed.len() <= MAX_BROWSER_LABEL_LEN
        && !trimmed.chars().any(char::is_control)
}

/// Out-of-band link code displayed on the phone/desktop and pasted into the
/// browser extension's options page to pair a thin browser over `osm-relay`.
///
/// Contains bearer secrets (`pair_token` and `relay_token`), so it redacts them
/// in `Debug` and zeroizes them on `Drop`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserLinkCode {
    pub version: u8,
    /// SHA-256 TLS certificate pin of the approving phone or desktop device.
    pub device_pin: [u8; 32],
    /// Single-use pairing token checked in constant time on `b'B' || b'P'`.
    pub pair_token: [u8; 32],
    /// Browser-facing WebSocket URL of the owner's `osm-relay` (`wss://.../osm-relay`).
    pub relay_ws_url: String,
    /// SHA-256 TLS certificate pin of `osm-relay`.
    pub relay_pin: [u8; 32],
    /// Bearer token for `osm-relay` registration and dialing.
    pub relay_token: [u8; 32],
    /// Unix timestamp (seconds) after which the pairing window expires.
    pub expires_at: u64,
}

impl fmt::Debug for BrowserLinkCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserLinkCode")
            .field("version", &self.version)
            .field("relay_ws_url", &self.relay_ws_url)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Drop for BrowserLinkCode {
    fn drop(&mut self) {
        self.pair_token.zeroize();
        self.relay_token.zeroize();
    }
}

impl BrowserLinkCode {
    pub fn new(
        device_pin: [u8; 32],
        pair_token: [u8; 32],
        relay_ws_url: String,
        relay_pin: [u8; 32],
        relay_token: [u8; 32],
        expires_at: u64,
    ) -> Result<Self> {
        let code = Self {
            version: BROWSER_PAIR_VERSION,
            device_pin,
            pair_token,
            relay_ws_url,
            relay_pin,
            relay_token,
            expires_at,
        };
        code.check()?;
        Ok(code)
    }

    pub fn check(&self) -> Result<()> {
        if self.version != BROWSER_PAIR_VERSION
            || self.expires_at == 0
            || !is_valid_relay_ws_url(&self.relay_ws_url)
        {
            return Err(Error::MalformedFrame);
        }
        Ok(())
    }

    /// Encodes as `OSM-BROWSER1-<unpadded-base64url(postcard)>`.
    pub fn encode(&self) -> Result<Zeroizing<String>> {
        self.check()?;
        let body = Zeroizing::new(postcard::to_allocvec(self).map_err(|_| Error::MalformedFrame)?);
        let encoded = Zeroizing::new(format!(
            "{BROWSER_LINK_PREFIX}{}",
            Base64UrlUnpadded::encode_string(&body)
        ));
        if encoded.len() > MAX_BROWSER_LINK_CODE_LEN {
            return Err(Error::FrameTooLarge);
        }
        Ok(encoded)
    }

    /// Decodes a canonical `OSM-BROWSER1-...` code, rejecting malformed inputs
    /// and trailing bytes.
    pub fn decode(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        if trimmed.len() > MAX_BROWSER_LINK_CODE_LEN {
            return Err(Error::FrameTooLarge);
        }
        let body_b64 = trimmed
            .strip_prefix(BROWSER_LINK_PREFIX)
            .ok_or(Error::MalformedFrame)?;
        let bytes = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(body_b64).map_err(|_| Error::MalformedFrame)?,
        );
        let code: Self = decode_body_within(&bytes, MAX_BROWSER_PAIR_FRAME_BYTES)?;
        code.check()?;
        Ok(code)
    }
}

/// Flight 1 sent by the browser extension over `b'B' || b'P'` inside pinned
/// `X25519MLKEM768` mutual TLS 1.3.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPairHello {
    pub version: u8,
    pub pair_token: [u8; 32],
    pub browser_kind: BrowserKind,
    pub label: String,
    pub browser_nonce: [u8; 32],
}

impl fmt::Debug for BrowserPairHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserPairHello")
            .field("version", &self.version)
            .field("browser_kind", &self.browser_kind)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl Drop for BrowserPairHello {
    fn drop(&mut self) {
        self.pair_token.zeroize();
    }
}

impl BrowserPairHello {
    pub fn check(&self) -> Result<()> {
        if self.version != BROWSER_PAIR_VERSION || !is_valid_browser_label(&self.label) {
            return Err(Error::MalformedFrame);
        }
        Ok(())
    }
}

/// Flight 2 sent by the phone/desktop after validating `pair_token`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPairChallenge {
    pub version: u8,
    pub device_nonce: [u8; 32],
    pub device_label: String,
}

impl BrowserPairChallenge {
    pub fn check(&self) -> Result<()> {
        if self.version != BROWSER_PAIR_VERSION || !is_valid_browser_label(&self.device_label) {
            return Err(Error::MalformedFrame);
        }
        Ok(())
    }
}

/// Flight 3 sent by the phone/desktop once the owner compares the 6-digit SAS
/// code and approves or declines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserPairDecision {
    Approved,
    Declined,
}

/// Derives the 6-digit owner-comparison SAS code bound to both endpoint TLS
/// certificate pins, the one-use pairing token, and both fresh 32-byte nonces.
pub fn browser_pair_sas_code(
    device_pin: &[u8; 32],
    browser_pin: &[u8; 32],
    pair_token: &[u8; 32],
    device_nonce: &[u8; 32],
    browser_nonce: &[u8; 32],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-browser-pair-v1");
    hasher.update(device_pin);
    hasher.update(browser_pin);
    hasher.update(pair_token);
    hasher.update(device_nonce);
    hasher.update(browser_nonce);
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{num:06}")
}

#[cfg(test)]
#[path = "browser_tests.rs"]
mod extra_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_body_within, encode_frame_within};

    #[test]
    fn browser_link_code_round_trips_and_redacts_secrets() {
        let code = BrowserLinkCode::new(
            [0x11; 32],
            [0x22; 32],
            "wss://relay.example/osm-relay".to_owned(),
            [0x33; 32],
            [0x44; 32],
            1_800_000_000,
        )
        .unwrap();
        let text = code.encode().unwrap();
        assert!(text.starts_with(BROWSER_LINK_PREFIX));
        assert!(!format!("{code:?}").contains("34, 34"));
        assert!(!format!("{code:?}").contains("68, 68"));

        let decoded = BrowserLinkCode::decode(&format!("  {}\n", text.as_str())).unwrap();
        assert_eq!(decoded, code);

        assert!(BrowserLinkCode::decode("OSM-RELAY1-abc").is_err());
        assert!(BrowserLinkCode::decode(&format!("{}AA", text.as_str())).is_err());
    }

    #[test]
    fn relay_ws_url_validation_allows_wss_and_loopback_ws_only() {
        assert!(is_valid_relay_ws_url("wss://osm-relay.fly.dev/osm-relay"));
        assert!(is_valid_relay_ws_url("wss://relay.example:8443/osm-relay"));
        assert!(is_valid_relay_ws_url("ws://127.0.0.1:47831/osm-relay"));
        assert!(is_valid_relay_ws_url("ws://[::1]:47831/osm-relay"));

        for bad in [
            "",
            "http://relay.example/osm-relay",
            "https://relay.example/osm-relay",
            "ws://relay.example/osm-relay",
            "ws://127.0.0.1:0/osm-relay",
            "wss://relay.example/other",
            "wss://relay.example/osm-relay?x=1",
            "wss://relay.example/osm-relay#frag",
            "wss://user@relay.example/osm-relay",
            "wss://relay.example/sub/osm-relay",
        ] {
            assert!(!is_valid_relay_ws_url(bad), "should reject {bad}");
        }
    }

    #[test]
    fn browser_pair_messages_and_sas_bind_every_input() {
        let hello = BrowserPairHello {
            version: BROWSER_PAIR_VERSION,
            pair_token: [0x55; 32],
            browser_kind: BrowserKind::Chromium,
            label: "Work Chrome".to_owned(),
            browser_nonce: [0x66; 32],
        };
        let frame = encode_frame_within(&hello, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        let decoded: BrowserPairHello =
            decode_body_within(&frame[4..], MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        assert_eq!(decoded, hello);
        assert!(!format!("{hello:?}").contains("85, 85"));

        let sas1 = browser_pair_sas_code(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32]);
        let sas2 = browser_pair_sas_code(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32]);
        assert_eq!(sas1.len(), 6);
        assert!(sas1.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(sas1, sas2);
        // Flipping any transcript input changes the SAS code.
        assert_ne!(
            sas1,
            browser_pair_sas_code(&[9; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32])
        );
        assert_ne!(
            sas1,
            browser_pair_sas_code(&[1; 32], &[9; 32], &[3; 32], &[4; 32], &[5; 32])
        );
    }
}
