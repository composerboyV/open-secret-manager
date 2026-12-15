// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Thin `wasm-bindgen` exports over [`osm_peer_tls`] for browser extensions.
//!
//! This crate's own code has no `unsafe`; `wasm-bindgen`'s macro expansions
//! generate the FFI glue around exported items.

#![deny(unsafe_code)]

use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::time::Duration;

use osm_peer_tls::{
    browser_pair_sas_code, client_config, decode_body_within, encode_frame_within,
    encode_raw_frame_within, server_config, BrowserKind, BrowserLinkCode, BrowserPairChallenge,
    BrowserPairDecision, BrowserPairHello, ClientPinPolicy, FrameDecoder, FromRelay,
    PinnedTlsStream, StepOutput, ToRelay, TransportCert, BROWSER_FILL_OPENING,
    BROWSER_PAIR_SUB_OPENING, BROWSER_PAIR_VERSION, MAX_BROWSER_JSON_FRAME_BYTES,
    MAX_BROWSER_PAIR_FRAME_BYTES, MAX_RELAY_FRAME_BYTES, PAIRING_OPENING, RELAY_CONTROL,
    RELAY_JOIN, RELAY_PROTOCOL_VERSION,
};
use rustls::time_provider::TimeProvider;
use rustls::NamedGroup;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_arch = "wasm32")]
use rustls_pki_types::UnixTime;

/// `TimeProvider` backed by JavaScript `Date.now()` on `wasm32` so `rustls`
/// never invokes `std::time::SystemTime::now()` (which panics on
/// `wasm32-unknown-unknown`).
#[derive(Debug)]
struct WasmTimeProvider;

impl TimeProvider for WasmTimeProvider {
    #[cfg(target_arch = "wasm32")]
    fn current_time(&self) -> Option<UnixTime> {
        let millis = js_sys::Date::now();
        if !millis.is_finite() || millis.is_sign_negative() {
            return None;
        }
        let secs = (millis / 1000.0) as u64;
        Some(UnixTime::since_unix_epoch(Duration::from_secs(secs)))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn current_time(&self) -> Option<rustls_pki_types::UnixTime> {
        osm_peer_tls::FixedTimeProvider(1_765_000_000).current_time()
    }
}

fn time_provider() -> Arc<dyn TimeProvider> {
    Arc::new(WasmTimeProvider)
}

fn to_array_32(bytes: &[u8], label: &str) -> Result<[u8; 32], JsError> {
    bytes
        .try_into()
        .map_err(|_| JsError::new(&format!("{label} must be 32 bytes")))
}

fn kx_group_name(group: Option<NamedGroup>) -> Option<String> {
    group.map(|g| match g {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768".to_owned(),
        NamedGroup::X25519 => "X25519".to_owned(),
        other => format!("{other:?}"),
    })
}

/// Self-signed Ed25519 transport identity for pinned mTLS 1.3.
#[wasm_bindgen]
pub struct WasmIdentity {
    inner: TransportCert,
}

#[wasm_bindgen]
impl WasmIdentity {
    /// Generates a fresh Ed25519 transport identity using Web Crypto CSPRNG.
    pub fn generate() -> Result<WasmIdentity, JsError> {
        let inner = TransportCert::generate().map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// Deterministically reconstructs an Ed25519 transport identity from its
    /// 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<WasmIdentity, JsError> {
        let seed = to_array_32(seed, "seed")?;
        let inner = TransportCert::from_seed(seed).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// SHA-256 certificate pin (32 bytes).
    pub fn pin(&self) -> Vec<u8> {
        self.inner.pin().to_vec()
    }

    /// DER-encoded self-signed X.509 certificate.
    pub fn certificate_der(&self) -> Vec<u8> {
        self.inner.certificate_der().to_vec()
    }

    /// Raw 32-byte Ed25519 seed (for sealing inside the vault).
    pub fn seed(&self) -> Vec<u8> {
        self.inner.seed().to_vec()
    }

    /// RFC 8410 PKCS#8 v1 DER private key (48 bytes).
    pub fn pkcs8_v1_der(&self) -> Vec<u8> {
        self.inner.pkcs8_v1_der().to_vec()
    }
}

/// Result of a single sans-IO TLS step.
#[wasm_bindgen]
pub struct WasmTlsStep {
    outbound_tls: Vec<u8>,
    inbound_plain: Vec<u8>,
    handshake_done: bool,
    negotiated_kx_group: Option<String>,
}

#[wasm_bindgen]
impl WasmTlsStep {
    /// Encrypted TLS records to send over the WebSocket as a Binary frame.
    pub fn outbound_tls(&self) -> Vec<u8> {
        self.outbound_tls.clone()
    }

    /// Decrypted application plaintext received from the peer.
    pub fn inbound_plain(&self) -> Vec<u8> {
        self.inbound_plain.clone()
    }

    pub fn handshake_done(&self) -> bool {
        self.handshake_done
    }

    pub fn negotiated_kx_group(&self) -> Option<String> {
        self.negotiated_kx_group.clone()
    }
}

impl Drop for WasmTlsStep {
    fn drop(&mut self) {
        self.inbound_plain.zeroize();
    }
}

impl From<StepOutput> for WasmTlsStep {
    fn from(step: StepOutput) -> Self {
        Self {
            outbound_tls: step.outbound_tls,
            inbound_plain: step.inbound_plain,
            handshake_done: step.handshake_done,
            negotiated_kx_group: kx_group_name(step.negotiated_kx_group),
        }
    }
}

/// Sans-IO pinned mutual TLS 1.3 (`X25519MLKEM768` + Ed25519) session.
#[wasm_bindgen]
pub struct WasmTlsSession {
    stream: PinnedTlsStream,
    initial_outbound: Vec<u8>,
}

#[wasm_bindgen]
impl WasmTlsSession {
    /// Starts a pinned TLS 1.3 client session targeting `server_pin` (32 bytes).
    /// Call `take_initial_outbound()` immediately to obtain the `ClientHello`
    /// bytes to transmit over the WebSocket.
    pub fn connect_client(
        identity: &WasmIdentity,
        server_pin: &[u8],
    ) -> Result<WasmTlsSession, JsError> {
        let pin = to_array_32(server_pin, "server_pin")?;
        let cfg = client_config(&identity.inner, pin, time_provider())
            .map_err(|e| JsError::new(&e.to_string()))?;
        let (stream, initial_outbound) =
            PinnedTlsStream::new_client(cfg).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self {
            stream,
            initial_outbound,
        })
    }

    /// Starts a pinned TLS 1.3 server session (used for in-WASM benchmarks and
    /// tests). Pass `None` to accept any single self-signed client certificate,
    /// or a 32-byte pin to enforce exact client pinning.
    pub fn accept_server(
        identity: &WasmIdentity,
        allowed_client_pin: Option<Vec<u8>>,
    ) -> Result<WasmTlsSession, JsError> {
        let policy = match allowed_client_pin {
            Some(bytes) => ClientPinPolicy::Pinned(vec![to_array_32(&bytes, "client_pin")?]),
            None => ClientPinPolicy::AnySingleCert,
        };
        let cfg = server_config(&identity.inner, policy, time_provider())
            .map_err(|e| JsError::new(&e.to_string()))?;
        let stream = PinnedTlsStream::new_server(cfg).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self {
            stream,
            initial_outbound: Vec::new(),
        })
    }

    /// Drains and returns the initial `ClientHello` bytes once.
    pub fn take_initial_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.initial_outbound)
    }

    /// Feeds encrypted bytes from a WebSocket Binary frame and steps TLS.
    pub fn feed_tls(&mut self, encrypted: &[u8]) -> Result<WasmTlsStep, JsError> {
        let step = self
            .stream
            .feed_tls(encrypted)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(step.into())
    }

    /// Encrypts plaintext application bytes into TLS records.
    pub fn write_plain(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.stream
            .write_plain(plaintext)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Triggers a TLS 1.3 `KeyUpdate` and returns encrypted records to send.
    pub fn refresh_traffic_keys(&mut self) -> Result<Vec<u8>, JsError> {
        self.stream
            .refresh_traffic_keys()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Emits TLS `close_notify` records. Call `.free()` afterwards to drop and
    /// zeroize session state.
    pub fn close_notify(&mut self) -> Result<Vec<u8>, JsError> {
        self.stream
            .close_notify()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    pub fn handshake_done(&self) -> bool {
        !self.stream.is_handshaking()
    }

    pub fn negotiated_kx_group(&self) -> Option<String> {
        kx_group_name(self.stream.negotiated_kx_group())
    }

    pub fn peer_pin(&self) -> Option<Vec<u8>> {
        self.stream.peer_pin().map(|p| p.to_vec())
    }
}

/// Encodes `ToRelay::Register` as a length-prefixed canonical postcard frame.
#[wasm_bindgen]
pub fn encode_relay_register(token: &[u8]) -> Result<Vec<u8>, JsError> {
    let token = Zeroizing::new(to_array_32(token, "token")?);
    encode_frame_within(
        &ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token: *token,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .map_err(|e| JsError::new(&e.to_string()))
}

/// Encodes `ToRelay::Dial` as a length-prefixed canonical postcard frame.
#[wasm_bindgen]
pub fn encode_relay_dial(request: u32, target_pin: &[u8]) -> Result<Vec<u8>, JsError> {
    let to = to_array_32(target_pin, "target_pin")?;
    encode_frame_within(&ToRelay::Dial { request, to }, MAX_RELAY_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Encodes `ToRelay::Ping` as a length-prefixed canonical postcard frame.
#[wasm_bindgen]
pub fn encode_relay_ping() -> Result<Vec<u8>, JsError> {
    encode_frame_within(&ToRelay::Ping, MAX_RELAY_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Bounded streaming decoder for `FromRelay` control frames inside inner TLS.
#[wasm_bindgen]
pub struct WasmRelayDecoder {
    inner: FrameDecoder,
}

#[wasm_bindgen]
pub struct WasmRelayEvent {
    kind: String,
    request: Option<u32>,
    ticket: Option<Vec<u8>>,
}

impl Drop for WasmRelayEvent {
    fn drop(&mut self) {
        if let Some(ticket) = &mut self.ticket {
            ticket.zeroize();
        }
    }
}

#[wasm_bindgen]
impl WasmRelayEvent {
    pub fn kind(&self) -> String {
        self.kind.clone()
    }

    pub fn request(&self) -> Option<u32> {
        self.request
    }

    pub fn ticket(&self) -> Option<Vec<u8>> {
        self.ticket.clone()
    }
}

#[wasm_bindgen]
impl WasmRelayDecoder {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: FrameDecoder::new(MAX_RELAY_FRAME_BYTES),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        self.inner
            .push(bytes)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    pub fn next_event(&mut self) -> Result<Option<WasmRelayEvent>, JsError> {
        let Some(body) = self
            .inner
            .next_body()
            .map_err(|e| JsError::new(&e.to_string()))?
        else {
            return Ok(None);
        };
        let msg: FromRelay = decode_body_within(&body, MAX_RELAY_FRAME_BYTES)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let event = match msg {
            FromRelay::Registered => WasmRelayEvent {
                kind: "registered".to_owned(),
                request: None,
                ticket: None,
            },
            FromRelay::Refused => WasmRelayEvent {
                kind: "refused".to_owned(),
                request: None,
                ticket: None,
            },
            FromRelay::Ticket { request, ticket } => WasmRelayEvent {
                kind: "ticket".to_owned(),
                request: Some(request),
                ticket: Some(ticket.to_vec()),
            },
            FromRelay::Absent { request } => WasmRelayEvent {
                kind: "absent".to_owned(),
                request: Some(request),
                ticket: None,
            },
            FromRelay::Incoming { ticket } => WasmRelayEvent {
                kind: "incoming".to_owned(),
                request: None,
                ticket: Some(ticket.to_vec()),
            },
            FromRelay::Pong => WasmRelayEvent {
                kind: "pong".to_owned(),
                request: None,
                ticket: None,
            },
        };
        Ok(Some(event))
    }
}

impl Default for WasmRelayDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
pub fn relay_control_byte() -> u8 {
    RELAY_CONTROL
}

#[wasm_bindgen]
pub fn relay_join_byte() -> u8 {
    RELAY_JOIN
}

#[wasm_bindgen]
pub fn pairing_opening_byte() -> u8 {
    PAIRING_OPENING
}

#[wasm_bindgen]
pub fn browser_fill_opening_byte() -> u8 {
    BROWSER_FILL_OPENING
}

#[wasm_bindgen]
pub fn browser_pair_sub_opening_byte() -> u8 {
    BROWSER_PAIR_SUB_OPENING
}

/// Decoded `OSM-BROWSER1-...` pairing code for linking a thin browser
/// extension to a phone or desktop over `osm-relay`.
#[wasm_bindgen]
pub struct WasmBrowserLinkCode {
    inner: BrowserLinkCode,
}

#[wasm_bindgen]
impl WasmBrowserLinkCode {
    pub fn parse(text: &str) -> Result<WasmBrowserLinkCode, JsError> {
        let inner = BrowserLinkCode::decode(text).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }

    pub fn device_pin(&self) -> Vec<u8> {
        self.inner.device_pin.to_vec()
    }

    pub fn pair_token(&self) -> Vec<u8> {
        self.inner.pair_token.to_vec()
    }

    pub fn relay_ws_url(&self) -> String {
        self.inner.relay_ws_url.clone()
    }

    pub fn relay_pin(&self) -> Vec<u8> {
        self.inner.relay_pin.to_vec()
    }

    pub fn relay_token(&self) -> Vec<u8> {
        self.inner.relay_token.to_vec()
    }

    pub fn expires_at(&self) -> f64 {
        self.inner.expires_at as f64
    }
}

/// Decoded `BrowserPairChallenge` sent by the approving phone/desktop.
#[wasm_bindgen]
pub struct WasmBrowserPairChallenge {
    device_nonce: [u8; 32],
    device_label: String,
}

#[wasm_bindgen]
impl WasmBrowserPairChallenge {
    pub fn device_nonce(&self) -> Vec<u8> {
        self.device_nonce.to_vec()
    }

    pub fn device_label(&self) -> String {
        self.device_label.clone()
    }
}

/// Encodes `BrowserPairHello` as a length-prefixed canonical postcard frame.
#[wasm_bindgen]
pub fn encode_browser_pair_hello(
    pair_token: &[u8],
    browser_kind: &str,
    label: &str,
    browser_nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    let pair_token = Zeroizing::new(to_array_32(pair_token, "pair_token")?);
    let browser_nonce = to_array_32(browser_nonce, "browser_nonce")?;
    let browser_kind = BrowserKind::parse(browser_kind)
        .ok_or_else(|| JsError::new("browser_kind must be 'chromium' or 'firefox'"))?;
    let hello = BrowserPairHello {
        version: BROWSER_PAIR_VERSION,
        pair_token: *pair_token,
        browser_kind,
        label: label.trim().to_owned(),
        browser_nonce,
    };
    hello.check().map_err(|e| JsError::new(&e.to_string()))?;
    encode_frame_within(&hello, MAX_BROWSER_PAIR_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Decodes a `BrowserPairChallenge` postcard frame body.
#[wasm_bindgen]
pub fn decode_browser_pair_challenge(body: &[u8]) -> Result<WasmBrowserPairChallenge, JsError> {
    let msg: BrowserPairChallenge = decode_body_within(body, MAX_BROWSER_PAIR_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))?;
    msg.check().map_err(|e| JsError::new(&e.to_string()))?;
    Ok(WasmBrowserPairChallenge {
        device_nonce: msg.device_nonce,
        device_label: msg.device_label,
    })
}

/// Decodes a `BrowserPairDecision` postcard frame body (`"approved"` or
/// `"declined"`).
#[wasm_bindgen]
pub fn decode_browser_pair_decision(body: &[u8]) -> Result<String, JsError> {
    let msg: BrowserPairDecision = decode_body_within(body, MAX_BROWSER_PAIR_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(match msg {
        BrowserPairDecision::Approved => "approved".to_owned(),
        BrowserPairDecision::Declined => "declined".to_owned(),
    })
}

/// Derives the 6-digit SAS comparison code bound to both TLS pins, the
/// pairing token, and both nonces.
#[wasm_bindgen]
pub fn derive_browser_pair_sas(
    device_pin: &[u8],
    browser_pin: &[u8],
    pair_token: &[u8],
    device_nonce: &[u8],
    browser_nonce: &[u8],
) -> Result<String, JsError> {
    let device_pin = to_array_32(device_pin, "device_pin")?;
    let browser_pin = to_array_32(browser_pin, "browser_pin")?;
    let pair_token = Zeroizing::new(to_array_32(pair_token, "pair_token")?);
    let device_nonce = to_array_32(device_nonce, "device_nonce")?;
    let browser_nonce = to_array_32(browser_nonce, "browser_nonce")?;
    Ok(browser_pair_sas_code(
        &device_pin,
        &browser_pin,
        &pair_token,
        &device_nonce,
        &browser_nonce,
    ))
}

/// Encodes a raw UTF-8 JSON payload as a 4-byte big-endian length-prefixed
/// frame (matching `osm_browser_link::frame::Prefix::Socket`, max 64 KiB).
#[wasm_bindgen]
pub fn encode_socket_frame(payload: &[u8]) -> Result<Vec<u8>, JsError> {
    encode_raw_frame_within(payload, MAX_BROWSER_JSON_FRAME_BYTES)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Bounded streaming decoder for 4-byte big-endian frames (used for Track 1
/// browser pairing frames and `osm-browser-link` JSON response frames).
#[wasm_bindgen]
pub struct WasmFrameDecoder {
    inner: FrameDecoder,
}

#[wasm_bindgen]
impl WasmFrameDecoder {
    #[wasm_bindgen(constructor)]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: FrameDecoder::new(max_bytes.min(MAX_BROWSER_JSON_FRAME_BYTES)),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        self.inner
            .push(bytes)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, JsError> {
        self.inner
            .next_body()
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Current linear memory size in bytes (on `wasm32`, 64 KiB per page).
/// Used to verify that pre-allocated initial memory never grows during
/// handshakes (avoiding engine copies of unzeroized pages on `memory.grow`).
#[wasm_bindgen]
pub fn wasm_memory_bytes() -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::memory_size(0) * 65_536
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}
