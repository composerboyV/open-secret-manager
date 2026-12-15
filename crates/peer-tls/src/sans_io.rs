// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Sans-IO TLS 1.3 connection driver and canonical relay/peer framing.
//!
//! Operates strictly on byte slices so browser WebAssembly builds need no async
//! runtime or OS sockets.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, ServerConfig, ServerConnection,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{pin_of, server_name, Error, Result};

/// Maximum length-prefixed postcard frame body (matches `osm-vault-peer`).
pub const MAX_FRAME_BYTES: usize = 24 * 1024 * 1024;
/// Maximum frame body before a peer is authenticated.
pub const MAX_PREAUTH_FRAME_BYTES: usize = 64 * 1024;
/// Maximum control message between a device and `osm-relay`.
pub const MAX_RELAY_FRAME_BYTES: usize = 256;
const LENGTH_PREFIX: usize = 4;

/// Protocol version between a device and `osm-relay`.
pub const RELAY_PROTOCOL_VERSION: u16 = 1;

/// First byte on a connection to `osm-relay`.
pub const RELAY_CONTROL: u8 = b'C';
pub const RELAY_JOIN: u8 = b'J';

/// Opening byte on a relayed peer connection for an invited joiner.
pub const PAIRING_OPENING: u8 = b'P';
/// Reserved opening byte for Track 1 remote browser fill/passkey sessions.
pub const BROWSER_FILL_OPENING: u8 = b'B';

/// Control messages sent from a device to `osm-relay` inside the inner pinned
/// TLS 1.3 stream (wire-compatible with `crates/vault-peer/src/relay.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToRelay {
    Register { version: u16, token: [u8; 32] },
    Dial { request: u32, to: [u8; 32] },
    Ping,
}

/// Control messages sent from `osm-relay` to a device inside the inner pinned
/// TLS 1.3 stream (wire-compatible with `crates/vault-peer/src/relay.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromRelay {
    Registered,
    Refused,
    Ticket { request: u32, ticket: [u8; 32] },
    Absent { request: u32 },
    Incoming { ticket: [u8; 32] },
    Pong,
}

/// Output produced by stepping a [`PinnedTlsStream`].
#[derive(Debug, Default)]
pub struct StepOutput {
    /// Encrypted TLS records ready to write to the underlying transport (e.g.
    /// a browser WebSocket binary frame).
    pub outbound_tls: Vec<u8>,
    /// Decrypted application plaintext received from the peer.
    pub inbound_plain: Vec<u8>,
    /// Whether the TLS 1.3 handshake is complete.
    pub handshake_done: bool,
    /// Negotiated TLS 1.3 key exchange group once available.
    pub negotiated_kx_group: Option<NamedGroup>,
}

/// Sans-IO pinned TLS 1.3 connection (client or server).
pub struct PinnedTlsStream {
    conn: Connection,
}

impl PinnedTlsStream {
    /// Creates a client-side pinned TLS 1.3 stream and drains the initial
    /// `ClientHello` bytes into the returned buffer.
    pub fn new_client(config: Arc<ClientConfig>) -> Result<(Self, Vec<u8>)> {
        let conn = ClientConnection::new(config, server_name())
            .map_err(|_| Error::Tls("failed to create client connection"))?;
        let mut stream = Self {
            conn: Connection::Client(conn),
        };
        let outbound = stream.drain_outbound()?;
        Ok((stream, outbound))
    }

    /// Creates a server-side pinned TLS 1.3 stream.
    pub fn new_server(config: Arc<ServerConfig>) -> Result<Self> {
        let conn = ServerConnection::new(config)
            .map_err(|_| Error::Tls("failed to create server connection"))?;
        Ok(Self {
            conn: Connection::Server(conn),
        })
    }

    /// Feeds encrypted bytes received from the transport, advances the TLS
    /// state machine, and returns any outbound TLS records plus decrypted
    /// application data.
    pub fn feed_tls(&mut self, mut encrypted: &[u8]) -> Result<StepOutput> {
        let mut out = StepOutput::default();
        while !encrypted.is_empty() {
            let read = self
                .conn
                .read_tls(&mut encrypted)
                .map_err(|_| Error::Handshake)?;
            if read == 0 {
                break;
            }
            let io_state = self.conn.process_new_packets().map_err(map_rustls_error)?;
            if io_state.plaintext_bytes_to_read() > 0 {
                let start = out.inbound_plain.len();
                out.inbound_plain
                    .resize(start + io_state.plaintext_bytes_to_read(), 0);
                let n = self
                    .conn
                    .reader()
                    .read(&mut out.inbound_plain[start..])
                    .map_err(|_| Error::Handshake)?;
                out.inbound_plain.truncate(start + n);
            }
            self.drain_outbound_into(&mut out.outbound_tls)?;
            if io_state.peer_has_closed() {
                break;
            }
        }
        self.drain_outbound_into(&mut out.outbound_tls)?;
        out.handshake_done = !self.conn.is_handshaking();
        out.negotiated_kx_group = self.negotiated_kx_group();
        Ok(out)
    }

    /// Encrypts application plaintext into TLS records ready for transmission.
    pub fn write_plain(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.conn
            .writer()
            .write_all(plaintext)
            .map_err(|_| Error::Handshake)?;
        self.drain_outbound()
    }

    /// Emits a TLS `close_notify` alert and returns the encrypted record bytes.
    pub fn close_notify(&mut self) -> Result<Vec<u8>> {
        self.conn.send_close_notify();
        self.drain_outbound()
    }

    /// Triggers a TLS 1.3 `KeyUpdate` (for testing and long-lived sessions).
    pub fn refresh_traffic_keys(&mut self) -> Result<Vec<u8>> {
        self.conn.refresh_traffic_keys().map_err(map_rustls_error)?;
        self.drain_outbound()
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    pub fn negotiated_kx_group(&self) -> Option<NamedGroup> {
        self.conn.negotiated_key_exchange_group().map(|g| g.name())
    }

    /// SHA-256 pin of the authenticated peer's leaf certificate, if present.
    pub fn peer_pin(&self) -> Option<[u8; 32]> {
        self.conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|cert| pin_of(cert.as_ref()))
    }

    fn drain_outbound(&mut self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.drain_outbound_into(&mut buf)?;
        Ok(buf)
    }

    fn drain_outbound_into(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(buf).map_err(|_| Error::Handshake)?;
        }
        Ok(())
    }
}

fn map_rustls_error(error: rustls::Error) -> Error {
    match error {
        rustls::Error::InvalidCertificate(_) => Error::PinMismatch,
        _ => Error::Handshake,
    }
}

/// Encodes a raw byte payload (such as an `osm-browser-link` UTF-8 JSON
/// message) with a 4-byte big-endian length prefix (`Prefix::Socket`),
/// rejecting empty or oversized payloads.
pub fn encode_raw_frame_within(body: &[u8], max_body: usize) -> Result<Vec<u8>> {
    if body.is_empty() {
        return Err(Error::MalformedFrame);
    }
    if body.len() > max_body || body.len() > MAX_FRAME_BYTES {
        return Err(Error::FrameTooLarge);
    }
    let mut frame = Vec::with_capacity(LENGTH_PREFIX + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Encodes `message` as a 4-byte big-endian length prefix plus canonical
/// postcard body, enforcing `max_body`.
pub fn encode_frame_within(message: &impl Serialize, max_body: usize) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(message).map_err(|_| Error::MalformedFrame)?;
    if body.len() > max_body || body.len() > MAX_FRAME_BYTES {
        return Err(Error::FrameTooLarge);
    }
    let mut frame = Vec::with_capacity(LENGTH_PREFIX + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decodes a canonical postcard body (rejects trailing bytes and non-canonical
/// encodings, matching `crates/vault-peer/src/wire.rs`).
pub fn decode_body_within<T: Serialize + DeserializeOwned>(
    body: &[u8],
    max_body: usize,
) -> Result<T> {
    if body.len() > max_body || body.len() > MAX_FRAME_BYTES {
        return Err(Error::FrameTooLarge);
    }
    let (message, rest) = postcard::take_from_bytes(body).map_err(|_| Error::MalformedFrame)?;
    if !rest.is_empty() || postcard::to_allocvec(&message).ok().as_deref() != Some(body) {
        return Err(Error::MalformedFrame);
    }
    Ok(message)
}

/// Bounded streaming frame reassembler enforcing `max_body` before buffering.
pub struct FrameDecoder {
    max_body: usize,
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new(max_body: usize) -> Self {
        Self {
            max_body: max_body.min(MAX_FRAME_BYTES),
            buffer: Vec::new(),
        }
    }

    /// Updates the maximum permitted frame body size without discarding any
    /// already-buffered bytes from the stream.
    pub fn set_max_body(&mut self, max_body: usize) {
        self.max_body = max_body.min(MAX_FRAME_BYTES);
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if self.buffer.is_empty() && bytes.len() >= LENGTH_PREFIX {
            let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            if declared > self.max_body {
                return Err(Error::FrameTooLarge);
            }
        }
        let max_buffered = self
            .max_body
            .saturating_add(LENGTH_PREFIX)
            .saturating_mul(4)
            .min(MAX_FRAME_BYTES + LENGTH_PREFIX);
        if self.buffer.len().saturating_add(bytes.len()) > max_buffered {
            self.buffer.clear();
            return Err(Error::FrameTooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        if let Some(length) = self.declared_length() {
            if length > self.max_body {
                self.buffer.clear();
                return Err(Error::FrameTooLarge);
            }
        }
        Ok(())
    }

    pub fn next_body(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(length) = self.declared_length() else {
            return Ok(None);
        };
        if length > self.max_body {
            self.buffer.clear();
            return Err(Error::FrameTooLarge);
        }
        if self.buffer.len() < LENGTH_PREFIX + length {
            return Ok(None);
        }
        let body = self.buffer[LENGTH_PREFIX..LENGTH_PREFIX + length].to_vec();
        self.buffer.drain(..LENGTH_PREFIX + length);
        Ok(Some(body))
    }

    fn declared_length(&self) -> Option<usize> {
        let prefix: [u8; LENGTH_PREFIX] = self.buffer.get(..LENGTH_PREFIX)?.try_into().ok()?;
        Some(u32::from_be_bytes(prefix) as usize)
    }
}

impl Drop for FrameDecoder {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.buffer);
    }
}

#[cfg(test)]
#[path = "sans_io_tests.rs"]
mod tests;
