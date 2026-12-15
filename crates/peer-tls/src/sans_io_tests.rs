// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::Arc;

use super::*;
use crate::{
    client_config, server_config, ClientPinPolicy, Error, FixedTimeProvider, TransportCert,
};

fn handshake_pair() -> (PinnedTlsStream, PinnedTlsStream) {
    let time = Arc::new(FixedTimeProvider(1_765_000_000));
    let client_id = TransportCert::generate().unwrap();
    let server_id = TransportCert::generate().unwrap();
    let c_cfg = client_config(&client_id, server_id.pin(), time.clone()).unwrap();
    let s_cfg = server_config(
        &server_id,
        ClientPinPolicy::Pinned(vec![client_id.pin()]),
        time,
    )
    .unwrap();
    let (mut client, mut client_out) = PinnedTlsStream::new_client(c_cfg).unwrap();
    let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
    for _ in 0..16 {
        let s_step = server.feed_tls(&client_out).unwrap();
        let c_step = client.feed_tls(&s_step.outbound_tls).unwrap();
        client_out = c_step.outbound_tls;
        if !client.is_handshaking() && !server.is_handshaking() && client_out.is_empty() {
            return (client, server);
        }
    }
    panic!("handshake did not complete");
}

#[test]
fn close_notify_breaks_on_peer_close_and_corrupt_tls_maps_to_handshake_error() {
    let (mut client, mut server) = handshake_pair();

    // Send a close_notify followed by trailing bytes; feed_tls must stop at peer_has_closed().
    let mut close_record = client.close_notify().unwrap();
    assert!(!close_record.is_empty());
    close_record.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
    let step = server.feed_tls(&close_record).unwrap();
    assert!(step.handshake_done);

    // Corrupt TLS record causes non-certificate rustls error -> Error::Handshake.
    let (mut client2, mut server2) = handshake_pair();
    let mut enc = client2.write_plain(b"hello world").unwrap();
    let last = enc.len() - 1;
    enc[last] ^= 0xff;
    assert!(matches!(server2.feed_tls(&enc), Err(Error::Handshake)));

    // Calling refresh_traffic_keys before handshake completes fails with Error::Handshake.
    let time = Arc::new(FixedTimeProvider(1_765_000_000));
    let client_id = TransportCert::generate().unwrap();
    let server_id = TransportCert::generate().unwrap();
    let c_cfg = client_config(&client_id, server_id.pin(), time).unwrap();
    let (mut pending_client, _) = PinnedTlsStream::new_client(c_cfg).unwrap();
    assert!(pending_client.peer_pin().is_none());
    assert!(matches!(
        pending_client.refresh_traffic_keys(),
        Err(Error::Handshake)
    ));
}

#[test]
fn encode_and_decode_frame_bounds_and_malformed_paths() {
    // encode_raw_frame_within: empty -> MalformedFrame, > max_body -> FrameTooLarge, valid -> ok.
    assert!(matches!(
        encode_raw_frame_within(&[], 64),
        Err(Error::MalformedFrame)
    ));
    assert!(matches!(
        encode_raw_frame_within(&[1u8; 65], 64),
        Err(Error::FrameTooLarge)
    ));
    let raw = encode_raw_frame_within(b"{\"ok\":true}", 64).unwrap();
    assert_eq!(&raw[..4], &(11u32).to_be_bytes());
    assert_eq!(&raw[4..], b"{\"ok\":true}");

    // encode_frame_within: serialized body > max_body -> FrameTooLarge.
    let reg = ToRelay::Register {
        version: RELAY_PROTOCOL_VERSION,
        token: [0xAA; 32],
    };
    assert!(matches!(
        encode_frame_within(&reg, 8),
        Err(Error::FrameTooLarge)
    ));

    // decode_body_within: body > max_body -> FrameTooLarge.
    let reg_frame = encode_frame_within(&reg, MAX_RELAY_FRAME_BYTES).unwrap();
    assert!(matches!(
        decode_body_within::<ToRelay>(&reg_frame[4..], 8),
        Err(Error::FrameTooLarge)
    ));

    // decode_body_within: trailing bytes after valid postcard -> MalformedFrame.
    let mut with_trailing = reg_frame[4..].to_vec();
    with_trailing.push(0x00);
    assert!(matches!(
        decode_body_within::<ToRelay>(&with_trailing, MAX_RELAY_FRAME_BYTES),
        Err(Error::MalformedFrame)
    ));

    // decode_body_within: invalid postcard bytes -> MalformedFrame.
    assert!(matches!(
        decode_body_within::<ToRelay>(&[0xff, 0xff], MAX_RELAY_FRAME_BYTES),
        Err(Error::MalformedFrame)
    ));

    // Round-trip all ToRelay and FromRelay variants.
    for msg in [
        ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token: [1; 32],
        },
        ToRelay::Dial {
            request: 7,
            to: [2; 32],
        },
        ToRelay::Ping,
    ] {
        let frame = encode_frame_within(&msg, MAX_RELAY_FRAME_BYTES).unwrap();
        let parsed: ToRelay = decode_body_within(&frame[4..], MAX_RELAY_FRAME_BYTES).unwrap();
        assert_eq!(parsed, msg);
    }
    for msg in [
        FromRelay::Registered,
        FromRelay::Refused,
        FromRelay::Ticket {
            request: 7,
            ticket: [3; 32],
        },
        FromRelay::Absent { request: 9 },
        FromRelay::Incoming { ticket: [4; 32] },
        FromRelay::Pong,
    ] {
        let frame = encode_frame_within(&msg, MAX_RELAY_FRAME_BYTES).unwrap();
        let parsed: FromRelay = decode_body_within(&frame[4..], MAX_RELAY_FRAME_BYTES).unwrap();
        assert_eq!(parsed, msg);
    }
}

#[test]
fn frame_decoder_handles_partial_body_split_oversized_prefix_buffer_cap_and_limit_shrink() {
    // 1. Split prefix where declared length exceeds max_body after second chunk.
    let mut dec = FrameDecoder::new(16);
    let oversized_prefix = (32u32).to_be_bytes();
    dec.push(&oversized_prefix[..2]).unwrap();
    assert!(matches!(
        dec.push(&oversized_prefix[2..]),
        Err(Error::FrameTooLarge)
    ));
    // Buffer was cleared, so a valid frame can be decoded afterwards.
    let valid = encode_raw_frame_within(b"hello", 16).unwrap();
    dec.push(&valid).unwrap();
    assert_eq!(
        dec.next_body().unwrap().as_deref(),
        Some(b"hello".as_slice())
    );

    // 2. Partial body returns Ok(None) until all bytes arrive.
    let mut dec = FrameDecoder::new(64);
    let frame = encode_raw_frame_within(b"abcdefghij", 64).unwrap();
    dec.push(&frame[..7]).unwrap();
    assert!(dec.next_body().unwrap().is_none());
    dec.push(&frame[7..]).unwrap();
    assert_eq!(
        dec.next_body().unwrap().as_deref(),
        Some(b"abcdefghij".as_slice())
    );

    // 3. Buffer cap enforcement: max_buffered = (4 + 4) * 4 = 32 bytes.
    let mut dec = FrameDecoder::new(4);
    let small = encode_raw_frame_within(b"abcd", 4).unwrap(); // 8 bytes
    for _ in 0..4 {
        dec.push(&small).unwrap(); // 32 bytes total
    }
    assert!(matches!(dec.push(&[0x00]), Err(Error::FrameTooLarge)));

    // 4. Shrinking max_body after pushing a buffered frame causes next_body() to reject it.
    let mut dec = FrameDecoder::new(64);
    let medium = encode_raw_frame_within(b"0123456789abcdef", 64).unwrap(); // 16 bytes
    dec.push(&medium).unwrap();
    dec.set_max_body(8);
    assert!(matches!(dec.next_body(), Err(Error::FrameTooLarge)));
}
