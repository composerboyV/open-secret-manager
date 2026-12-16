// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Post-quantum hybrid TLS 1.3 key exchange (`X25519MLKEM768`, RFC 10024).
//!
//! Composes `rustls`'s `ring` X25519 key exchange with Cryspen's formally
//! verified `libcrux-ml-kem` (FIPS 203 ML-KEM-768) in pure Rust, avoiding
//! `aws-lc-rs`'s C++/CMake build dependencies so F-Droid reproducible builds
//! and cross-compiled mobile static libraries stay self-contained.
//!
//! Wire layout (RFC 10024, TLS `NamedGroup::X25519MLKEM768` = `0x11EC`):
//! - Client key share (1,216 bytes): `ML-KEM-768 ek (1,184 B) || X25519 pub (32 B)`
//! - Server key share (1,120 bytes): `ML-KEM-768 ct (1,088 B) || X25519 pub (32 B)`
//! - Shared secret (64 bytes):       `ML-KEM-768 ss (32 B)    || X25519 ss (32 B)`
//!
//! Implements [`ActiveKeyExchange::hybrid_component`] so connecting to an older
//! peer that only supports classical `X25519` falls back seamlessly in 1-RTT
//! without a `HelloRetryRequest`.

use libcrux_ml_kem::{
    mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey},
    KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE,
};
use rustls::{
    crypto::{
        ring, ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret,
        SupportedKxGroup,
    },
    ffdhe_groups::FfdheGroup,
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub(crate) const MLKEM768_SHARED_SECRET_LEN: usize = 32;
pub(crate) const X25519_PUBLIC_KEY_LEN: usize = 32;
pub(crate) const X25519_SHARED_SECRET_LEN: usize = 32;
pub(crate) const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_ENCAP_KEY_LEN + X25519_PUBLIC_KEY_LEN;
pub(crate) const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_PUBLIC_KEY_LEN;
pub(crate) const HYBRID_SHARED_SECRET_LEN: usize =
    MLKEM768_SHARED_SECRET_LEN + X25519_SHARED_SECRET_LEN;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const _: () = {
    assert!(MlKem768PublicKey::len() == MLKEM768_ENCAP_KEY_LEN);
    assert!(MlKem768Ciphertext::len() == MLKEM768_CIPHERTEXT_LEN);
    assert!(SHARED_SECRET_SIZE == MLKEM768_SHARED_SECRET_LEN);
    assert!(KEY_GENERATION_SEED_SIZE == 64);
};

/// RFC 10024 `X25519MLKEM768` hybrid key exchange group backed by
/// `libcrux-ml-kem` (ML-KEM-768) and `ring` (X25519).
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// Returns Open Secret Manager's TLS [`CryptoProvider`]: `ring` cipher suites
/// and signatures with `X25519MLKEM768` preferred first, followed by classical
/// `X25519`, `SECP256R1`, and `SECP384R1` for backward compatibility.
pub fn tls_crypto_provider() -> CryptoProvider {
    // rustls 0.23.48 deprecated `ring::default_provider()` solely because
    // `ring` alone lacks post-quantum key exchange; we build on its cipher
    // suites/signatures and add our formally verified ML-KEM-768 hybrid group.
    #[allow(deprecated)]
    let mut provider = ring::default_provider();
    provider.kx_groups = vec![
        X25519_MLKEM768,
        ring::kx_group::X25519,
        ring::kx_group::SECP256R1,
        ring::kx_group::SECP384R1,
    ];
    provider
}

/// Zeroizes the 2,400-byte ML-KEM-768 decapsulation key when dropped (including
/// on classical fallback or aborted handshakes).
struct ZeroizingMlKem768PrivateKey(MlKem768PrivateKey);

impl Drop for ZeroizingMlKem768PrivateKey {
    fn drop(&mut self) {
        self.0[0..].zeroize();
    }
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0u8; KEY_GENERATION_SEED_SIZE]);
        getrandom::fill(&mut *seed).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
        let mlkem_sk = Box::new(ZeroizingMlKem768PrivateKey(sk));

        let classical = ring::kx_group::X25519.start()?;
        if classical.pub_key().len() != X25519_PUBLIC_KEY_LEN {
            return Err(Error::General("unexpected X25519 public key length".into()));
        }

        let mut combined_pub_key = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(pk.as_slice());
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem_sk,
            classical,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != HYBRID_CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ek_bytes, x25519_peer_bytes) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);

        // FIPS 203 encapsulation key validation: verify exact length and that
        // every 12-bit NTT coefficient is strictly less than q = 3329.
        let ek = MlKem768PublicKey::try_from(mlkem_ek_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        if !mlkem768::validate_public_key(&ek) {
            return Err(INVALID_KEY_SHARE);
        }

        // Complete X25519 first so invalid or low-order classical shares fail
        // immediately before ML-KEM encapsulation.
        let classical = ring::kx_group::X25519.start_and_complete(x25519_peer_bytes)?;
        if classical.pub_key.len() != X25519_PUBLIC_KEY_LEN
            || classical.secret.secret_bytes().len() != X25519_SHARED_SECRET_LEN
        {
            return Err(Error::General(
                "unexpected X25519 key exchange output".into(),
            ));
        }

        let mut randomness = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
        getrandom::fill(&mut *randomness).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ct, mlkem_ss) = mlkem768::encapsulate(&ek, *randomness);
        let mlkem_ss = Zeroizing::new(mlkem_ss);

        let mut combined_pub_key = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
        combined_pub_key.extend_from_slice(ct.as_slice());
        combined_pub_key.extend_from_slice(&classical.pub_key);

        let secret = combine_secrets(&mlkem_ss[..], classical.secret.secret_bytes())?;

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    mlkem_sk: Box<ZeroizingMlKem768PrivateKey>,
    classical: Box<dyn ActiveKeyExchange>,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ct_bytes, x25519_peer_bytes) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);

        // Complete X25519 first so invalid/all-zero classical shares fail
        // immediately.
        let classical_ss = self.classical.complete(x25519_peer_bytes)?;
        let ct = MlKem768Ciphertext::try_from(mlkem_ct_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let mlkem_ss = Zeroizing::new(mlkem768::decapsulate(&self.mlkem_sk.0, &ct));

        combine_secrets(&mlkem_ss[..], classical_ss.secret_bytes())
    }

    /// Expose the classical X25519 share so `rustls` can also offer it in the
    /// same `ClientHello` for 1-RTT fallback to peers without `X25519MLKEM768`.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        // Dropping `self` zeroizes `mlkem_sk` via `ZeroizingMlKem768PrivateKey`.
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

fn combine_secrets(mlkem_ss: &[u8], x25519_ss: &[u8]) -> Result<SharedSecret, Error> {
    if mlkem_ss.len() != MLKEM768_SHARED_SECRET_LEN || x25519_ss.len() != X25519_SHARED_SECRET_LEN {
        return Err(Error::General(
            "unexpected hybrid shared secret length".into(),
        ));
    }
    let mut combined = Zeroizing::new([0u8; HYBRID_SHARED_SECRET_LEN]);
    combined[..MLKEM768_SHARED_SECRET_LEN].copy_from_slice(mlkem_ss);
    combined[MLKEM768_SHARED_SECRET_LEN..].copy_from_slice(x25519_ss);
    Ok(SharedSecret::from(&combined[..]))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::{ClientConnection, ServerConnection};

    use super::*;
    use crate::{
        peers::{pin_of, PeerStore, TransportIdentity},
        transport::{
            client_config, client_config_with_provider, server_config, server_config_with_provider,
            server_name, ClientPolicy,
        },
    };

    fn fresh_identity() -> TransportIdentity {
        let mut store = PeerStore::open_in_memory().expect("in-memory peer store");
        store.transport_identity().expect("transport identity")
    }

    fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).expect("client write_tls");
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).expect("server read_tls");
                server.process_new_packets().expect("server process");
            }

            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write_tls");
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).expect("client read_tls");
                client.process_new_packets().expect("client process");
            }

            if !client.is_handshaking() && !server.is_handshaking() {
                return;
            }
        }
        panic!("TLS 1.3 handshake did not finish within 16 rounds");
    }

    fn classical_only_provider() -> Arc<CryptoProvider> {
        #[allow(deprecated)]
        Arc::new(ring::default_provider())
    }

    #[test]
    fn x25519_mlkem768_direct_kx_round_trip_and_layout() {
        assert_eq!(X25519_MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert!(X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519_MLKEM768.ffdhe_group().is_none());

        let client = X25519_MLKEM768.start().expect("client start");
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), HYBRID_CLIENT_SHARE_LEN);

        // RFC 10024: X25519 classical component occupies the trailing 32 bytes.
        let (comp_group, comp_key) = client.hybrid_component().expect("hybrid component");
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_key, &client.pub_key()[MLKEM768_ENCAP_KEY_LEN..]);

        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server start_and_complete");
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), HYBRID_SERVER_SHARE_LEN);
        assert_eq!(server.secret.secret_bytes().len(), HYBRID_SHARED_SECRET_LEN);

        let client_secret = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn x25519_mlkem768_matches_rfc10024_secret_order_mlkem_first_then_x25519() {
        let client = X25519_MLKEM768.start().expect("client start");
        let client_ek =
            MlKem768PublicKey::try_from(&client.pub_key()[..MLKEM768_ENCAP_KEY_LEN]).unwrap();
        assert!(mlkem768::validate_public_key(&client_ek));
        let client_x25519 = &client.pub_key()[MLKEM768_ENCAP_KEY_LEN..];

        // Simulate an independent RFC 10024 peer constructing server share:
        // ML-KEM-768 ct (1088 B) || X25519 pub (32 B), and secret:
        // ML-KEM-768 ss (32 B)   || X25519 ss (32 B).
        let mut rand_bytes = [0u8; SHARED_SECRET_SIZE];
        getrandom::fill(&mut rand_bytes).unwrap();
        let (mlkem_ct, expected_mlkem_ss) = mlkem768::encapsulate(&client_ek, rand_bytes);
        let x25519_done = ring::kx_group::X25519
            .start_and_complete(client_x25519)
            .expect("x25519");

        let mut server_share = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
        server_share.extend_from_slice(mlkem_ct.as_slice());
        server_share.extend_from_slice(&x25519_done.pub_key);

        let client_secret = client.complete(&server_share).expect("client complete");
        assert_eq!(&client_secret.secret_bytes()[..32], &expected_mlkem_ss[..]);
        assert_eq!(
            &client_secret.secret_bytes()[32..],
            x25519_done.secret.secret_bytes()
        );
    }

    #[test]
    fn x25519_mlkem768_rejects_malformed_shares_and_invalid_fips203_modulus() {
        // Wrong client share lengths must be rejected with InvalidKeyShare.
        for bad_len in [0usize, 32, 1184, 1215, 1217] {
            let bad = vec![0u8; bad_len];
            match X25519_MLKEM768.start_and_complete(&bad) {
                Err(err) => assert_eq!(err, INVALID_KEY_SHARE),
                Ok(_) => panic!("expected InvalidKeyShare for client len {bad_len}"),
            }
        }

        // Valid length, valid X25519 key, but invalid FIPS 203 ML-KEM-768
        // encapsulation key (first 12-bit coefficient = 0x0FFF = 4095 >= 3329).
        let valid_client = X25519_MLKEM768.start().unwrap();
        let mut bad_modulus = valid_client.pub_key().to_vec();
        bad_modulus[0] = 0xFF;
        bad_modulus[1] = 0xFF;
        match X25519_MLKEM768.start_and_complete(&bad_modulus) {
            Err(err) => assert_eq!(err, INVALID_KEY_SHARE),
            Ok(_) => panic!("expected InvalidKeyShare for out-of-range ML-KEM modulus"),
        }

        // Valid ML-KEM-768 key, but all-zero low-order X25519 share -> rejected.
        let mut bad_x25519 = valid_client.pub_key().to_vec();
        bad_x25519[MLKEM768_ENCAP_KEY_LEN..].fill(0);
        assert!(X25519_MLKEM768.start_and_complete(&bad_x25519).is_err());

        // Wrong server share lengths must be rejected.
        for bad_len in [0usize, 32, 1088, 1119, 1121] {
            let c = X25519_MLKEM768.start().unwrap();
            match c.complete(&vec![0u8; bad_len]) {
                Err(err) => assert_eq!(err, INVALID_KEY_SHARE),
                Ok(_) => panic!("expected InvalidKeyShare for server len {bad_len}"),
            }
        }

        // All-zero X25519 server share must be rejected.
        let c = X25519_MLKEM768.start().unwrap();
        let mut srv = X25519_MLKEM768.start_and_complete(c.pub_key()).unwrap();
        srv.pub_key[MLKEM768_CIPHERTEXT_LEN..].fill(0);
        assert!(c.complete(&srv.pub_key).is_err());

        // Flipping a bit in ML-KEM-768 ciphertext triggers FIPS 203 implicit
        // rejection: the ML-KEM half of the shared secret diverges while the
        // X25519 half stays equal.
        let c = X25519_MLKEM768.start().unwrap();
        let mut srv = X25519_MLKEM768.start_and_complete(c.pub_key()).unwrap();
        srv.pub_key[0] ^= 0x01;
        let tampered_client_ss = c.complete(&srv.pub_key).expect("implicit rejection");
        assert_ne!(
            &tampered_client_ss.secret_bytes()[..32],
            &srv.secret.secret_bytes()[..32]
        );
        assert_eq!(
            &tampered_client_ss.secret_bytes()[32..],
            &srv.secret.secret_bytes()[32..]
        );
    }

    #[test]
    fn portable_and_multiplexed_mlkem768_match_byte_for_byte() {
        let seed = [0x42u8; KEY_GENERATION_SEED_SIZE];
        let encap_rand = [0x17u8; SHARED_SECRET_SIZE];

        let kp_mux = mlkem768::generate_key_pair(seed);
        let kp_port = mlkem768::portable::generate_key_pair(seed);
        assert_eq!(kp_mux.pk(), kp_port.pk());
        assert_eq!(kp_mux.sk(), kp_port.sk());
        assert!(mlkem768::validate_public_key(kp_mux.public_key()));

        let (ct_mux, ss_mux) = mlkem768::encapsulate(kp_mux.public_key(), encap_rand);
        let (ct_port, ss_port) = mlkem768::portable::encapsulate(kp_port.public_key(), encap_rand);
        assert_eq!(ct_mux.as_slice(), ct_port.as_slice());
        assert_eq!(ss_mux, ss_port);

        let dec_mux = mlkem768::decapsulate(kp_mux.private_key(), &ct_mux);
        let dec_port = mlkem768::portable::decapsulate(kp_port.private_key(), &ct_port);
        assert_eq!(dec_mux, ss_mux);
        assert_eq!(dec_port, ss_port);
    }

    #[test]
    fn tls13_handshake_negotiates_x25519mlkem768_between_new_peers() {
        let server_id = fresh_identity();
        let client_id = fresh_identity();

        let srv_cfg = server_config(&server_id, ClientPolicy::AnyForPairing).unwrap();
        let cli_cfg = client_config(&client_id, server_id.pin()).unwrap();

        let mut server = ServerConnection::new(srv_cfg).unwrap();
        let mut client = ClientConnection::new(cli_cfg, server_name()).unwrap();
        drive_handshake(&mut client, &mut server);

        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|cert| pin_of(cert.as_ref())),
            Some(client_id.pin())
        );
    }

    #[test]
    fn tls13_handshake_falls_back_cleanly_with_classical_only_peers() {
        let server_id = fresh_identity();
        let client_id = fresh_identity();

        // 1a. New PQ-capable client -> Legacy classical-only (0.2.1) server
        //     (`ring::default_provider()`, which lists SECP384R1 first).
        //     `rustls 0.23.49+` ranks SECP384R1 ahead of X25519 on the server,
        //     so fallback negotiates SECP384R1 cleanly.
        let legacy_srv_cfg = server_config_with_provider(
            &server_id,
            ClientPolicy::AnyForPairing,
            classical_only_provider(),
        )
        .unwrap();
        let new_cli_cfg = client_config(&client_id, server_id.pin()).unwrap();
        let mut legacy_server = ServerConnection::new(legacy_srv_cfg).unwrap();
        let mut new_client = ClientConnection::new(new_cli_cfg.clone(), server_name()).unwrap();
        drive_handshake(&mut new_client, &mut legacy_server);
        assert_eq!(
            new_client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );
        assert_eq!(
            legacy_server
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );

        // 1b. New PQ-capable client -> Legacy classical X25519-only server.
        //     Exercises 1-RTT `hybrid_component()` + `complete_hybrid_component()`
        //     fallback without a HelloRetryRequest.
        let mut x25519_srv_provider = (*classical_only_provider()).clone();
        x25519_srv_provider.kx_groups = vec![ring::kx_group::X25519];
        let x25519_srv_cfg = server_config_with_provider(
            &server_id,
            ClientPolicy::AnyForPairing,
            Arc::new(x25519_srv_provider),
        )
        .unwrap();
        let mut x25519_server = ServerConnection::new(x25519_srv_cfg).unwrap();
        let mut new_client = ClientConnection::new(new_cli_cfg, server_name()).unwrap();
        drive_handshake(&mut new_client, &mut x25519_server);
        assert_eq!(
            new_client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        assert_eq!(
            x25519_server
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519)
        );

        // 2. Legacy classical-only (0.2.1) client -> New PQ-capable server.
        //    `ring::default_provider()` puts `SECP384R1` first in its ClientHello,
        //    so the new server accepts `SECP384R1` cleanly without a HelloRetryRequest.
        let new_srv_cfg = server_config(&server_id, ClientPolicy::AnyForPairing).unwrap();
        let legacy_cli_cfg =
            client_config_with_provider(&client_id, server_id.pin(), classical_only_provider())
                .unwrap();
        let mut new_server = ServerConnection::new(new_srv_cfg.clone()).unwrap();
        let mut legacy_client = ClientConnection::new(legacy_cli_cfg, server_name()).unwrap();
        drive_handshake(&mut legacy_client, &mut new_server);
        assert_eq!(
            legacy_client
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );
        assert_eq!(
            new_server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );

        // 3. Classical X25519-only client -> New PQ-capable server.
        let mut x25519_only = (*classical_only_provider()).clone();
        x25519_only.kx_groups = vec![ring::kx_group::X25519];
        let x25519_cli_cfg =
            client_config_with_provider(&client_id, server_id.pin(), Arc::new(x25519_only))
                .unwrap();
        let mut new_server = ServerConnection::new(new_srv_cfg).unwrap();
        let mut x25519_client = ClientConnection::new(x25519_cli_cfg, server_name()).unwrap();
        drive_handshake(&mut x25519_client, &mut new_server);
        assert_eq!(
            x25519_client
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        assert_eq!(
            new_server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
    }
}
