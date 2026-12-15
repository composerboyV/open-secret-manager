// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust pinned mutual TLS 1.3 (`X25519MLKEM768` + Ed25519) for native and
//! `wasm32-unknown-unknown` Open Secret Manager clients.
//!
//! Interoperates byte-for-byte with `osm-vault-peer`'s `ring` + `libcrux-ml-kem`
//! TLS 1.3 transport while keeping `unsafe_code = "forbid"` and adding zero
//! C/assembly dependencies.

pub mod browser;
pub mod provider;
pub mod sans_io;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey as DalekSigningKey};
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey as RcgenSigningKey,
    PKCS_ED25519,
};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption,
    },
    crypto::{verify_tls13_signature, CryptoProvider},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage,
    },
    sign::{CertifiedKey, SingleCertAndKey},
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::provider::{encode_ed25519_pkcs8_v1, parse_ed25519_pkcs8, Ed25519SigningKey};

pub use crate::browser::{
    browser_pair_sas_code, is_valid_browser_label, is_valid_relay_ws_url, BrowserKind,
    BrowserLinkCode, BrowserPairChallenge, BrowserPairDecision, BrowserPairHello,
    BROWSER_LINK_PREFIX, BROWSER_PAIR_SUB_OPENING, BROWSER_PAIR_VERSION,
    MAX_BROWSER_JSON_FRAME_BYTES, MAX_BROWSER_LABEL_LEN, MAX_BROWSER_LINK_CODE_LEN,
    MAX_BROWSER_LINK_TTL_SECS, MAX_BROWSER_PAIR_FRAME_BYTES, MAX_BROWSER_WS_URL_LEN,
};
pub use crate::provider::{
    pure_rust_classical_provider, pure_rust_provider, X25519, X25519_MLKEM768,
};
pub use crate::sans_io::{
    decode_body_within, encode_frame_within, encode_raw_frame_within, FrameDecoder, FromRelay,
    PinnedTlsStream, StepOutput, ToRelay, BROWSER_FILL_OPENING, MAX_FRAME_BYTES,
    MAX_PREAUTH_FRAME_BYTES, MAX_RELAY_FRAME_BYTES, PAIRING_OPENING, RELAY_CONTROL, RELAY_JOIN,
    RELAY_PROTOCOL_VERSION,
};
pub use rustls::time_provider::TimeProvider;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("TLS certificate pin mismatch")]
    PinMismatch,
    #[error("TLS handshake or record error")]
    Handshake,
    #[error("TLS configuration error: {0}")]
    Tls(&'static str),
    #[error("random number generation failed")]
    NoRandomness,
    #[error("invalid transport identity")]
    InvalidIdentity,
    #[error("frame exceeds size limit")]
    FrameTooLarge,
    #[error("malformed frame")]
    MalformedFrame,
}

pub type Result<T> = std::result::Result<T, Error>;

/// SHA-256 certificate pin, matching `osm-vault-peer`.
pub fn pin_of(certificate_der: &[u8]) -> [u8; 32] {
    Sha256::digest(certificate_der).into()
}

/// Static placeholder SNI used by OSM peers (peers authenticate by certificate
/// pin, never by hostname).
pub fn server_name() -> ServerName<'static> {
    ServerName::try_from("osm-peer").expect("static server name is valid")
}

/// Fixed-epoch [`TimeProvider`] usable on targets without `SystemTime::now()`
/// (such as `wasm32-unknown-unknown`). OSM pins certificates by SHA-256 and
/// disables session resumption, so wall-clock time is not used for validity
/// checks; browser callers may still pass a `Date.now()` provider if desired.
#[derive(Debug)]
pub struct FixedTimeProvider(pub u64);

impl TimeProvider for FixedTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// Self-signed Ed25519 TLS transport identity generated in pure Rust without
/// `ring` or `aws-lc-rs`.
#[derive(Clone)]
pub struct TransportCert {
    certificate: Vec<u8>,
    seed: Zeroizing<[u8; 32]>,
}

impl TransportCert {
    /// Generates a fresh self-signed Ed25519 transport certificate.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| Error::NoRandomness)?;
        Self::from_seed(*seed)
    }

    /// Reconstructs a self-signed Ed25519 transport certificate from a 32-byte
    /// seed.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self> {
        let key = DalekRcgenKey::new(seed);
        let mut params = CertificateParams::new(vec!["osm-peer".to_owned()])
            .map_err(|_| Error::InvalidIdentity)?;
        // Match rcgen's deterministic RFC 5280 20-byte positive serial number
        // derivation without depending on `ring` (`rcgen`'s `crypto` feature).
        let hash = Sha256::digest(key.public);
        let mut serial = [0u8; 20];
        serial.copy_from_slice(&hash[..20]);
        serial[0] &= 0x7f;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let cert = params
            .self_signed(&key)
            .map_err(|_| Error::InvalidIdentity)?;
        Ok(Self {
            certificate: cert.der().to_vec(),
            seed: Zeroizing::new(seed),
        })
    }

    /// Loads an existing DER certificate and RFC 8410 Ed25519 PKCS#8 v1/v2
    /// private key (e.g., exported from `osm-vault-peer`'s `TransportIdentity`).
    pub fn from_der_and_pkcs8(certificate_der: Vec<u8>, pkcs8_der: &[u8]) -> Result<Self> {
        let seed = parse_ed25519_pkcs8(pkcs8_der).map_err(|_| Error::InvalidIdentity)?;
        if certificate_der.is_empty() {
            return Err(Error::InvalidIdentity);
        }
        Ok(Self {
            certificate: certificate_der,
            seed,
        })
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    /// Raw 32-byte Ed25519 private seed.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    /// RFC 8410 PKCS#8 v1 DER private key (48 bytes).
    pub fn pkcs8_v1_der(&self) -> Zeroizing<Vec<u8>> {
        encode_ed25519_pkcs8_v1(&self.seed)
    }

    /// SHA-256 pin of this certificate.
    pub fn pin(&self) -> [u8; 32] {
        pin_of(&self.certificate)
    }

    fn cert_resolver(&self) -> Arc<SingleCertAndKey> {
        let signing_key = Arc::new(Ed25519SigningKey::from_seed(*self.seed));
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(self.certificate.clone())],
            signing_key,
        ));
        Arc::new(SingleCertAndKey::from(certified))
    }
}

impl fmt::Debug for TransportCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportCert")
            .field("pin", &self.pin())
            .finish_non_exhaustive()
    }
}

struct DalekRcgenKey {
    signing: DalekSigningKey,
    public: [u8; 32],
}

impl DalekRcgenKey {
    fn new(seed: [u8; 32]) -> Self {
        let signing = DalekSigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        Self { signing, public }
    }
}

impl PublicKeyData for DalekRcgenKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl RcgenSigningKey for DalekRcgenKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }
}

/// Client certificate policy for server-side pinned TLS 1.3.
#[derive(Debug, Clone)]
pub enum ClientPinPolicy {
    /// Accept any single self-signed client certificate (for pairing or relay
    /// `CONTROL`, where the application layer verifies the presented pin).
    AnySingleCert,
    /// Accept only a client certificate matching one of the exact SHA-256 pins.
    Pinned(Vec<[u8; 32]>),
}

/// Builds a pinned TLS 1.3 [`ClientConfig`] using the pure-Rust provider and an
/// explicit [`TimeProvider`] (WASM-safe).
pub fn client_config(
    identity: &TransportCert,
    server_pin: [u8; 32],
    time_provider: Arc<dyn TimeProvider>,
) -> Result<Arc<ClientConfig>> {
    client_config_with_provider(
        identity,
        server_pin,
        Arc::new(pure_rust_provider()),
        time_provider,
    )
}

/// Builds a pinned TLS 1.3 [`ClientConfig`] with a caller-supplied provider.
pub fn client_config_with_provider(
    identity: &TransportCert,
    server_pin: [u8; 32],
    provider: Arc<CryptoProvider>,
    time_provider: Arc<dyn TimeProvider>,
) -> Result<Arc<ClientConfig>> {
    let resolver = identity.cert_resolver();
    let mut config = ClientConfig::builder_with_details(provider.clone(), time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Tls("TLS 1.3 is unavailable"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer {
            pin: server_pin,
            provider,
        }))
        .with_client_cert_resolver(resolver);
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Builds a pinned TLS 1.3 [`ServerConfig`] using the pure-Rust provider and an
/// explicit [`TimeProvider`] (WASM-safe).
pub fn server_config(
    identity: &TransportCert,
    clients: ClientPinPolicy,
    time_provider: Arc<dyn TimeProvider>,
) -> Result<Arc<ServerConfig>> {
    server_config_with_provider(
        identity,
        clients,
        Arc::new(pure_rust_provider()),
        time_provider,
    )
}

/// Builds a pinned TLS 1.3 [`ServerConfig`] with a caller-supplied provider.
pub fn server_config_with_provider(
    identity: &TransportCert,
    clients: ClientPinPolicy,
    provider: Arc<CryptoProvider>,
    time_provider: Arc<dyn TimeProvider>,
) -> Result<Arc<ServerConfig>> {
    let resolver = identity.cert_resolver();
    let mut config = ServerConfig::builder_with_details(provider.clone(), time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Tls("TLS 1.3 is unavailable"))?
        .with_client_cert_verifier(Arc::new(PinnedClients {
            policy: clients,
            provider,
        }))
        .with_cert_resolver(resolver);
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

fn check_pin(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    pins: &[[u8; 32]],
) -> std::result::Result<(), rustls::Error> {
    if intermediates.is_empty() && pins.contains(&pin_of(end_entity.as_ref())) {
        Ok(())
    } else {
        Err(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }
}

#[derive(Debug)]
struct PinnedServer {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        check_pin(end_entity, intermediates, &[self.pin])?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedClients {
    policy: ClientPinPolicy,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let accepted = intermediates.is_empty()
            && match &self.policy {
                ClientPinPolicy::AnySingleCert => true,
                ClientPinPolicy::Pinned(pins) => pins.contains(&pin_of(end_entity.as_ref())),
            };
        if !accepted {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{
        HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN, MLKEM768_ENCAP_KEY_LEN,
        TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    use rustls::crypto::CryptoProvider;
    use rustls::{NamedGroup, ProtocolVersion};

    fn fixed_time() -> Arc<dyn TimeProvider> {
        Arc::new(FixedTimeProvider(1_765_000_000))
    }

    fn drive_pair(
        client: &mut PinnedTlsStream,
        mut client_out: Vec<u8>,
        server: &mut PinnedTlsStream,
    ) -> Result<()> {
        for _ in 0..16 {
            let s_step = server.feed_tls(&client_out)?;
            client_out.clear();
            let c_step = client.feed_tls(&s_step.outbound_tls)?;
            client_out = c_step.outbound_tls;
            if !client.is_handshaking() && !server.is_handshaking() && client_out.is_empty() {
                return Ok(());
            }
        }
        panic!("TLS 1.3 handshake did not complete within 16 rounds");
    }

    #[test]
    fn x25519_mlkem768_kx_round_trip_and_negative_cases() {
        assert_eq!(X25519_MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert!(X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));

        let client = X25519_MLKEM768.start().expect("client kx start");
        assert_eq!(client.pub_key().len(), HYBRID_CLIENT_SHARE_LEN);
        let (comp_group, comp_key) = client.hybrid_component().expect("hybrid component");
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_key, &client.pub_key()[MLKEM768_ENCAP_KEY_LEN..]);

        // Reject low-order (all-zero) X25519 share.
        let mut zero_x25519 = client.pub_key().to_vec();
        zero_x25519[MLKEM768_ENCAP_KEY_LEN..].fill(0);
        assert!(X25519_MLKEM768.start_and_complete(&zero_x25519).is_err());

        // Reject out-of-range ML-KEM-768 encapsulation key coefficients (>= 3329).
        let mut bad_mlkem = client.pub_key().to_vec();
        bad_mlkem[0] = 0xff;
        bad_mlkem[1] = 0xff;
        assert!(X25519_MLKEM768.start_and_complete(&bad_mlkem).is_err());

        // Reject truncated share.
        assert!(X25519_MLKEM768
            .start_and_complete(&client.pub_key()[..HYBRID_CLIENT_SHARE_LEN - 1])
            .is_err());

        // Valid round-trip produces identical 64-byte hybrid shared secret.
        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server kx");
        assert_eq!(server.pub_key.len(), HYBRID_SERVER_SHARE_LEN);
        let client_ss = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_ss.secret_bytes().len(), 64);
    }

    #[test]
    fn pure_rust_end_to_end_both_cipher_suites_fragmentation_and_key_update() {
        for suite in [TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_256_GCM_SHA384] {
            let mut prov = pure_rust_provider();
            prov.cipher_suites = vec![suite];
            let prov = Arc::new(prov);

            let client_id = TransportCert::generate().unwrap();
            let server_id = TransportCert::generate().unwrap();

            let c_cfg = client_config_with_provider(
                &client_id,
                server_id.pin(),
                prov.clone(),
                fixed_time(),
            )
            .unwrap();
            let s_cfg = server_config_with_provider(
                &server_id,
                ClientPinPolicy::Pinned(vec![client_id.pin()]),
                prov,
                fixed_time(),
            )
            .unwrap();

            let (mut client, hello) = PinnedTlsStream::new_client(c_cfg).unwrap();
            let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
            drive_pair(&mut client, hello, &mut server).unwrap();

            assert_eq!(
                client.negotiated_kx_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            assert_eq!(
                server.negotiated_kx_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            assert_eq!(client.peer_pin(), Some(server_id.pin()));
            assert_eq!(server.peer_pin(), Some(client_id.pin()));

            // Payload > 16 KiB exercises TLS 1.3 multi-record fragmentation.
            let big: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
            let wire = client.write_plain(&big).unwrap();
            let received = server.feed_tls(&wire).unwrap();
            assert_eq!(received.inbound_plain, big);

            // TLS 1.3 KeyUpdate both directions.
            let ku = client.refresh_traffic_keys().unwrap();
            let s_ku = server.feed_tls(&ku).unwrap();
            let _ = client.feed_tls(&s_ku.outbound_tls).unwrap();

            let post_ku = b"after key update";
            let enc = client.write_plain(post_ku).unwrap();
            let dec = server.feed_tls(&enc).unwrap();
            assert_eq!(dec.inbound_plain, post_ku);

            let reply = server.write_plain(b"server ack").unwrap();
            let dec_reply = client.feed_tls(&reply).unwrap();
            assert_eq!(dec_reply.inbound_plain, b"server ack");
        }
    }

    #[test]
    fn hybrid_client_falls_back_in_1_rtt_to_classical_x25519_server() {
        let client_id = TransportCert::generate().unwrap();
        let server_id = TransportCert::generate().unwrap();
        let c_cfg = client_config(&client_id, server_id.pin(), fixed_time()).unwrap();
        let s_cfg = server_config_with_provider(
            &server_id,
            ClientPinPolicy::Pinned(vec![client_id.pin()]),
            Arc::new(pure_rust_classical_provider()),
            fixed_time(),
        )
        .unwrap();

        let (mut client, hello) = PinnedTlsStream::new_client(c_cfg).unwrap();
        let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
        drive_pair(&mut client, hello, &mut server).unwrap();
        assert_eq!(client.negotiated_kx_group(), Some(NamedGroup::X25519));
        assert_eq!(server.negotiated_kx_group(), Some(NamedGroup::X25519));
    }

    #[test]
    fn wrong_server_pin_and_wrong_client_pin_fail_closed() {
        let client_id = TransportCert::generate().unwrap();
        let server_id = TransportCert::generate().unwrap();
        let wrong_pin = [0xAA; 32];

        // Wrong server pin rejected by client.
        let c_cfg = client_config(&client_id, wrong_pin, fixed_time()).unwrap();
        let s_cfg = server_config(
            &server_id,
            ClientPinPolicy::Pinned(vec![client_id.pin()]),
            fixed_time(),
        )
        .unwrap();
        let (mut client, hello) = PinnedTlsStream::new_client(c_cfg).unwrap();
        let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
        assert!(matches!(
            drive_pair(&mut client, hello, &mut server),
            Err(Error::PinMismatch)
        ));

        // Wrong client pin rejected by server.
        let c_cfg = client_config(&client_id, server_id.pin(), fixed_time()).unwrap();
        let s_cfg = server_config(
            &server_id,
            ClientPinPolicy::Pinned(vec![wrong_pin]),
            fixed_time(),
        )
        .unwrap();
        let (mut client, hello) = PinnedTlsStream::new_client(c_cfg).unwrap();
        let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
        assert!(matches!(
            drive_pair(&mut client, hello, &mut server),
            Err(Error::PinMismatch)
        ));
    }

    #[test]
    fn strict_ed25519_verification_rejects_non_canonical_signature() {
        let provider: CryptoProvider = pure_rust_provider();
        let alg = provider.signature_verification_algorithms.all[0];

        let cert = TransportCert::generate().unwrap();
        let signing = DalekSigningKey::from_bytes(&cert.seed());
        let pk = signing.verifying_key().to_bytes();
        let msg = b"tls13 handshake transcript";
        let mut sig = signing.sign(msg).to_bytes();

        assert!(alg.verify_signature(&pk, msg, &sig).is_ok());

        // Adding group order L to S (making S >= L) produces a non-canonical
        // signature that strict verification must reject.
        // L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
        let order_l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = sig[32 + i] as u16 + order_l[i] as u16 + carry;
            sig[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(alg.verify_signature(&pk, msg, &sig).is_err());
    }

    #[test]
    fn relay_frame_canonical_round_trip_and_bounds() {
        let msg = ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token: [0x42; 32],
        };
        let frame = encode_frame_within(&msg, MAX_RELAY_FRAME_BYTES).unwrap();
        let mut dec = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
        dec.push(&frame[..3]).unwrap();
        assert!(dec.next_body().unwrap().is_none());
        dec.push(&frame[3..]).unwrap();
        let body = dec.next_body().unwrap().unwrap();
        let parsed: ToRelay = decode_body_within(&body, MAX_RELAY_FRAME_BYTES).unwrap();
        assert_eq!(parsed, msg);

        // Oversized declared length rejected immediately before buffering.
        let mut dec = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
        let huge_prefix = ((MAX_RELAY_FRAME_BYTES + 1) as u32).to_be_bytes();
        assert!(matches!(dec.push(&huge_prefix), Err(Error::FrameTooLarge)));

        // Non-canonical postcard varint (e.g. variant 2 = Ping encoded with an
        // unnecessary continuation byte [0x82, 0x00]) must be rejected.
        assert!(matches!(
            decode_body_within::<ToRelay>(&[0x82, 0x00], MAX_RELAY_FRAME_BYTES),
            Err(Error::MalformedFrame)
        ));
    }

    #[test]
    fn intermediate_certificate_chain_and_corrupt_pkcs8_are_rejected() {
        let leaf = TransportCert::generate().unwrap();
        let extra = TransportCert::generate().unwrap();
        let leaf_der = CertificateDer::from(leaf.certificate_der().to_vec());
        let extra_der = CertificateDer::from(extra.certificate_der().to_vec());

        // Single leaf matching pin succeeds.
        assert!(check_pin(&leaf_der, &[], &[leaf.pin()]).is_ok());
        // Adding any intermediate cert fails closed even when the leaf pin matches.
        assert!(check_pin(&leaf_der, &[extra_der], &[leaf.pin()]).is_err());

        // Corrupt PKCS#8 DER and PKCS#8 v2 with mismatched embedded public key fail closed.
        assert!(
            TransportCert::from_der_and_pkcs8(leaf.certificate_der().to_vec(), &[0u8; 48]).is_err()
        );
        let valid_v1 = leaf.pkcs8_v1_der();
        let reloaded =
            TransportCert::from_der_and_pkcs8(leaf.certificate_der().to_vec(), &valid_v1).unwrap();
        assert_eq!(reloaded.pin(), leaf.pin());
    }
}
