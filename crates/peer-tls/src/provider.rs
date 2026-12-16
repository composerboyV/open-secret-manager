// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust `rustls` TLS 1.3 [`CryptoProvider`] for native and
//! `wasm32-unknown-unknown` targets.
//!
//! Exposes only the cryptographic surface Open Secret Manager uses on the wire:
//! - TLS 1.3 only (no TLS 1.2)
//! - Hybrid post-quantum key exchange `X25519MLKEM768` (RFC 10024, Cryspen
//!   `libcrux-ml-kem` + `x25519-dalek`) preferred first, with 1-RTT classical
//!   `X25519` fallback
//! - `TLS13_CHACHA20_POLY1305_SHA256` and `TLS13_AES_256_GCM_SHA384`
//! - `Ed25519` signing and strict verification (`ed25519-dalek`)
//! - CSPRNG backed by `getrandom` (`crypto.getRandomValues` on `wasm_js`)

use std::fmt;
use std::sync::Arc;

use aes_gcm::{
    aead::{inout::InOutBuf, AeadInOut, KeyInit},
    Aes256Gcm, Nonce as AesNonce, Tag as AesTag,
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag};
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as DalekSigningKey, VerifyingKey,
};
use hmac::{Hmac as HmacCore, Mac};
use libcrux_ml_kem::{
    mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey},
    KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE,
};
use rustls::{
    crypto::{
        cipher::{
            make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv,
            MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
            PrefixedPayload, Tls13AeadAlgorithm, UnsupportedOperationError,
        },
        hash, hmac as rustls_hmac,
        tls13::HkdfUsingHmac,
        ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, GetRandomFailed, KeyProvider,
        SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
    },
    ffdhe_groups::FfdheGroup,
    sign::{Signer, SigningKey},
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, NamedGroup,
    PeerMisbehaved, ProtocolVersion, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite,
    Tls13CipherSuite,
};
use rustls_pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer,
};
use sha2::{Digest, Sha256, Sha384};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const MLKEM768_SHARED_SECRET_LEN: usize = 32;
pub const X25519_PUBLIC_KEY_LEN: usize = 32;
pub const X25519_SHARED_SECRET_LEN: usize = 32;
pub const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_ENCAP_KEY_LEN + X25519_PUBLIC_KEY_LEN;
pub const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_PUBLIC_KEY_LEN;
pub const HYBRID_SHARED_SECRET_LEN: usize = MLKEM768_SHARED_SECRET_LEN + X25519_SHARED_SECRET_LEN;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
const AEAD_TAG_LEN: usize = 16;

/// DER prefix for RFC 8410 Ed25519 SubjectPublicKeyInfo (followed by 32-byte key).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// DER prefix for RFC 8410 Ed25519 PKCS#8 v1 PrivateKeyInfo (48 bytes total).
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// DER prefix for RFC 8410 Ed25519 PKCS#8 v2 OneAsymmetricKey (83 bytes total,
/// matching `ring` / `rcgen` output with trailing `[1] BIT STRING` public key).
const ED25519_PKCS8_V2_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// DER prefix for RFC 8410 Ed25519 PKCS#8 v2 with explicit tag (85 bytes total).
const ED25519_PKCS8_V2_ALT_PREFIX: [u8; 16] = [
    0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

const _: () = {
    assert!(MlKem768PublicKey::len() == MLKEM768_ENCAP_KEY_LEN);
    assert!(MlKem768Ciphertext::len() == MLKEM768_CIPHERTEXT_LEN);
    assert!(SHARED_SECRET_SIZE == MLKEM768_SHARED_SECRET_LEN);
    assert!(KEY_GENERATION_SEED_SIZE == 64);
};

/// RFC 10024 `X25519MLKEM768` hybrid key exchange backed by pure-Rust
/// `libcrux-ml-kem` (ML-KEM-768) and `x25519-dalek` (X25519).
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// Classical `X25519` key exchange backed by `x25519-dalek`.
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

/// Pure-Rust `TLS_CHACHA20_POLY1305_SHA256`.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HkdfUsingHmac(&HmacSha256),
        aead_alg: &ChaCha20Poly1305Aead,
        quic: None,
    });

/// Pure-Rust `TLS_AES_256_GCM_SHA384`.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &Sha384Hash,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&HmacSha384),
        aead_alg: &Aes256GcmAead,
        quic: None,
    });

/// Returns the pure-Rust TLS 1.3 [`CryptoProvider`] for OSM browser and native
/// interop: `X25519MLKEM768` preferred first with 1-RTT classical `X25519`
/// fallback, ChaCha20-Poly1305 and AES-256-GCM cipher suites, and Ed25519 only.
pub fn pure_rust_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![X25519_MLKEM768, X25519],
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &GetRandomProvider,
        key_provider: &Ed25519KeyProvider,
    }
}

/// Returns a classical `X25519`-only pure-Rust provider for testing 1-RTT
/// classical fallback against hybrid peers.
pub fn pure_rust_classical_provider() -> CryptoProvider {
    let mut provider = pure_rust_provider();
    provider.kx_groups = vec![X25519];
    provider
}

// ---------------------------------------------------------------------------
// SecureRandom
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct GetRandomProvider;

impl SecureRandom for GetRandomProvider {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

// ---------------------------------------------------------------------------
// Hash (SHA-256, SHA-384)
// ---------------------------------------------------------------------------

struct Sha256Hash;

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Context(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

struct Sha256Context(Sha256);

impl hash::Context for Sha256Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct Sha384Hash;

impl hash::Hash for Sha384Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha384Context(Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha384::digest(data))
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA384
    }
}

struct Sha384Context(Sha384);

impl hash::Context for Sha384Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

// ---------------------------------------------------------------------------
// HMAC (HMAC-SHA256, HMAC-SHA384)
// ---------------------------------------------------------------------------

struct HmacSha256;

impl rustls_hmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls_hmac::Key> {
        Box::new(HmacSha256Key(Zeroizing::new(key.to_vec())))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct HmacSha256Key(Zeroizing<Vec<u8>>);

impl rustls_hmac::Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rustls_hmac::Tag {
        let mut mac = <HmacCore<Sha256> as KeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts keys of any length");
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
        rustls_hmac::Tag::new(&bytes[..])
    }

    fn tag_len(&self) -> usize {
        32
    }
}

struct HmacSha384;

impl rustls_hmac::Hmac for HmacSha384 {
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls_hmac::Key> {
        Box::new(HmacSha384Key(Zeroizing::new(key.to_vec())))
    }

    fn hash_output_len(&self) -> usize {
        48
    }
}

struct HmacSha384Key(Zeroizing<Vec<u8>>);

impl rustls_hmac::Key for HmacSha384Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rustls_hmac::Tag {
        let mut mac = <HmacCore<Sha384> as KeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts keys of any length");
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        let bytes: Zeroizing<[u8; 48]> = Zeroizing::new(mac.finalize().into_bytes().into());
        rustls_hmac::Tag::new(&bytes[..])
    }

    fn tag_len(&self) -> usize {
        48
    }
}

// ---------------------------------------------------------------------------
// TLS 1.3 AEADs: ChaCha20-Poly1305 and AES-256-GCM
// ---------------------------------------------------------------------------

struct ChaCha20Poly1305Aead;

impl Tls13AeadAlgorithm for ChaCha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        Box::new(ChaCha20Poly1305Codec { cipher, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        Box::new(ChaCha20Poly1305Codec { cipher, iv })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

struct ChaCha20Poly1305Codec {
    cipher: ChaCha20Poly1305,
    iv: Iv,
}

impl MessageEncrypter for ChaCha20Poly1305Codec {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = ChaChaNonce::from(Nonce::new(&self.iv, seq).0);
        let aad = make_tls13_aad(total_len);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad, InOutBuf::from(payload.as_mut()))
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + AEAD_TAG_LEN
    }
}

impl MessageDecrypter for ChaCha20Poly1305Codec {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < AEAD_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let aad = make_tls13_aad(payload.len());
        let nonce = ChaChaNonce::from(Nonce::new(&self.iv, seq).0);
        let plain_len = payload.len() - AEAD_TAG_LEN;
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag_arr: [u8; AEAD_TAG_LEN] =
            (&*tag_slice).try_into().map_err(|_| Error::DecryptError)?;
        let tag = ChaChaTag::from(tag_arr);

        self.cipher
            .decrypt_inout_detached(&nonce, &aad, InOutBuf::from(ciphertext), &tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

struct Aes256GcmAead;

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies 32-byte AES-256-GCM key");
        Box::new(Aes256GcmCodec { cipher, iv })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies 32-byte AES-256-GCM key");
        Box::new(Aes256GcmCodec { cipher, iv })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }
}

struct Aes256GcmCodec {
    cipher: Aes256Gcm,
    iv: Iv,
}

impl MessageEncrypter for Aes256GcmCodec {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = AesNonce::from(Nonce::new(&self.iv, seq).0);
        let aad = make_tls13_aad(total_len);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad, InOutBuf::from(payload.as_mut()))
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + AEAD_TAG_LEN
    }
}

impl MessageDecrypter for Aes256GcmCodec {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < AEAD_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let aad = make_tls13_aad(payload.len());
        let nonce = AesNonce::from(Nonce::new(&self.iv, seq).0);
        let plain_len = payload.len() - AEAD_TAG_LEN;
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag_array: [u8; AEAD_TAG_LEN] =
            tag_slice.try_into().map_err(|_| Error::DecryptError)?;
        let tag = AesTag::from(tag_array);

        self.cipher
            .decrypt_inout_detached(&nonce, &aad, InOutBuf::from(ciphertext), &tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

// ---------------------------------------------------------------------------
// Key exchange: X25519 and RFC 10024 X25519MLKEM768
// ---------------------------------------------------------------------------

fn generate_x25519() -> Result<(X25519StaticSecret, [u8; X25519_PUBLIC_KEY_LEN]), Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| Error::FailedToGetRandomBytes)?;
    let secret = X25519StaticSecret::from(*seed);
    let public = X25519PublicKey::from(&secret).to_bytes();
    Ok((secret, public))
}

fn complete_x25519(
    secret: X25519StaticSecret,
    peer_pub_key: &[u8],
) -> Result<Zeroizing<[u8; X25519_SHARED_SECRET_LEN]>, Error> {
    let peer_bytes: [u8; X25519_PUBLIC_KEY_LEN] =
        peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?;
    let shared = secret.diffie_hellman(&X25519PublicKey::from(peer_bytes));
    if !shared.was_contributory() {
        return Err(INVALID_KEY_SHARE);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

#[derive(Debug)]
struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (secret, public) = generate_x25519()?;
        Ok(Box::new(ActiveX25519 { secret, public }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (secret, public) = generate_x25519()?;
        let shared = complete_x25519(secret, client_share)?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519,
            pub_key: public.to_vec(),
            secret: SharedSecret::from(&shared[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519 {
    secret: X25519StaticSecret,
    public: [u8; X25519_PUBLIC_KEY_LEN],
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let shared = complete_x25519(self.secret, peer_pub_key)?;
        Ok(SharedSecret::from(&shared[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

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

        let (x25519_sk, x25519_pk) = generate_x25519()?;
        let mut combined_pub_key = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(pk.as_slice());
        combined_pub_key.extend_from_slice(&x25519_pk);

        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem_sk,
            x25519_sk,
            x25519_pk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != HYBRID_CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ek_bytes, x25519_peer_bytes) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);

        // FIPS 203 encapsulation key validation: every 12-bit NTT coefficient < 3329.
        let ek = MlKem768PublicKey::try_from(mlkem_ek_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        if !mlkem768::validate_public_key(&ek) {
            return Err(INVALID_KEY_SHARE);
        }

        // Complete X25519 first so low-order classical shares fail before ML-KEM.
        let (x25519_sk, x25519_pk) = generate_x25519()?;
        let x25519_ss = complete_x25519(x25519_sk, x25519_peer_bytes)?;

        let mut randomness = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
        getrandom::fill(&mut *randomness).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ct, mlkem_ss) = mlkem768::encapsulate(&ek, *randomness);
        let mlkem_ss = Zeroizing::new(mlkem_ss);

        let mut combined_pub_key = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
        combined_pub_key.extend_from_slice(ct.as_slice());
        combined_pub_key.extend_from_slice(&x25519_pk);

        let secret = combine_secrets(&mlkem_ss[..], &x25519_ss[..])?;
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

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    mlkem_sk: Box<ZeroizingMlKem768PrivateKey>,
    x25519_sk: X25519StaticSecret,
    x25519_pk: [u8; X25519_PUBLIC_KEY_LEN],
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ct_bytes, x25519_peer_bytes) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let x25519_ss = complete_x25519(self.x25519_sk, x25519_peer_bytes)?;
        let ct = MlKem768Ciphertext::try_from(mlkem_ct_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let mlkem_ss = Zeroizing::new(mlkem768::decapsulate(&self.mlkem_sk.0, &ct));
        combine_secrets(&mlkem_ss[..], &x25519_ss[..])
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.x25519_pk))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        // Dropping `self` zeroizes `mlkem_sk`.
        let x25519_ss = complete_x25519(self.x25519_sk, peer_pub_key)?;
        Ok(SharedSecret::from(&x25519_ss[..]))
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

// ---------------------------------------------------------------------------
// Ed25519 signing and strict verification
// ---------------------------------------------------------------------------

static ED25519_VERIFY: &dyn SignatureVerificationAlgorithm = &Ed25519Verify;

static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ED25519_VERIFY],
    mapping: &[(SignatureScheme::ED25519, &[ED25519_VERIFY])],
};

#[derive(Debug)]
struct Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?;
        let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let sig = Ed25519Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

/// Extracts the 32-byte Ed25519 seed from an RFC 8410 PKCS#8 v1 or v2 DER key.
pub(crate) fn parse_ed25519_pkcs8(der: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let valid_v1 = der.len() == 48 && der[..16] == ED25519_PKCS8_V1_PREFIX;
    let valid_v2 = (der.len() == 83
        && der[..16] == ED25519_PKCS8_V2_PREFIX
        && der[48..51] == [0x81, 0x21, 0x00])
        || (der.len() == 85
            && der[..16] == ED25519_PKCS8_V2_ALT_PREFIX
            && der[48..53] == [0xa1, 0x23, 0x03, 0x21, 0x00]);
    if !valid_v1 && !valid_v2 {
        return Err(Error::General(
            "unsupported Ed25519 PKCS#8 key encoding".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&der[16..48]);

    // If a public key is embedded in PKCS#8 v2, verify it matches the seed.
    if valid_v2 {
        let embedded_pub = &der[der.len() - 32..];
        let derived_pub = DalekSigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        if embedded_pub != derived_pub.as_slice() {
            return Err(Error::General("Ed25519 PKCS#8 public key mismatch".into()));
        }
    }
    Ok(seed)
}

/// Encodes a 32-byte Ed25519 seed as RFC 8410 PKCS#8 v1 DER (48 bytes).
pub(crate) fn encode_ed25519_pkcs8_v1(seed: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    der.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
    der.extend_from_slice(seed);
    der
}

#[derive(Debug)]
struct Ed25519KeyProvider;

impl KeyProvider for Ed25519KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let PrivateKeyDer::Pkcs8(pkcs8) = key_der else {
            return Err(Error::General(
                "only PKCS#8 Ed25519 private keys are supported".into(),
            ));
        };
        let seed = parse_ed25519_pkcs8(pkcs8.secret_pkcs8_der())?;
        Ok(Arc::new(Ed25519SigningKey::from_seed(*seed)))
    }
}

pub(crate) struct Ed25519SigningKey {
    key: Arc<DalekSigningKey>,
}

impl Ed25519SigningKey {
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: Arc::new(DalekSigningKey::from_bytes(&seed)),
        }
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &SignatureAlgorithm::ED25519)
            .finish()
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519Signer {
                key: Arc::clone(&self.key),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
        spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        spki.extend_from_slice(&self.key.verifying_key().to_bytes());
        Some(SubjectPublicKeyInfoDer::from(spki))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct Ed25519Signer {
    key: Arc<DalekSigningKey>,
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("scheme", &SignatureScheme::ED25519)
            .finish()
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;
