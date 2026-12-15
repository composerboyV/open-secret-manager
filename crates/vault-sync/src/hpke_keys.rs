// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, setup_receiver, setup_sender,
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable,
};
use libcrux_ml_kem::{
    mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey},
    KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{DeviceId, Error, Result, VaultId};

type Kem = X25519HkdfSha256;
const INFO: &[u8] = b"osm-epoch-key-hpke-v1";
const INFO_V2: &[u8] = b"osm-epoch-key-hpke-v2";
const ENVELOPE_MAGIC: &[u8; 4] = b"OSK1";
const HYBRID_ENVELOPE_MAGIC: &[u8; 4] = b"OSK2";
const MLKEM_SEED_D_DOMAIN: &[u8] = b"osm-recipient-mlkem768-d-v1\0";
const MLKEM_SEED_Z_DOMAIN: &[u8] = b"osm-recipient-mlkem768-z-v1\0";
const PQ_KEY_DIGEST_DOMAIN: &[u8] = b"osm-pq-recipient-key-v1\0";
const MLKEM_CT_DIGEST_DOMAIN: &[u8] = b"osm-mlkem768-ct-v1\0";
const HYBRID_PSK_ID_DOMAIN: &[u8] = b"osm-epoch-key-pq-v2\0";

const KEY_LEN: usize = 32;
const ENCAPSULATED_KEY_LEN: usize = 32;
const SEALED_EPOCH_KEY_LEN: usize = 48;
const ENCODED_ENVELOPE_LEN: usize =
    4 + 32 + 8 + 32 + KEY_LEN + ENCAPSULATED_KEY_LEN + SEALED_EPOCH_KEY_LEN;

/// Encoded byte length of a FIPS 203 ML-KEM-768 encapsulation key.
pub const PQ_RECIPIENT_PUBLIC_KEY_LEN: usize = 1184;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;
const ENCODED_HYBRID_ENVELOPE_LEN: usize = 4
    + 32
    + 8
    + 32
    + KEY_LEN
    + 32
    + ENCAPSULATED_KEY_LEN
    + MLKEM_CIPHERTEXT_LEN
    + SEALED_EPOCH_KEY_LEN;

const _: () = {
    assert!(MlKem768PublicKey::len() == PQ_RECIPIENT_PUBLIC_KEY_LEN);
    assert!(MlKem768Ciphertext::len() == MLKEM_CIPHERTEXT_LEN);
    assert!(SHARED_SECRET_SIZE == KEY_LEN);
    assert!(KEY_GENERATION_SEED_SIZE == 64);
    assert!(ENCODED_ENVELOPE_LEN == 188);
    assert!(ENCODED_HYBRID_ENVELOPE_LEN == 1308);
};

/// Low-order and non-canonical Curve25519 Montgomery u-coordinates (with bit
/// 255 cleared), matching `curve25519-dalek`'s `X25519_LOW_ORDER_POINTS`.
/// Rejecting them prevents enrolling a recipient key that later DoSes HPKE
/// key rotation (`setup_sender` fails with `EncapError`).
const X25519_LOW_ORDER_POINTS: [[u8; KEY_LEN]; 7] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

fn is_low_order_x25519(bytes: &[u8; KEY_LEN]) -> bool {
    let mut masked = *bytes;
    masked[31] &= 0x7f;
    X25519_LOW_ORDER_POINTS.contains(&masked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HpkePublicKey([u8; KEY_LEN]);

impl HpkePublicKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self> {
        if is_low_order_x25519(&bytes) {
            return Err(Error::InvalidPublicKey);
        }
        <Kem as KemTrait>::PublicKey::from_bytes(&bytes).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(self) -> [u8; KEY_LEN] {
        self.0
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkePrivateKey([u8; KEY_LEN]);

impl HpkePrivateKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self> {
        <Kem as KemTrait>::PrivateKey::from_bytes(&bytes).map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self(bytes))
    }

    /// Returns a zeroizing copy suitable for writing to an OS key store.
    pub fn expose_secret(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.0)
    }
}

pub struct HpkeKeyPair {
    private: HpkePrivateKey,
    public: HpkePublicKey,
}

impl HpkeKeyPair {
    pub fn generate() -> Result<Self> {
        let mut ikm = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(ikm.as_mut()).map_err(|_| Error::Randomness)?;
        Ok(Self::from_secret(&ikm))
    }

    /// Derives the key pair from a stored 32-byte secret with the KEM's
    /// `DeriveKeyPair`, so a device can keep one long-lived recipient key
    /// without storing the X25519 key itself.
    pub fn from_secret(secret: &[u8; KEY_LEN]) -> Self {
        let (private, public) = Kem::derive_keypair(secret);
        let mut raw_private = private.to_bytes();
        let private_bytes: [u8; KEY_LEN] = raw_private
            .as_slice()
            .try_into()
            .expect("X25519 private key size");
        raw_private.zeroize();
        let public_bytes: [u8; KEY_LEN] = public
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("X25519 public key size");
        Self {
            private: HpkePrivateKey(private_bytes),
            public: HpkePublicKey(public_bytes),
        }
    }

    pub fn public(&self) -> HpkePublicKey {
        self.public
    }

    pub fn private(&self) -> &HpkePrivateKey {
        &self.private
    }
}

/// Validated FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes) for hybrid
/// post-quantum `OSK2` epoch-key envelopes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqRecipientPublicKey(Box<[u8; PQ_RECIPIENT_PUBLIC_KEY_LEN]>);

impl std::fmt::Debug for PqRecipientPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqRecipientPublicKey")
            .field("digest", &self.digest())
            .finish()
    }
}

impl PqRecipientPublicKey {
    /// Parses and validates a 1,184-byte ML-KEM-768 encapsulation key,
    /// enforcing the FIPS 203 modulus check (`< 3329` on every 12-bit
    /// coefficient).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; PQ_RECIPIENT_PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let pk = MlKem768PublicKey::from(raw);
        if !mlkem768::validate_public_key(&pk) {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(Box::new(raw)))
    }

    pub fn as_bytes(&self) -> &[u8; PQ_RECIPIENT_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Domain-separated SHA-256 fingerprint of this ML-KEM-768 encapsulation
    /// key (`SHA-256("osm-pq-recipient-key-v1\0" || ek)`).
    pub fn digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(PQ_KEY_DIGEST_DOMAIN)
            .chain_update(self.0.as_slice())
            .finalize()
            .into()
    }
}

/// FIPS 203 ML-KEM-768 decapsulation key (2,400 bytes), zeroized on drop.
/// Intentionally omits `Clone` and `Debug`.
pub struct PqRecipientPrivateKey(Box<MlKem768PrivateKey>);

impl Drop for PqRecipientPrivateKey {
    fn drop(&mut self) {
        self.0[0..].zeroize();
    }
}

/// Deterministic FIPS 203 ML-KEM-768 recipient key pair derived from a device's
/// stored 32-byte `recipient_secret`.
pub struct PqRecipientKeyPair {
    private: PqRecipientPrivateKey,
    public: PqRecipientPublicKey,
}

impl PqRecipientKeyPair {
    pub fn generate() -> Result<Self> {
        let mut ikm = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(ikm.as_mut()).map_err(|_| Error::Randomness)?;
        Ok(Self::from_secret(&ikm))
    }

    /// Derives a deterministic ML-KEM-768 key pair from the device's existing
    /// 32-byte `recipient_secret` using domain-separated SHA-256 expansion of
    /// `(d, z)` into FIPS 203 `ML-KEM.KeyGen_internal(d, z)`.
    pub fn from_secret(secret: &[u8; KEY_LEN]) -> Self {
        let mut seed = Zeroizing::new([0u8; KEY_GENERATION_SEED_SIZE]);
        let d: [u8; 32] = Sha256::new()
            .chain_update(MLKEM_SEED_D_DOMAIN)
            .chain_update(secret)
            .finalize()
            .into();
        let z: [u8; 32] = Sha256::new()
            .chain_update(MLKEM_SEED_Z_DOMAIN)
            .chain_update(secret)
            .finalize()
            .into();
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        let (sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
        debug_assert!(mlkem768::validate_public_key(&pk));
        let public_bytes = *pk.as_slice();
        Self {
            private: PqRecipientPrivateKey(Box::new(sk)),
            public: PqRecipientPublicKey(Box::new(public_bytes)),
        }
    }

    pub fn public(&self) -> &PqRecipientPublicKey {
        &self.public
    }

    pub fn private(&self) -> &PqRecipientPrivateKey {
        &self.private
    }
}

/// Complete recipient key bundle (classical X25519 + post-quantum ML-KEM-768)
/// deterministically derived from one 32-byte `recipient_secret`.
pub struct RecipientKeyPair {
    classical: HpkeKeyPair,
    pq: PqRecipientKeyPair,
}

impl RecipientKeyPair {
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(secret.as_mut()).map_err(|_| Error::Randomness)?;
        Ok(Self::from_secret(&secret))
    }

    pub fn from_secret(secret: &[u8; KEY_LEN]) -> Self {
        Self {
            classical: HpkeKeyPair::from_secret(secret),
            pq: PqRecipientKeyPair::from_secret(secret),
        }
    }

    pub fn classical(&self) -> &HpkeKeyPair {
        &self.classical
    }

    pub fn pq(&self) -> &PqRecipientKeyPair {
        &self.pq
    }

    pub fn classical_public(&self) -> HpkePublicKey {
        self.classical.public()
    }

    pub fn pq_public(&self) -> &PqRecipientPublicKey {
        self.pq.public()
    }
}

#[derive(Clone, PartialEq, Eq)]
enum EnvelopePayload {
    Classical {
        encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
        ciphertext: [u8; SEALED_EPOCH_KEY_LEN],
    },
    HybridPq {
        pq_recipient_key_digest: [u8; 32],
        encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
        mlkem_ciphertext: Box<[u8; MLKEM_CIPHERTEXT_LEN]>,
        ciphertext: [u8; SEALED_EPOCH_KEY_LEN],
    },
}

/// Authenticated ciphertext carrying exactly one 32-byte vault epoch key:
/// - `OSK1` (188 bytes): classical RFC 9180 HPKE Base mode (`X25519HkdfSha256`,
///   `HkdfSha256`, `AesGcm256`).
/// - `OSK2` (1,308 bytes): hybrid post-quantum RFC 9180 HPKE PSK mode combining
///   `X25519HkdfSha256` with Cryspen `libcrux-ml-kem` FIPS 203 `ML-KEM-768`
///   (`AesGcm256`), binding vault, epoch, recipient device identity, X25519
///   public key, ML-KEM-768 public key digest, and ML-KEM-768 ciphertext
///   digest into both the HPKE key schedule and AEAD AAD.
///
/// This type intentionally omits `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct EpochKeyEnvelope {
    vault_id: VaultId,
    epoch: u64,
    recipient: DeviceId,
    recipient_key: HpkePublicKey,
    payload: EnvelopePayload,
}

impl EpochKeyEnvelope {
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn recipient(&self) -> DeviceId {
        self.recipient
    }

    pub fn recipient_key(&self) -> HpkePublicKey {
        self.recipient_key
    }

    /// Returns the bound ML-KEM-768 public key digest for an `OSK2` envelope,
    /// or `None` for a classical `OSK1` envelope.
    pub fn pq_recipient_key_digest(&self) -> Option<[u8; 32]> {
        match &self.payload {
            EnvelopePayload::Classical { .. } => None,
            EnvelopePayload::HybridPq {
                pq_recipient_key_digest,
                ..
            } => Some(*pq_recipient_key_digest),
        }
    }

    pub fn is_hybrid_pq(&self) -> bool {
        matches!(self.payload, EnvelopePayload::HybridPq { .. })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.payload {
            EnvelopePayload::Classical {
                encapsulated_key,
                ciphertext,
            } => {
                let mut output = vec![0u8; ENCODED_ENVELOPE_LEN];
                let mut offset = 0;
                put(&mut output, &mut offset, ENVELOPE_MAGIC);
                put(&mut output, &mut offset, &self.vault_id.0);
                put(&mut output, &mut offset, &self.epoch.to_be_bytes());
                put(&mut output, &mut offset, &self.recipient.0);
                put(&mut output, &mut offset, &self.recipient_key.0);
                put(&mut output, &mut offset, encapsulated_key);
                put(&mut output, &mut offset, ciphertext);
                debug_assert_eq!(offset, ENCODED_ENVELOPE_LEN);
                output
            }
            EnvelopePayload::HybridPq {
                pq_recipient_key_digest,
                encapsulated_key,
                mlkem_ciphertext,
                ciphertext,
            } => {
                let mut output = vec![0u8; ENCODED_HYBRID_ENVELOPE_LEN];
                let mut offset = 0;
                put(&mut output, &mut offset, HYBRID_ENVELOPE_MAGIC);
                put(&mut output, &mut offset, &self.vault_id.0);
                put(&mut output, &mut offset, &self.epoch.to_be_bytes());
                put(&mut output, &mut offset, &self.recipient.0);
                put(&mut output, &mut offset, &self.recipient_key.0);
                put(&mut output, &mut offset, pq_recipient_key_digest);
                put(&mut output, &mut offset, encapsulated_key);
                put(&mut output, &mut offset, mlkem_ciphertext);
                put(&mut output, &mut offset, ciphertext);
                debug_assert_eq!(offset, ENCODED_HYBRID_ENVELOPE_LEN);
                output
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(Error::InvalidFrame);
        }
        match &bytes[..4] {
            magic if magic == ENVELOPE_MAGIC => {
                if bytes.len() != ENCODED_ENVELOPE_LEN {
                    return Err(Error::InvalidFrame);
                }
                let (vault_id, epoch, recipient, recipient_key) = parse_common_header(bytes)?;
                let encapsulated_key: [u8; ENCAPSULATED_KEY_LEN] =
                    bytes[108..140].try_into().expect("fixed range");
                if is_low_order_x25519(&encapsulated_key) {
                    return Err(Error::InvalidFrame);
                }
                let ciphertext = bytes[140..188].try_into().expect("fixed range");
                Ok(Self {
                    vault_id,
                    epoch,
                    recipient,
                    recipient_key,
                    payload: EnvelopePayload::Classical {
                        encapsulated_key,
                        ciphertext,
                    },
                })
            }
            magic if magic == HYBRID_ENVELOPE_MAGIC => {
                if bytes.len() != ENCODED_HYBRID_ENVELOPE_LEN {
                    return Err(Error::InvalidFrame);
                }
                let (vault_id, epoch, recipient, recipient_key) = parse_common_header(bytes)?;
                let pq_recipient_key_digest: [u8; 32] =
                    bytes[108..140].try_into().expect("fixed range");
                let encapsulated_key: [u8; ENCAPSULATED_KEY_LEN] =
                    bytes[140..172].try_into().expect("fixed range");
                if is_low_order_x25519(&encapsulated_key) {
                    return Err(Error::InvalidFrame);
                }
                let mlkem_ciphertext: [u8; MLKEM_CIPHERTEXT_LEN] =
                    bytes[172..1260].try_into().expect("fixed range");
                let ciphertext = bytes[1260..1308].try_into().expect("fixed range");
                Ok(Self {
                    vault_id,
                    epoch,
                    recipient,
                    recipient_key,
                    payload: EnvelopePayload::HybridPq {
                        pq_recipient_key_digest,
                        encapsulated_key,
                        mlkem_ciphertext: Box::new(mlkem_ciphertext),
                        ciphertext,
                    },
                })
            }
            _ => Err(Error::InvalidFrame),
        }
    }
}

fn parse_common_header(bytes: &[u8]) -> Result<(VaultId, u64, DeviceId, HpkePublicKey)> {
    let vault_id = VaultId(bytes[4..36].try_into().expect("fixed range"));
    let epoch = u64::from_be_bytes(bytes[36..44].try_into().expect("fixed range"));
    if epoch == 0 {
        return Err(Error::InvalidFrame);
    }
    let recipient = DeviceId(bytes[44..76].try_into().expect("fixed range"));
    let recipient_key = HpkePublicKey::from_bytes(bytes[76..108].try_into().expect("fixed range"))?;
    Ok((vault_id, epoch, recipient, recipient_key))
}

/// Seals `epoch_key` into a classical `OSK1` HPKE envelope for a classical-only
/// recipient.
pub fn seal_epoch_key(
    vault_id: VaultId,
    epoch: u64,
    recipient: DeviceId,
    recipient_key: HpkePublicKey,
    epoch_key: &[u8; KEY_LEN],
) -> Result<EpochKeyEnvelope> {
    if epoch == 0 {
        return Err(Error::InvalidRotationEpoch);
    }
    if is_low_order_x25519(&recipient_key.0) {
        return Err(Error::InvalidPublicKey);
    }
    let public = <Kem as KemTrait>::PublicKey::from_bytes(&recipient_key.0)
        .map_err(|_| Error::InvalidPublicKey)?;
    let aad = associated_data(vault_id, epoch, recipient, recipient_key);
    let (encapsulated, mut context) =
        setup_sender::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, &public, INFO)
            .map_err(|_| Error::Hpke)?;
    let sealed = context.seal(epoch_key, &aad).map_err(|_| Error::Hpke)?;
    Ok(EpochKeyEnvelope {
        vault_id,
        epoch,
        recipient,
        recipient_key,
        payload: EnvelopePayload::Classical {
            encapsulated_key: encapsulated
                .to_bytes()
                .as_slice()
                .try_into()
                .map_err(|_| Error::Hpke)?,
            ciphertext: sealed.try_into().map_err(|_| Error::Hpke)?,
        },
    })
}

/// Seals `epoch_key` into a hybrid post-quantum `OSK2` envelope combining
/// RFC 9180 `X25519HkdfSha256` with Cryspen `libcrux-ml-kem` FIPS 203
/// `ML-KEM-768` via HPKE PSK mode (`AesGcm256`).
pub fn seal_epoch_key_hybrid(
    vault_id: VaultId,
    epoch: u64,
    recipient: DeviceId,
    recipient_key: HpkePublicKey,
    pq_recipient_key: &PqRecipientPublicKey,
    epoch_key: &[u8; KEY_LEN],
) -> Result<EpochKeyEnvelope> {
    if epoch == 0 {
        return Err(Error::InvalidRotationEpoch);
    }
    if is_low_order_x25519(&recipient_key.0) {
        return Err(Error::InvalidPublicKey);
    }
    let x25519_public = <Kem as KemTrait>::PublicKey::from_bytes(&recipient_key.0)
        .map_err(|_| Error::InvalidPublicKey)?;
    let mlkem_public = MlKem768PublicKey::from(*pq_recipient_key.as_bytes());
    if !mlkem768::validate_public_key(&mlkem_public) {
        return Err(Error::InvalidPublicKey);
    }

    let mut randomness = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
    getrandom::fill(randomness.as_mut()).map_err(|_| Error::Randomness)?;
    let (mlkem_ct, mlkem_ss) = mlkem768::encapsulate(&mlkem_public, *randomness);
    let mlkem_ss = Zeroizing::new(mlkem_ss);

    let mlkem_ct_bytes = *mlkem_ct.as_slice();
    let pq_recipient_key_digest = pq_recipient_key.digest();
    let mlkem_ct_digest = mlkem_ciphertext_digest(&mlkem_ct_bytes);
    let psk_id = hybrid_psk_id(&pq_recipient_key_digest, &mlkem_ct_digest);
    let psk = PskBundle::new(&mlkem_ss[..], &psk_id).map_err(|_| Error::Hpke)?;
    let aad = hybrid_associated_data(
        vault_id,
        epoch,
        recipient,
        recipient_key,
        &pq_recipient_key_digest,
        &mlkem_ct_digest,
    );
    let (encapsulated, mut context) =
        setup_sender::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Psk(psk), &x25519_public, INFO_V2)
            .map_err(|_| Error::Hpke)?;
    let sealed = context.seal(epoch_key, &aad).map_err(|_| Error::Hpke)?;

    Ok(EpochKeyEnvelope {
        vault_id,
        epoch,
        recipient,
        recipient_key,
        payload: EnvelopePayload::HybridPq {
            pq_recipient_key_digest,
            encapsulated_key: encapsulated
                .to_bytes()
                .as_slice()
                .try_into()
                .map_err(|_| Error::Hpke)?,
            mlkem_ciphertext: Box::new(mlkem_ct_bytes),
            ciphertext: sealed.try_into().map_err(|_| Error::Hpke)?,
        },
    })
}

/// Opens a classical `OSK1` envelope using the recipient's X25519 private key.
/// Returns `Err(Error::Hpke)` if `envelope` is `OSK2`.
pub fn open_epoch_key(
    envelope: &EpochKeyEnvelope,
    expected_vault: VaultId,
    expected_epoch: u64,
    expected_recipient: DeviceId,
    private_key: &HpkePrivateKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if expected_epoch == 0
        || envelope.epoch == 0
        || envelope.vault_id != expected_vault
        || envelope.epoch != expected_epoch
        || envelope.recipient != expected_recipient
    {
        return Err(Error::Hpke);
    }
    let EnvelopePayload::Classical {
        encapsulated_key,
        ciphertext,
    } = &envelope.payload
    else {
        return Err(Error::Hpke);
    };
    let private = <Kem as KemTrait>::PrivateKey::from_bytes(&private_key.0)
        .map_err(|_| Error::InvalidPrivateKey)?;
    let derived_public = Kem::sk_to_pk(&private);
    if derived_public.to_bytes().as_slice() != envelope.recipient_key.0 {
        return Err(Error::InvalidPrivateKey);
    }
    let encapsulated =
        <Kem as KemTrait>::EncappedKey::from_bytes(encapsulated_key).map_err(|_| Error::Hpke)?;
    let aad = associated_data(
        envelope.vault_id,
        envelope.epoch,
        envelope.recipient,
        envelope.recipient_key,
    );
    let mut context =
        setup_receiver::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &private, &encapsulated, INFO)
            .map_err(|_| Error::Hpke)?;
    let opened = Zeroizing::new(context.open(ciphertext, &aad).map_err(|_| Error::Hpke)?);
    if opened.len() != KEY_LEN {
        return Err(Error::Hpke);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&opened);
    Ok(key)
}

/// Opens a hybrid post-quantum `OSK2` envelope using both the recipient's
/// X25519 private key and ML-KEM-768 decapsulation key. Refuses classical
/// `OSK1` envelopes (`Err(Error::Hpke)`).
pub fn open_epoch_key_hybrid(
    envelope: &EpochKeyEnvelope,
    expected_vault: VaultId,
    expected_epoch: u64,
    expected_recipient: DeviceId,
    recipient: &RecipientKeyPair,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if expected_epoch == 0
        || envelope.epoch == 0
        || envelope.vault_id != expected_vault
        || envelope.epoch != expected_epoch
        || envelope.recipient != expected_recipient
    {
        return Err(Error::Hpke);
    }
    let EnvelopePayload::HybridPq {
        pq_recipient_key_digest,
        encapsulated_key,
        mlkem_ciphertext,
        ciphertext,
    } = &envelope.payload
    else {
        return Err(Error::Hpke);
    };
    let private = <Kem as KemTrait>::PrivateKey::from_bytes(&recipient.classical.private.0)
        .map_err(|_| Error::InvalidPrivateKey)?;
    let derived_public = Kem::sk_to_pk(&private);
    if derived_public.to_bytes().as_slice() != envelope.recipient_key.0
        || *pq_recipient_key_digest != recipient.pq.public.digest()
    {
        return Err(Error::InvalidPrivateKey);
    }
    let encapsulated =
        <Kem as KemTrait>::EncappedKey::from_bytes(encapsulated_key).map_err(|_| Error::Hpke)?;
    let mlkem_ct = MlKem768Ciphertext::from(**mlkem_ciphertext);
    let mlkem_ss = Zeroizing::new(mlkem768::decapsulate(&recipient.pq.private.0, &mlkem_ct));
    let mlkem_ct_digest = mlkem_ciphertext_digest(mlkem_ciphertext);
    let psk_id = hybrid_psk_id(pq_recipient_key_digest, &mlkem_ct_digest);
    let psk = PskBundle::new(&mlkem_ss[..], &psk_id).map_err(|_| Error::Hpke)?;
    let aad = hybrid_associated_data(
        envelope.vault_id,
        envelope.epoch,
        envelope.recipient,
        envelope.recipient_key,
        pq_recipient_key_digest,
        &mlkem_ct_digest,
    );
    let mut context = setup_receiver::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Psk(psk),
        &private,
        &encapsulated,
        INFO_V2,
    )
    .map_err(|_| Error::Hpke)?;
    let opened = Zeroizing::new(context.open(ciphertext, &aad).map_err(|_| Error::Hpke)?);
    if opened.len() != KEY_LEN {
        return Err(Error::Hpke);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&opened);
    Ok(key)
}

/// Opens either an `OSK1` (classical) or `OSK2` (hybrid post-quantum) envelope
/// using `recipient`.
pub fn open_epoch_key_for(
    envelope: &EpochKeyEnvelope,
    expected_vault: VaultId,
    expected_epoch: u64,
    expected_recipient: DeviceId,
    recipient: &RecipientKeyPair,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    match envelope.payload {
        EnvelopePayload::Classical { .. } => open_epoch_key(
            envelope,
            expected_vault,
            expected_epoch,
            expected_recipient,
            recipient.classical().private(),
        ),
        EnvelopePayload::HybridPq { .. } => open_epoch_key_hybrid(
            envelope,
            expected_vault,
            expected_epoch,
            expected_recipient,
            recipient,
        ),
    }
}

fn associated_data(
    vault_id: VaultId,
    epoch: u64,
    recipient: DeviceId,
    recipient_key: HpkePublicKey,
) -> [u8; 104] {
    let mut aad = [0u8; 104];
    aad[..32].copy_from_slice(&vault_id.0);
    aad[32..40].copy_from_slice(&epoch.to_be_bytes());
    aad[40..72].copy_from_slice(&recipient.0);
    aad[72..104].copy_from_slice(&recipient_key.0);
    aad
}

fn mlkem_ciphertext_digest(ciphertext: &[u8; MLKEM_CIPHERTEXT_LEN]) -> [u8; 32] {
    Sha256::new()
        .chain_update(MLKEM_CT_DIGEST_DOMAIN)
        .chain_update(ciphertext)
        .finalize()
        .into()
}

fn hybrid_psk_id(pq_key_digest: &[u8; 32], mlkem_ct_digest: &[u8; 32]) -> [u8; 84] {
    let mut out = [0u8; 84];
    out[..20].copy_from_slice(HYBRID_PSK_ID_DOMAIN);
    out[20..52].copy_from_slice(pq_key_digest);
    out[52..84].copy_from_slice(mlkem_ct_digest);
    out
}

fn hybrid_associated_data(
    vault_id: VaultId,
    epoch: u64,
    recipient: DeviceId,
    recipient_key: HpkePublicKey,
    pq_key_digest: &[u8; 32],
    mlkem_ct_digest: &[u8; 32],
) -> [u8; 172] {
    let mut aad = [0u8; 172];
    aad[..4].copy_from_slice(HYBRID_ENVELOPE_MAGIC);
    aad[4..36].copy_from_slice(&vault_id.0);
    aad[36..44].copy_from_slice(&epoch.to_be_bytes());
    aad[44..76].copy_from_slice(&recipient.0);
    aad[76..108].copy_from_slice(&recipient_key.0);
    aad[108..140].copy_from_slice(pq_key_digest);
    aad[140..172].copy_from_slice(mlkem_ct_digest);
    aad
}

fn put<const N: usize>(output: &mut [u8], offset: &mut usize, value: &[u8; N]) {
    output[*offset..*offset + N].copy_from_slice(value);
    *offset += N;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_pair_derived_from_a_secret_is_stable() {
        let first = HpkeKeyPair::from_secret(&[5; 32]);
        let again = HpkeKeyPair::from_secret(&[5; 32]);
        assert_eq!(first.public(), again.public());
        assert_ne!(first.public(), HpkeKeyPair::from_secret(&[6; 32]).public());
        let envelope = seal_epoch_key(
            VaultId([1; 32]),
            1,
            DeviceId([2; 32]),
            first.public(),
            &[3; 32],
        )
        .unwrap();
        let opened = open_epoch_key(
            &envelope,
            VaultId([1; 32]),
            1,
            DeviceId([2; 32]),
            again.private(),
        )
        .unwrap();
        assert_eq!(*opened, [3; 32]);
    }

    #[test]
    fn round_trip_is_bound_to_vault_epoch_and_recipient() {
        let pair = HpkeKeyPair::generate().unwrap();
        let envelope = seal_epoch_key(
            VaultId([1; 32]),
            4,
            DeviceId([2; 32]),
            pair.public(),
            &[7; 32],
        )
        .unwrap();
        let decoded = EpochKeyEnvelope::from_bytes(&envelope.to_bytes()).unwrap();
        let opened = open_epoch_key(
            &decoded,
            VaultId([1; 32]),
            4,
            DeviceId([2; 32]),
            pair.private(),
        )
        .unwrap();
        assert_eq!(*opened, [7; 32]);
        assert!(open_epoch_key(
            &decoded,
            VaultId([1; 32]),
            5,
            DeviceId([2; 32]),
            pair.private()
        )
        .is_err());
    }

    #[test]
    fn tampering_fails_authenticated_open() {
        let pair = HpkeKeyPair::generate().unwrap();
        let envelope = seal_epoch_key(
            VaultId([1; 32]),
            4,
            DeviceId([2; 32]),
            pair.public(),
            &[7; 32],
        )
        .unwrap();
        let mut bytes = envelope.to_bytes();
        bytes[187] ^= 1;
        let tampered = EpochKeyEnvelope::from_bytes(&bytes).unwrap();
        assert!(open_epoch_key(
            &tampered,
            VaultId([1; 32]),
            4,
            DeviceId([2; 32]),
            pair.private()
        )
        .is_err());
    }

    #[test]
    fn low_order_x25519_points_and_epoch_zero_are_refused() {
        for point in X25519_LOW_ORDER_POINTS {
            assert!(matches!(
                HpkePublicKey::from_bytes(point),
                Err(Error::InvalidPublicKey)
            ));
            let mut high_bit = point;
            high_bit[31] |= 0x80;
            assert!(matches!(
                HpkePublicKey::from_bytes(high_bit),
                Err(Error::InvalidPublicKey)
            ));
        }
        let pair = HpkeKeyPair::generate().unwrap();
        assert!(matches!(
            seal_epoch_key(
                VaultId([1; 32]),
                0,
                DeviceId([2; 32]),
                pair.public(),
                &[7; 32]
            ),
            Err(Error::InvalidRotationEpoch)
        ));
        let mut bytes = seal_epoch_key(
            VaultId([1; 32]),
            1,
            DeviceId([2; 32]),
            pair.public(),
            &[7; 32],
        )
        .unwrap()
        .to_bytes();
        bytes[36..44].copy_from_slice(&0_u64.to_be_bytes());
        assert!(matches!(
            EpochKeyEnvelope::from_bytes(&bytes),
            Err(Error::InvalidFrame)
        ));
    }

    #[test]
    fn hybrid_pq_key_pair_derivation_is_stable_and_matches_portable_fips203() {
        let first = RecipientKeyPair::from_secret(&[0x42; 32]);
        let again = RecipientKeyPair::from_secret(&[0x42; 32]);
        let other = RecipientKeyPair::from_secret(&[0x43; 32]);
        assert_eq!(first.classical_public(), again.classical_public());
        assert_eq!(first.pq_public(), again.pq_public());
        assert_ne!(first.pq_public(), other.pq_public());

        // Cross-check deterministic derivation against portable ML-KEM-768 so
        // every architecture (AVX2, NEON, portable) derives byte-identical keys.
        let mut seed = [0u8; KEY_GENERATION_SEED_SIZE];
        seed[..32].copy_from_slice(
            &Sha256::new()
                .chain_update(MLKEM_SEED_D_DOMAIN)
                .chain_update([0x42; 32])
                .finalize(),
        );
        seed[32..].copy_from_slice(
            &Sha256::new()
                .chain_update(MLKEM_SEED_Z_DOMAIN)
                .chain_update([0x42; 32])
                .finalize(),
        );
        let portable_pair = mlkem768::portable::generate_key_pair(seed);
        assert_eq!(
            first.pq_public().as_bytes().as_slice(),
            portable_pair.public_key().as_slice()
        );
    }

    #[test]
    fn hybrid_osk2_round_trip_binding_and_anti_downgrade() {
        let pair = RecipientKeyPair::from_secret(&[0x55; 32]);
        let other = RecipientKeyPair::from_secret(&[0x56; 32]);
        let vault = VaultId([1; 32]);
        let recipient = DeviceId([2; 32]);
        let epoch_key = [9; 32];

        let envelope = seal_epoch_key_hybrid(
            vault,
            7,
            recipient,
            pair.classical_public(),
            pair.pq_public(),
            &epoch_key,
        )
        .unwrap();
        assert!(envelope.is_hybrid_pq());
        assert_eq!(
            envelope.pq_recipient_key_digest(),
            Some(pair.pq_public().digest())
        );

        let bytes = envelope.to_bytes();
        assert_eq!(bytes.len(), ENCODED_HYBRID_ENVELOPE_LEN);
        assert_eq!(&bytes[..4], b"OSK2");

        let decoded = EpochKeyEnvelope::from_bytes(&bytes).unwrap();
        assert!(decoded == envelope);

        // Opens via both open_epoch_key_hybrid and open_epoch_key_for.
        assert_eq!(
            *open_epoch_key_hybrid(&decoded, vault, 7, recipient, &pair).unwrap(),
            epoch_key
        );
        assert_eq!(
            *open_epoch_key_for(&decoded, vault, 7, recipient, &pair).unwrap(),
            epoch_key
        );

        // Classical-only open_epoch_key refuses OSK2.
        assert!(matches!(
            open_epoch_key(&decoded, vault, 7, recipient, pair.classical().private()),
            Err(Error::Hpke)
        ));
        // Strict hybrid open_epoch_key_hybrid refuses OSK1 downgrade.
        let classical =
            seal_epoch_key(vault, 7, recipient, pair.classical_public(), &epoch_key).unwrap();
        assert!(!classical.is_hybrid_pq());
        assert_eq!(classical.pq_recipient_key_digest(), None);
        assert!(matches!(
            open_epoch_key_hybrid(&classical, vault, 7, recipient, &pair),
            Err(Error::Hpke)
        ));
        // open_epoch_key_for opens both OSK1 and OSK2 cleanly.
        assert_eq!(
            *open_epoch_key_for(&classical, vault, 7, recipient, &pair).unwrap(),
            epoch_key
        );

        // Wrong vault, epoch, recipient, or recipient key fails.
        assert!(open_epoch_key_hybrid(&decoded, VaultId([0; 32]), 7, recipient, &pair).is_err());
        assert!(open_epoch_key_hybrid(&decoded, vault, 8, recipient, &pair).is_err());
        assert!(open_epoch_key_hybrid(&decoded, vault, 7, DeviceId([0; 32]), &pair).is_err());
        assert!(matches!(
            open_epoch_key_hybrid(&decoded, vault, 7, recipient, &other),
            Err(Error::InvalidPrivateKey)
        ));

        // Epoch 0 is refused on seal and decode.
        assert!(matches!(
            seal_epoch_key_hybrid(
                vault,
                0,
                recipient,
                pair.classical_public(),
                pair.pq_public(),
                &epoch_key,
            ),
            Err(Error::InvalidRotationEpoch)
        ));
        let mut epoch_zero = bytes.clone();
        epoch_zero[36..44].copy_from_slice(&0_u64.to_be_bytes());
        assert!(matches!(
            EpochKeyEnvelope::from_bytes(&epoch_zero),
            Err(Error::InvalidFrame)
        ));
    }

    #[test]
    fn hybrid_osk2_rejects_invalid_fips203_public_key_and_tampered_bytes() {
        // Wrong lengths and invalid FIPS 203 NTT coefficient >= 3329 are rejected.
        assert!(matches!(
            PqRecipientPublicKey::from_bytes(&[]),
            Err(Error::InvalidPublicKey)
        ));
        assert!(matches!(
            PqRecipientPublicKey::from_bytes(&[0u8; PQ_RECIPIENT_PUBLIC_KEY_LEN - 1]),
            Err(Error::InvalidPublicKey)
        ));
        assert!(matches!(
            PqRecipientPublicKey::from_bytes(&[0xffu8; PQ_RECIPIENT_PUBLIC_KEY_LEN]),
            Err(Error::InvalidPublicKey)
        ));

        let pair = RecipientKeyPair::from_secret(&[0x77; 32]);
        let vault = VaultId([3; 32]);
        let recipient = DeviceId([4; 32]);
        let envelope = seal_epoch_key_hybrid(
            vault,
            2,
            recipient,
            pair.classical_public(),
            pair.pq_public(),
            &[0xaa; 32],
        )
        .unwrap();
        let bytes = envelope.to_bytes();

        // Flip every byte in header, digests, X25519 enc, ML-KEM ct, and AEAD ct.
        // Every single mutation must fail parse or authenticated open.
        for pos in [
            0, 3, 4, 35, 36, 43, 44, 75, 76, 107, 108, 139, 140, 171, 172, 500, 1000, 1259, 1260,
            1291, 1292, 1307,
        ] {
            let mut mutated = bytes.clone();
            mutated[pos] ^= 0x01;
            let opened = EpochKeyEnvelope::from_bytes(&mutated)
                .and_then(|env| open_epoch_key_hybrid(&env, vault, 2, recipient, &pair));
            assert!(opened.is_err(), "tampered byte {pos} unexpectedly opened");
        }
        assert!(EpochKeyEnvelope::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(EpochKeyEnvelope::from_bytes(&longer).is_err());
    }
}
