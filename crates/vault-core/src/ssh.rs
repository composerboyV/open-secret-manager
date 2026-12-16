// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Native SSH keys and SSH Agent wire framing (ADR-0006).
//!
//! Supports `ssh-ed25519` (RFC 8709) and `ecdsa-sha2-nistp256` (RFC 5656)
//! reusing pinned `ed25519-dalek`, `p256`, `sha2`, and `base64ct` with zero
//! new external dependencies and `#![forbid(unsafe_code)]`.
//!
//! Private key material is zeroized on drop, redacted in `Debug`, and never
//! included in [`SshKeySummary`].

use std::{collections::BTreeMap, fmt};

use base64ct::{Base64, Base64Unpadded, Base64UrlUnpadded, Encoding};
use ed25519_dalek::{
    Signer as _, SigningKey as Ed25519SigningKey, Verifier as _,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::{
    ecdsa::{
        signature::{Signer as _, Verifier as _},
        Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    },
    elliptic_curve::sec1::ToSec1Point,
    pkcs8::DecodePrivateKey,
    PublicKey as P256PublicKey, SecretKey as P256SecretKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    model::{other_fields, zeroize_value},
    ssh_kdf::{decrypt_openssh_private_block, parse_bcrypt_options, OpenSshCipher},
    Error, Result,
};

/// Maximum accepted SSH private key PEM input size (64 KiB).
pub const MAX_SSH_KEY_PEM_BYTES: usize = 64 * 1024;
/// Maximum comment length in Unicode scalar values.
pub const MAX_SSH_COMMENT_CHARS: usize = 256;
/// Maximum SSH Agent wire frame payload size (256 KiB).
pub const MAX_SSH_AGENT_FRAME_BYTES: usize = 256 * 1024;

// `draft-miller-ssh-agent` message type numbers.
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";
/// RFC 8410 Ed25519 PKCS#8 v1 DER prefix before the 32-byte raw seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Supported SSH key algorithms (ADR-0006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyAlgorithm {
    Ed25519,
    EcdsaP256,
}

impl SshKeyAlgorithm {
    /// Canonical SSH wire algorithm name.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256",
        }
    }

    /// Parses either canonical wire names or short snake-case labels.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "ed25519" | "ssh-ed25519" => Ok(Self::Ed25519),
            "ecdsa_p256" | "ecdsa-p256" | "ecdsa-sha2-nistp256" | "nistp256" => Ok(Self::EcdsaP256),
            _ => Err(Error::InvalidItem(
                "unsupported SSH key algorithm; use ed25519 or ecdsa_p256".into(),
            )),
        }
    }
}

/// An SSH key pair stored inside `Item::ssh_key`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    pub algorithm: SshKeyAlgorithm,
    /// Raw 32-byte private key scalar/seed encoded in base64url without padding.
    pub private_key: String,
    /// Canonical SSH wire public key blob encoded in standard Base64.
    pub public_key_blob: String,
    /// `SHA256:<unpadded-base64>` fingerprint matching `ssh-keygen -lf`.
    pub fingerprint: String,
    /// Optional non-secret label/comment appended to `authorized_keys`.
    #[serde(default)]
    pub comment: String,
    /// Unix timestamp in seconds when created; 0 when unknown.
    #[serde(default)]
    pub created_at: u64,
    /// Forward-compatible fields from newer builds, preserved across edits.
    #[serde(flatten, deserialize_with = "other_fields")]
    pub unknown_fields: BTreeMap<String, Value>,
}

/// Known fields on [`SshKey`] that may not appear in `unknown_fields`.
const SSH_KEY_FIELDS: [&str; 6] = [
    "algorithm",
    "private_key",
    "public_key_blob",
    "fingerprint",
    "comment",
    "created_at",
];

impl Drop for SshKey {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.public_key_blob.zeroize();
        self.fingerprint.zeroize();
        self.comment.zeroize();
        for (mut name, mut value) in std::mem::take(&mut self.unknown_fields) {
            name.zeroize();
            zeroize_value(&mut value);
        }
    }
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SshKey([REDACTED])")
    }
}

/// Non-secret metadata for an SSH key; safe to send across WebView/FFI bridges.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeySummary {
    pub algorithm: SshKeyAlgorithm,
    pub key_type: String,
    /// Full OpenSSH `authorized_keys` line (`<key_type> <base64>[ <comment>]`).
    pub public_key: String,
    pub fingerprint: String,
    pub comment: String,
    pub created_at: u64,
}

impl fmt::Debug for SshKeySummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeySummary")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Non-secret SSH key descriptor owned by one unlocked vault item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSshKey {
    pub item_id: String,
    pub title: String,
    pub summary: SshKeySummary,
    pub key_blob: Vec<u8>,
}

/// Human-readable classification of an `SSH_AGENTC_SIGN_REQUEST` data payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshSignContext {
    /// Standard RFC 4252 `SSH_MSG_USERAUTH_REQUEST` (`ssh`, `git push`, `scp`).
    UserAuth { username: String },
    /// OpenSSH `SSHSIG` signature (`git commit -S`, `ssh-keygen -Y sign`).
    SshSig { namespace: String },
    /// Unrecognized raw payload; approval UI warns the owner.
    Unknown,
}

/// Decoded `draft-miller-ssh-agent` client request (strict read/sign subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshAgentRequest {
    RequestIdentities,
    SignRequest {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    Unsupported(u8),
}

/// Public identity entry returned in `SSH_AGENT_IDENTITIES_ANSWER`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshAgentIdentity {
    pub key_blob: Vec<u8>,
    pub comment: String,
}

/// Encodable `draft-miller-ssh-agent` server response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshAgentResponse {
    Failure,
    IdentitiesAnswer(Vec<SshAgentIdentity>),
    SignResponse(Vec<u8>),
}

impl SshKey {
    /// Generates a new SSH key pair inside Rust using the OS CSPRNG.
    pub fn generate(algorithm: SshKeyAlgorithm, comment: &str, created_at: u64) -> Result<Self> {
        let comment = sanitize_comment(comment);
        match algorithm {
            SshKeyAlgorithm::Ed25519 => {
                let seed = Zeroizing::new(crate::crypto::random_array::<32>());
                Self::from_ed25519_seed(&seed, comment, created_at)
            }
            SshKeyAlgorithm::EcdsaP256 => {
                // Rejection-sample a valid non-zero P-256 scalar from OS CSPRNG.
                for _ in 0..64 {
                    let scalar = Zeroizing::new(crate::crypto::random_array::<32>());
                    if P256SecretKey::from_slice(&*scalar).is_ok() {
                        return Self::from_p256_scalar(&scalar, comment, created_at);
                    }
                }
                Err(Error::Crypto)
            }
        }
    }

    /// Imports an unencrypted OpenSSH private key PEM (`openssh-key-v1`) or
    /// unencrypted PKCS#8 PEM (`Ed25519` or `P-256`).
    pub fn import_private_key_pem(
        pem: &str,
        comment_override: Option<&str>,
        created_at: u64,
    ) -> Result<Self> {
        Self::import_private_key_pem_with_passphrase(pem, None, comment_override, created_at)
    }

    /// Imports an OpenSSH private key PEM (`openssh-key-v1`, unencrypted or
    /// passphrase-protected with `bcrypt` + `aes256-ctr` /
    /// `aes256-gcm@openssh.com` / `chacha20-poly1305@openssh.com`) or an
    /// unencrypted PKCS#8 PEM (`Ed25519` or `P-256`).
    pub fn import_private_key_pem_with_passphrase(
        pem: &str,
        passphrase: Option<&str>,
        comment_override: Option<&str>,
        created_at: u64,
    ) -> Result<Self> {
        if pem.len() > MAX_SSH_KEY_PEM_BYTES {
            return Err(Error::InvalidItem(
                "SSH private key file exceeds the 64 KiB limit".into(),
            ));
        }
        let trimmed = pem.trim();
        if let Some(body) = extract_pem_block(trimmed, "OPENSSH PRIVATE KEY") {
            let der = decode_pem_base64(body)?;
            return parse_openssh_v1_private_key(&der, passphrase, comment_override, created_at);
        }
        if let Some(body) = extract_pem_block(trimmed, "PRIVATE KEY") {
            let der = decode_pem_base64(body)?;
            return parse_pkcs8_private_key(&der, comment_override.unwrap_or(""), created_at);
        }
        if trimmed.contains("ENCRYPTED PRIVATE KEY") {
            return Err(Error::InvalidItem(
                "passphrase-encrypted PKCS#8 PEM keys are not supported; convert to OpenSSH format (`ssh-keygen -p -o`) or generate a new key inside Open Secret Manager".into(),
            ));
        }
        Err(Error::InvalidItem(
            "expected an OpenSSH (OPENSSH PRIVATE KEY) or unencrypted PKCS#8 (PRIVATE KEY) private key".into(),
        ))
    }

    /// Inspects a PEM private key header without decrypting it and returns
    /// `true` when it is a supported passphrase-protected `openssh-key-v1` key.
    pub fn private_key_pem_needs_passphrase(pem: &str) -> Result<bool> {
        if pem.len() > MAX_SSH_KEY_PEM_BYTES {
            return Err(Error::InvalidItem(
                "SSH private key file exceeds the 64 KiB limit".into(),
            ));
        }
        let trimmed = pem.trim();
        if let Some(body) = extract_pem_block(trimmed, "OPENSSH PRIVATE KEY") {
            let der = decode_pem_base64(body)?;
            let Some(rest) = der.strip_prefix(OPENSSH_KEY_V1_MAGIC) else {
                return Err(Error::InvalidItem(
                    "invalid OpenSSH private key header".into(),
                ));
            };
            let mut r = WireReader::new(rest);
            let cipher = r.read_string()?;
            let kdf = r.read_string()?;
            let kdf_options = r.read_string()?;
            let num_keys = r.read_u32()?;
            if num_keys != 1 {
                return Err(Error::InvalidItem(
                    "OpenSSH key file must contain exactly one key".into(),
                ));
            }
            let _outer_pub_blob = r.read_string()?;
            let _priv_block = r.read_string()?;
            if cipher == b"none" && kdf == b"none" {
                if !r.is_empty() {
                    return Err(Error::InvalidItem(
                        "unexpected trailing data in OpenSSH private key".into(),
                    ));
                }
                return Ok(false);
            }
            if kdf != b"bcrypt" {
                return Err(Error::InvalidItem(
                    "unsupported OpenSSH key KDF; only bcrypt is supported".into(),
                ));
            }
            let parsed_cipher = OpenSshCipher::parse(cipher)?;
            let _ = parse_bcrypt_options(kdf_options)?;
            if r.remaining().len() != parsed_cipher.auth_tag_len() {
                return Err(Error::InvalidItem(
                    "unexpected trailing data in OpenSSH private key".into(),
                ));
            }
            return Ok(true);
        }
        if extract_pem_block(trimmed, "PRIVATE KEY").is_some() {
            return Ok(false);
        }
        if trimmed.contains("ENCRYPTED PRIVATE KEY") {
            return Err(Error::InvalidItem(
                "passphrase-encrypted PKCS#8 PEM keys are not supported; convert to OpenSSH format (`ssh-keygen -p -o`) or generate a new key inside Open Secret Manager".into(),
            ));
        }
        Err(Error::InvalidItem(
            "expected an OpenSSH (OPENSSH PRIVATE KEY) or unencrypted PKCS#8 (PRIVATE KEY) private key".into(),
        ))
    }

    /// Validates structural bounds and key consistency before writing to a vault.
    pub(crate) fn validate(&self) -> Result<()> {
        if self
            .unknown_fields
            .keys()
            .any(|name| SSH_KEY_FIELDS.contains(&name.as_str()))
        {
            return Err(Error::InvalidItem(
                "an unknown SSH key field collides with a known field".into(),
            ));
        }
        if self.comment.chars().count() > MAX_SSH_COMMENT_CHARS
            || self.comment.chars().any(|c| c.is_control())
        {
            return Err(Error::InvalidItem("SSH key comment is invalid".into()));
        }
        let raw_key = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(&self.private_key)
                .map_err(|_| Error::InvalidItem("SSH private key encoding is invalid".into()))?,
        );
        if raw_key.len() != 32 {
            return Err(Error::InvalidItem(
                "SSH private key must be 32 bytes".into(),
            ));
        }
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&raw_key);
        let derived = match self.algorithm {
            SshKeyAlgorithm::Ed25519 => {
                Self::from_ed25519_seed(&scalar, self.comment.clone(), self.created_at)?
            }
            SshKeyAlgorithm::EcdsaP256 => {
                Self::from_p256_scalar(&scalar, self.comment.clone(), self.created_at)?
            }
        };
        if derived.public_key_blob != self.public_key_blob
            || derived.fingerprint != self.fingerprint
        {
            return Err(Error::InvalidItem(
                "SSH public key blob or fingerprint does not match private key".into(),
            ));
        }
        Ok(())
    }

    /// Non-secret summary for UI / mobile / WASM display.
    pub fn summary(&self) -> SshKeySummary {
        let key_type = self.algorithm.wire_name().to_owned();
        let public_key = if self.comment.is_empty() {
            format!("{key_type} {}", self.public_key_blob)
        } else {
            format!("{key_type} {} {}", self.public_key_blob, self.comment)
        };
        SshKeySummary {
            algorithm: self.algorithm,
            key_type,
            public_key,
            fingerprint: self.fingerprint.clone(),
            comment: self.comment.clone(),
            created_at: self.created_at,
        }
    }

    /// Returns the raw SSH wire public key blob bytes.
    pub fn public_key_wire_blob(&self) -> Result<Vec<u8>> {
        Base64::decode_vec(&self.public_key_blob)
            .map_err(|_| Error::InvalidItem("SSH public key blob encoding is invalid".into()))
    }

    /// Signs `data` and returns the canonical SSH wire signature blob for
    /// `SSH_AGENT_SIGN_RESPONSE`. Refuses unsupported non-zero signature flags.
    pub fn sign_ssh_wire(&self, data: &[u8], flags: u32) -> Result<Vec<u8>> {
        if flags != 0 {
            return Err(Error::InvalidItem(
                "unsupported SSH agent signature flags".into(),
            ));
        }
        let raw_key = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(&self.private_key)
                .map_err(|_| Error::InvalidItem("SSH private key encoding is invalid".into()))?,
        );
        if raw_key.len() != 32 {
            return Err(Error::Crypto);
        }
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&raw_key);

        match self.algorithm {
            SshKeyAlgorithm::Ed25519 => {
                let signing = Ed25519SigningKey::from_bytes(&scalar);
                let sig = signing.sign(data);
                let mut out = Vec::with_capacity(4 + 11 + 4 + 64);
                write_ssh_string(&mut out, b"ssh-ed25519");
                write_ssh_string(&mut out, &sig.to_bytes());
                Ok(out)
            }
            SshKeyAlgorithm::EcdsaP256 => {
                let secret = P256SecretKey::from_slice(&*scalar).map_err(|_| Error::Crypto)?;
                let signing = P256SigningKey::from(&secret);
                let sig: P256Signature = signing.sign(data);
                let raw = sig.to_bytes();
                let mut rs = Vec::with_capacity(80);
                write_ssh_mpint(&mut rs, &raw[..32]);
                write_ssh_mpint(&mut rs, &raw[32..]);
                let mut out = Vec::with_capacity(4 + 19 + 4 + rs.len());
                write_ssh_string(&mut out, b"ecdsa-sha2-nistp256");
                write_ssh_string(&mut out, &rs);
                Ok(out)
            }
        }
    }

    /// Verifies an SSH wire signature blob produced by [`Self::sign_ssh_wire`].
    pub fn verify_ssh_wire(&self, data: &[u8], sig_blob: &[u8]) -> bool {
        let Ok(pub_blob) = self.public_key_wire_blob() else {
            return false;
        };
        let mut r = WireReader::new(sig_blob);
        let Ok(sig_type) = r.read_string() else {
            return false;
        };
        let Ok(sig_bytes) = r.read_string() else {
            return false;
        };
        if !r.is_empty() {
            return false;
        }
        match self.algorithm {
            SshKeyAlgorithm::Ed25519 => {
                if sig_type != b"ssh-ed25519" {
                    return false;
                }
                let mut pr = WireReader::new(&pub_blob);
                let (Ok(ktype), Ok(pk_bytes)) = (pr.read_string(), pr.read_string()) else {
                    return false;
                };
                if !pr.is_empty() || ktype != b"ssh-ed25519" {
                    return false;
                }
                let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes) else {
                    return false;
                };
                let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
                    return false;
                };
                let Ok(verifying) = Ed25519VerifyingKey::from_bytes(&pk_arr) else {
                    return false;
                };
                let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
                verifying.verify(data, &sig).is_ok()
            }
            SshKeyAlgorithm::EcdsaP256 => {
                if sig_type != b"ecdsa-sha2-nistp256" {
                    return false;
                }
                let mut pr = WireReader::new(&pub_blob);
                let (Ok(ktype), Ok(curve), Ok(q_bytes)) =
                    (pr.read_string(), pr.read_string(), pr.read_string())
                else {
                    return false;
                };
                if !pr.is_empty() || ktype != b"ecdsa-sha2-nistp256" || curve != b"nistp256" {
                    return false;
                }
                let Ok(pub_key) = P256PublicKey::from_sec1_bytes(q_bytes) else {
                    return false;
                };
                let verifying = P256VerifyingKey::from(&pub_key);
                let mut sr = WireReader::new(sig_bytes);
                let (Ok(r_mpint), Ok(s_mpint)) = (sr.read_string(), sr.read_string()) else {
                    return false;
                };
                if !sr.is_empty() {
                    return false;
                }
                let (Some(r32), Some(s32)) = (mpint_to_be_32(r_mpint), mpint_to_be_32(s_mpint))
                else {
                    return false;
                };
                let mut rs = [0u8; 64];
                rs[..32].copy_from_slice(&r32);
                rs[32..].copy_from_slice(&s32);
                let Ok(sig) = P256Signature::from_slice(&rs) else {
                    return false;
                };
                verifying.verify(data, &sig).is_ok()
            }
        }
    }

    fn from_ed25519_seed(seed: &[u8; 32], comment: String, created_at: u64) -> Result<Self> {
        let signing = Ed25519SigningKey::from_bytes(seed);
        let pub_bytes = signing.verifying_key().to_bytes();
        let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
        write_ssh_string(&mut blob, b"ssh-ed25519");
        write_ssh_string(&mut blob, &pub_bytes);
        Ok(Self {
            algorithm: SshKeyAlgorithm::Ed25519,
            private_key: Base64UrlUnpadded::encode_string(seed),
            public_key_blob: Base64::encode_string(&blob),
            fingerprint: ssh_fingerprint(&blob),
            comment,
            created_at,
            unknown_fields: BTreeMap::new(),
        })
    }

    fn from_p256_scalar(scalar: &[u8; 32], comment: String, created_at: u64) -> Result<Self> {
        let secret = P256SecretKey::from_slice(scalar)
            .map_err(|_| Error::InvalidItem("invalid ECDSA P-256 private scalar".into()))?;
        let point = secret.public_key().to_sec1_point(false);
        let q = point.as_bytes();
        if q.len() != 65 || q[0] != 0x04 {
            return Err(Error::Crypto);
        }
        let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + 65);
        write_ssh_string(&mut blob, b"ecdsa-sha2-nistp256");
        write_ssh_string(&mut blob, b"nistp256");
        write_ssh_string(&mut blob, q);
        Ok(Self {
            algorithm: SshKeyAlgorithm::EcdsaP256,
            private_key: Base64UrlUnpadded::encode_string(scalar),
            public_key_blob: Base64::encode_string(&blob),
            fingerprint: ssh_fingerprint(&blob),
            comment,
            created_at,
            unknown_fields: BTreeMap::new(),
        })
    }
}

/// Computes the canonical OpenSSH `SHA256:<unpadded-base64>` fingerprint.
pub fn ssh_fingerprint(public_key_wire_blob: &[u8]) -> String {
    let digest = Sha256::digest(public_key_wire_blob);
    format!("SHA256:{}", Base64Unpadded::encode_string(&digest))
}

/// Classifies an `SSH_AGENTC_SIGN_REQUEST` data buffer for human-readable
/// approval display.
pub fn classify_sign_request(data: &[u8]) -> SshSignContext {
    if data.starts_with(b"SSHSIG") {
        let mut r = WireReader::new(&data[6..]);
        if let (Ok(ns), Ok(_reserved), Ok(hash_alg), Ok(hash_val)) = (
            r.read_string(),
            r.read_string(),
            r.read_string(),
            r.read_string(),
        ) {
            if r.is_empty()
                && !ns.is_empty()
                && ns.len() <= 64
                && !hash_alg.is_empty()
                && !hash_val.is_empty()
                && ns.iter().all(|b| b.is_ascii_graphic())
            {
                let namespace = String::from_utf8_lossy(ns).into_owned();
                return SshSignContext::SshSig { namespace };
            }
        }
        return SshSignContext::Unknown;
    }

    // RFC 4252 §7 publickey userauth signed payload:
    // string(session_id) || byte(50) || string(user) || string("ssh-connection")
    // || string("publickey") || byte(1) || string(alg) || string(pubkey_blob)
    let mut r = WireReader::new(data);
    if let (
        Ok(session_id),
        Ok(msg_type),
        Ok(user),
        Ok(service),
        Ok(method),
        Ok(has_sig),
        Ok(alg),
        Ok(pubkey),
    ) = (
        r.read_string(),
        r.read_u8(),
        r.read_string(),
        r.read_string(),
        r.read_string(),
        r.read_u8(),
        r.read_string(),
        r.read_string(),
    ) {
        if r.is_empty()
            && (16..=128).contains(&session_id.len())
            && msg_type == SSH_MSG_USERAUTH_REQUEST
            && service == b"ssh-connection"
            && method == b"publickey"
            && has_sig == 1
            && !alg.is_empty()
            && !pubkey.is_empty()
        {
            if let Ok(user_str) = std::str::from_utf8(user) {
                let cleaned = sanitize_display_token(user_str, 128);
                if !cleaned.is_empty() {
                    return SshSignContext::UserAuth { username: cleaned };
                }
            }
        }
    }

    SshSignContext::Unknown
}

/// Decodes a single SSH Agent message payload (the bytes *after* the 4-byte
/// big-endian length prefix).
pub fn decode_agent_message(payload: &[u8]) -> Result<SshAgentRequest> {
    if payload.is_empty() || payload.len() > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(Error::InvalidItem("invalid SSH agent frame size".into()));
    }
    let mut r = WireReader::new(payload);
    let opcode = r.read_u8()?;
    match opcode {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if !r.is_empty() {
                return Err(Error::InvalidItem(
                    "unexpected trailing bytes in REQUEST_IDENTITIES".into(),
                ));
            }
            Ok(SshAgentRequest::RequestIdentities)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = r.read_string()?.to_vec();
            let data = r.read_string()?.to_vec();
            let flags = r.read_u32()?;
            if !r.is_empty() {
                return Err(Error::InvalidItem(
                    "unexpected trailing bytes in SIGN_REQUEST".into(),
                ));
            }
            Ok(SshAgentRequest::SignRequest {
                key_blob,
                data,
                flags,
            })
        }
        other => Ok(SshAgentRequest::Unsupported(other)),
    }
}

/// Encodes an SSH Agent response into a length-prefixed wire frame
/// (`u32be length || payload`).
pub fn encode_agent_frame(response: &SshAgentResponse) -> Vec<u8> {
    let mut payload = Vec::new();
    match response {
        SshAgentResponse::Failure => {
            payload.push(SSH_AGENT_FAILURE);
        }
        SshAgentResponse::IdentitiesAnswer(identities) => {
            payload.push(SSH_AGENT_IDENTITIES_ANSWER);
            let count = u32::try_from(identities.len()).unwrap_or(u32::MAX);
            payload.extend_from_slice(&count.to_be_bytes());
            for id in identities {
                write_ssh_string(&mut payload, &id.key_blob);
                write_ssh_string(&mut payload, id.comment.as_bytes());
            }
        }
        SshAgentResponse::SignResponse(signature) => {
            payload.push(SSH_AGENT_SIGN_RESPONSE);
            write_ssh_string(&mut payload, signature);
        }
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn sanitize_comment(raw: &str) -> String {
    sanitize_display_token(raw, MAX_SSH_COMMENT_CHARS)
}

fn sanitize_display_token(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .take(max_chars)
        .collect()
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn extract_pem_block<'a>(pem: &'a str, label: &str) -> Option<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let after_begin = pem.split_once(&begin)?.1;
    let (body, _) = after_begin.split_once(&end)?;
    Some(body)
}

fn decode_pem_base64(body: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut compact = Zeroizing::new(String::with_capacity(body.len()));
    for b in body.bytes() {
        if !b.is_ascii_whitespace() {
            compact.push(b as char);
        }
    }
    let decoded = Base64::decode_vec(&compact)
        .map_err(|_| Error::InvalidItem("SSH private key Base64 could not be decoded".into()))?;
    Ok(Zeroizing::new(decoded))
}

fn parse_openssh_v1_private_key(
    bytes: &[u8],
    passphrase: Option<&str>,
    comment_override: Option<&str>,
    created_at: u64,
) -> Result<SshKey> {
    let Some(rest) = bytes.strip_prefix(OPENSSH_KEY_V1_MAGIC) else {
        return Err(Error::InvalidItem(
            "invalid OpenSSH private key header".into(),
        ));
    };
    let mut r = WireReader::new(rest);
    let cipher = r.read_string()?;
    let kdf = r.read_string()?;
    let kdf_options = r.read_string()?;
    let num_keys = r.read_u32()?;
    if num_keys != 1 {
        return Err(Error::InvalidItem(
            "OpenSSH key file must contain exactly one key".into(),
        ));
    }
    let outer_pub_blob = r.read_string()?;
    let raw_priv_block = r.read_string()?;

    let encrypted = cipher != b"none" || kdf != b"none";
    let decrypted_buf: Option<Zeroizing<Vec<u8>>> = if !encrypted {
        if !r.is_empty() {
            return Err(Error::InvalidItem(
                "unexpected trailing data in OpenSSH private key".into(),
            ));
        }
        None
    } else {
        if kdf != b"bcrypt" {
            return Err(Error::InvalidItem(
                "unsupported OpenSSH key KDF; only bcrypt is supported".into(),
            ));
        }
        let parsed_cipher = OpenSshCipher::parse(cipher)?;
        let (salt, rounds) = parse_bcrypt_options(kdf_options)?;
        let tail_tag = r.remaining();
        if tail_tag.len() != parsed_cipher.auth_tag_len() {
            return Err(Error::InvalidItem(
                "unexpected trailing data in OpenSSH private key".into(),
            ));
        }
        let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            Error::InvalidItem("this SSH private key requires a passphrase".into())
        })?;
        Some(decrypt_openssh_private_block(
            parsed_cipher,
            salt,
            rounds,
            raw_priv_block,
            tail_tag,
            pass.as_bytes(),
        )?)
    };
    let priv_block: &[u8] = decrypted_buf
        .as_deref()
        .map_or(raw_priv_block, Vec::as_slice);

    let mut pr = WireReader::new(priv_block);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return Err(Error::InvalidItem(if encrypted {
            "could not decrypt SSH private key; check the passphrase and try again".into()
        } else {
            "OpenSSH private key check bytes did not match".into()
        }));
    }
    let key_type = pr.read_string()?;
    let key = match key_type {
        b"ssh-ed25519" => {
            let pk = pr.read_string()?;
            let sk = pr.read_string()?;
            let embedded_comment = pr.read_string()?;
            verify_openssh_padding(pr.remaining())?;
            if pk.len() != 32 || sk.len() != 64 || &sk[32..] != pk {
                return Err(Error::InvalidItem(
                    "malformed Ed25519 OpenSSH private key".into(),
                ));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&sk[..32]);
            let comment = chosen_comment(comment_override, embedded_comment);
            SshKey::from_ed25519_seed(&seed, comment, created_at)?
        }
        b"ecdsa-sha2-nistp256" => {
            let curve = pr.read_string()?;
            let q = pr.read_string()?;
            let d = pr.read_string()?;
            let embedded_comment = pr.read_string()?;
            verify_openssh_padding(pr.remaining())?;
            if curve != b"nistp256" || q.len() != 65 {
                return Err(Error::InvalidItem(
                    "malformed ECDSA P-256 OpenSSH private key".into(),
                ));
            }
            let Some(scalar) = mpint_to_be_32(d) else {
                return Err(Error::InvalidItem(
                    "malformed ECDSA P-256 private scalar".into(),
                ));
            };
            let scalar = Zeroizing::new(scalar);
            let comment = chosen_comment(comment_override, embedded_comment);
            let key = SshKey::from_p256_scalar(&scalar, comment, created_at)?;
            let derived_blob = key.public_key_wire_blob()?;
            let mut dpr = WireReader::new(&derived_blob);
            let _ = dpr.read_string()?;
            let _ = dpr.read_string()?;
            let derived_q = dpr.read_string()?;
            if derived_q != q {
                return Err(Error::InvalidItem(
                    "ECDSA P-256 public point does not match private key".into(),
                ));
            }
            key
        }
        _ => {
            return Err(Error::InvalidItem(
                "unsupported SSH key type; Open Secret Manager supports ssh-ed25519 and ecdsa-sha2-nistp256 keys".into(),
            ));
        }
    };

    if key.public_key_wire_blob()? != outer_pub_blob {
        return Err(Error::InvalidItem(
            "OpenSSH public key header does not match private key".into(),
        ));
    }
    Ok(key)
}

fn parse_pkcs8_private_key(der: &[u8], comment: &str, created_at: u64) -> Result<SshKey> {
    let comment = sanitize_comment(comment);
    if der.len() == 48 && der[..16] == ED25519_PKCS8_V1_PREFIX {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&der[16..]);
        return SshKey::from_ed25519_seed(&seed, comment, created_at);
    }
    if let Ok(secret) = P256SecretKey::from_pkcs8_der(der) {
        let bytes = Zeroizing::new(secret.to_bytes());
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&bytes[..]);
        return SshKey::from_p256_scalar(&scalar, comment, created_at);
    }
    Err(Error::InvalidItem(
        "unsupported PKCS#8 SSH private key; Open Secret Manager supports Ed25519 and ECDSA P-256"
            .into(),
    ))
}

fn chosen_comment(override_comment: Option<&str>, embedded: &[u8]) -> String {
    if let Some(comment) = override_comment {
        let trimmed = sanitize_comment(comment);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    sanitize_comment(&String::from_utf8_lossy(embedded))
}

fn verify_openssh_padding(pad: &[u8]) -> Result<()> {
    if pad.len() > 16 {
        return Err(Error::InvalidItem(
            "invalid OpenSSH private key padding".into(),
        ));
    }
    for (idx, &byte) in pad.iter().enumerate() {
        if usize::from(byte) != idx + 1 {
            return Err(Error::InvalidItem(
                "invalid OpenSSH private key padding".into(),
            ));
        }
    }
    Ok(())
}

fn write_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("SSH string fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn write_ssh_mpint(out: &mut Vec<u8>, big_endian_unsigned: &[u8]) {
    let stripped = match big_endian_unsigned.iter().position(|&b| b != 0) {
        Some(pos) => &big_endian_unsigned[pos..],
        None => &[],
    };
    if stripped.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
    } else if stripped[0] & 0x80 != 0 {
        let len = u32::try_from(stripped.len() + 1).expect("mpint fits u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.push(0);
        out.extend_from_slice(stripped);
    } else {
        write_ssh_string(out, stripped);
    }
}

fn mpint_to_be_32(mpint: &[u8]) -> Option<[u8; 32]> {
    if mpint.is_empty() || (mpint[0] & 0x80 != 0) {
        return None;
    }
    let stripped = if mpint[0] == 0 { &mpint[1..] } else { mpint };
    if stripped.is_empty() || stripped.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Some(out)
}

struct WireReader<'a> {
    buf: &'a [u8],
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    fn read_u8(&mut self) -> Result<u8> {
        let (&first, rest) = self
            .buf
            .split_first()
            .ok_or_else(|| Error::InvalidItem("truncated SSH wire data".into()))?;
        self.buf = rest;
        Ok(first)
    }

    fn read_u32(&mut self) -> Result<u32> {
        if self.buf.len() < 4 {
            return Err(Error::InvalidItem("truncated SSH wire integer".into()));
        }
        let (head, rest) = self.buf.split_at(4);
        self.buf = rest;
        Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    fn read_string(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if len > self.buf.len() {
            return Err(Error::InvalidItem("truncated SSH wire string".into()));
        }
        let (head, rest) = self.buf.split_at(len);
        self.buf = rest;
        Ok(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_openssh_v1_ed25519_pem(seed: &[u8; 32], comment: &str) -> String {
        let signing = Ed25519SigningKey::from_bytes(seed);
        let pk = signing.verifying_key().to_bytes();
        let mut pub_blob = Vec::new();
        write_ssh_string(&mut pub_blob, b"ssh-ed25519");
        write_ssh_string(&mut pub_blob, &pk);

        let mut priv_block = Vec::new();
        priv_block.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        priv_block.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        write_ssh_string(&mut priv_block, b"ssh-ed25519");
        write_ssh_string(&mut priv_block, &pk);
        let mut sk64 = Vec::with_capacity(64);
        sk64.extend_from_slice(seed);
        sk64.extend_from_slice(&pk);
        write_ssh_string(&mut priv_block, &sk64);
        write_ssh_string(&mut priv_block, comment.as_bytes());
        let pad_len = (8 - (priv_block.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_block.push(i as u8);
        }

        let mut raw = Vec::new();
        raw.extend_from_slice(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut raw, b"none");
        write_ssh_string(&mut raw, b"none");
        write_ssh_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut raw, &pub_blob);
        write_ssh_string(&mut raw, &priv_block);

        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(&raw)
        )
    }

    #[test]
    fn generate_sign_verify_and_redact_ed25519_and_ecdsa_p256() {
        for alg in [SshKeyAlgorithm::Ed25519, SshKeyAlgorithm::EcdsaP256] {
            let key = SshKey::generate(alg, "dev@workstation", 1_765_000_000).unwrap();
            key.validate().unwrap();
            let summary = key.summary();
            assert_eq!(summary.key_type, alg.wire_name());
            assert!(summary.public_key.starts_with(alg.wire_name()));
            assert!(summary.public_key.ends_with(" dev@workstation"));
            assert!(summary.fingerprint.starts_with("SHA256:"));
            assert_eq!(format!("{key:?}"), "SshKey([REDACTED])");

            let msg = b"hello ssh agent";
            let sig = key.sign_ssh_wire(msg, 0).unwrap();
            assert!(key.verify_ssh_wire(msg, &sig));
            assert!(!key.verify_ssh_wire(b"tampered", &sig));
            // Non-zero flags refused.
            assert!(key.sign_ssh_wire(msg, 4).is_err());
        }
    }

    #[test]
    fn import_unencrypted_openssh_and_pkcs8_and_refuse_passphrase_protected() {
        let seed = [0x42u8; 32];
        let pem = build_openssh_v1_ed25519_pem(&seed, "laptop@example");
        let imported = SshKey::import_private_key_pem(&pem, None, 100).unwrap();
        imported.validate().unwrap();
        assert_eq!(imported.algorithm, SshKeyAlgorithm::Ed25519);
        assert_eq!(imported.comment, "laptop@example");
        let sig = imported.sign_ssh_wire(b"payload", 0).unwrap();
        assert!(imported.verify_ssh_wire(b"payload", &sig));

        // PKCS#8 Ed25519 import.
        let mut der = Vec::from(ED25519_PKCS8_V1_PREFIX);
        der.extend_from_slice(&seed);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&der)
        );
        let imported_pkcs8 =
            SshKey::import_private_key_pem(&pkcs8_pem, Some("pkcs8"), 200).unwrap();
        assert_eq!(imported_pkcs8.fingerprint, imported.fingerprint);
        assert_eq!(imported_pkcs8.comment, "pkcs8");

        // Passphrase-encrypted OpenSSH key without a passphrase is refused with clear error.
        let mut kdf_opts = Vec::new();
        write_ssh_string(&mut kdf_opts, &[0x22u8; 16]);
        kdf_opts.extend_from_slice(&4u32.to_be_bytes());
        let mut enc = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut enc, b"aes256-ctr");
        write_ssh_string(&mut enc, b"bcrypt");
        write_ssh_string(&mut enc, &kdf_opts);
        enc.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut enc, b"");
        write_ssh_string(&mut enc, &[0u8; 16]);
        let enc_pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(&enc)
        );
        let err = SshKey::import_private_key_pem(&enc_pem, None, 0).unwrap_err();
        assert!(err.to_string().contains("passphrase"));
    }

    #[test]
    fn classify_sign_request_distinguishes_userauth_sshsig_and_unknown() {
        // SSHSIG payload
        let mut sshsig = Vec::from(&b"SSHSIG"[..]);
        write_ssh_string(&mut sshsig, b"git");
        write_ssh_string(&mut sshsig, b"");
        write_ssh_string(&mut sshsig, b"sha512");
        write_ssh_string(&mut sshsig, &[0xAB; 64]);
        assert_eq!(
            classify_sign_request(&sshsig),
            SshSignContext::SshSig {
                namespace: "git".into()
            }
        );

        // RFC 4252 userauth payload
        let mut auth = Vec::new();
        write_ssh_string(&mut auth, &[0x11; 32]);
        auth.push(SSH_MSG_USERAUTH_REQUEST);
        write_ssh_string(&mut auth, b"git");
        write_ssh_string(&mut auth, b"ssh-connection");
        write_ssh_string(&mut auth, b"publickey");
        auth.push(1);
        write_ssh_string(&mut auth, b"ssh-ed25519");
        write_ssh_string(&mut auth, &[0x22; 51]);
        assert_eq!(
            classify_sign_request(&auth),
            SshSignContext::UserAuth {
                username: "git".into()
            }
        );

        // Arbitrary payload -> Unknown
        assert_eq!(
            classify_sign_request(b"arbitrary-bytes"),
            SshSignContext::Unknown
        );
    }

    #[test]
    fn agent_wire_encode_decode_round_trips() {
        assert_eq!(
            decode_agent_message(&[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap(),
            SshAgentRequest::RequestIdentities
        );
        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut sign_req, b"keyblob");
        write_ssh_string(&mut sign_req, b"payload");
        sign_req.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_agent_message(&sign_req).unwrap(),
            SshAgentRequest::SignRequest {
                key_blob: b"keyblob".to_vec(),
                data: b"payload".to_vec(),
                flags: 0,
            }
        );
        assert_eq!(
            decode_agent_message(&[17, 1, 2]).unwrap(),
            SshAgentRequest::Unsupported(17)
        );
        assert!(decode_agent_message(&[]).is_err());

        let fail_frame = encode_agent_frame(&SshAgentResponse::Failure);
        assert_eq!(fail_frame, vec![0, 0, 0, 1, SSH_AGENT_FAILURE]);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn vault_ssh_key_round_trip_copy_and_locked_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = crate::Vault::create(dir.path().join("v1.sqlite3"), "pass-1")
            .unwrap()
            .0;
        let mut dest = crate::Vault::create(dir.path().join("v2.sqlite3"), "pass-2")
            .unwrap()
            .0;

        // Item without ssh_key omits "ssh_key" in JSON (backward compatibility).
        let plain = crate::Item::new("Plain");
        let plain_json = serde_json::to_string(&plain).unwrap();
        assert!(!plain_json.contains("ssh_key"));

        let key = SshKey::generate(SshKeyAlgorithm::Ed25519, "dev@box", 1_765_000_000).unwrap();
        let blob = key.public_key_wire_blob().unwrap();
        let mut item = crate::Item::new("GitHub SSH");
        item.kind = crate::ItemKind::SecureNote;
        item.ssh_key = Some(key.clone());

        let mut without = item.clone();
        without.ssh_key = None;
        assert_eq!(item.changed_from(&without), vec!["SSH key"]);

        let info = vault.put(item).unwrap();
        let summaries = vault.list().unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].has_ssh_key);

        let keys = vault.list_ssh_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].item_id, info.item_id);
        assert_eq!(keys[0].key_blob, blob);

        let sig = vault
            .sign_ssh_key(&info.item_id, &blob, b"commit-hash", 0)
            .unwrap();
        assert!(key.verify_ssh_wire(b"commit-hash", &sig));
        assert!(vault
            .sign_ssh_key(&info.item_id, b"wrong-blob", b"commit-hash", 0)
            .is_err());

        // Copy to another vault carries ssh_key intact.
        let copied = vault.copy_item_to(&info.item_id, &mut dest).unwrap();
        let dest_keys = dest.list_ssh_keys().unwrap();
        assert_eq!(dest_keys.len(), 1);
        assert_eq!(dest_keys[0].item_id, copied.item_id);
        assert_eq!(dest_keys[0].summary.fingerprint, key.fingerprint);

        // Locking fails closed.
        vault.lock();
        assert!(matches!(vault.list_ssh_keys(), Err(Error::Locked)));
        assert!(matches!(
            vault.sign_ssh_key(&info.item_id, &blob, b"x", 0),
            Err(Error::Locked)
        ));
    }

    fn build_openssh_v1_ecdsa_p256_pem(
        scalar: &[u8; 32],
        comment: &str,
        curve_override: Option<&[u8]>,
        point_override: Option<&[u8]>,
        outer_pub_override: Option<&[u8]>,
        bad_check: bool,
        trailing: &[u8],
    ) -> String {
        let secret = P256SecretKey::from_slice(scalar).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let q = point_override.unwrap_or_else(|| point.as_bytes());
        let curve = curve_override.unwrap_or(b"nistp256");

        let mut pub_blob = Vec::new();
        write_ssh_string(&mut pub_blob, b"ecdsa-sha2-nistp256");
        write_ssh_string(&mut pub_blob, b"nistp256");
        write_ssh_string(&mut pub_blob, point.as_bytes());
        let outer = outer_pub_override.unwrap_or(&pub_blob);

        let mut priv_block = Vec::new();
        priv_block.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        priv_block.extend_from_slice(
            &(if bad_check {
                0xDEAD_BEEFu32
            } else {
                0xCAFE_BABEu32
            })
            .to_be_bytes(),
        );
        write_ssh_string(&mut priv_block, b"ecdsa-sha2-nistp256");
        write_ssh_string(&mut priv_block, curve);
        write_ssh_string(&mut priv_block, q);
        write_ssh_mpint(&mut priv_block, scalar);
        write_ssh_string(&mut priv_block, comment.as_bytes());
        let pad_len = (8 - (priv_block.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_block.push(i as u8);
        }

        let mut raw = Vec::new();
        raw.extend_from_slice(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut raw, b"none");
        write_ssh_string(&mut raw, b"none");
        write_ssh_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut raw, outer);
        write_ssh_string(&mut raw, &priv_block);
        raw.extend_from_slice(trailing);

        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(&raw)
        )
    }

    #[test]
    fn algorithm_parse_summary_debug_and_drop_unknown_fields() {
        assert_eq!(
            SshKeyAlgorithm::parse("  ed25519 ").unwrap(),
            SshKeyAlgorithm::Ed25519
        );
        assert_eq!(
            SshKeyAlgorithm::parse("ssh-ed25519").unwrap(),
            SshKeyAlgorithm::Ed25519
        );
        for alias in [
            "ecdsa_p256",
            "ecdsa-p256",
            "ecdsa-sha2-nistp256",
            "nistp256",
        ] {
            assert_eq!(
                SshKeyAlgorithm::parse(alias).unwrap(),
                SshKeyAlgorithm::EcdsaP256
            );
        }
        assert!(SshKeyAlgorithm::parse("ssh-rsa").is_err());

        // Empty comment omits trailing space in authorized_keys line.
        let mut key = SshKey::generate(SshKeyAlgorithm::Ed25519, "", 42).unwrap();
        let summary = key.summary();
        assert_eq!(
            summary.public_key,
            format!("ssh-ed25519 {}", key.public_key_blob)
        );
        let dbg = format!("{summary:?}");
        assert!(dbg.contains("SshKeySummary"));
        assert!(dbg.contains(&summary.fingerprint));

        // Populate unknown_fields to exercise zeroize Drop loop.
        key.unknown_fields
            .insert("future_field".into(), Value::String("future_val".into()));
        drop(key);
    }

    #[test]
    fn ssh_key_validate_and_sign_error_branches() {
        let valid = SshKey::generate(SshKeyAlgorithm::Ed25519, "ok", 10).unwrap();

        // Unknown field colliding with known field name.
        let mut colliding = valid.clone();
        colliding
            .unknown_fields
            .insert("algorithm".into(), Value::String("ed25519".into()));
        assert!(colliding.validate().is_err());

        // Comment too long or containing control char.
        let mut long_comment = valid.clone();
        long_comment.comment = "a".repeat(MAX_SSH_COMMENT_CHARS + 1);
        assert!(long_comment.validate().is_err());
        let mut ctrl_comment = valid.clone();
        ctrl_comment.comment = "bad\nline".into();
        assert!(ctrl_comment.validate().is_err());

        // Invalid base64url / wrong private key byte length.
        let mut bad_b64 = valid.clone();
        bad_b64.private_key = "!!!not-b64!!!".into();
        assert!(bad_b64.validate().is_err());
        assert!(bad_b64.sign_ssh_wire(b"msg", 0).is_err());

        let mut short_sk = valid.clone();
        short_sk.private_key = Base64UrlUnpadded::encode_string(&[0x11; 16]);
        assert!(short_sk.validate().is_err());
        assert!(matches!(
            short_sk.sign_ssh_wire(b"msg", 0),
            Err(Error::Crypto)
        ));

        // Mismatched public key blob and fingerprint.
        let mut wrong_fp = valid.clone();
        wrong_fp.fingerprint = "SHA256:wrong".into();
        assert!(wrong_fp.validate().is_err());

        let mut wrong_pub = valid.clone();
        wrong_pub.public_key_blob = Base64::encode_string(b"wrong");
        assert!(wrong_pub.validate().is_err());
    }

    #[test]
    fn verify_ssh_wire_rejects_malformed_signatures_and_public_blobs() {
        // --- Ed25519 ---
        let ed = SshKey::generate(SshKeyAlgorithm::Ed25519, "ed", 1).unwrap();
        let good_ed_sig = ed.sign_ssh_wire(b"hello", 0).unwrap();
        assert!(ed.verify_ssh_wire(b"hello", &good_ed_sig));

        // Bad public_key_blob base64.
        let mut bad_ed = ed.clone();
        bad_ed.public_key_blob = "!!!".into();
        assert!(!bad_ed.verify_ssh_wire(b"hello", &good_ed_sig));

        // Truncated sig_blob (empty, missing sig_bytes, trailing bytes).
        assert!(!ed.verify_ssh_wire(b"hello", &[]));
        let mut only_type = Vec::new();
        write_ssh_string(&mut only_type, b"ssh-ed25519");
        assert!(!ed.verify_ssh_wire(b"hello", &only_type));
        let mut with_trailing = good_ed_sig.clone();
        with_trailing.push(0);
        assert!(!ed.verify_ssh_wire(b"hello", &with_trailing));

        // Wrong sig_type.
        let mut wrong_sig_type = Vec::new();
        write_ssh_string(&mut wrong_sig_type, b"ssh-rsa");
        write_ssh_string(&mut wrong_sig_type, &[0u8; 64]);
        assert!(!ed.verify_ssh_wire(b"hello", &wrong_sig_type));

        // Wrong sig_bytes length (not 64).
        let mut short_sig = Vec::new();
        write_ssh_string(&mut short_sig, b"ssh-ed25519");
        write_ssh_string(&mut short_sig, &[0u8; 10]);
        assert!(!ed.verify_ssh_wire(b"hello", &short_sig));

        // Malformed Ed25519 public_key_blob cases: truncated, wrong key type, wrong pk length, invalid curve point.
        let mut ed_trunc_pub = ed.clone();
        ed_trunc_pub.public_key_blob = Base64::encode_string(b"\x00\x00\x00\x02hi");
        assert!(!ed_trunc_pub.verify_ssh_wire(b"hello", &good_ed_sig));

        let mut bad_ktype_blob = Vec::new();
        write_ssh_string(&mut bad_ktype_blob, b"ssh-rsa");
        write_ssh_string(&mut bad_ktype_blob, &[0u8; 32]);
        let mut ed_bad_ktype = ed.clone();
        ed_bad_ktype.public_key_blob = Base64::encode_string(&bad_ktype_blob);
        assert!(!ed_bad_ktype.verify_ssh_wire(b"hello", &good_ed_sig));

        let mut short_pk_blob = Vec::new();
        write_ssh_string(&mut short_pk_blob, b"ssh-ed25519");
        write_ssh_string(&mut short_pk_blob, &[0u8; 16]);
        let mut ed_short_pk = ed.clone();
        ed_short_pk.public_key_blob = Base64::encode_string(&short_pk_blob);
        assert!(!ed_short_pk.verify_ssh_wire(b"hello", &good_ed_sig));

        // Y-coordinate 2^255 - 19 + 2 (= 0xff...ed + 2 -> not on Curve25519).
        let mut invalid_ed_pk = [0u8; 32];
        invalid_ed_pk[0] = 0x02;
        invalid_ed_pk[31] = 0x80;
        let mut invalid_point_blob = Vec::new();
        write_ssh_string(&mut invalid_point_blob, b"ssh-ed25519");
        write_ssh_string(&mut invalid_point_blob, &invalid_ed_pk);
        let mut ed_bad_point = ed.clone();
        ed_bad_point.public_key_blob = Base64::encode_string(&invalid_point_blob);
        assert!(!ed_bad_point.verify_ssh_wire(b"hello", &good_ed_sig));

        // --- ECDSA P-256 ---
        let p256_key = SshKey::generate(SshKeyAlgorithm::EcdsaP256, "p256", 2).unwrap();
        let good_p256_sig = p256_key.sign_ssh_wire(b"hello", 0).unwrap();
        assert!(p256_key.verify_ssh_wire(b"hello", &good_p256_sig));

        // Wrong sig_type.
        assert!(!p256_key.verify_ssh_wire(b"hello", &good_ed_sig));

        // Malformed P-256 public_key_blob: truncated, wrong curve, invalid SEC1 point.
        let mut p_trunc = p256_key.clone();
        p_trunc.public_key_blob = Base64::encode_string(b"\x00\x00\x00\x01a");
        assert!(!p_trunc.verify_ssh_wire(b"hello", &good_p256_sig));

        let mut wrong_curve_blob = Vec::new();
        write_ssh_string(&mut wrong_curve_blob, b"ecdsa-sha2-nistp256");
        write_ssh_string(&mut wrong_curve_blob, b"nistp384");
        write_ssh_string(&mut wrong_curve_blob, &[0x04; 65]);
        let mut p_wrong_curve = p256_key.clone();
        p_wrong_curve.public_key_blob = Base64::encode_string(&wrong_curve_blob);
        assert!(!p_wrong_curve.verify_ssh_wire(b"hello", &good_p256_sig));

        let mut bad_sec1_blob = Vec::new();
        write_ssh_string(&mut bad_sec1_blob, b"ecdsa-sha2-nistp256");
        write_ssh_string(&mut bad_sec1_blob, b"nistp256");
        write_ssh_string(&mut bad_sec1_blob, &[0xFF; 65]);
        let mut p_bad_sec1 = p256_key.clone();
        p_bad_sec1.public_key_blob = Base64::encode_string(&bad_sec1_blob);
        assert!(!p_bad_sec1.verify_ssh_wire(b"hello", &good_p256_sig));

        // Malformed inner (r, s) wire encoding: truncated, trailing bytes, invalid mpint, all-zero (r, s).
        let wrap_p256_sig = |inner: &[u8]| {
            let mut out = Vec::new();
            write_ssh_string(&mut out, b"ecdsa-sha2-nistp256");
            write_ssh_string(&mut out, inner);
            out
        };
        assert!(!p256_key.verify_ssh_wire(b"hello", &wrap_p256_sig(b"")));
        let mut rs_trailing = Vec::new();
        write_ssh_mpint(&mut rs_trailing, &[1u8; 32]);
        write_ssh_mpint(&mut rs_trailing, &[2u8; 32]);
        rs_trailing.push(0x99);
        assert!(!p256_key.verify_ssh_wire(b"hello", &wrap_p256_sig(&rs_trailing)));

        let mut rs_neg_mpint = Vec::new();
        write_ssh_string(&mut rs_neg_mpint, &[0x80, 0x01]);
        write_ssh_string(&mut rs_neg_mpint, &[0x01]);
        assert!(!p256_key.verify_ssh_wire(b"hello", &wrap_p256_sig(&rs_neg_mpint)));

        // r = 0xFF..FF (above P-256 curve order n) triggers P256Signature::from_slice error.
        let mut rs_overflow = Vec::new();
        write_ssh_mpint(&mut rs_overflow, &[0xFF; 32]);
        write_ssh_mpint(&mut rs_overflow, &[0xFF; 32]);
        assert!(!p256_key.verify_ssh_wire(b"hello", &wrap_p256_sig(&rs_overflow)));
    }

    #[test]
    fn import_ecdsa_p256_openssh_and_pkcs8_and_error_cases() {
        let scalar = [0x37u8; 32];
        // Valid OpenSSH ECDSA P-256 with comment override & embedded comment.
        let pem =
            build_openssh_v1_ecdsa_p256_pem(&scalar, "embedded@host", None, None, None, false, &[]);
        let imported = SshKey::import_private_key_pem(&pem, None, 123).unwrap();
        imported.validate().unwrap();
        assert_eq!(imported.algorithm, SshKeyAlgorithm::EcdsaP256);
        assert_eq!(imported.comment, "embedded@host");
        let sig = imported.sign_ssh_wire(b"p256-msg", 0).unwrap();
        assert!(imported.verify_ssh_wire(b"p256-msg", &sig));

        let imported_override =
            SshKey::import_private_key_pem(&pem, Some("  override\u{202E}name "), 124).unwrap();
        assert_eq!(imported_override.comment, "overridename");

        // Valid PKCS#8 ECDSA P-256 DER import (RFC 5915/5958).
        let mut p256_pkcs8 = vec![
            0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27,
            0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        ];
        p256_pkcs8.extend_from_slice(&scalar);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&p256_pkcs8)
        );
        let from_pkcs8 =
            SshKey::import_private_key_pem(&pkcs8_pem, Some("pkcs8-p256"), 200).unwrap();
        assert_eq!(from_pkcs8.fingerprint, imported.fingerprint);
        assert_eq!(from_pkcs8.algorithm, SshKeyAlgorithm::EcdsaP256);

        // Unsupported PKCS#8 DER rejected.
        let bad_pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&[0x30, 0x03, 0x02, 0x01, 0x00])
        );
        assert!(SshKey::import_private_key_pem(&bad_pkcs8_pem, None, 0).is_err());

        // Oversized PEM (> 64 KiB).
        let huge = "A".repeat(MAX_SSH_KEY_PEM_BYTES + 1);
        assert!(SshKey::import_private_key_pem(&huge, None, 0).is_err());

        // Encrypted PKCS#8 PEM and unrecognized PEM.
        let enc_pkcs8 =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let err = SshKey::import_private_key_pem(enc_pkcs8, None, 0).unwrap_err();
        assert!(err.to_string().contains("passphrase"));
        assert!(SshKey::import_private_key_pem("not a pem", None, 0).is_err());

        // OpenSSH header/structure error cases.
        let bad_magic_pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(b"not-openssh-key-v1\0")
        );
        assert!(SshKey::import_private_key_pem(&bad_magic_pem, None, 0).is_err());

        // num_keys != 1.
        let mut two_keys = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut two_keys, b"none");
        write_ssh_string(&mut two_keys, b"none");
        write_ssh_string(&mut two_keys, b"");
        two_keys.extend_from_slice(&2u32.to_be_bytes());
        let two_keys_pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(&two_keys)
        );
        assert!(SshKey::import_private_key_pem(&two_keys_pem, None, 0).is_err());

        // Trailing data in OpenSSH private key.
        let trailing_pem =
            build_openssh_v1_ecdsa_p256_pem(&scalar, "c", None, None, None, false, &[0x00]);
        assert!(SshKey::import_private_key_pem(&trailing_pem, None, 0).is_err());

        // Check bytes mismatch.
        let bad_check_pem =
            build_openssh_v1_ecdsa_p256_pem(&scalar, "c", None, None, None, true, &[]);
        assert!(SshKey::import_private_key_pem(&bad_check_pem, None, 0).is_err());

        // ECDSA P-256 wrong curve, mismatched point, mismatched outer pubkey.
        let bad_curve = build_openssh_v1_ecdsa_p256_pem(
            &scalar,
            "c",
            Some(b"nistp384"),
            None,
            None,
            false,
            &[],
        );
        assert!(SshKey::import_private_key_pem(&bad_curve, None, 0).is_err());

        let other_scalar = [0x38u8; 32];
        let other_q = P256SecretKey::from_slice(&other_scalar)
            .unwrap()
            .public_key()
            .to_sec1_point(false);
        let mismatched_q = build_openssh_v1_ecdsa_p256_pem(
            &scalar,
            "c",
            None,
            Some(other_q.as_bytes()),
            None,
            false,
            &[],
        );
        assert!(SshKey::import_private_key_pem(&mismatched_q, None, 0).is_err());

        let mismatched_outer = build_openssh_v1_ecdsa_p256_pem(
            &scalar,
            "c",
            None,
            None,
            Some(b"wrong-outer-pub"),
            false,
            &[],
        );
        assert!(SshKey::import_private_key_pem(&mismatched_outer, None, 0).is_err());

        // Malformed Ed25519 private block (sk != seed || pk) and unsupported key type (ssh-rsa).
        let build_custom_priv = |key_type: &[u8], body: &[u8]| {
            let mut priv_block = Vec::new();
            priv_block.extend_from_slice(&1u32.to_be_bytes());
            priv_block.extend_from_slice(&1u32.to_be_bytes());
            write_ssh_string(&mut priv_block, key_type);
            priv_block.extend_from_slice(body);
            let mut raw = Vec::from(OPENSSH_KEY_V1_MAGIC);
            write_ssh_string(&mut raw, b"none");
            write_ssh_string(&mut raw, b"none");
            write_ssh_string(&mut raw, b"");
            raw.extend_from_slice(&1u32.to_be_bytes());
            write_ssh_string(&mut raw, b"pub");
            write_ssh_string(&mut raw, &priv_block);
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                Base64::encode_string(&raw)
            )
        };
        let mut bad_ed_body = Vec::new();
        write_ssh_string(&mut bad_ed_body, &[1u8; 32]);
        write_ssh_string(&mut bad_ed_body, &[2u8; 64]);
        write_ssh_string(&mut bad_ed_body, b"");
        assert!(SshKey::import_private_key_pem(
            &build_custom_priv(b"ssh-ed25519", &bad_ed_body),
            None,
            0
        )
        .is_err());
        assert!(
            SshKey::import_private_key_pem(&build_custom_priv(b"ssh-rsa", b""), None, 0).is_err()
        );

        // Malformed P-256 scalar mpint (negative byte 0x80).
        let mut bad_d_body = Vec::new();
        write_ssh_string(&mut bad_d_body, b"nistp256");
        write_ssh_string(&mut bad_d_body, other_q.as_bytes());
        write_ssh_string(&mut bad_d_body, &[0x80, 0x01]);
        write_ssh_string(&mut bad_d_body, b"");
        assert!(SshKey::import_private_key_pem(
            &build_custom_priv(b"ecdsa-sha2-nistp256", &bad_d_body),
            None,
            0
        )
        .is_err());
    }

    #[test]
    fn padding_mpint_wire_reader_classify_and_agent_framing_edge_cases() {
        // verify_openssh_padding edge cases.
        assert!(verify_openssh_padding(&[1, 2, 3]).is_ok());
        assert!(verify_openssh_padding(&[1; 17]).is_err());
        assert!(verify_openssh_padding(&[1, 2, 4]).is_err());

        // write_ssh_mpint and mpint_to_be_32 edge cases.
        let mut zero_mp = Vec::new();
        write_ssh_mpint(&mut zero_mp, &[0u8; 32]);
        assert_eq!(zero_mp, vec![0, 0, 0, 0]);
        assert!(mpint_to_be_32(&[]).is_none());
        assert!(mpint_to_be_32(&[0x80, 0x01]).is_none());
        assert!(mpint_to_be_32(&[0x00]).is_none());
        assert!(mpint_to_be_32(&[0x01; 33]).is_none());
        assert_eq!(mpint_to_be_32(&[0x00, 0x80]).unwrap()[31], 0x80);

        // WireReader error cases.
        let mut r = WireReader::new(&[]);
        assert!(r.read_u8().is_err());
        assert!(r.read_u32().is_err());
        let mut r_short = WireReader::new(&[0, 0, 0, 5, 1, 2]);
        assert!(r_short.read_string().is_err());

        // classify_sign_request malformed SSHSIG and UserAuth edge cases.
        assert_eq!(
            classify_sign_request(b"SSHSIG\x00\x00"),
            SshSignContext::Unknown
        );
        let mut bad_ns = Vec::from(&b"SSHSIG"[..]);
        write_ssh_string(&mut bad_ns, b"bad space");
        write_ssh_string(&mut bad_ns, b"");
        write_ssh_string(&mut bad_ns, b"sha512");
        write_ssh_string(&mut bad_ns, &[1; 32]);
        assert_eq!(classify_sign_request(&bad_ns), SshSignContext::Unknown);

        // UserAuth with control-only username -> sanitizes to empty -> Unknown.
        let mut ctrl_auth = Vec::new();
        write_ssh_string(&mut ctrl_auth, &[0x11; 32]);
        ctrl_auth.push(SSH_MSG_USERAUTH_REQUEST);
        write_ssh_string(&mut ctrl_auth, b"\x00\x07");
        write_ssh_string(&mut ctrl_auth, b"ssh-connection");
        write_ssh_string(&mut ctrl_auth, b"publickey");
        ctrl_auth.push(1);
        write_ssh_string(&mut ctrl_auth, b"ssh-ed25519");
        write_ssh_string(&mut ctrl_auth, &[0x22; 51]);
        assert_eq!(classify_sign_request(&ctrl_auth), SshSignContext::Unknown);

        // Agent message decode errors (trailing bytes on REQUEST_IDENTITIES & SIGN_REQUEST).
        assert!(decode_agent_message(&[SSH_AGENTC_REQUEST_IDENTITIES, 0x00]).is_err());
        let mut bad_sign = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut bad_sign, b"k");
        write_ssh_string(&mut bad_sign, b"d");
        bad_sign.extend_from_slice(&0u32.to_be_bytes());
        bad_sign.push(0xFF);
        assert!(decode_agent_message(&bad_sign).is_err());

        // Agent response frame encoding for IdentitiesAnswer & SignResponse.
        let id_frame = encode_agent_frame(&SshAgentResponse::IdentitiesAnswer(vec![
            SshAgentIdentity {
                key_blob: b"blob1".to_vec(),
                comment: "dev@host".into(),
            },
        ]));
        assert_eq!(id_frame[4], SSH_AGENT_IDENTITIES_ANSWER);
        let sig_frame = encode_agent_frame(&SshAgentResponse::SignResponse(b"sigbytes".to_vec()));
        assert_eq!(sig_frame[4], SSH_AGENT_SIGN_RESPONSE);
    }

    #[test]
    fn imports_real_openssh_passphrase_protected_keys_across_all_three_ciphers() {
        const PASS: &str = "correct-horse-battery";
        const VECTORS: &[(&str, SshKeyAlgorithm, &str, &str)] = &[
            (
                "ed25519-aes256-ctr@osm",
                SshKeyAlgorithm::Ed25519,
                "SHA256:wV5N1PkSTTyIINulS5/1LjVA+WUhjrxVTC6olK1yVg4",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDAxHknyP\n\
bGo6G8ywG2fQfXAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIIOeglcQyVWZmyNm\n\
eikHZWKch4iCXaQaNnNWTqNZ0FNwAAAAoLj7OXXVrwgrGCPuVjmC00BYl6EkarhGIAw9O0\n\
YFqJe4RVO0yKw1X8es0qoSJuQwQnYJ9j9RGhBHeROoX/ED/Yk+xR6fkuqCC+JtsXAe7znN\n\
KdQUsq0BIszjkf2YVvoALs+pwL/DoWyf7cj5hPRdyZpBZYawlBJO+z+KD3YTI2GMo6uE+q\n\
tmsawgbs/8tHmr6PriUf6el7yN3tBUvQKCHVE=\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
            (
                "ed25519-aes256-gcm@openssh.com@osm",
                SshKeyAlgorithm::Ed25519,
                "SHA256:Stt/ehQdtDOYsUH4dhRpc2Ihxr3E/K5oc3hEONy0+FM",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA\n\
AAGAAAABDdn0k4xzuQOru+mecqvkrLAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA\n\
IFnKfXAGhMLAh4fw8Zau5ZEkDzdhKrUniRenEpTqsgSPAAAAsByFU1zSon1UaUG4iMyD8u\n\
uOm5sc2pAmqclwo1qypjgf+cJ1qDerAA0IRmp6pEpKrXyjzy7jtzLiPZeLEgLFsgnfZ2Hn\n\
PdhEJL65JI2ltRAeY5l44n7OdtBGU2du0iORNMwohWyzxlPINeW+fwR9y5jmzKmoFehXf5\n\
L/z/luGoN16rB5FxvW0v1Npz4Omspu8W95sTkBS3qZfnjgi08tzw7ZYFtdqTr3bElZGZj1\n\
RyRlFHX/D8SzPpM/KSVFyZ2Iog==\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
            (
                "ed25519-chacha20-poly1305@openssh.com@osm",
                SshKeyAlgorithm::Ed25519,
                "SHA256:rg1r5AmpnZh+3LuSAE0LPPxwYT6bTmTo8ik4+wY4dEs",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAABm\n\
JjcnlwdAAAABgAAAAQIV4xjAhdOgAAqTd6JmhofgAAAAQAAAABAAAAMwAAAAtzc2gtZWQy\n\
NTUxOQAAACD48kINd1/tyes0Ka1LJaymON3oYqRt7Bt/qNebq1HP4gAAALBum8GDa6ip2F\n\
mXL6bi/hzSGHkeRBS0d/ShRDqlF43gSGpmLDeX/Mf/mq1YMU0xXqFn2Q6CzZ3ODQ039549\n\
FJP6zrMMLk3YYvVm6RzlUiC9dNW1nhLgMaIbxNg8ZGpzuVOyDJd82A3BgVx5ABVEtDh+I6\n\
rB3zMkNhQqGzP+GQHKxx8pgpjkvUydev9oYEriyRQzQsrLoF0E7XAYfpOLlkjTXLIoOeYq\n\
lL+6AiSve2pp4ki2dhsp6EsC7tGGhgwtb90=\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
            (
                "ecdsa-aes256-ctr@osm",
                SshKeyAlgorithm::EcdsaP256,
                "SHA256:c0RAZLxPUerM9aovAsCyjpSrwRXzOlpdYlNRmULZ1hc",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDuwvYSp3\n\
3TaK4skMERckxJAAAABAAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlz\n\
dHAyNTYAAABBBJgBzx9WhTUML0cCUFoXHL5swh4+A0jYaML5yoQfOVQl39xyu3pXUgwwIB\n\
nCs0LI7jjd7CfZ16gfrC5Sxxa2qnEAAACwzeAa6a138I1cFb5G8zVlkXkjkPQKGoYRJIAg\n\
Q8B/S6kjxT6hPTeiuWIIjkBJQpCeEhR7TaeobvifSpTlM8HKNWGch58l9BLtg3cukFzPuD\n\
JiDcg5cank3PETlAa1WCSMOe0qmbGeXGyBuei9nXhIT2kRH0DKUynyhIaQPdc4RBm/C5yR\n\
0zqs1xhXN6FcTVxMKXNXX8e87v0Zmv8kunoW8GJ+n0G01M5VtikMwv8VtvA=\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
            (
                "ecdsa-aes256-gcm@openssh.com@osm",
                SshKeyAlgorithm::EcdsaP256,
                "SHA256:7vibSf6eA/YqGGeg1twPxLeeN2YeIcm7mYBlecuarns",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA\n\
AAGAAAABD4s+9wTZqlhS9GB8XbTWXuAAAABAAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlz\n\
dHAyNTYAAAAIbmlzdHAyNTYAAABBBPdVt7NOZadx2wuNzzFvSZB2G77gJY9BIa3LAYHeFD\n\
Jig5rKLPUpl69Q6//KOGngSK3cgakroTDvl1ekpTcelTgAAADARIbmVVFgXnmj3Lo+wArP\n\
JmwxMIp5Fet6ODi2NfpbskG//Zon1XHM+D/H5KDalGrFrdICrUOdhnR53xT8XevnXJbOQ6\n\
s7rDloayfrqTO9uVtAT6DE6IgFfMtyKZQdo5irkgbP+tS8bL3ZRjNuFYK0FRCYgLJ9Mlql\n\
hOzcfw7+A4R31vjGR+zsZu36S5z9OtYz+SdZeTqPZc1iPETxwnyb/oZ4gcm8hUH6DwauIe\n\
X0fUL5dBYKeGSKWZCYOJ2QKLzZDzLkd4xpkw1mn+dtMYluYg==\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
            (
                "ecdsa-chacha20-poly1305@openssh.com@osm",
                SshKeyAlgorithm::EcdsaP256,
                "SHA256:1d1rHCtVjgBgD4YXEuXXUQVu1gqDMgnUuad5WDzCX6E",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAABm\n\
JjcnlwdAAAABgAAAAQkGYD5XuW8/6J9IBJhLML+AAAAAQAAAABAAAAaAAAABNlY2RzYS1z\n\
aGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQTA1som6KoBRzZYoV/Qk7Zl2NpK5COoUU\n\
EJIJhpgB4kvt1WMiegRuTsl+YgD4UNTm4yci271GWszs7oiSnu0FZ3AAAAwKS4c9lSasx7\n\
msomPGVxKQSUc8hRKbzokDpMIBsR/IVVvYNlO71cV7t+RFHPqO96w1jiRN7uH61900Ja4h\n\
EpqF8SlHkTNc9tbQ6dT46y/rthXssfHZWRhZez+Icht8c5s8mV3PjsgGQw3amS1JtjmanT\n\
B777yg685RfT8jrCwxuDR/CY8zKC4Q3EGm2UVrfAwUGEa7rlpogEPWWQ/20hQwUKICEl1/\n\
BUNuMugnlbbvbQJhhyoY8Ma08WnH+S88GxchPFQqmRniV3P0bqdHFYFuc=\n\
-----END OPENSSH PRIVATE KEY-----\n",
            ),
        ];

        for &(expected_comment, expected_alg, expected_fp, pem) in VECTORS {
            assert!(SshKey::private_key_pem_needs_passphrase(pem).unwrap());
            // Missing or wrong passphrase must fail closed without leaking secrets.
            let missing_err = SshKey::import_private_key_pem(pem, None, 100).unwrap_err();
            assert!(missing_err.to_string().contains("passphrase"));
            let wrong_err = SshKey::import_private_key_pem_with_passphrase(
                pem,
                Some("wrong-passphrase"),
                None,
                100,
            )
            .unwrap_err();
            assert!(wrong_err.to_string().contains("decrypt"));
            assert!(!wrong_err.to_string().contains("wrong-passphrase"));

            // Correct passphrase imports exact key matching ssh-keygen -lf fingerprint.
            let imported =
                SshKey::import_private_key_pem_with_passphrase(pem, Some(PASS), None, 555)
                    .expect(expected_comment);
            imported.validate().unwrap();
            assert_eq!(imported.algorithm, expected_alg);
            assert_eq!(imported.fingerprint, expected_fp);
            assert_eq!(imported.comment, expected_comment);
            let sig = imported.sign_ssh_wire(b"openssh-test-payload", 0).unwrap();
            assert!(imported.verify_ssh_wire(b"openssh-test-payload", &sig));

            // Flipping the last byte of decoded DER (ciphertext or AEAD tag) must fail closed.
            let body = extract_pem_block(pem.trim(), "OPENSSH PRIVATE KEY").unwrap();
            let mut tampered = decode_pem_base64(body).unwrap().to_vec();
            let last = tampered.last_mut().unwrap();
            *last ^= 0x01;
            let tampered_pem = format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                Base64::encode_string(&tampered)
            );
            assert!(
                SshKey::import_private_key_pem_with_passphrase(
                    &tampered_pem,
                    Some(PASS),
                    None,
                    555
                )
                .is_err(),
                "tampered key must fail closed: {expected_comment}"
            );
        }

        // Excessive bcrypt rounds (> MAX_BCRYPT_ROUNDS) must be rejected fail-closed before KDF.
        let mut dos_kdf = Vec::new();
        write_ssh_string(&mut dos_kdf, &[0x44u8; 16]);
        dos_kdf.extend_from_slice(&(crate::ssh_kdf::MAX_BCRYPT_ROUNDS + 1).to_be_bytes());
        let mut dos_blob = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut dos_blob, b"aes256-ctr");
        write_ssh_string(&mut dos_blob, b"bcrypt");
        write_ssh_string(&mut dos_blob, &dos_kdf);
        dos_blob.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut dos_blob, &[0x11u8; 51]);
        write_ssh_string(&mut dos_blob, &[0x22u8; 144]);
        let dos_pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            Base64::encode_string(&dos_blob)
        );
        assert!(SshKey::private_key_pem_needs_passphrase(&dos_pem).is_err());
        assert!(
            SshKey::import_private_key_pem_with_passphrase(&dos_pem, Some(PASS), None, 0).is_err()
        );
    }
}
