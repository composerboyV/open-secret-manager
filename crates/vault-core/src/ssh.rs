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
        if pem.len() > MAX_SSH_KEY_PEM_BYTES {
            return Err(Error::InvalidItem(
                "SSH private key file exceeds the 64 KiB limit".into(),
            ));
        }
        let trimmed = pem.trim();
        if let Some(body) = extract_pem_block(trimmed, "OPENSSH PRIVATE KEY") {
            let der = decode_pem_base64(body)?;
            return parse_openssh_v1_private_key(&der, comment_override, created_at);
        }
        if let Some(body) = extract_pem_block(trimmed, "PRIVATE KEY") {
            let der = decode_pem_base64(body)?;
            return parse_pkcs8_private_key(&der, comment_override.unwrap_or(""), created_at);
        }
        if trimmed.contains("ENCRYPTED PRIVATE KEY") {
            return Err(Error::InvalidItem(
                "this SSH private key is encrypted with a passphrase; remove the passphrase first or generate a new key inside Open Secret Manager".into(),
            ));
        }
        Err(Error::InvalidItem(
            "expected an unencrypted OpenSSH (OPENSSH PRIVATE KEY) or PKCS#8 (PRIVATE KEY) private key".into(),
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
    let _kdf_options = r.read_string()?;
    let num_keys = r.read_u32()?;
    if cipher != b"none" || kdf != b"none" {
        return Err(Error::InvalidItem(
            "this SSH private key is protected by a passphrase; remove the passphrase locally first (`ssh-keygen -p`) or generate a new key inside Open Secret Manager".into(),
        ));
    }
    if num_keys != 1 {
        return Err(Error::InvalidItem(
            "OpenSSH key file must contain exactly one key".into(),
        ));
    }
    let outer_pub_blob = r.read_string()?;
    let priv_block = r.read_string()?;
    if !r.is_empty() {
        return Err(Error::InvalidItem(
            "unexpected trailing data in OpenSSH private key".into(),
        ));
    }

    let mut pr = WireReader::new(priv_block);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return Err(Error::InvalidItem(
            "OpenSSH private key check bytes did not match".into(),
        ));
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

        // Passphrase-encrypted OpenSSH key refused with clear error.
        let mut enc = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut enc, b"aes256-ctr");
        write_ssh_string(&mut enc, b"bcrypt");
        write_ssh_string(&mut enc, b"");
        enc.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut enc, b"");
        write_ssh_string(&mut enc, b"");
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
}
