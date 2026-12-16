// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! OpenSSH `bcrypt_pbkdf` and `openssh-key-v1` private-section decryption
//! (Issue #55 / ADR-0006).
//!
//! Supports `aes256-ctr`, `aes256-gcm@openssh.com`, and
//! `chacha20-poly1305@openssh.com` using crates already pinned in `Cargo.lock`
//! (`aes`, `aes-gcm`, `chacha20`, `ctr`, `poly1305`, `sha2`) with zero new
//! external dependencies and `#![forbid(unsafe_code)]`.

use aes::Aes256;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
    ChaCha20,
};
use ctr::Ctr128BE;
use poly1305::{universal_hash::KeyInit as PolyKeyInit, Poly1305};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ssh_kdf_tables::{P_INIT, S_INIT},
    Error, Result,
};

/// Minimum accepted `bcrypt` salt length in bytes.
pub(crate) const MIN_BCRYPT_SALT_BYTES: usize = 8;
/// Maximum accepted `bcrypt` salt length in bytes.
pub(crate) const MAX_BCRYPT_SALT_BYTES: usize = 64;
/// Maximum accepted `bcrypt` KDF rounds (caps CPU work on untrusted key files;
/// OpenSSH defaults to 16 rounds).
pub(crate) const MAX_BCRYPT_ROUNDS: u32 = 4096;

const BCRYPT_CIPHERTEXT: &[u8; 32] = b"OxychromaticBlowfishSwatDynamite";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenSshCipher {
    Aes256Ctr,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl OpenSshCipher {
    pub(crate) fn parse(name: &[u8]) -> Result<Self> {
        match name {
            b"aes256-ctr" => Ok(Self::Aes256Ctr),
            b"aes256-gcm@openssh.com" => Ok(Self::Aes256Gcm),
            b"chacha20-poly1305@openssh.com" => Ok(Self::ChaCha20Poly1305),
            _ => Err(Error::InvalidItem(
                "unsupported OpenSSH private key cipher; supported encrypted ciphers are aes256-ctr, aes256-gcm@openssh.com, and chacha20-poly1305@openssh.com".into(),
            )),
        }
    }

    pub(crate) const fn auth_tag_len(self) -> usize {
        match self {
            Self::Aes256Ctr => 0,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 16,
        }
    }

    const fn block_size(self) -> usize {
        match self {
            Self::Aes256Ctr | Self::Aes256Gcm => 16,
            Self::ChaCha20Poly1305 => 8,
        }
    }
}

struct BlowfishState {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Drop for BlowfishState {
    fn drop(&mut self) {
        self.p.zeroize();
        for box_arr in &mut self.s {
            box_arr.zeroize();
        }
    }
}

impl BlowfishState {
    fn new() -> Self {
        Self {
            p: P_INIT,
            s: S_INIT,
        }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = self.s[0][((x >> 24) & 0xff) as usize];
        let b = self.s[1][((x >> 16) & 0xff) as usize];
        let c = self.s[2][((x >> 8) & 0xff) as usize];
        let d = self.s[3][(x & 0xff) as usize];
        (a.wrapping_add(b) ^ c).wrapping_add(d)
    }

    #[inline]
    fn encipher(&self, mut xl: u32, mut xr: u32) -> (u32, u32) {
        for round in 0..16 {
            xl ^= self.p[round];
            xr ^= self.f(xl);
            core::mem::swap(&mut xl, &mut xr);
        }
        core::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[16];
        xl ^= self.p[17];
        (xl, xr)
    }

    fn expand_state(&mut self, salt: &[u8; 64], key: &[u8; 64]) {
        let mut key_pos = 0usize;
        for p_word in &mut self.p {
            *p_word ^= next_be_u32(key, &mut key_pos);
        }

        let mut salt_pos = 0usize;
        let mut xl = 0u32;
        let mut xr = 0u32;

        for i in (0..18).step_by(2) {
            xl ^= next_be_u32(salt, &mut salt_pos);
            xr ^= next_be_u32(salt, &mut salt_pos);
            (xl, xr) = self.encipher(xl, xr);
            self.p[i] = xl;
            self.p[i + 1] = xr;
        }
        for box_idx in 0..4 {
            for i in (0..256).step_by(2) {
                xl ^= next_be_u32(salt, &mut salt_pos);
                xr ^= next_be_u32(salt, &mut salt_pos);
                (xl, xr) = self.encipher(xl, xr);
                self.s[box_idx][i] = xl;
                self.s[box_idx][i + 1] = xr;
            }
        }
    }

    fn expand0_state(&mut self, data: &[u8; 64]) {
        let mut pos = 0usize;
        for p_word in &mut self.p {
            *p_word ^= next_be_u32(data, &mut pos);
        }

        let mut xl = 0u32;
        let mut xr = 0u32;

        for i in (0..18).step_by(2) {
            (xl, xr) = self.encipher(xl, xr);
            self.p[i] = xl;
            self.p[i + 1] = xr;
        }
        for box_idx in 0..4 {
            for i in (0..256).step_by(2) {
                (xl, xr) = self.encipher(xl, xr);
                self.s[box_idx][i] = xl;
                self.s[box_idx][i + 1] = xr;
            }
        }
    }
}

#[inline]
fn next_be_u32(buf: &[u8; 64], pos: &mut usize) -> u32 {
    let mut word = 0u32;
    for _ in 0..4 {
        word = (word << 8) | u32::from(buf[*pos]);
        *pos += 1;
        if *pos >= buf.len() {
            *pos = 0;
        }
    }
    word
}

fn bcrypt_hash(sha2pass: &[u8; 64], sha2salt: &[u8; 64]) -> [u8; 32] {
    let mut state = BlowfishState::new();
    state.expand_state(sha2salt, sha2pass);
    for _ in 0..64 {
        state.expand0_state(sha2salt);
        state.expand0_state(sha2pass);
    }

    let mut cdata = Zeroizing::new([0u32; 8]);
    for i in 0..8 {
        let off = i * 4;
        cdata[i] = u32::from_be_bytes([
            BCRYPT_CIPHERTEXT[off],
            BCRYPT_CIPHERTEXT[off + 1],
            BCRYPT_CIPHERTEXT[off + 2],
            BCRYPT_CIPHERTEXT[off + 3],
        ]);
    }

    for _ in 0..64 {
        for pair in 0..4 {
            let (xl, xr) = state.encipher(cdata[pair * 2], cdata[pair * 2 + 1]);
            cdata[pair * 2] = xl;
            cdata[pair * 2 + 1] = xr;
        }
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&cdata[i].to_le_bytes());
    }
    out
}

/// OpenBSD `bcrypt_pbkdf` (Blowfish EKS + SHA-512) used by OpenSSH
/// `openssh-key-v1` private keys.
pub(crate) fn bcrypt_pbkdf(pass: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> Result<()> {
    if pass.is_empty() {
        return Err(Error::InvalidItem(
            "this SSH private key requires a passphrase".into(),
        ));
    }
    if !(MIN_BCRYPT_SALT_BYTES..=MAX_BCRYPT_SALT_BYTES).contains(&salt.len()) {
        return Err(Error::InvalidItem(
            "invalid OpenSSH bcrypt salt length".into(),
        ));
    }
    if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
        return Err(Error::InvalidItem(
            "OpenSSH bcrypt rounds out of supported range".into(),
        ));
    }
    if out.is_empty() || out.len() > 128 {
        return Err(Error::InvalidItem("invalid KDF output length".into()));
    }

    let sha2pass: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(pass).into());
    let stride = out.len().div_ceil(32);

    for block in 1..=stride {
        let mut hasher = Sha512::new();
        hasher.update(salt);
        hasher.update((block as u32).to_be_bytes());
        let mut sha2salt: Zeroizing<[u8; 64]> = Zeroizing::new(hasher.finalize().into());

        let mut tmpout = Zeroizing::new(bcrypt_hash(&sha2pass, &sha2salt));
        let mut block_out = Zeroizing::new(*tmpout);

        for _ in 1..rounds {
            let next: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(tmpout.as_ref()).into());
            sha2salt.copy_from_slice(next.as_ref());
            *tmpout = bcrypt_hash(&sha2pass, &sha2salt);
            for (dst, &src) in block_out.iter_mut().zip(tmpout.iter()) {
                *dst ^= src;
            }
        }

        for (i, &byte) in block_out.iter().enumerate() {
            let dest = i * stride + (block - 1);
            if dest < out.len() {
                out[dest] = byte;
            }
        }
    }

    Ok(())
}

/// Parses OpenSSH `bcrypt` KDF options (`string salt || uint32 rounds`).
pub(crate) fn parse_bcrypt_options(kdf_options: &[u8]) -> Result<(&[u8], u32)> {
    if kdf_options.len() < 8 {
        return Err(Error::InvalidItem(
            "malformed OpenSSH bcrypt KDF options".into(),
        ));
    }
    let salt_len = u32::from_be_bytes([
        kdf_options[0],
        kdf_options[1],
        kdf_options[2],
        kdf_options[3],
    ]) as usize;
    if kdf_options.len() != 4 + salt_len + 4 {
        return Err(Error::InvalidItem(
            "malformed OpenSSH bcrypt KDF options".into(),
        ));
    }
    let salt = &kdf_options[4..4 + salt_len];
    let r_off = 4 + salt_len;
    let rounds = u32::from_be_bytes([
        kdf_options[r_off],
        kdf_options[r_off + 1],
        kdf_options[r_off + 2],
        kdf_options[r_off + 3],
    ]);
    if !(MIN_BCRYPT_SALT_BYTES..=MAX_BCRYPT_SALT_BYTES).contains(&salt.len()) {
        return Err(Error::InvalidItem(
            "invalid OpenSSH bcrypt salt length".into(),
        ));
    }
    if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
        return Err(Error::InvalidItem(
            "OpenSSH bcrypt rounds out of supported range".into(),
        ));
    }
    Ok((salt, rounds))
}

/// Decrypts an encrypted OpenSSH `openssh-key-v1` private key block using
/// `bcrypt_pbkdf` and the named OpenSSH cipher.
pub(crate) fn decrypt_openssh_private_block(
    cipher: OpenSshCipher,
    salt: &[u8],
    rounds: u32,
    priv_block: &[u8],
    tail_tag: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if priv_block.is_empty() || !priv_block.len().is_multiple_of(cipher.block_size()) {
        return Err(Error::InvalidItem(
            "invalid encrypted OpenSSH private key block length".into(),
        ));
    }
    if tail_tag.len() != cipher.auth_tag_len() {
        return Err(Error::InvalidItem(
            "invalid OpenSSH private key authentication tag length".into(),
        ));
    }

    match cipher {
        OpenSshCipher::Aes256Ctr => {
            let mut key_iv = Zeroizing::new([0u8; 48]);
            bcrypt_pbkdf(passphrase, salt, rounds, &mut *key_iv)?;
            let key: &[u8; 32] = key_iv[..32].try_into().expect("32-byte key");
            let iv: &[u8; 16] = key_iv[32..48].try_into().expect("16-byte iv");
            let mut plain = Zeroizing::new(priv_block.to_vec());
            let mut stream = Ctr128BE::<Aes256>::new(key.into(), iv.into());
            stream.apply_keystream(&mut plain);
            Ok(plain)
        }
        OpenSshCipher::Aes256Gcm => {
            let mut key_iv = Zeroizing::new([0u8; 44]);
            bcrypt_pbkdf(passphrase, salt, rounds, &mut *key_iv)?;
            let key: &[u8; 32] = key_iv[..32].try_into().expect("32-byte key");
            let nonce: &[u8; 12] = key_iv[32..44].try_into().expect("12-byte nonce");
            let aead = Aes256Gcm::new(key.into());
            let mut ct_with_tag = Vec::with_capacity(priv_block.len() + 16);
            ct_with_tag.extend_from_slice(priv_block);
            ct_with_tag.extend_from_slice(tail_tag);
            // OpenSSH sshkey_private_to_blob2 encrypts private key blobs with aadlen = 0.
            let plain = aead
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: &ct_with_tag,
                        aad: &[],
                    },
                )
                .map_err(|_| {
                    Error::InvalidItem(
                        "could not decrypt SSH private key; check the passphrase and try again"
                            .into(),
                    )
                })?;
            Ok(Zeroizing::new(plain))
        }
        OpenSshCipher::ChaCha20Poly1305 => {
            // OpenSSH chacha20-poly1305@openssh.com derives a 64-byte key (K_1 || K_2);
            // K_1 (first 32 bytes) authenticates and encrypts the payload with seqnr = 0
            // and aadlen = 0 (Poly1305 over ciphertext only).
            let mut key64 = Zeroizing::new([0u8; 64]);
            bcrypt_pbkdf(passphrase, salt, rounds, &mut *key64)?;
            let k_main: &[u8; 32] = key64[..32].try_into().expect("32-byte key");
            let nonce = [0u8; 12];

            // Block 0 produces the 32-byte one-time Poly1305 key.
            let mut poly_key = Zeroizing::new([0u8; 32]);
            let mut chacha = ChaCha20::new(k_main.into(), (&nonce).into());
            chacha.apply_keystream(&mut *poly_key);

            let mut expected_tag =
                Poly1305::new(poly_key.as_slice().into()).compute_unpadded(priv_block);
            let mut diff = 0u8;
            for (&a, &b) in expected_tag.as_slice().iter().zip(tail_tag.iter()) {
                diff |= a ^ b;
            }
            expected_tag.as_mut_slice().zeroize();
            if core::hint::black_box(diff) != 0 {
                return Err(Error::InvalidItem(
                    "could not decrypt SSH private key; check the passphrase and try again".into(),
                ));
            }

            // Block 1 (byte offset 64) encrypts/decrypts the private section.
            chacha.seek(64u32);
            let mut plain = Zeroizing::new(priv_block.to_vec());
            chacha.apply_keystream(&mut plain);
            Ok(plain)
        }
    }
}
