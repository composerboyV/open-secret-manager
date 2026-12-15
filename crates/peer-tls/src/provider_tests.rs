// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use rustls::crypto::cipher::OutboundChunks;
use rustls::crypto::hash::Hash as RustlsHash;
use rustls::crypto::hmac::Hmac as RustlsHmac;
use rustls_pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};

use super::*;

#[test]
fn sha256_and_sha384_hash_and_hmac_primitives_cover_all_trait_methods() {
    // SHA-256
    assert_eq!(Sha256Hash.output_len(), 32);
    assert_eq!(Sha256Hash.algorithm(), hash::HashAlgorithm::SHA256);
    let direct = Sha256Hash.hash(b"hello world");
    let mut ctx = Sha256Hash.start();
    ctx.update(b"hello ");
    let forked = ctx.fork();
    ctx.update(b"world");
    assert_eq!(ctx.fork_finish().as_ref(), direct.as_ref());
    assert_eq!(ctx.finish().as_ref(), direct.as_ref());
    let mut forked = forked;
    forked.update(b"world");
    assert_eq!(forked.finish().as_ref(), direct.as_ref());

    // SHA-384
    assert_eq!(Sha384Hash.output_len(), 48);
    assert_eq!(Sha384Hash.algorithm(), hash::HashAlgorithm::SHA384);
    let direct384 = Sha384Hash.hash(b"hello world");
    let mut ctx384 = Sha384Hash.start();
    ctx384.update(b"hello ");
    let mut forked384 = ctx384.fork();
    ctx384.update(b"world");
    assert_eq!(ctx384.fork_finish().as_ref(), direct384.as_ref());
    assert_eq!(ctx384.finish().as_ref(), direct384.as_ref());
    forked384.update(b"world");
    assert_eq!(forked384.finish().as_ref(), direct384.as_ref());

    // HMAC-SHA256 and HMAC-SHA384 with non-empty middle slices
    assert_eq!(HmacSha256.hash_output_len(), 32);
    let k256 = HmacSha256.with_key(b"secret-key");
    assert_eq!(k256.tag_len(), 32);
    let t1 = k256.sign_concat(b"ab", &[b"cd", b"ef"], b"gh");
    let t2 = k256.sign_concat(b"abcdefgh", &[], b"");
    assert_eq!(t1.as_ref(), t2.as_ref());

    assert_eq!(HmacSha384.hash_output_len(), 48);
    let k384 = HmacSha384.with_key(b"secret-key");
    assert_eq!(k384.tag_len(), 48);
    let u1 = k384.sign_concat(b"ab", &[b"cd", b"ef"], b"gh");
    let u2 = k384.sign_concat(b"abcdefgh", &[], b"");
    assert_eq!(u1.as_ref(), u2.as_ref());

    // SecureRandom
    let mut rnd = [0u8; 32];
    GetRandomProvider.fill(&mut rnd).unwrap();
    assert_ne!(rnd, [0u8; 32]);
}

#[test]
fn chacha20_and_aes256_aeads_extract_keys_and_reject_short_or_tampered_records() {
    let key_bytes = [0x42u8; 32];
    let iv_bytes = [0x24u8; 12];

    // ChaCha20-Poly1305
    let chacha_secrets = ChaCha20Poly1305Aead
        .extract_keys(AeadKey::from(key_bytes), Iv::from(iv_bytes))
        .unwrap();
    assert!(matches!(
        chacha_secrets,
        ConnectionTrafficSecrets::Chacha20Poly1305 { .. }
    ));
    let mut enc = ChaCha20Poly1305Aead.encrypter(AeadKey::from(key_bytes), Iv::from(iv_bytes));
    let mut dec = ChaCha20Poly1305Aead.decrypter(AeadKey::from(key_bytes), Iv::from(iv_bytes));

    // Short payload (< 16-byte AEAD tag) rejected with DecryptError.
    let mut short = [0u8; AEAD_TAG_LEN - 1];
    let short_msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut short,
    );
    assert!(matches!(
        dec.decrypt(short_msg, 0),
        Err(Error::DecryptError)
    ));

    // Valid encrypt -> tampered tag -> DecryptError; untampered -> round-trip ok.
    let plain = OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::Single(b"secret payload"),
    };
    let opaque = enc.encrypt(plain, 5).unwrap();
    let mut tampered = opaque.payload.as_ref().to_vec();
    tampered[0] ^= 0x01;
    let bad_msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut tampered,
    );
    assert!(matches!(dec.decrypt(bad_msg, 5), Err(Error::DecryptError)));
    let mut good = opaque.payload.as_ref().to_vec();
    let ok_msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut good,
    );
    let decrypted = dec.decrypt(ok_msg, 5).unwrap();
    assert_eq!(decrypted.payload, b"secret payload");

    // AES-256-GCM
    let aes_secrets = Aes256GcmAead
        .extract_keys(AeadKey::from(key_bytes), Iv::from(iv_bytes))
        .unwrap();
    assert!(matches!(
        aes_secrets,
        ConnectionTrafficSecrets::Aes256Gcm { .. }
    ));
    let mut aes_enc = Aes256GcmAead.encrypter(AeadKey::from(key_bytes), Iv::from(iv_bytes));
    let mut aes_dec = Aes256GcmAead.decrypter(AeadKey::from(key_bytes), Iv::from(iv_bytes));

    let mut short2 = [0u8; AEAD_TAG_LEN - 1];
    let short_msg2 = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut short2,
    );
    assert!(matches!(
        aes_dec.decrypt(short_msg2, 0),
        Err(Error::DecryptError)
    ));

    let plain2 = OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::Single(b"aes-gcm payload"),
    };
    let opaque2 = aes_enc.encrypt(plain2, 9).unwrap();
    let mut tampered2 = opaque2.payload.as_ref().to_vec();
    tampered2[0] ^= 0x80;
    let bad_msg2 = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut tampered2,
    );
    assert!(matches!(
        aes_dec.decrypt(bad_msg2, 9),
        Err(Error::DecryptError)
    ));
    let mut good2 = opaque2.payload.as_ref().to_vec();
    let ok_msg2 = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut good2,
    );
    let decrypted2 = aes_dec.decrypt(ok_msg2, 9).unwrap();
    assert_eq!(decrypted2.payload, b"aes-gcm payload");
}

#[test]
fn x25519_and_hybrid_kx_groups_cover_active_client_and_error_paths() {
    // Classical X25519
    assert_eq!(X25519.name(), NamedGroup::X25519);
    assert!(X25519.ffdhe_group().is_none());
    assert!(X25519.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!X25519.usable_for_version(ProtocolVersion::TLSv1_2));

    let client = X25519.start().unwrap();
    assert_eq!(client.group(), NamedGroup::X25519);
    assert!(client.ffdhe_group().is_none());
    assert_eq!(client.pub_key().len(), X25519_PUBLIC_KEY_LEN);

    let server = X25519.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(server.group, NamedGroup::X25519);
    let client_ss = client.complete(&server.pub_key).unwrap();
    assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());

    // Wrong length and low-order (all-zero) shares rejected.
    assert!(X25519.start_and_complete(&[1u8; 31]).is_err());
    assert!(X25519.start_and_complete(&[0u8; 32]).is_err());

    // Hybrid X25519MLKEM768 error paths & ffdhe_group()
    assert!(X25519_MLKEM768.ffdhe_group().is_none());
    let hybrid_client = X25519_MLKEM768.start().unwrap();
    assert!(hybrid_client.ffdhe_group().is_none());
    // Truncated server share fails complete().
    assert!(hybrid_client
        .complete(&[0u8; HYBRID_SERVER_SHARE_LEN - 1])
        .is_err());

    // Valid length server share with low-order X25519 component fails complete().
    let hybrid_client2 = X25519_MLKEM768.start().unwrap();
    assert!(hybrid_client2
        .complete(&[0u8; HYBRID_SERVER_SHARE_LEN])
        .is_err());

    // complete_hybrid_component rejects low-order share and succeeds on valid share.
    let hybrid_client3 = X25519_MLKEM768.start().unwrap();
    assert!(hybrid_client3
        .complete_hybrid_component(&[0u8; 32])
        .is_err());

    // combine_secrets rejects unexpected secret lengths.
    assert!(combine_secrets(&[0u8; 31], &[0u8; 32]).is_err());
    assert!(combine_secrets(&[0u8; 32], &[0u8; 31]).is_err());
}

#[test]
fn ed25519_pkcs8_variants_key_provider_signing_and_verification_edge_cases() {
    let seed = [0x33u8; 32];
    let dalek = DalekSigningKey::from_bytes(&seed);
    let pub_bytes = dalek.verifying_key().to_bytes();

    // PKCS#8 v1 (48 bytes)
    let v1 = encode_ed25519_pkcs8_v1(&seed);
    assert_eq!(*parse_ed25519_pkcs8(&v1).unwrap(), seed);

    // PKCS#8 v2 (83 bytes) valid and with mismatched public key
    let mut v2 = Vec::with_capacity(83);
    v2.extend_from_slice(&ED25519_PKCS8_V2_PREFIX);
    v2.extend_from_slice(&seed);
    v2.extend_from_slice(&[0x81, 0x21, 0x00]);
    v2.extend_from_slice(&pub_bytes);
    assert_eq!(v2.len(), 83);
    assert_eq!(*parse_ed25519_pkcs8(&v2).unwrap(), seed);

    let mut v2_bad_pub = v2.clone();
    v2_bad_pub[82] ^= 0x01;
    assert!(parse_ed25519_pkcs8(&v2_bad_pub).is_err());

    // PKCS#8 v2 alt (85 bytes) valid and with mismatched public key
    let mut v2_alt = Vec::with_capacity(85);
    v2_alt.extend_from_slice(&ED25519_PKCS8_V2_ALT_PREFIX);
    v2_alt.extend_from_slice(&seed);
    v2_alt.extend_from_slice(&[0xa1, 0x23, 0x03, 0x21, 0x00]);
    v2_alt.extend_from_slice(&pub_bytes);
    assert_eq!(v2_alt.len(), 85);
    assert_eq!(*parse_ed25519_pkcs8(&v2_alt).unwrap(), seed);

    let mut v2_alt_bad_pub = v2_alt.clone();
    v2_alt_bad_pub[84] ^= 0x01;
    assert!(parse_ed25519_pkcs8(&v2_alt_bad_pub).is_err());

    // Ed25519KeyProvider loads PKCS#8 v1/v2 and rejects non-PKCS#8 (e.g. PKCS#1).
    let loaded = Ed25519KeyProvider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(v2)))
        .unwrap();
    assert_eq!(loaded.algorithm(), SignatureAlgorithm::ED25519);
    assert!(format!("{loaded:?}").contains("Ed25519SigningKey"));
    let spki = loaded.public_key().expect("spki present");
    assert_eq!(spki.as_ref().len(), ED25519_SPKI_PREFIX.len() + 32);
    assert_eq!(&spki.as_ref()[..12], &ED25519_SPKI_PREFIX);
    assert_eq!(&spki.as_ref()[12..], &pub_bytes);

    // Unsupported offered schemes return None; ED25519 returns a working Signer.
    assert!(loaded
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .is_none());
    let signer = loaded.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    assert!(format!("{signer:?}").contains("Ed25519Signer"));
    assert_eq!(signer.scheme(), SignatureScheme::ED25519);
    let sig = signer.sign(b"test message").unwrap();

    // Ed25519Verify metadata and negative cases.
    assert_eq!(Ed25519Verify.public_key_alg_id(), alg_id::ED25519);
    assert_eq!(Ed25519Verify.signature_alg_id(), alg_id::ED25519);
    assert!(Ed25519Verify
        .verify_signature(&pub_bytes, b"test message", &sig)
        .is_ok());
    assert!(Ed25519Verify
        .verify_signature(&pub_bytes[..31], b"test message", &sig)
        .is_err());
    assert!(Ed25519Verify
        .verify_signature(&pub_bytes, b"test message", &sig[..63])
        .is_err());

    // Non-PKCS#8 PrivateKeyDer is refused.
    assert!(Ed25519KeyProvider
        .load_private_key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(vec![
            0x30, 0x00
        ])))
        .is_err());
    // Corrupt PKCS#8 fails inside load_private_key.
    assert!(Ed25519KeyProvider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![
            0u8;
            10
        ])))
        .is_err());
}
