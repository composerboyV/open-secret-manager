// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Minimal, zero-dependency, strict ASN.1 DER extractor for Fulcio leaf
//! certificate SAN URI and V2 OIDC extensions (`1.3.6.1.4.1.57264.1.*`).
//!
//! Callers MUST cryptographically validate the certificate chain, signature,
//! EKU (`id-kp-codeSigning`), and validity window via `rustls-webpki` before
//! trusting any fields extracted here.

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_EXPLICIT_0: u8 = 0xA0;
const TAG_CTX_IMPLICIT_1: u8 = 0x81;
const TAG_CTX_IMPLICIT_2: u8 = 0x82;
const TAG_CTX_EXPLICIT_3: u8 = 0xA3;
const TAG_SAN_URI: u8 = 0x86;

/// DER-encoded OID `2.5.29.17` (Subject Alternative Name).
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

/// DER-encoded prefix for Fulcio OID arc `1.3.6.1.4.1.57264.1`.
const OID_FULCIO_PREFIX: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01];

/// Extracted Fulcio leaf identity fields from a validated GitHub Actions OIDC
/// signing certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FulcioIdentity {
    pub san_uri: String,
    pub issuer_v2: String,
    pub build_signer_uri: String,
    pub runner_environment: String,
    pub source_repository_uri: String,
    pub source_repository_digest: String,
    pub source_repository_ref: String,
    pub source_repository_owner_uri: String,
    pub build_config_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerError {
    Malformed,
    DuplicateExtension,
    MissingRequiredField(&'static str),
    UnexpectedSanEntries,
}

struct DerReader<'a> {
    buf: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (&tag, rest) = self.buf.split_first().ok_or(DerError::Malformed)?;
        let (&len_byte, rest) = rest.split_first().ok_or(DerError::Malformed)?;
        let (len, rest) = if len_byte < 0x80 {
            (len_byte as usize, rest)
        } else {
            let count = (len_byte & 0x7F) as usize;
            // Reject indefinite length (0) and overly large length fields (> 3 bytes / 16 MiB).
            if count == 0 || count > 3 || rest.len() < count {
                return Err(DerError::Malformed);
            }
            // Reject non-minimal DER length encodings (leading zero byte or < 128 encoded long).
            if rest[0] == 0 {
                return Err(DerError::Malformed);
            }
            let mut val: usize = 0;
            for &b in &rest[..count] {
                val = (val << 8) | (b as usize);
            }
            if val < 0x80 {
                return Err(DerError::Malformed);
            }
            (val, &rest[count..])
        };
        if rest.len() < len {
            return Err(DerError::Malformed);
        }
        let (value, tail) = rest.split_at(len);
        self.buf = tail;
        Ok((tag, value))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], DerError> {
        let (tag, value) = self.read_tlv()?;
        if tag != expected {
            return Err(DerError::Malformed);
        }
        Ok(value)
    }

    fn finish(self) -> Result<(), DerError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DerError::Malformed)
        }
    }
}

fn parse_der_utf8(ext_value: &[u8]) -> Result<String, DerError> {
    let mut r = DerReader::new(ext_value);
    let raw = r.expect_tag(TAG_UTF8_STRING)?;
    r.finish()?;
    let s = std::str::from_utf8(raw).map_err(|_| DerError::Malformed)?;
    Ok(s.to_owned())
}

fn parse_san_single_uri(ext_value: &[u8]) -> Result<String, DerError> {
    let mut outer = DerReader::new(ext_value);
    let seq = outer.expect_tag(TAG_SEQUENCE)?;
    outer.finish()?;
    let mut r = DerReader::new(seq);
    let mut uri: Option<String> = None;
    while !r.is_empty() {
        let (tag, value) = r.read_tlv()?;
        if tag != TAG_SAN_URI || uri.is_some() {
            return Err(DerError::UnexpectedSanEntries);
        }
        // RFC 5280 GeneralName uniformResourceIdentifier is IA5String (ASCII).
        if !value.is_ascii() {
            return Err(DerError::Malformed);
        }
        let text = std::str::from_utf8(value).map_err(|_| DerError::Malformed)?;
        uri = Some(text.to_owned());
    }
    uri.ok_or(DerError::UnexpectedSanEntries)
}

fn set_once(slot: &mut Option<String>, val: String) -> Result<(), DerError> {
    if slot.is_some() {
        return Err(DerError::DuplicateExtension);
    }
    *slot = Some(val);
    Ok(())
}

/// Strictly parses an X.509 v3 DER certificate and extracts all required Fulcio
/// GitHub Actions OIDC extensions and the single SAN URI.
pub fn extract_fulcio_identity(cert_der: &[u8]) -> Result<FulcioIdentity, DerError> {
    let mut outer = DerReader::new(cert_der);
    let cert_seq = outer.expect_tag(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut cert = DerReader::new(cert_seq);
    let tbs_bytes = cert.expect_tag(TAG_SEQUENCE)?;
    let _sig_alg = cert.expect_tag(TAG_SEQUENCE)?;
    let _sig_val = cert.expect_tag(TAG_BIT_STRING)?;
    cert.finish()?;

    let mut tbs = DerReader::new(tbs_bytes);
    // Optional [0] EXPLICIT Version (v3 = INTEGER 2).
    if tbs.peek_tag() == Some(TAG_CTX_EXPLICIT_0) {
        let ver_wrap = tbs.expect_tag(TAG_CTX_EXPLICIT_0)?;
        let mut vr = DerReader::new(ver_wrap);
        let ver_int = vr.expect_tag(TAG_INTEGER)?;
        vr.finish()?;
        if ver_int != [2] {
            return Err(DerError::Malformed);
        }
    } else {
        return Err(DerError::Malformed);
    }
    let _serial = tbs.expect_tag(TAG_INTEGER)?;
    let _signature = tbs.expect_tag(TAG_SEQUENCE)?;
    let _issuer = tbs.expect_tag(TAG_SEQUENCE)?;
    let _validity = tbs.expect_tag(TAG_SEQUENCE)?;
    let _subject = tbs.expect_tag(TAG_SEQUENCE)?;
    let _spki = tbs.expect_tag(TAG_SEQUENCE)?;

    // Optional issuerUniqueID [1] and subjectUniqueID [2].
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_1) {
        let _ = tbs.read_tlv()?;
    }
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_2) {
        let _ = tbs.read_tlv()?;
    }

    let exts_wrap = tbs.expect_tag(TAG_CTX_EXPLICIT_3)?;
    tbs.finish()?;

    let mut ew = DerReader::new(exts_wrap);
    let exts_seq = ew.expect_tag(TAG_SEQUENCE)?;
    ew.finish()?;

    let mut san_uri = None;
    let mut issuer_v2 = None;
    let mut build_signer_uri = None;
    let mut runner_environment = None;
    let mut source_repository_uri = None;
    let mut source_repository_digest = None;
    let mut source_repository_ref = None;
    let mut source_repository_owner_uri = None;
    let mut build_config_uri = None;

    let mut exts = DerReader::new(exts_seq);
    while !exts.is_empty() {
        let ext_seq = exts.expect_tag(TAG_SEQUENCE)?;
        let mut er = DerReader::new(ext_seq);
        let oid = er.expect_tag(TAG_OID)?;
        if er.peek_tag() == Some(TAG_BOOLEAN) {
            let b = er.expect_tag(TAG_BOOLEAN)?;
            if b.len() != 1 || (b[0] != 0x00 && b[0] != 0xFF) {
                return Err(DerError::Malformed);
            }
        }
        let ext_val = er.expect_tag(TAG_OCTET_STRING)?;
        er.finish()?;

        if oid == OID_SAN {
            set_once(&mut san_uri, parse_san_single_uri(ext_val)?)?;
        } else if oid.len() == OID_FULCIO_PREFIX.len() + 1 && oid.starts_with(OID_FULCIO_PREFIX) {
            match oid[OID_FULCIO_PREFIX.len()] {
                8 => set_once(&mut issuer_v2, parse_der_utf8(ext_val)?)?,
                9 => set_once(&mut build_signer_uri, parse_der_utf8(ext_val)?)?,
                11 => set_once(&mut runner_environment, parse_der_utf8(ext_val)?)?,
                12 => set_once(&mut source_repository_uri, parse_der_utf8(ext_val)?)?,
                13 => set_once(&mut source_repository_digest, parse_der_utf8(ext_val)?)?,
                14 => set_once(&mut source_repository_ref, parse_der_utf8(ext_val)?)?,
                16 => set_once(&mut source_repository_owner_uri, parse_der_utf8(ext_val)?)?,
                18 => set_once(&mut build_config_uri, parse_der_utf8(ext_val)?)?,
                _ => {}
            }
        }
    }

    Ok(FulcioIdentity {
        san_uri: san_uri.ok_or(DerError::MissingRequiredField("SAN URI"))?,
        issuer_v2: issuer_v2.ok_or(DerError::MissingRequiredField("Fulcio issuer v2"))?,
        build_signer_uri: build_signer_uri
            .ok_or(DerError::MissingRequiredField("Fulcio build signer URI"))?,
        runner_environment: runner_environment
            .ok_or(DerError::MissingRequiredField("Fulcio runner environment"))?,
        source_repository_uri: source_repository_uri.ok_or(DerError::MissingRequiredField(
            "Fulcio source repository URI",
        ))?,
        source_repository_digest: source_repository_digest.ok_or(
            DerError::MissingRequiredField("Fulcio source repository digest"),
        )?,
        source_repository_ref: source_repository_ref.ok_or(DerError::MissingRequiredField(
            "Fulcio source repository ref",
        ))?,
        source_repository_owner_uri: source_repository_owner_uri.ok_or(
            DerError::MissingRequiredField("Fulcio source repository owner URI"),
        )?,
        build_config_uri: build_config_uri
            .ok_or(DerError::MissingRequiredField("Fulcio build config URI"))?,
    })
}
