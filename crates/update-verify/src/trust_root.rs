// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Compile-time pinned trust roots for Sigstore Public Good Instance and
//! Open Secret Manager release-manifest signing keys.

use std::fmt;

use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};

/// FIPS 204 ML-DSA-65 verification key size in bytes.
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 signature size in bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// FIPS 204 ML-DSA-65 key-generation seed size in bytes.
pub const ML_DSA_65_SEED_LEN: usize = 32;

const MANIFEST_KEY_ID_DOMAIN: &[u8] = b"osm-release-manifest-key-id-v1\0";

/// Default GitHub repository owner for Open Secret Manager.
pub const DEFAULT_REPO_OWNER: &str = "tksuns12";
/// Default GitHub repository name for Open Secret Manager.
pub const DEFAULT_REPO_NAME: &str = "open-secret-manager";
/// Expected OIDC issuer for GitHub Actions Sigstore attestations.
pub const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Pinned SHA-256 digest (lowercase hex) of the owner's Android release signing
/// certificate (`17:26:C7:48:...:0F:B9:E2`).
pub const PINNED_ANDROID_SIGNING_CERT_SHA256: &str =
    "1726c748a013359d39e88118230519f0868ae805ec1f9d86e28cb5d5470fb9e2";

/// Official Sigstore Public Good Instance Fulcio Root CA (`CN=sigstore`,
/// `O=sigstore.dev`, P-384, valid 2021-10-07..2031-10-05).
/// SHA-256: `3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1`
pub const FULCIO_ROOT_CA_B64: &str = concat!(
    "MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw",
    "KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y",
    "MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl",
    "LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7",
    "XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex",
    "X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j",
    "YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY",
    "wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ",
    "KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM",
    "WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9",
    "TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ"
);

/// Official Sigstore Public Good Instance Fulcio Intermediate CA
/// (`CN=sigstore-intermediate`, `O=sigstore.dev`, P-384, valid 2022-04-13..2031-10-05).
/// SHA-256: `15d795348226b4649f750f5802592c393bee7cc53c3b86982175b7ad087efe47`
pub const FULCIO_INTERMEDIATE_CA_B64: &str = concat!(
    "MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw",
    "KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y",
    "MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl",
    "LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C",
    "AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7",
    "7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS",
    "0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB",
    "BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp",
    "KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI",
    "zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR",
    "nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP",
    "mygUY7Ii2zbdCdliiow="
);

/// Pinned Rekor v1 (`https://rekor.sigstore.dev`) log ID (SHA-256 of SPKI DER).
pub const REKOR_V1_LOG_ID: [u8; 32] = [
    0xc0, 0xd2, 0x3d, 0x6a, 0xd4, 0x06, 0x97, 0x3f, 0x95, 0x59, 0xf3, 0xba, 0x2d, 0x1c, 0xa0, 0x1f,
    0x84, 0x14, 0x7d, 0x8f, 0xfc, 0x5b, 0x84, 0x45, 0xc2, 0x24, 0xf9, 0x8b, 0x95, 0x91, 0x80, 0x1d,
];

/// Pinned Rekor v1 ECDSA P-256 uncompressed public key point (65 bytes, `0x04 || X || Y`).
pub const REKOR_V1_P256_POINT: [u8; 65] = [
    0x04, 0xd8, 0x6d, 0x98, 0xfb, 0x6b, 0x5a, 0x6d, 0xd4, 0xd5, 0xe4, 0x17, 0x06, 0x88, 0x12, 0x31,
    0xd1, 0xaf, 0x5f, 0x00, 0x5c, 0x2b, 0x90, 0x16, 0xe6, 0x2d, 0x21, 0xad, 0x92, 0xce, 0x0b, 0xde,
    0xa5, 0xfa, 0xc9, 0x86, 0x34, 0xce, 0xe7, 0xc1, 0x9e, 0x10, 0xbc, 0x52, 0xbf, 0xe2, 0xcb, 0x9e,
    0x46, 0x85, 0x63, 0xff, 0xf4, 0x0f, 0xdb, 0x63, 0x62, 0xe1, 0x0b, 0x7d, 0x0c, 0xf7, 0xe4, 0x58,
    0xb7,
];

/// Pinned Rekor v2 shard (`https://log2025-1.rekor.sigstore.dev`) log ID.
pub const REKOR_V2_LOG_ID: [u8; 32] = [
    0xcf, 0x11, 0x99, 0x15, 0x5b, 0xdd, 0xd0, 0x51, 0x26, 0x8d, 0x1f, 0x16, 0xac, 0x5c, 0x0c, 0x75,
    0xc0, 0x09, 0xf6, 0xfb, 0x5a, 0x63, 0xf4, 0x17, 0x7f, 0x8e, 0x18, 0xd7, 0x05, 0x1e, 0x3f, 0xa0,
];

/// Pinned Rekor v2 Ed25519 public key (32 bytes).
pub const REKOR_V2_ED25519_PUBKEY: [u8; 32] = [
    0xb7, 0xca, 0xe5, 0xa7, 0x59, 0x27, 0x1b, 0x08, 0xdf, 0x6d, 0xc5, 0xc0, 0x60, 0xf6, 0x00, 0x92,
    0x7d, 0x17, 0x88, 0xbc, 0xf5, 0xc7, 0xc3, 0xb8, 0xb7, 0x46, 0x24, 0x12, 0x18, 0x9e, 0xdb, 0x8e,
];

/// A pinned hybrid post-quantum release-manifest verification key binding one
/// classical Ed25519 key and one FIPS 204 ML-DSA-65 key into a single atomic
/// maintainer identity.
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedManifestKey {
    pub ed25519: [u8; 32],
    pub ml_dsa_65: [u8; ML_DSA_65_PUBKEY_LEN],
}

impl fmt::Debug for PinnedManifestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedManifestKey")
            .field("key_id", &self.key_id())
            .field("ed25519_hex", &self.ed25519_hex())
            .field("ml_dsa_65_sha256", &self.ml_dsa_65_sha256())
            .finish()
    }
}

impl PinnedManifestKey {
    /// Decodes a pinned hybrid public key from a 64-char lowercase hex Ed25519
    /// public key and a standard Base64-encoded 1,952-byte ML-DSA-65 public key.
    pub fn from_encoded(ed25519_hex: &str, ml_dsa_65_b64: &str) -> Option<Self> {
        let ed25519 = hex_decode_exact::<32>(ed25519_hex)?;
        let raw_pq = Base64::decode_vec(ml_dsa_65_b64).ok()?;
        let ml_dsa_65: [u8; ML_DSA_65_PUBKEY_LEN] = raw_pq.try_into().ok()?;
        Some(Self { ed25519, ml_dsa_65 })
    }

    pub fn key_id(&self) -> String {
        manifest_key_id(self)
    }

    pub fn ed25519_hex(&self) -> String {
        hex_encode(&self.ed25519)
    }

    pub fn ml_dsa_65_b64(&self) -> String {
        Base64::encode_string(&self.ml_dsa_65)
    }

    pub fn ml_dsa_65_sha256(&self) -> String {
        let digest = Sha256::digest(self.ml_dsa_65);
        hex_encode(&digest)
    }
}

/// Primary offline hybrid release-manifest Ed25519 public key (keyId `f237ce5adafd7d75`).
const PRIMARY_ED25519_PUBKEY_HEX: &str =
    "b9ec871adee1c4228a420d199c72c112cb9c5b65c8bb1811374e92b72d051cce";
/// Primary offline hybrid release-manifest FIPS 204 ML-DSA-65 public key
/// (SHA-256 `9147ab3e75b4eb5605d12a545d5a19b3c376d332a2920183770d6f7fb6343930`).
const PRIMARY_ML_DSA_65_PUBKEY_B64: &str = concat!(
    "XyQDGPqlajn8Rj7MWsWUgDPtxjuA6+MciuquPH6DHtrFffesqu4PVYh21FlF2jYF",
    "asXZHLWj95dLxaQvYmsw6ZyYCGq/NXrqWWyyeAfGOMMdzEIFD1JkNdrwsUZLJF0P",
    "7Zhr0Ua8jq+PLaJMBYi/UM4Tf9uylSFFLAqTVIT/mePvQb1hano1bSwAWAf4qg7t",
    "HNCuaeefB7HLwNbjG2zivmMys8jpgGlKHvwrA2D/QaA/NsniNZrvVrxlAwKhTZEt",
    "yKgHvfrVpNhyl740Dt2+yK1IZtA3v/OIOiowZ04JtnbQU/Hcarsb4NrSeiFCVkbl",
    "7GHKthHwO6SEkz7aWo4CrmcBz1QDGtuRwvISfwj3TsVOQDTrpRSyJSWyIJYMWfgC",
    "cp0ZBNwKEH4YSdpgWcrbxwY/1J6Pl6awIYWWvoigBmi3VmkZqqiWhAXCnvdClQva",
    "xuAnltAvRfrrrQ3G9ZYgjlaIpcnO/3l5SD9/uauc5hiv1x3B1KaWH+MMUccqL4P3",
    "ihGufzv2tOiwjBdgAR11SpLhz0PEAX1cDk9HRXgLXTnZMHy6cdojMM4lO+aZXhUJ",
    "HMS8TcIxaBfMoSY43eeBrrjgkBhpXLgRefzybXg/C3vU4mlgHDW33Vomr2Z/fAUq",
    "Fh6eAcpqeWKuvxuuxS7BKm864bAnukSQ4ozvVmsOLJetMuTxyiVKmgyb73z7hFww",
    "YGGhoBqZN8/jURBBlpmZR0nDkZIstLpGI7ZK5eV8k+ReOlf063q3mbACzNhybf+6",
    "R3NJXDlcxFbH/OHUFkNs7mF/70d7msusy0nH+R4SevODuQl5MsKLYL6YbHV/Fv0X",
    "cRJYTh8rn2C+gdxrjE74zPxcv+R9XC5or3ENBT0Zi9CIj9BFjt+S/WZam3mUpxlA",
    "VA7dtXqlLz6QzJeUjQT2nJAakdWsbAVpuuiXDJ/hjiKGVXKLAEtxd2P8SF3OT0Jy",
    "zkMVf7Kr5b4W+On7XK20VuK3qAi1KmSj9jItDYJT5xotgXhazp00HVwCUMX3HSCV",
    "dUIa2QmmgpRJN6fiMG3vPQqGNHp2KNwtR6002fds5mQnPaKBne8SkOVxqAirWLNn",
    "qh0nJDm87g9WIAD5v7V4ydwIscS3p27at2J+pea+OyJNgEwpaJcdbbabrxrzdqcD",
    "lVMRqkZzni/czkpDup9Qdl3W4S9xCeqq9M+QGNVAJjh+Kx1jrPRUnKtH4gMt4yHi",
    "O4hf3yxY6uOBdpbb9bTx2LQrvD3ltEAGL8iTANK6R5fh4URvkrIbdFw2DHOIcATx",
    "fmGMRkN2BeDdW1Z8BCia3vHIzShXo77/hX1bosEDHuvNjjIi/AHR+a3uCl4PNBLW",
    "hXj3oZPbGbJZtbKBJw4+XD9AKA1KFaeMaanieHLNDKmdas1nD9r5pxeZ/UKCFuCo",
    "XiMj3yHztOn/YMd0LJ48txwdjr0lur3tTswRxRI/oMY6JLXHoNijifqpXcO9heKD",
    "J1Lfk80a22X93qOoPl8d92J+AtsSTx7+Wn0K0tiTB/qyGMaOcOLMXeMlXeWjFbpm",
    "V7bgJiHapnoSvxTFrv5o7/Pocv7KTffVCJOTkx833t9RMvyLOudn9IS54KIymGKT",
    "DcuhspL52OPU8mrmEqzVJQto/DvbfZMQUkTG2R+b4Ito0iWlBY7m35hn/Woegw2i",
    "9KzfHnIIYLPvzV89d0bwM5dNlD8Hb/mIe8LC+5Vb5+1cq0neoIpdiLItu8+8eIks",
    "yT1QdjlV+kcQ8IXu1pcauBrFus+LPSyEj+dM55D3g41OmS4NJxdcqwGU+TR5twHP",
    "F0XqjQHRi1sxeBSO/fT9YVqLmY3rhzW1Mw3vUgaSpIEdJml+tjxc2LC63C8f/WSk",
    "oqDCLMI36i2ShONOBUERE0qBzuOVEsh4Y1QTamF6SfHH3yD1VkacgK+7HZtiUymG",
    "aVC0uIl/nD7wjfSA162qixACRKLT9hsh98OU+saj0Ym+zLH7F1hiDIx+4B/94yU0",
    "XSk6jvdyuak77rjIz1mFY2vRdYomR1/ecro+KP7sb9vZSBjziLkRwyUlJ9GQxJl2",
    "OjQJQPMqQW5c7XCK9g+OQCzZ8O2lVu5g+UeH/FNFAEGy3O2Aim3XToe6O4ViLKSL",
    "V7srt9AIgylRitc0C18a8dXwu0wQA8o3pEvFqonoPiitZzgjIlXhngOR9aRuEgVP",
    "hcegucWy9Yg+UUswDjupNHfkj+woDwQs7/meil66dgGzZYJOSUl0kbmC2Mh16gl5",
    "ZGs9akfDWJ+jd2hq4PUt+N43blt6Ff7AEN2gn3r7kTQlQ+Lno3/q4ybtb/eaPrro",
    "ELLpocWmDWOJbnCYK8O1hIUk5uBgfJfPP1WLFaMx4hbb1mPBjPZxCG2sHBOdTi/v",
    "ZeeKPZtrg/qD+3SpO/7aAHRrgvrhUk1l4v21RrS3MQKXW/XD7eR3bKrkJVpvPCJQ",
    "qRQY5YAHBK55GjPnVFabtNJdwFOouGq0xYU/SkU1Gkyz3+ae6PuNkD4AXUlwVhn3",
    "l2vO5i5nRSKFTl8S9kXVF5LxQmJ1pbfyBIKwFq6nxEKmNPJxRRF/+lyZHWDmrKhr",
    "VW7nbiwekUuo/pNhr9bxcj9a3c9jaie2T1PAQD0I4Io=",
);

/// Cold Backup offline hybrid release-manifest Ed25519 public key (keyId `176042f7acde6541`).
const BACKUP_ED25519_PUBKEY_HEX: &str =
    "b713080fe76f9d5bc17e243b7f4f4c867dad8643f66fc48771b02a26781c294b";
/// Cold Backup offline hybrid release-manifest FIPS 204 ML-DSA-65 public key
/// (SHA-256 `277698074cc89a244b475994428caf6df0eab180ed6f50962e6976537949c463`).
const BACKUP_ML_DSA_65_PUBKEY_B64: &str = concat!(
    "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",
);

/// Production pinned hybrid release-manifest public keys (Primary + Cold Backup),
/// each represented as `(ed25519_hex, ml_dsa_65_base64)`.
pub const PRODUCTION_MANIFEST_PUBKEYS: &[(&str, &str)] = &[
    (PRIMARY_ED25519_PUBKEY_HEX, PRIMARY_ML_DSA_65_PUBKEY_B64),
    (BACKUP_ED25519_PUBKEY_HEX, BACKUP_ML_DSA_65_PUBKEY_B64),
];

/// Decodes `PRODUCTION_MANIFEST_PUBKEYS` into pinned hybrid verification keys.
pub fn production_manifest_pubkeys() -> Vec<PinnedManifestKey> {
    PRODUCTION_MANIFEST_PUBKEYS
        .iter()
        .map(|(ed_hex, pq_b64)| {
            PinnedManifestKey::from_encoded(ed_hex, pq_b64)
                .expect("embedded production manifest public key is valid")
        })
        .collect()
}

/// Algorithm of a pinned Rekor transparency log key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RekorPublicKey {
    EcdsaP256Sha256([u8; 65]),
    Ed25519([u8; 32]),
}

/// One pinned Rekor transparency log trusted by the verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekorLogTrust {
    pub origin_prefix: String,
    pub log_id: [u8; 32],
    pub key: RekorPublicKey,
}

/// Complete compile-time pinned Sigstore trust root (Fulcio CA chain + Rekor logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreTrustRoot {
    pub fulcio_root_der: Vec<u8>,
    pub fulcio_intermediate_der: Vec<u8>,
    pub rekor_logs: Vec<RekorLogTrust>,
}

impl SigstoreTrustRoot {
    /// Returns the compile-time pinned Sigstore Public Good Instance trust root.
    pub fn public_good() -> Self {
        let fulcio_root_der =
            Base64::decode_vec(FULCIO_ROOT_CA_B64).expect("embedded Fulcio root base64 is valid");
        let fulcio_intermediate_der = Base64::decode_vec(FULCIO_INTERMEDIATE_CA_B64)
            .expect("embedded Fulcio intermediate base64 is valid");
        Self {
            fulcio_root_der,
            fulcio_intermediate_der,
            rekor_logs: vec![
                RekorLogTrust {
                    origin_prefix: "rekor.sigstore.dev - ".to_owned(),
                    log_id: REKOR_V1_LOG_ID,
                    key: RekorPublicKey::EcdsaP256Sha256(REKOR_V1_P256_POINT),
                },
                RekorLogTrust {
                    origin_prefix: "log2025-1.rekor.sigstore.dev - ".to_owned(),
                    log_id: REKOR_V2_LOG_ID,
                    key: RekorPublicKey::Ed25519(REKOR_V2_ED25519_PUBKEY),
                },
            ],
        }
    }

    pub fn find_rekor_log(&self, log_id: &[u8; 32]) -> Option<&RekorLogTrust> {
        self.rekor_logs.iter().find(|log| &log.log_id == log_id)
    }
}

/// Complete 2-of-2 verification policy for Open Secret Manager releases.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    pub repo_owner: String,
    pub repo_name: String,
    pub oidc_issuer: String,
    pub android_signing_cert_sha256: String,
    pub manifest_pubkeys: Vec<PinnedManifestKey>,
    pub sigstore_root: SigstoreTrustRoot,
}

impl TrustPolicy {
    /// Production trust policy using compile-time pinned keys and Sigstore root.
    /// Fails closed if `PRODUCTION_MANIFEST_PUBKEYS` is empty.
    pub fn production() -> Self {
        Self {
            repo_owner: DEFAULT_REPO_OWNER.to_owned(),
            repo_name: DEFAULT_REPO_NAME.to_owned(),
            oidc_issuer: GITHUB_OIDC_ISSUER.to_owned(),
            android_signing_cert_sha256: PINNED_ANDROID_SIGNING_CERT_SHA256.to_owned(),
            manifest_pubkeys: production_manifest_pubkeys(),
            sigstore_root: SigstoreTrustRoot::public_good(),
        }
    }

    /// Constructs a policy with explicit pinned hybrid manifest public keys
    /// (for tests or custom key pinning) paired with the official Sigstore root.
    pub fn with_manifest_pubkeys(pubkeys: Vec<PinnedManifestKey>) -> Self {
        Self {
            manifest_pubkeys: pubkeys,
            ..Self::production()
        }
    }

    pub fn repo_uri(&self) -> String {
        format!("https://github.com/{}/{}", self.repo_owner, self.repo_name)
    }

    pub fn owner_uri(&self) -> String {
        format!("https://github.com/{}", self.repo_owner)
    }
}

/// Computes the canonical 16-character lowercase hex key identifier binding
/// both the Ed25519 public key and the FIPS 204 ML-DSA-65 public key
/// (`SHA-256("osm-release-manifest-key-id-v1\0" || ed25519 || ml_dsa_65)[..8]`).
pub fn manifest_key_id(pubkey: &PinnedManifestKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_KEY_ID_DOMAIN);
    hasher.update(pubkey.ed25519);
    hasher.update(pubkey.ml_dsa_65);
    let digest = hasher.finalize();
    hex_encode(&digest[..8])
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}
