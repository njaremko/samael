//! Deterministic key bank, static attack fixtures, XML-Enc helpers, 6-mode response builders,
//! and SAML metadata builders.

use std::sync::OnceLock;

use aes::cipher::BlockCipherEncrypt;
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use base64::{Engine as _, engine::general_purpose};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeEncrypt as _, KeyIvInit as _};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::RandomizedEncryptor as _;
use samael::Timestamp;
#[cfg(feature = "rsa-1-5")]
use samael::crypto::XMLENC_RSA_1_5;
use samael::crypto::{
    AlgorithmUri, Certificate, CertificateParams, ContentEncryptionAlgorithm, DigestAlgorithm,
    EntropySource, KeySpec, MgfAlgorithm, PrivateKey, SignatureAlgorithm, SignaturePolicy,
    SigningCredentials, XMLENC_ELEMENT_TYPE, XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P,
    sign_xml_with_rng,
};
use samael::idp::{AuthnResponseParams, Error as IdpError, IdentityProvider};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{
    Binding, Endpoint, EntitiesDescriptor, EntityDescriptor, EntityDescriptorType,
    IdpSsoDescriptor, KeyDescriptor,
};
use samael::ns::SAML_PROTOCOL_NS;
use samael::schema::{
    CipherData, CipherValue, EncryptedAssertion, EncryptedData, EncryptedKey, EncryptedKeyInfo,
    EncryptionMethod, Mgf,
};
use samael::signature::{DigestMethod, Signature};
use samael::traits::ToXml as _;
use sha1::Sha1;
use sha2::Sha256;

use crate::sim::{EPOCH_MS, SimRng, StreamTag, ts_from_ms};

type Aes192Gcm = AesGcm<Aes192, U12>;

const DST_RSA2048_1_DER: &[u8] = include_bytes!("../../test_vectors/dst_rsa2048_1.der");
const DST_RSA2048_2_DER: &[u8] = include_bytes!("../../test_vectors/dst_rsa2048_2.der");
const IDP_RSA_KEY_DER: &[u8] = include_bytes!("../../test_vectors/idp_private_key.der");
const IDP_RSA_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");
const SMALL_RSA_KEY_DER: &[u8] = include_bytes!("../../test_vectors/private.der");
const SMALL_RSA_CERT_DER: &[u8] = include_bytes!("../../test_vectors/public.der");
const SMALL_RSA_CA_CERT_PEM: &[u8] = include_bytes!("../../test_vectors/cert.pem");
const SP_RSA_KEY_PEM: &[u8] = include_bytes!("../../test_vectors/sp_private.pem");
const SP_RSA_CA_CERT_PEM: &[u8] = include_bytes!("../../test_vectors/sp_cert.pem");
const EC_KEY_PEM: &[u8] = include_bytes!("../../test_vectors/ec_private.pem");
const EC_CERT_DER: &[u8] = include_bytes!("../../test_vectors/ec_cert.der");

/// Static ancestor-wrapping attack fixture.
pub const ANCESTOR_ATTACK_XML: &str = include_str!("../../test_vectors/ancestor_attack_signed.xml");
/// Static `<ds:Object>`-wrapping attack fixture.
pub const OBJECT_ATTACK_XML: &str = include_str!("../../test_vectors/object_attack_response.xml");
/// Static XPath-transform attack fixture.
pub const XPATH_ATTACK_XML: &str = include_str!("../../test_vectors/xpath_transform.xml");
/// Static XPointer-reference attack fixture.
pub const XPOINTER_ATTACK_XML: &str = include_str!("../../test_vectors/xpointer_attack_signed.xml");
/// Static `LogoutRequest` fixture used to test wrong-root rejection.
pub const LOGOUT_REQUEST_XML: &str = include_str!("../../test_vectors/logout_request.xml");

const DAY_MS: i64 = 86_400_000;

/// Asymmetric key family and size category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyKind {
    /// NIST P-256.
    EcP256,
    /// NIST P-384.
    EcP384,
    /// NIST P-521.
    EcP521,
    /// 1024-bit RSA (legacy; requires `min_rsa_bits(1024)` for signing/verification).
    Rsa1024,
    /// 2048-bit RSA.
    Rsa2048,
    /// 3072-bit RSA.
    Rsa3072,
}

impl KeyKind {
    /// Returns `true` for RSA key kinds.
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa1024 | Self::Rsa2048 | Self::Rsa3072)
    }
}

/// A deterministic keypair and matching certificate with cached RSA public key for encryption.
#[derive(Clone)]
pub struct KeyEntry {
    /// Key algorithm and size category.
    pub kind: KeyKind,
    /// Private key handle.
    pub private_key: PrivateKey,
    /// Matching X.509 certificate.
    pub cert: Certificate,
    /// Validated signing credentials bundle.
    pub creds: SigningCredentials,
    /// Cached `rsa::PublicKey` when `kind.is_rsa()`.
    pub rsa_pub: Option<rsa::PublicKey>,
}

/// Pre-populated deterministic pool of RSA (loaded from `test_vectors/`, zero runtime RSA keygen)
/// and EC keys/certificates.
#[derive(Clone)]
pub struct KeyBank {
    /// All key entries indexed by slot ID.
    pub entries: Vec<KeyEntry>,
    /// Pre-generated RSA-2048 key #1 with valid self-signed leaf cert.
    pub rsa2048_1: usize,
    /// Pre-generated RSA-2048 key #2 with valid self-signed leaf cert.
    pub rsa2048_2: usize,
    /// Pre-generated RSA-3072 key (`idp_private_key.der` + `idp_cert.der`).
    pub rsa3072: usize,
    /// Pre-generated RSA-1024 key with leaf cert (`private.der` + `public.der`).
    pub rsa1024_leaf: usize,
    /// Same RSA-1024 key (`private.der`) paired with CA:TRUE cert (`cert.pem`, valid in 2026-06).
    pub rsa1024_ca: usize,
    /// Pre-generated RSA-1024 key (`sp_private.pem`) with expired CA:TRUE cert (`sp_cert.pem`).
    pub rsa1024_sp_expired_ca: usize,
    /// Pre-generated EC P-256 key (`ec_private.pem` + `ec_cert.der`).
    pub ec_p256_vec: usize,
    /// Deterministically generated EC P-256 keys (valid certs).
    pub ec_p256_gen: [usize; 3],
    /// Deterministically generated EC P-384 key (valid cert).
    pub ec_p384_gen: usize,
    /// Deterministically generated EC P-521 key (valid cert).
    pub ec_p521_gen: usize,
    /// Deterministically generated EC P-256 key with expired leaf cert.
    pub ec_p256_expired: usize,
    /// Deterministically generated EC P-256 key with not-yet-valid leaf cert.
    pub ec_p256_future: usize,
}

fn rsa_pub_from_private(key: &PrivateKey) -> Option<rsa::PublicKey> {
    key.rsa_bits()?;
    let spki = key.public_key().to_spki_der().expect("SPKI encode");
    Some(rsa::PublicKey::from_public_key_der(&spki).expect("RSA SPKI decode"))
}

fn shared_key_bank_base() -> &'static KeyBank {
    static BASE: OnceLock<KeyBank> = OnceLock::new();
    BASE.get_or_init(|| KeyBank::build_fresh(0x5A4D_4145_4C5F_4453))
}

impl KeyBank {
    /// Builds the deterministic key bank for `seed`. Reuses immutable pre-signed slow fixtures
    /// (RSA-2048/3072, P-384, P-521, expired/future certs) from a fixed-seed `OnceLock` and
    /// derives a fresh deterministic P-256 keypair + leaf cert from `seed`. Zero runtime RSA keygen.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut bank = shared_key_bank_base().clone();
        let mut rng = SimRng::derive(seed, StreamTag::KeyBank, 0);
        let valid_start = ts_from_ms(EPOCH_MS - 10 * DAY_MS);
        let key =
            PrivateKey::generate_with_rng(KeySpec::EcP256, &mut rng).expect("generate EC key");
        let cert = Certificate::self_signed_at_with_rng(
            &key,
            &CertificateParams::new("ec256-seed.example", "ec256-seed.example", 365),
            valid_start,
            &mut rng,
        )
        .expect("self-sign EC cert");
        let creds = SigningCredentials::new(key.clone(), cert.clone()).expect("key matches cert");
        bank.entries[bank.ec_p256_gen[0]] = KeyEntry {
            kind: KeyKind::EcP256,
            private_key: key,
            cert,
            creds,
            rsa_pub: None,
        };
        bank
    }

    fn build_fresh(seed: u64) -> Self {
        let mut rng = SimRng::derive(seed, StreamTag::KeyBank, 0);
        let mut entries = Vec::with_capacity(16);

        let mut push = |kind: KeyKind, private_key: PrivateKey, cert: Certificate| -> usize {
            let id = entries.len();
            let rsa_pub = rsa_pub_from_private(&private_key);
            let creds = SigningCredentials::new(private_key.clone(), cert.clone())
                .expect("key matches cert");
            entries.push(KeyEntry {
                kind,
                private_key,
                cert,
                creds,
                rsa_pub,
            });
            id
        };

        let valid_start = ts_from_ms(EPOCH_MS - 10 * DAY_MS);
        let expired_start = ts_from_ms(EPOCH_MS - 20 * DAY_MS);
        let future_start = ts_from_ms(EPOCH_MS + 20 * DAY_MS);

        let r2048_1_key =
            PrivateKey::from_rsa_pkcs1_der(DST_RSA2048_1_DER).expect("load dst_rsa2048_1.der");
        let r2048_1_cert = Certificate::self_signed_at_with_rng(
            &r2048_1_key,
            &CertificateParams::new("dst-rsa2048-1.example", "dst-rsa2048-1.example", 365),
            valid_start,
            &mut rng,
        )
        .expect("self-sign rsa2048_1");
        let rsa2048_1 = push(KeyKind::Rsa2048, r2048_1_key, r2048_1_cert);

        let r2048_2_key =
            PrivateKey::from_rsa_pkcs1_der(DST_RSA2048_2_DER).expect("load dst_rsa2048_2.der");
        let r2048_2_cert = Certificate::self_signed_at_with_rng(
            &r2048_2_key,
            &CertificateParams::new("dst-rsa2048-2.example", "dst-rsa2048-2.example", 365),
            valid_start,
            &mut rng,
        )
        .expect("self-sign rsa2048_2");
        let rsa2048_2 = push(KeyKind::Rsa2048, r2048_2_key, r2048_2_cert);

        let rsa3072 = push(
            KeyKind::Rsa3072,
            PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).expect("load idp_private_key.der"),
            Certificate::from_der(IDP_RSA_CERT_DER).expect("load idp_cert.der"),
        );

        let small_key =
            PrivateKey::from_rsa_pkcs1_der(SMALL_RSA_KEY_DER).expect("load private.der");
        let rsa1024_leaf = push(
            KeyKind::Rsa1024,
            small_key.clone(),
            Certificate::from_der(SMALL_RSA_CERT_DER).expect("load public.der"),
        );
        let rsa1024_ca = push(
            KeyKind::Rsa1024,
            small_key,
            Certificate::from_pem(SMALL_RSA_CA_CERT_PEM).expect("load cert.pem"),
        );

        let rsa1024_sp_expired_ca = push(
            KeyKind::Rsa1024,
            PrivateKey::from_pem(SP_RSA_KEY_PEM).expect("load sp_private.pem"),
            Certificate::from_pem(SP_RSA_CA_CERT_PEM).expect("load sp_cert.pem"),
        );

        let ec_p256_vec = push(
            KeyKind::EcP256,
            PrivateKey::from_pem(EC_KEY_PEM).expect("load ec_private.pem"),
            Certificate::from_der(EC_CERT_DER).expect("load ec_cert.der"),
        );

        let mut gen_ec = |spec: KeySpec, kind: KeyKind, cn: &str, start: Timestamp, days: u32| {
            let key = PrivateKey::generate_with_rng(spec, &mut rng).expect("generate EC key");
            let cert = Certificate::self_signed_at_with_rng(
                &key,
                &CertificateParams::new(cn, cn, days),
                start,
                &mut rng,
            )
            .expect("self-sign EC cert");
            push(kind, key, cert)
        };

        let ec_p256_gen = [
            gen_ec(
                KeySpec::EcP256,
                KeyKind::EcP256,
                "ec256-0.example",
                valid_start,
                365,
            ),
            gen_ec(
                KeySpec::EcP256,
                KeyKind::EcP256,
                "ec256-1.example",
                valid_start,
                365,
            ),
            gen_ec(
                KeySpec::EcP256,
                KeyKind::EcP256,
                "ec256-2.example",
                valid_start,
                365,
            ),
        ];
        let ec_p384_gen = gen_ec(
            KeySpec::EcP384,
            KeyKind::EcP384,
            "ec384.example",
            valid_start,
            365,
        );
        let ec_p521_gen = gen_ec(
            KeySpec::EcP521,
            KeyKind::EcP521,
            "ec521.example",
            valid_start,
            365,
        );
        let ec_p256_expired = gen_ec(
            KeySpec::EcP256,
            KeyKind::EcP256,
            "ec256-expired.example",
            expired_start,
            1,
        );
        let ec_p256_future = gen_ec(
            KeySpec::EcP256,
            KeyKind::EcP256,
            "ec256-future.example",
            future_start,
            30,
        );

        Self {
            entries,
            rsa2048_1,
            rsa2048_2,
            rsa3072,
            rsa1024_leaf,
            rsa1024_ca,
            rsa1024_sp_expired_ca,
            ec_p256_vec,
            ec_p256_gen,
            ec_p384_gen,
            ec_p521_gen,
            ec_p256_expired,
            ec_p256_future,
        }
    }

    /// Returns the entry at `id`.
    #[must_use]
    pub fn get(&self, id: usize) -> &KeyEntry {
        &self.entries[id]
    }

    /// Picks a valid leaf signing key with the simulation's speed-weighted distribution
    /// (~60% P-256, ~10% P-384, ~5% P-521, ~20% RSA-2048/3072, ~5% RSA-1024).
    pub fn pick_weighted_signing_key(&self, rng: &mut SimRng) -> usize {
        let bucket = rng.choose_weighted(&[60, 10, 5, 20, 5]);
        match bucket {
            0 => {
                let pool = [
                    self.ec_p256_vec,
                    self.ec_p256_gen[0],
                    self.ec_p256_gen[1],
                    self.ec_p256_gen[2],
                ];
                *rng.choose(&pool)
            }
            1 => self.ec_p384_gen,
            2 => self.ec_p521_gen,
            3 => {
                let w = rng.choose_weighted(&[35, 35, 30]);
                match w {
                    0 => self.rsa2048_1,
                    1 => self.rsa2048_2,
                    _ => self.rsa3072,
                }
            }
            _ => self.rsa1024_leaf,
        }
    }

    /// Returns the 4 fast-to-decrypt RSA key IDs (RSA-2048 and RSA-1024).
    /// `rsa3072` stays available for signing/verification and as a wrong/decoy encryption key.
    #[must_use]
    pub fn rsa_decryption_pool(&self) -> [usize; 4] {
        [
            self.rsa2048_1,
            self.rsa2048_2,
            self.rsa1024_leaf,
            self.rsa1024_sp_expired_ca,
        ]
    }
}

/// Supported XML-Enc key-transport algorithms exercised by the harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyWrapSpec {
    /// `xmlenc#rsa-oaep-mgf1p` with default SHA-1 digest.
    OaepMgf1pDefaultSha1,
    /// `xmlenc#rsa-oaep-mgf1p` with explicit SHA-256 digest.
    OaepMgf1pSha256,
    /// `xmlenc11#rsa-oaep` with SHA-256 digest and MGF1-SHA256.
    Oaep11Sha256Mgf256,
    /// Deprecated `xmlenc#rsa-1_5` (enabled only with `--features rsa-1-5`).
    #[cfg(feature = "rsa-1-5")]
    Pkcs1v15,
}

impl KeyWrapSpec {
    /// Returns `true` when this spec is `rsa-1_5`.
    #[must_use]
    pub const fn is_rsa_1_5(self) -> bool {
        #[cfg(feature = "rsa-1-5")]
        {
            matches!(self, Self::Pkcs1v15)
        }
        #[cfg(not(feature = "rsa-1-5"))]
        {
            false
        }
    }
}

/// Picks an OAEP key wrap spec compatible with `rsa_bits` (all 3 fit 1024-bit+ keys for <=32B CEK).
pub fn pick_oaep_spec(rng: &mut SimRng) -> KeyWrapSpec {
    let specs = [
        KeyWrapSpec::OaepMgf1pDefaultSha1,
        KeyWrapSpec::OaepMgf1pSha256,
        KeyWrapSpec::Oaep11Sha256Mgf256,
    ];
    *rng.choose(&specs)
}

/// Deterministic ISO 10126 padding filled from `rng`.
#[must_use]
pub fn pad_iso10126_with_rng(plaintext: &[u8], rng: &mut SimRng) -> Vec<u8> {
    const BLOCK_SIZE: usize = 16;
    let pad_len = BLOCK_SIZE - (plaintext.len() % BLOCK_SIZE);
    let mut padded = Vec::with_capacity(plaintext.len() + pad_len);
    padded.extend_from_slice(plaintext);
    if pad_len > 1 {
        let start = padded.len();
        padded.resize(start + pad_len - 1, 0);
        rng.fill(&mut padded[start..]);
    }
    padded.push(pad_len as u8);
    padded
}

fn encrypt_gcm<C>(key: &[u8], iv: &[u8; 12], plaintext: &[u8]) -> Vec<u8>
where
    C: AeadInOut + KeyInit,
    for<'a> Nonce<C>: TryFrom<&'a [u8]>,
{
    let cipher = C::new_from_slice(key).expect("AES-GCM key");
    let nonce = Nonce::<C>::try_from(iv.as_slice())
        .ok()
        .expect("AES-GCM nonce");
    let mut ct = vec![0u8; plaintext.len()];
    let buf = InOutBuf::new(plaintext, &mut ct[..]).expect("GCM InOutBuf");
    let tag = cipher
        .encrypt_inout_detached(&nonce, b"", buf)
        .expect("GCM encrypt");
    let mut out = Vec::with_capacity(iv.len() + ct.len() + tag.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

fn encrypt_cbc<C>(key: &[u8], iv: &[u8; 16], plaintext: &[u8], rng: &mut SimRng) -> Vec<u8>
where
    C: BlockCipherEncrypt,
    cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
{
    let padded = pad_iso10126_with_rng(plaintext, rng);
    let encryptor = cbc::Encryptor::<C>::new_from_slices(key, iv).expect("AES-CBC key/iv");
    let mut ct = vec![0u8; padded.len()];
    encryptor
        .encrypt_padded_b2b::<NoPadding>(&padded, &mut ct)
        .expect("AES-CBC encrypt");
    let mut out = Vec::with_capacity(iv.len() + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

/// Encrypts `plaintext` with `alg` using deterministic IVs (and ISO 10126 padding) from `rng`.
#[must_use]
pub fn encrypt_content_with_rng(
    alg: ContentEncryptionAlgorithm,
    cek: &[u8],
    plaintext: &[u8],
    rng: &mut SimRng,
) -> Vec<u8> {
    if alg.is_aead() {
        let mut iv = [0u8; 12];
        rng.fill(&mut iv);
        match alg {
            ContentEncryptionAlgorithm::Aes128Gcm => encrypt_gcm::<Aes128Gcm>(cek, &iv, plaintext),
            ContentEncryptionAlgorithm::Aes192Gcm => encrypt_gcm::<Aes192Gcm>(cek, &iv, plaintext),
            ContentEncryptionAlgorithm::Aes256Gcm => encrypt_gcm::<Aes256Gcm>(cek, &iv, plaintext),
            other => panic!("unexpected AEAD algorithm: {other}"),
        }
    } else {
        let mut iv = [0u8; 16];
        rng.fill(&mut iv);
        match alg {
            ContentEncryptionAlgorithm::Aes128Cbc => {
                encrypt_cbc::<Aes128>(cek, &iv, plaintext, rng)
            }
            ContentEncryptionAlgorithm::Aes192Cbc => {
                encrypt_cbc::<Aes192>(cek, &iv, plaintext, rng)
            }
            ContentEncryptionAlgorithm::Aes256Cbc => {
                encrypt_cbc::<Aes256>(cek, &iv, plaintext, rng)
            }
            other => panic!("unexpected CBC algorithm: {other}"),
        }
    }
}

/// Wraps `cek` under `rsa_pub` using `spec` and deterministic randomness from `rng`.
#[must_use]
pub fn build_encrypted_key_with_rng(
    rsa_pub: &rsa::PublicKey,
    spec: KeyWrapSpec,
    cek: &[u8],
    rng: &mut SimRng,
) -> EncryptedKey {
    let (wrapped, method, digest, mgf) = match spec {
        KeyWrapSpec::OaepMgf1pDefaultSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP-SHA1 encrypt"),
            XMLENC_RSA_OAEP_MGF1P,
            None,
            None,
        ),
        KeyWrapSpec::OaepMgf1pSha256 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP-SHA256 encrypt"),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha256),
            None,
        ),
        KeyWrapSpec::Oaep11Sha256Mgf256 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha256>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA256 encrypt"),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha256),
            Some(MgfAlgorithm::Mgf1Sha256),
        ),
        #[cfg(feature = "rsa-1-5")]
        KeyWrapSpec::Pkcs1v15 => (
            rsa_pub
                .pkcs1v15_encrypt_with_rng(rng, cek)
                .expect("PKCS1v15 encrypt"),
            XMLENC_RSA_1_5,
            None,
            None,
        ),
    };

    EncryptedKey {
        id: None,
        recipient: None,
        encryption_method: Some(EncryptionMethod {
            algorithm: Some(method.to_owned()),
            digest_method: digest.map(|alg| DigestMethod {
                algorithm: AlgorithmUri::Known(alg),
            }),
            oaep_params: None,
            mgf: mgf.map(|alg| Mgf {
                algorithm: alg.uri().to_owned(),
            }),
        }),
        key_info: None,
        cipher_data: Some(CipherData {
            cipher_value: Some(CipherValue {
                value: general_purpose::STANDARD.encode(&wrapped),
            }),
        }),
    }
}

/// Builds a deterministic [`EncryptedAssertion`] with optional decoy and sibling `<EncryptedKey>`s.
#[must_use]
pub fn build_encrypted_assertion_with_rng(
    target_pub: &rsa::PublicKey,
    decoy_pubs: &[&rsa::PublicKey],
    sibling_mode: bool,
    spec: KeyWrapSpec,
    content_alg: ContentEncryptionAlgorithm,
    plaintext: &[u8],
    rng: &mut SimRng,
) -> EncryptedAssertion {
    let mut cek = vec![0u8; content_alg.key_len()];
    rng.fill(&mut cek);

    let mut keys = Vec::with_capacity(1 + decoy_pubs.len());
    keys.push(build_encrypted_key_with_rng(target_pub, spec, &cek, rng));
    for &decoy_pub in decoy_pubs {
        let mut fake_cek = vec![0u8; content_alg.key_len()];
        rng.fill(&mut fake_cek);
        keys.push(build_encrypted_key_with_rng(
            decoy_pub, spec, &fake_cek, rng,
        ));
    }
    rng.shuffle(&mut keys);

    let combined = encrypt_content_with_rng(content_alg, &cek, plaintext, rng);
    let (nested, sibling) = if sibling_mode {
        (Vec::new(), keys)
    } else {
        (keys, Vec::new())
    };

    EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: Some(content_alg.uri().to_owned()),
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: (!nested.is_empty()).then(|| EncryptedKeyInfo {
                id: None,
                encrypted_key: nested,
                retrieval_methods: Vec::new(),
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: general_purpose::STANDARD.encode(&combined),
                }),
            }),
        }),
        encrypted_key: sibling,
    }
}

/// The 6 SAML 2.0 `Response` signing/encryption topologies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseMode {
    /// Signed outer `Response`, unsigned plaintext `Assertion`.
    Case1a,
    /// Signed outer `Response`, signed plaintext `Assertion`.
    Case1aInnerSigned,
    /// Signed outer `Response`, encrypted unsigned `Assertion`.
    Case1b,
    /// Signed outer `Response`, encrypted signed `Assertion`.
    Case1bInnerSigned,
    /// Unsigned outer `Response`, signed plaintext `Assertion`.
    Case2,
    /// Unsigned outer `Response`, encrypted signed `Assertion` (sign-then-encrypt).
    Case3,
}

impl ResponseMode {
    /// All 6 modes in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Case1a,
        Self::Case1aInnerSigned,
        Self::Case1b,
        Self::Case1bInnerSigned,
        Self::Case2,
        Self::Case3,
    ];

    /// Whether the outer `Response` is signed.
    #[must_use]
    pub const fn outer_signed(self) -> bool {
        matches!(
            self,
            Self::Case1a | Self::Case1aInnerSigned | Self::Case1b | Self::Case1bInnerSigned
        )
    }

    /// Whether the inner `Assertion` is signed.
    #[must_use]
    pub const fn inner_signed(self) -> bool {
        matches!(
            self,
            Self::Case1aInnerSigned | Self::Case1bInnerSigned | Self::Case2 | Self::Case3
        )
    }

    /// Whether the inner `Assertion` is wrapped in `<EncryptedAssertion>`.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Case1b | Self::Case1bInnerSigned | Self::Case3)
    }
}

/// Encryption options when constructing a `Case1b`, `Case1bInnerSigned`, or `Case3` response.
pub struct EncOpts<'a> {
    /// Target SP RSA public key.
    pub target_pub: &'a rsa::PublicKey,
    /// Optional decoy RSA public keys (must not match the target SP's keys).
    pub decoy_pubs: Vec<&'a rsa::PublicKey>,
    /// Place `<EncryptedKey>` as a sibling of `<EncryptedData>`.
    pub sibling_mode: bool,
    /// Key-transport algorithm.
    pub key_wrap: KeyWrapSpec,
    /// Content-encryption algorithm.
    pub content_alg: ContentEncryptionAlgorithm,
    /// Whether `target_pub` corresponds to a fallback (non-primary) SP decryption key.
    pub used_fallback_key: bool,
}

/// Options for [`build_response_at_with_rng`].
pub struct ResponseBuildOpts<'a> {
    /// Signing/encryption mode.
    pub mode: ResponseMode,
    /// Credentials for signing the outer `Response` (when `mode.outer_signed()`).
    pub outer_creds: &'a SigningCredentials,
    /// Credentials for signing the inner `Assertion` (when `mode.inner_signed()`).
    pub inner_creds: &'a SigningCredentials,
    /// Use RSA-SHA1 signature algorithm when signing with an RSA key.
    pub use_sha1_sig: bool,
    /// Use SHA-1 reference digest algorithm.
    pub use_sha1_digest: bool,
    /// Required when `mode.is_encrypted()`.
    pub enc: Option<EncOpts<'a>>,
    /// Insert a benign XML comment between elements.
    pub add_extra_xml_comments: bool,
    /// Optional raw XML injected directly after `</saml2:Issuer>` inside the unsigned Case 1b inner assertion.
    pub inject_inner_xml_after_issuer: Option<&'a str>,
}

impl<'a> ResponseBuildOpts<'a> {
    /// Creates options using `creds` for both outer and inner signatures with optional flags disabled.
    #[must_use]
    pub fn new(mode: ResponseMode, creds: &'a SigningCredentials) -> Self {
        Self {
            mode,
            outer_creds: creds,
            inner_creds: creds,
            use_sha1_sig: false,
            use_sha1_digest: false,
            enc: None,
            add_extra_xml_comments: false,
            inject_inner_xml_after_issuer: None,
        }
    }
}

/// Result of constructing a deterministic SAML `Response`.
#[derive(Clone)]
pub struct BuiltResponse {
    /// Serialized XML document.
    pub xml: String,
    /// Plaintext inner assertion XML (signed if `mode.inner_signed()`) for downstream attacker mutations.
    pub inner_assertion_xml: String,
    /// Outer `Response/@ID`.
    pub response_id: String,
    /// Inner `Assertion/@ID`.
    pub assertion_id: String,
    /// Mode used to construct this response.
    pub mode: ResponseMode,
    /// Outer signing certificate, if `mode.outer_signed()`.
    pub outer_cert: Option<Certificate>,
    /// Inner signing certificate, if `mode.inner_signed()`.
    pub inner_cert: Option<Certificate>,
    /// Key-transport spec, if encrypted.
    pub key_wrap: Option<KeyWrapSpec>,
    /// Content-encryption algorithm, if encrypted.
    pub content_alg: Option<ContentEncryptionAlgorithm>,
    /// Whether a sibling `<EncryptedKey>` was used.
    pub used_sibling_key: bool,
    /// Whether decoy `<EncryptedKey>` entries were included.
    pub used_decoy_key: bool,
    /// Whether a fallback SP decryption key was targeted.
    pub used_fallback_decryption_key: bool,
    /// Whether SHA-1 signature or digest was emitted.
    pub used_sha1: bool,
    /// Assertion `NotOnOrAfter`.
    pub not_on_or_after: Timestamp,
}

/// Builds a [`Signature`] template matching `creds`, with optional SHA-1 opt-in.
#[must_use]
pub fn make_sig_template(
    reference_id: &str,
    creds: &SigningCredentials,
    use_sha1_sig: bool,
    use_sha1_digest: bool,
) -> (Signature, bool) {
    let default_alg = creds.default_signature_algorithm();
    let (sig_alg, sha1_sig) = if use_sha1_sig && creds.private_key().rsa_bits().is_some() {
        (SignatureAlgorithm::RsaSha1, true)
    } else {
        (default_alg, false)
    };
    let (digest_alg, sha1_dig) = if use_sha1_digest {
        (DigestAlgorithm::Sha1, true)
    } else {
        (default_alg.digest(), false)
    };
    let sig = Signature::template_with_encoded_cert(
        reference_id,
        creds.certificate_mime_base64().to_owned(),
        sig_alg,
        digest_alg,
    );
    (sig, sha1_sig || sha1_dig)
}

/// Builds a [`SignaturePolicy`] matching the configured key sizes and SHA-1 allowance.
#[must_use]
pub fn policy_for(allow_rsa1024: bool, allow_sha1: bool) -> SignaturePolicy {
    let mut policy = SignaturePolicy::default();
    if allow_rsa1024 {
        policy = policy.with_min_rsa_bits(1024);
    }
    if allow_sha1 {
        policy = policy
            .allow_signature_algorithm(SignatureAlgorithm::RsaSha1)
            .allow_digest_algorithm(DigestAlgorithm::Sha1);
    }
    policy
}

fn insert_before_closing_response(resp_xml: &str, child_xml: &str) -> String {
    let marker = "</saml2p:Response>";
    let idx = resp_xml
        .rfind(marker)
        .expect("serialized Response ends with </saml2p:Response>");
    let mut out = String::with_capacity(resp_xml.len() + child_xml.len());
    out.push_str(&resp_xml[..idx]);
    out.push_str(child_xml);
    out.push_str(&resp_xml[idx..]);
    out
}

/// Builds a SAML 2.0 `Response` in any of the 6 [`ResponseMode`]s deterministically.
pub fn build_response_at_with_rng<R: EntropySource + ?Sized>(
    idp: &IdentityProvider,
    params: &AuthnResponseParams<'_>,
    opts: &ResponseBuildOpts<'_>,
    now: Timestamp,
    policy: &SignaturePolicy,
    enc_rng: &mut SimRng,
    sign_rng: &mut R,
) -> Result<BuiltResponse, IdpError> {
    let mut template = idp.build_response_template_at_with_rng(params, now, sign_rng)?;
    let response_id = template.id.clone();
    let mut assertion = template
        .assertion
        .take()
        .expect("build_response_template always populates assertion");
    let assertion_id = assertion.id.clone();
    let not_on_or_after = assertion
        .conditions
        .as_ref()
        .and_then(|c| c.not_on_or_after)
        .expect("conditions not_on_or_after");

    let mut used_sha1 = false;
    let inner_assertion_xml = if opts.mode.inner_signed() {
        let (sig, s) = make_sig_template(
            &assertion_id,
            opts.inner_creds,
            opts.use_sha1_sig,
            opts.use_sha1_digest,
        );
        used_sha1 |= s;
        assertion.signature = Some(sig);
        let unsigned_assertion = assertion.to_xml()?;
        sign_xml_with_rng(
            &unsigned_assertion,
            opts.inner_creds.private_key(),
            policy,
            sign_rng,
        )?
    } else {
        assertion.signature = None;
        let mut raw = assertion.to_xml()?;
        if let Some(inject) = opts.inject_inner_xml_after_issuer
            && let Some(pos) = raw.find("</saml2:Issuer>")
        {
            let insert_at = pos + "</saml2:Issuer>".len();
            raw.insert_str(insert_at, inject);
        }
        raw
    };

    if opts.mode.outer_signed() {
        let (sig, s) = make_sig_template(
            &response_id,
            opts.outer_creds,
            opts.use_sha1_sig,
            opts.use_sha1_digest,
        );
        used_sha1 |= s;
        template.signature = Some(sig);
    } else {
        template.signature = None;
    }

    let (key_wrap, content_alg, used_sibling_key, used_decoy_key, used_fallback_decryption_key) =
        if opts.mode.is_encrypted() {
            let enc = opts
                .enc
                .as_ref()
                .expect("EncOpts required for encrypted response mode");
            let ea = build_encrypted_assertion_with_rng(
                enc.target_pub,
                &enc.decoy_pubs,
                enc.sibling_mode,
                enc.key_wrap,
                enc.content_alg,
                inner_assertion_xml.as_bytes(),
                enc_rng,
            );
            template.encrypted_assertion = Some(ea);
            (
                Some(enc.key_wrap),
                Some(enc.content_alg),
                enc.sibling_mode,
                !enc.decoy_pubs.is_empty(),
                enc.used_fallback_key,
            )
        } else {
            (None, None, false, false, false)
        };

    let mut outer_xml = template.to_xml_document()?;
    if !opts.mode.is_encrypted() {
        outer_xml = insert_before_closing_response(&outer_xml, &inner_assertion_xml);
    }

    let mut final_xml = if opts.mode.outer_signed() {
        sign_xml_with_rng(&outer_xml, opts.outer_creds.private_key(), policy, sign_rng)?
    } else {
        outer_xml
    };

    if opts.add_extra_xml_comments {
        final_xml = final_xml.replacen("</saml2p:Status>", "<!--dst-pad--></saml2p:Status>", 1);
    }

    Ok(BuiltResponse {
        xml: final_xml,
        inner_assertion_xml,
        response_id,
        assertion_id,
        mode: opts.mode,
        outer_cert: opts
            .mode
            .outer_signed()
            .then(|| opts.outer_creds.certificate().clone()),
        inner_cert: opts
            .mode
            .inner_signed()
            .then(|| opts.inner_creds.certificate().clone()),
        key_wrap,
        content_alg,
        used_sibling_key,
        used_decoy_key,
        used_fallback_decryption_key,
        used_sha1,
        not_on_or_after,
    })
}

/// Builds an IdP `<md:EntityDescriptor>` from certificate groups (each group becomes one
/// `<md:KeyDescriptor use="signing">` containing one `<ds:X509Data>`).
#[must_use]
pub fn build_idp_entity_descriptor(
    entity_id: &str,
    post_url: &str,
    redirect_url: &str,
    cert_groups: &[Vec<Certificate>],
    entity_valid_until: Option<Timestamp>,
    desc_valid_until: Option<Timestamp>,
) -> EntityDescriptor {
    let key_descriptors = cert_groups
        .iter()
        .map(|certs| KeyDescriptor {
            key_use: Some("signing".to_owned()),
            key_info: KeyInfo {
                id: None,
                x509_data: vec![X509Data {
                    certificates: certs.iter().map(Certificate::to_base64).collect(),
                }],
            },
            encryption_methods: Vec::new(),
        })
        .collect();

    let desc = IdpSsoDescriptor {
        protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
        valid_until: desc_valid_until,
        key_descriptors,
        single_sign_on_services: vec![
            Endpoint {
                binding: Binding::HttpPost.uri().to_owned(),
                location: post_url.to_owned(),
                response_location: None,
            },
            Endpoint {
                binding: Binding::HttpRedirect.uri().to_owned(),
                location: redirect_url.to_owned(),
                response_location: None,
            },
        ],
        ..IdpSsoDescriptor::default()
    };

    EntityDescriptor {
        entity_id: Some(entity_id.to_owned()),
        valid_until: entity_valid_until,
        idp_sso_descriptors: vec![desc],
        ..EntityDescriptor::default()
    }
}

/// Wraps one or more [`EntityDescriptor`]s in an [`EntitiesDescriptor`] with `outer_valid_until`.
#[must_use]
pub fn wrap_in_entities_descriptor(
    entities: Vec<EntityDescriptor>,
    outer_valid_until: Option<Timestamp>,
) -> EntitiesDescriptor {
    EntitiesDescriptor {
        id: None,
        name: Some("dst-federation".to_owned()),
        valid_until: outer_valid_until,
        cache_duration: None,
        signature: None,
        extensions: None,
        descriptors: entities
            .into_iter()
            .map(|ed| EntityDescriptorType::EntityDescriptor(Box::new(ed)))
            .collect(),
    }
}

/// Appends `ca_cert` into the first signing `KeyDescriptor`'s `<ds:X509Data>` of an SP metadata descriptor.
pub fn add_mixed_ca_cert_to_sp_ed(ed: &mut EntityDescriptor, ca_cert: &Certificate) {
    if let Some(sp_desc) = ed.sp_sso_descriptors.first_mut()
        && let Some(kd) = sp_desc.key_descriptors.iter_mut().find(|k| k.is_signing())
        && let Some(x509) = kd.key_info.x509_data.first_mut()
    {
        x509.certificates.push(ca_cert.to_base64());
    }
}

/// Extracts `value="..."` from a hidden `<input>` element in an HTML POST form.
#[must_use]
pub fn extract_hidden_input<'a>(html: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!(r#"name="{name}" value=""#);
    let start = html.find(&marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(&html[start..start + end])
}

/// Inserts deterministic XML 1.0 whitespace into a Base64 string.
#[must_use]
pub fn xml_whitespace_wrap_b64(b64: &str, rng: &mut SimRng) -> String {
    let mut out = String::with_capacity(b64.len() + b64.len() / 32 + 4);
    out.push('\n');
    let chunk_len = if rng.chance_bps(5_000) { 64 } else { 76 };
    let bytes = b64.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let end = (i + chunk_len).min(bytes.len());
        let chunk = std::str::from_utf8(&bytes[i..end]).expect("base64 is ASCII");
        out.push_str(chunk);
        if end < bytes.len() {
            out.push_str(if rng.chance_bps(5_000) {
                "\r\n"
            } else {
                "\n  "
            });
        }
        i = end;
    }
    out.push(' ');
    out
}

/// Extracts the first `ID="..."` attribute occurring after `after_tag`.
#[must_use]
pub fn extract_id_after<'a>(xml: &'a str, after_tag: &str) -> Option<&'a str> {
    let start = xml.find(after_tag)?;
    let rest = &xml[start..];
    let id_pos = rest.find("ID=\"")? + 4;
    let end = rest[id_pos..].find('"')?;
    Some(&rest[id_pos..id_pos + end])
}
