//! Shared XML-Enc and HTML form helpers for integration tests.
//!
//! All randomness-consuming functions are parameterized over [`TryCryptoRng`] so
//! deterministic simulation tests (`sso_dst`) can supply a seeded PRNG without
//! referencing OS entropy APIs here.

#![allow(dead_code)]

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
use rsa::rand_core::TryCryptoRng;
use rsa::traits::RandomizedEncryptor as _;
use samael::crypto::{
    AlgorithmUri, ContentEncryptionAlgorithm, DigestAlgorithm, MgfAlgorithm, PrivateKey,
    XMLENC_ELEMENT_TYPE, XMLENC_RSA_1_5, XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P,
};
use samael::schema::{
    CipherData, CipherValue, EncryptedAssertion, EncryptedData, EncryptedKey, EncryptedKeyInfo,
    EncryptionMethod, Mgf,
};
use samael::signature::DigestMethod;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

type Aes192Gcm = AesGcm<Aes192, U12>;

/// Extracts the [`rsa::PublicKey`] corresponding to an RSA [`PrivateKey`].
#[must_use]
pub fn rsa_pub_from_private(key: &PrivateKey) -> rsa::PublicKey {
    let spki = key.public_key().to_spki_der().expect("RSA SPKI encode");
    rsa::PublicKey::from_public_key_der(&spki).expect("RSA SPKI decode")
}

/// Extracts `value="..."` from a hidden `<input>` element in an HTML POST form.
#[must_use]
pub fn extract_hidden_input<'a>(html: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!(r#"name="{name}" value=""#);
    let start = html.find(&marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(&html[start..start + end])
}

fn pad_iso10126_with(plaintext: &[u8], fill_pad: impl FnOnce(&mut [u8])) -> Vec<u8> {
    const BLOCK_SIZE: usize = 16;
    let pad_len = BLOCK_SIZE - (plaintext.len() % BLOCK_SIZE);
    let mut padded = Vec::with_capacity(plaintext.len() + pad_len);
    padded.extend_from_slice(plaintext);
    if pad_len > 1 {
        let start = padded.len();
        padded.resize(start + pad_len - 1, 0);
        fill_pad(&mut padded[start..]);
    }
    padded.push(pad_len as u8);
    padded
}

/// Applies XML-Enc §5.2 ISO 10126 padding using deterministic non-PKCS#7 pad bytes (`0xa0 + i`).
#[must_use]
pub fn pad_iso10126(plaintext: &[u8]) -> Vec<u8> {
    pad_iso10126_with(plaintext, |buf| {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = 0xa0u8.wrapping_add(i as u8);
        }
    })
}

/// Applies XML-Enc §5.2 ISO 10126 padding with random pad bytes drawn from `rng`.
#[must_use]
pub fn pad_iso10126_with_rng<R: TryCryptoRng + ?Sized>(plaintext: &[u8], rng: &mut R) -> Vec<u8> {
    pad_iso10126_with(plaintext, |buf| {
        rng.try_fill_bytes(buf).expect("ISO 10126 pad RNG");
    })
}

/// Encrypts `plaintext` with AES-GCM, returning `iv || ciphertext || tag`.
#[must_use]
pub fn encrypt_gcm<C>(key: &[u8], iv: &[u8; 12], plaintext: &[u8]) -> Vec<u8>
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

fn encrypt_cbc_padded<C>(key: &[u8], iv: &[u8; 16], padded: &[u8]) -> Vec<u8>
where
    C: BlockCipherEncrypt,
    cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
{
    let encryptor = cbc::Encryptor::<C>::new_from_slices(key, iv).expect("AES-CBC key/iv");
    let mut ct = vec![0u8; padded.len()];
    encryptor
        .encrypt_padded_b2b::<NoPadding>(padded, &mut ct)
        .expect("AES-CBC encrypt");
    let mut out = Vec::with_capacity(iv.len() + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

/// Encrypts `plaintext` with AES-CBC and deterministic non-PKCS#7 ISO 10126 padding (`iv || ct`).
#[must_use]
pub fn encrypt_cbc<C>(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8>
where
    C: BlockCipherEncrypt,
    cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
{
    let padded = pad_iso10126(plaintext);
    encrypt_cbc_padded::<C>(key, iv, &padded)
}

/// Encrypts `plaintext` with `alg` using fixed IVs and non-PKCS#7 ISO 10126 padding (`0xa0 + i`).
#[must_use]
pub fn encrypt_content(alg: ContentEncryptionAlgorithm, cek: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let gcm_iv = [0x22u8; 12];
    let cbc_iv = [0x11u8; 16];
    match alg {
        ContentEncryptionAlgorithm::Aes128Gcm => encrypt_gcm::<Aes128Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes192Gcm => encrypt_gcm::<Aes192Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes256Gcm => encrypt_gcm::<Aes256Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes128Cbc => encrypt_cbc::<Aes128>(cek, &cbc_iv, plaintext),
        ContentEncryptionAlgorithm::Aes192Cbc => encrypt_cbc::<Aes192>(cek, &cbc_iv, plaintext),
        ContentEncryptionAlgorithm::Aes256Cbc => encrypt_cbc::<Aes256>(cek, &cbc_iv, plaintext),
        other => panic!("unexpected content encryption algorithm: {other}"),
    }
}

/// Encrypts `plaintext` with `alg` using IVs (and ISO 10126 padding) drawn from `rng`.
#[must_use]
pub fn encrypt_content_with_rng<R: TryCryptoRng + ?Sized>(
    alg: ContentEncryptionAlgorithm,
    cek: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Vec<u8> {
    if alg.is_aead() {
        let mut iv = [0u8; 12];
        rng.try_fill_bytes(&mut iv).expect("AES-GCM IV RNG");
        match alg {
            ContentEncryptionAlgorithm::Aes128Gcm => encrypt_gcm::<Aes128Gcm>(cek, &iv, plaintext),
            ContentEncryptionAlgorithm::Aes192Gcm => encrypt_gcm::<Aes192Gcm>(cek, &iv, plaintext),
            ContentEncryptionAlgorithm::Aes256Gcm => encrypt_gcm::<Aes256Gcm>(cek, &iv, plaintext),
            other => panic!("unexpected AEAD algorithm: {other}"),
        }
    } else {
        let mut iv = [0u8; 16];
        rng.try_fill_bytes(&mut iv).expect("AES-CBC IV RNG");
        let padded = pad_iso10126_with_rng(plaintext, rng);
        match alg {
            ContentEncryptionAlgorithm::Aes128Cbc => {
                encrypt_cbc_padded::<Aes128>(cek, &iv, &padded)
            }
            ContentEncryptionAlgorithm::Aes192Cbc => {
                encrypt_cbc_padded::<Aes192>(cek, &iv, &padded)
            }
            ContentEncryptionAlgorithm::Aes256Cbc => {
                encrypt_cbc_padded::<Aes256>(cek, &iv, &padded)
            }
            other => panic!("unexpected CBC algorithm: {other}"),
        }
    }
}

/// Supported XML-Enc key-transport algorithms for integration tests.
///
/// [`Self::Pkcs1v15`] is intentionally ungated so callers can construct `rsa-1_5` test vectors
/// even when compiling without the `rsa-1-5` crate feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyWrapSpec {
    /// `xmlenc#rsa-oaep-mgf1p` with default SHA-1 digest.
    OaepMgf1pDefaultSha1,
    /// `xmlenc#rsa-oaep-mgf1p` with explicit SHA-1 digest.
    OaepMgf1pSha1,
    /// `xmlenc#rsa-oaep-mgf1p` with explicit SHA-256 digest.
    OaepMgf1pSha256,
    /// `xmlenc#rsa-oaep-mgf1p` with explicit SHA-512 digest.
    OaepMgf1pSha512,
    /// `xmlenc11#rsa-oaep` with default SHA-1 digest and MGF1-SHA1.
    Oaep11DefaultSha1,
    /// `xmlenc11#rsa-oaep` with SHA-256 digest and MGF1-SHA256.
    Oaep11Sha256Mgf256,
    /// `xmlenc11#rsa-oaep` with SHA-384 digest and MGF1-SHA384.
    Oaep11Sha384Mgf384,
    /// `xmlenc11#rsa-oaep` with SHA-512 digest and MGF1-SHA512.
    Oaep11Sha512Mgf512,
    /// `xmlenc11#rsa-oaep` with SHA-256 digest and MGF1-SHA1.
    Oaep11Sha256Mgf1,
    /// `xmlenc11#rsa-oaep` with SHA-512 digest and MGF1-SHA256.
    Oaep11Sha512Mgf256,
    /// Deprecated `xmlenc#rsa-1_5`.
    Pkcs1v15,
}

impl KeyWrapSpec {
    /// Returns `true` when this spec is `rsa-1_5`.
    #[must_use]
    pub const fn is_rsa_1_5(self) -> bool {
        matches!(self, Self::Pkcs1v15)
    }
}

/// Wraps `cek` under `rsa_pub` using `spec` and randomness from `rng`.
#[must_use]
pub fn build_encrypted_key_with_rng<R: TryCryptoRng + ?Sized>(
    rsa_pub: &rsa::PublicKey,
    spec: KeyWrapSpec,
    cek: &[u8],
    rng: &mut R,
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
        KeyWrapSpec::OaepMgf1pSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP-SHA1 encrypt"),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha1),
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
        KeyWrapSpec::OaepMgf1pSha512 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP-SHA512 encrypt"),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha512),
            None,
        ),
        KeyWrapSpec::Oaep11DefaultSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA1 encrypt"),
            XMLENC_RSA_OAEP,
            None,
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
        KeyWrapSpec::Oaep11Sha384Mgf384 => (
            rsa::oaep::EncryptingKey::<Sha384, Sha384>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA384 encrypt"),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha384),
            Some(MgfAlgorithm::Mgf1Sha384),
        ),
        KeyWrapSpec::Oaep11Sha512Mgf512 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha512>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA512 encrypt"),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha512),
            Some(MgfAlgorithm::Mgf1Sha512),
        ),
        KeyWrapSpec::Oaep11Sha256Mgf1 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA256-MGF1 encrypt"),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha256),
            Some(MgfAlgorithm::Mgf1Sha1),
        ),
        KeyWrapSpec::Oaep11Sha512Mgf256 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha256>::new(rsa_pub.clone())
                .encrypt_with_rng(rng, cek)
                .expect("OAEP11-SHA512-MGF256 encrypt"),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha512),
            Some(MgfAlgorithm::Mgf1Sha256),
        ),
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
            algorithm: method.to_owned(),
            key_size: None,
            digest_method: digest.map(|alg| DigestMethod {
                algorithm: AlgorithmUri::Known(alg),
            }),
            oaep_params: None,
            mgf: mgf.map(|alg| Mgf {
                algorithm: AlgorithmUri::Known(alg),
            }),
        }),
        key_info: None,
        cipher_data: Some(CipherData {
            cipher_value: Some(CipherValue {
                value: general_purpose::STANDARD.encode(&wrapped),
            }),
        }),
        reference_list: None,
    }
}

/// Assembles an [`EncryptedAssertion`] from nested and sibling [`EncryptedKey`] lists and raw
/// `iv || ciphertext [|| tag]` bytes.
#[must_use]
pub fn wrap_encrypted_assertion(
    content_alg: ContentEncryptionAlgorithm,
    nested: Vec<EncryptedKey>,
    sibling: Vec<EncryptedKey>,
    combined_ciphertext: &[u8],
) -> EncryptedAssertion {
    EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: content_alg.uri().to_owned(),
                key_size: None,
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: (!nested.is_empty()).then(|| EncryptedKeyInfo {
                id: None,
                encrypted_keys: nested,
                retrieval_methods: Vec::new(),
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: general_purpose::STANDARD.encode(combined_ciphertext),
                }),
            }),
        }),
        encrypted_keys: sibling,
    }
}

fn shuffle_with_rng<T, R: TryCryptoRng + ?Sized>(slice: &mut [T], rng: &mut R) {
    for i in (1..slice.len()).rev() {
        let upper = (i + 1) as u64;
        let range = u128::from(upper);
        let mut m = u128::from(rng.try_next_u64().expect("shuffle RNG")) * range;
        let mut lo = m as u64;
        if lo < upper {
            let threshold = upper.wrapping_neg() % upper;
            while lo < threshold {
                m = u128::from(rng.try_next_u64().expect("shuffle RNG")) * range;
                lo = m as u64;
            }
        }
        let j = (m >> 64) as usize;
        slice.swap(i, j);
    }
}

/// Builds an [`EncryptedAssertion`] with optional decoy and sibling `<EncryptedKey>`s using `rng`.
#[must_use]
pub fn build_encrypted_assertion_with_rng<R: TryCryptoRng + ?Sized>(
    target_pub: &rsa::PublicKey,
    decoy_pubs: &[&rsa::PublicKey],
    sibling_mode: bool,
    spec: KeyWrapSpec,
    content_alg: ContentEncryptionAlgorithm,
    plaintext: &[u8],
    rng: &mut R,
) -> EncryptedAssertion {
    let mut cek = vec![0u8; content_alg.key_len()];
    rng.try_fill_bytes(&mut cek).expect("CEK RNG");

    let mut keys = Vec::with_capacity(1 + decoy_pubs.len());
    keys.push(build_encrypted_key_with_rng(target_pub, spec, &cek, rng));
    for &decoy_pub in decoy_pubs {
        let mut fake_cek = vec![0u8; content_alg.key_len()];
        rng.try_fill_bytes(&mut fake_cek).expect("decoy CEK RNG");
        keys.push(build_encrypted_key_with_rng(
            decoy_pub, spec, &fake_cek, rng,
        ));
    }
    shuffle_with_rng(&mut keys, rng);

    let combined = encrypt_content_with_rng(content_alg, &cek, plaintext, rng);
    let (nested, sibling) = if sibling_mode {
        (Vec::new(), keys)
    } else {
        (keys, Vec::new())
    };
    wrap_encrypted_assertion(content_alg, nested, sibling, &combined)
}
