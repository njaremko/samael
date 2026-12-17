//! Pure-Rust XML-Enc 1.0 / 1.1 key transport and content decryption primitives.

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt as _, KeyIvInit as _};
use sha2::{Sha256, Sha384, Sha512};
use subtle::{ConditionallySelectable as _, ConstantTimeEq as _, ConstantTimeLess as _};
use zeroize::{Zeroize as _, Zeroizing};

use samael_core::algorithms::{
    ContentEncryptionAlgorithm, DigestAlgorithm, KeyTransportAlgorithm, MgfAlgorithm,
};
use samael_core::cert_encoding::decode_base64_xml_bounded;
#[cfg(feature = "sha1")]
use samael_core::ns::XMLENC_RSA_OAEP_MGF1P;
use samael_core::ns::{
    MAX_ENCRYPTED_VALUE_BYTES, XMLENC_AES128_CBC, XMLENC_AES128_GCM, XMLENC_AES192_CBC,
    XMLENC_AES192_GCM, XMLENC_AES256_CBC, XMLENC_AES256_GCM, XMLENC_RSA_OAEP,
};

use crate::KeyTransportParams;
use crate::error::CryptoError;
use crate::keys::PrivateKey;
use crate::rng::{EntropySource, RandCoreAdapter, SystemRng};
use crate::secrets::SecretBytes;

type Aes192Gcm = AesGcm<Aes192, U12>;

/// Upper bound on base64-encoded RSA-encrypted transport key text before decoding (16 KiB).
const MAX_ENCRYPTED_KEY_BASE64_BYTES: usize = 16 * 1024;

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const CBC_IV_LEN: usize = 16;
const CBC_BLOCK_SIZE: usize = 16;

/// All supported XML-Enc content encryption and RSA-OAEP key transport algorithm URIs.
///
/// `xmlenc#rsa-oaep-mgf1p` (XML-Enc 1.0 RSA-OAEP with MGF1-SHA1) is included only when the
/// `sha1` Cargo feature is enabled. Legacy `xmlenc#rsa-1_5` is intentionally never listed here
/// even when the `rsa-1-5` feature is enabled.
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub const SUPPORTED_ENCRYPTION_METHODS: &[&str] = &[
    XMLENC_AES128_GCM,
    XMLENC_AES192_GCM,
    XMLENC_AES256_GCM,
    XMLENC_AES128_CBC,
    XMLENC_AES192_CBC,
    XMLENC_AES256_CBC,
    #[cfg(feature = "sha1")]
    XMLENC_RSA_OAEP_MGF1P,
    XMLENC_RSA_OAEP,
];

#[derive(Clone, Copy)]
enum OaepHash {
    #[cfg(feature = "sha1")]
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum KeyTransportScheme {
    Oaep {
        digest: OaepHash,
        mgf: OaepHash,
    },
    #[cfg(feature = "rsa-1-5")]
    Pkcs1v15,
}

fn digest_to_oaep_hash(alg: DigestAlgorithm, method: &str) -> Result<OaepHash, CryptoError> {
    let _ = method;
    match alg {
        #[cfg(feature = "sha1")]
        DigestAlgorithm::Sha1 => Ok(OaepHash::Sha1),
        #[cfg(not(feature = "sha1"))]
        DigestAlgorithm::Sha1 => Err(CryptoError::EncryptedAssertionKeyMethodUnsupported {
            method: method.to_owned(),
        }),
        DigestAlgorithm::Sha256 => Ok(OaepHash::Sha256),
        DigestAlgorithm::Sha384 => Ok(OaepHash::Sha384),
        DigestAlgorithm::Sha512 => Ok(OaepHash::Sha512),
        _ => Err(CryptoError::DecryptionFailed),
    }
}

fn parse_oaep_digest(uri: Option<&str>, method: &str) -> Result<OaepHash, CryptoError> {
    let alg = match uri {
        None => DigestAlgorithm::Sha1,
        Some(raw) => DigestAlgorithm::from_uri(raw).ok_or(CryptoError::DecryptionFailed)?,
    };
    digest_to_oaep_hash(alg, method)
}

fn parse_oaep_mgf(uri: Option<&str>, method: &str) -> Result<OaepHash, CryptoError> {
    let alg = match uri {
        None => MgfAlgorithm::Mgf1Sha1,
        Some(raw) => MgfAlgorithm::from_uri(raw).ok_or(CryptoError::DecryptionFailed)?,
    };
    digest_to_oaep_hash(alg.digest(), method)
}

macro_rules! decrypt_oaep_with_digest {
    ($rsa_key:expr, $rng:expr, $ct:expr, $D:ty, $mgf:expr) => {
        match $mgf {
            #[cfg(feature = "sha1")]
            OaepHash::Sha1 => $rsa_key.decrypt_blinded(
                $rng,
                rsa::Oaep::<$D, sha1::Sha1>::new_with_mgf_hash(),
                $ct,
            ),
            OaepHash::Sha256 => {
                $rsa_key.decrypt_blinded($rng, rsa::Oaep::<$D, Sha256>::new_with_mgf_hash(), $ct)
            }
            OaepHash::Sha384 => {
                $rsa_key.decrypt_blinded($rng, rsa::Oaep::<$D, Sha384>::new_with_mgf_hash(), $ct)
            }
            OaepHash::Sha512 => {
                $rsa_key.decrypt_blinded($rng, rsa::Oaep::<$D, Sha512>::new_with_mgf_hash(), $ct)
            }
        }
    };
}

macro_rules! decrypt_oaep {
    ($rsa_key:expr, $rng:expr, $ct:expr, $digest:expr, $mgf:expr) => {
        match $digest {
            #[cfg(feature = "sha1")]
            OaepHash::Sha1 => decrypt_oaep_with_digest!($rsa_key, $rng, $ct, sha1::Sha1, $mgf),
            OaepHash::Sha256 => decrypt_oaep_with_digest!($rsa_key, $rng, $ct, Sha256, $mgf),
            OaepHash::Sha384 => decrypt_oaep_with_digest!($rsa_key, $rng, $ct, Sha384, $mgf),
            OaepHash::Sha512 => decrypt_oaep_with_digest!($rsa_key, $rng, $ct, Sha512, $mgf),
        }
    };
}

/// Decrypts the wrapped symmetric content-encryption key from an `<xenc:EncryptedKey>`
/// `CipherValue` text string.
///
/// Always uses RSA blinding via [`SystemRng`]. Rejects `Some(_)` `oaep_params` (including empty).
/// RSA-OAEP SHA-1 support (`rsa-oaep-mgf1p` / MGF1-SHA1, and `rsa-oaep` with an explicit or
/// omitted default SHA-1 digest or MGF) is governed exclusively by the `sha1` Cargo feature, not by
/// [`SignaturePolicy`](crate::SignaturePolicy). When the `sha1` feature is disabled, those
/// combinations fail closed with [`CryptoError::EncryptedAssertionKeyMethodUnsupported`].
///
/// # Upstream RSAES-OAEP caveat
/// In `rsa` 0.10.0, `oaep::decrypt_inner` discards the leading `Y` octet of the encoded message
/// instead of checking `Y == 0x00` (RFC 8017 §7.1.2 step 3.g).
///
/// # Note on `rsa-1_5` implicit rejection
/// When `rsa-1-5` is enabled and `params.allow_rsa_1_5` is `true`, `rsa` implements
/// implicit rejection: invalid PKCS#1 v1.5 padding returns `Ok(synthetic_bytes)` rather
/// than `Err`. Callers MUST pair this call with [`decrypt_assertion_value_bytes_ct`] inside
/// the candidate loop so synthetic keys do not abort before a later matching recipient key.
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decrypt_assertion_key_info(
    cipher_value_b64: &str,
    params: &KeyTransportParams<'_>,
    key: &PrivateKey,
) -> Result<SecretBytes, CryptoError> {
    decrypt_assertion_key_info_inner(cipher_value_b64, params, key, &mut SystemRng)
}

/// Like [`decrypt_assertion_key_info`], supplying `rng` for RSA blinding.
///
/// If `rng` returns an error during RSA decryption, it is returned as
/// [`CryptoError::RandomGenerationFailed`]. Production callers must pass a CSPRNG such as
/// [`SystemRng`]; see [`EntropySource`].
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decrypt_assertion_key_info_with_rng<R: EntropySource + ?Sized>(
    cipher_value_b64: &str,
    params: &KeyTransportParams<'_>,
    key: &PrivateKey,
    mut rng: &mut R,
) -> Result<SecretBytes, CryptoError> {
    decrypt_assertion_key_info_inner(cipher_value_b64, params, key, &mut rng)
}

fn decrypt_assertion_key_info_inner(
    cipher_value_b64: &str,
    params: &KeyTransportParams<'_>,
    key: &PrivateKey,
    rng: &mut dyn EntropySource,
) -> Result<SecretBytes, CryptoError> {
    let scheme = match KeyTransportAlgorithm::from_uri(params.method) {
        #[cfg(feature = "sha1")]
        Some(KeyTransportAlgorithm::RsaOaepMgf1p) => {
            if params.oaep_params.is_some() || params.mgf.is_some() {
                return Err(CryptoError::DecryptionFailed);
            }
            let digest = parse_oaep_digest(params.digest_method, params.method)?;
            KeyTransportScheme::Oaep {
                digest,
                mgf: OaepHash::Sha1,
            }
        }
        Some(KeyTransportAlgorithm::RsaOaep11) => {
            if params.oaep_params.is_some() {
                return Err(CryptoError::DecryptionFailed);
            }
            let digest = parse_oaep_digest(params.digest_method, params.method)?;
            let mgf = parse_oaep_mgf(params.mgf, params.method)?;
            KeyTransportScheme::Oaep { digest, mgf }
        }
        #[cfg(feature = "rsa-1-5")]
        Some(KeyTransportAlgorithm::RsaPkcs1v15) if params.allow_rsa_1_5 => {
            if params.digest_method.is_some()
                || params.mgf.is_some()
                || params.oaep_params.is_some()
            {
                return Err(CryptoError::DecryptionFailed);
            }
            KeyTransportScheme::Pkcs1v15
        }
        _ => {
            return Err(CryptoError::EncryptedAssertionKeyMethodUnsupported {
                method: params.method.to_owned(),
            });
        }
    };

    let Some(rsa_key) = key.as_rsa() else {
        return Err(CryptoError::DecryptionFailed);
    };
    let ciphertext =
        decode_base64_xml_bounded(cipher_value_b64, MAX_ENCRYPTED_KEY_BASE64_BYTES / 2)
            .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut adapter = RandCoreAdapter::new(rng);
    let plaintext = match scheme {
        KeyTransportScheme::Oaep { digest, mgf } => {
            decrypt_oaep!(rsa_key, &mut adapter, &ciphertext, digest, mgf)
        }
        #[cfg(feature = "rsa-1-5")]
        KeyTransportScheme::Pkcs1v15 => {
            rsa_key.pkcs1v15_decrypt_with_rng(&mut adapter, &ciphertext)
        }
    }
    .map_err(|err| match err {
        rsa::Error::Rng => adapter.take_error().into(),
        _ => CryptoError::DecryptionFailed,
    })?;

    Ok(SecretBytes::from(plaintext))
}

/// Decodes an `<xenc:EncryptedData>` `CipherValue` base64 payload bounded by
/// [`MAX_ENCRYPTED_VALUE_BYTES`].
///
/// Callers iterating over multiple `<xenc:EncryptedKey>` candidates should invoke this once
/// before the loop and pass the decoded slice to [`decrypt_assertion_value_bytes`] or
/// [`decrypt_assertion_value_bytes_ct`].
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decode_encrypted_value(cipher_value_b64: &str) -> Result<Vec<u8>, CryptoError> {
    decode_base64_xml_bounded(cipher_value_b64, MAX_ENCRYPTED_VALUE_BYTES)
        .map_err(|_| CryptoError::DecryptionFailed)
}

fn decrypt_gcm<C>(encoded: &[u8], key: &[u8]) -> Result<SecretBytes, CryptoError>
where
    C: AeadInOut + KeyInit,
    for<'a> Nonce<C>: TryFrom<&'a [u8]>,
    for<'a> Tag<C>: TryFrom<&'a [u8]>,
{
    if encoded.len() < GCM_IV_LEN + GCM_TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let (iv, rest) = encoded.split_at(GCM_IV_LEN);
    let (ciphertext, tag_bytes) = rest.split_at(rest.len() - GCM_TAG_LEN);

    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| CryptoError::DecryptionFailed)?;
    let tag = Tag::<C>::try_from(tag_bytes).map_err(|_| CryptoError::DecryptionFailed)?;

    let mut out = Zeroizing::new(vec![0u8; ciphertext.len()]);
    let buf = InOutBuf::new(ciphertext, &mut out[..]).map_err(|_| CryptoError::DecryptionFailed)?;
    cipher
        .decrypt_inout_detached(&nonce, b"", buf, &tag)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(SecretBytes::from_zeroizing(out))
}

fn decrypt_cbc<C>(encoded: &[u8], key: &[u8]) -> Result<SecretBytes, CryptoError>
where
    C: aes::cipher::BlockCipherDecrypt,
    cbc::Decryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeDecrypt,
{
    if encoded.len() < CBC_IV_LEN + CBC_BLOCK_SIZE
        || !(encoded.len() - CBC_IV_LEN).is_multiple_of(CBC_BLOCK_SIZE)
    {
        return Err(CryptoError::DecryptionFailed);
    }
    let (iv, ciphertext) = encoded.split_at(CBC_IV_LEN);
    let decryptor =
        cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| CryptoError::DecryptionFailed)?;

    let mut out = Zeroizing::new(vec![0u8; ciphertext.len()]);
    decryptor
        .decrypt_padded_b2b::<NoPadding>(ciphertext, &mut out)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    // XML-Enc §5.2 ISO 10126 padding: trailing random bytes ending with total pad length in 1..=16.
    let &pad_byte = out.last().ok_or(CryptoError::DecryptionFailed)?;
    let valid = pad_byte.wrapping_sub(1).ct_lt(&(CBC_BLOCK_SIZE as u8));
    // `ct_lt` avoids a data-dependent branch inside the pad-range check itself, but alone does not
    // mask downstream timing differences (such as UTF-8 validation or XML parsing).
    if !bool::from(valid) {
        return Err(CryptoError::DecryptionFailed);
    }
    let pad_len = usize::from(pad_byte);
    let pt_len = out.len() - pad_len;
    out[pt_len..].zeroize();
    out.truncate(pt_len);
    Ok(SecretBytes::from_zeroizing(out))
}

/// Decrypts raw decoded `<xenc:EncryptedData>` ciphertext bytes (IV-prefixed, and tag-suffixed
/// for AES-GCM) using `alg` and `key`.
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decrypt_assertion_value_bytes(
    encoded: &[u8],
    alg: ContentEncryptionAlgorithm,
    key: &[u8],
) -> Result<SecretBytes, CryptoError> {
    if encoded.len() > MAX_ENCRYPTED_VALUE_BYTES || key.len() != alg.key_len() {
        return Err(CryptoError::DecryptionFailed);
    }
    match alg {
        ContentEncryptionAlgorithm::Aes128Gcm => decrypt_gcm::<Aes128Gcm>(encoded, key),
        ContentEncryptionAlgorithm::Aes192Gcm => decrypt_gcm::<Aes192Gcm>(encoded, key),
        ContentEncryptionAlgorithm::Aes256Gcm => decrypt_gcm::<Aes256Gcm>(encoded, key),
        ContentEncryptionAlgorithm::Aes128Cbc => decrypt_cbc::<Aes128>(encoded, key),
        ContentEncryptionAlgorithm::Aes192Cbc => decrypt_cbc::<Aes192>(encoded, key),
        ContentEncryptionAlgorithm::Aes256Cbc => decrypt_cbc::<Aes256>(encoded, key),
        other => Err(CryptoError::EncryptedAssertionValueMethodUnsupported {
            method: other.uri().to_owned(),
        }),
    }
}

/// Like [`decrypt_assertion_value_bytes`], but avoids skipping AES decryption when `key.len()`
/// does not match `alg.key_len()` by substituting an ephemeral random dummy key (mitigating
/// timing oracles against `rsa-1_5` implicit rejection).
///
/// # Residual `rsa-1_5` length exposure and AES-CBC interaction
/// `rsa` 0.10.0's `pkcs1v15_decrypt_with_rng` allocates a `Vec<u8>` sized to the selected
/// (real or synthetic) message length, so `key.len()` remains exposed through that upstream
/// allocation prior to entering this function.
///
/// When `rsa-1-5` is paired with unauthenticated AES-CBC (ISO 10126 padding), implicit rejection
/// and constant-time key-length substitution do not eliminate chosen-ciphertext / Bleichenbacher
/// oracles: downstream padding checks (which accept 16/256 last bytes under a synthetic key),
/// UTF-8 decoding, and XML parsing still behave differently for valid versus synthetic keys.
/// Prefer RSA-OAEP with AES-GCM, require an authenticated outer envelope when enabling `rsa-1-5`,
/// and do not reuse RSA decryption keys across protocols.
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decrypt_assertion_value_bytes_ct(
    encoded: &[u8],
    alg: ContentEncryptionAlgorithm,
    key: &[u8],
) -> Result<SecretBytes, CryptoError> {
    decrypt_assertion_value_bytes_ct_inner(encoded, alg, key, &mut SystemRng)
}

/// Like [`decrypt_assertion_value_bytes_ct`], supplying `rng` for the ephemeral dummy key.
///
/// Any error from `rng` is mapped to an opaque [`CryptoError::DecryptionFailed`]. Production
/// callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub fn decrypt_assertion_value_bytes_ct_with_rng<R: EntropySource + ?Sized>(
    encoded: &[u8],
    alg: ContentEncryptionAlgorithm,
    key: &[u8],
    mut rng: &mut R,
) -> Result<SecretBytes, CryptoError> {
    decrypt_assertion_value_bytes_ct_inner(encoded, alg, key, &mut rng)
}

fn decrypt_assertion_value_bytes_ct_inner(
    encoded: &[u8],
    alg: ContentEncryptionAlgorithm,
    key: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<SecretBytes, CryptoError> {
    if encoded.len() > MAX_ENCRYPTED_VALUE_BYTES {
        return Err(CryptoError::DecryptionFailed);
    }
    let expected_len = alg.key_len();
    let mut candidate = Zeroizing::new([0u8; 32]);
    if expected_len > candidate.len() {
        return Err(CryptoError::DecryptionFailed);
    }
    rng.fill_bytes(&mut candidate[..expected_len])
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let len_ok = key.len().ct_eq(&expected_len);
    for (i, slot) in candidate.iter_mut().take(expected_len).enumerate() {
        let src = key.get(i).copied().unwrap_or(0);
        slot.conditional_assign(&src, len_ok);
    }

    let result = decrypt_assertion_value_bytes(encoded, alg, &candidate[..expected_len]);
    if bool::from(len_ok) {
        result
    } else {
        Err(CryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockModeEncrypt as _;

    const RSA_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
    const RSA_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/idp_cert.der");
    const EC_KEY_PEM: &[u8] = include_bytes!("../../../test_vectors/ec_private.pem");

    fn encrypt_gcm<C>(key: &[u8], iv: &[u8], pt: &[u8]) -> Vec<u8>
    where
        C: AeadInOut + KeyInit,
        for<'a> Nonce<C>: TryFrom<&'a [u8]>,
    {
        let cipher = C::new_from_slice(key).unwrap();
        let nonce = Nonce::<C>::try_from(iv).ok().unwrap();
        let mut ct = vec![0u8; pt.len()];
        let buf = InOutBuf::new(pt, &mut ct[..]).unwrap();
        let tag = cipher.encrypt_inout_detached(&nonce, b"", buf).unwrap();
        let mut out = Vec::with_capacity(iv.len() + ct.len() + tag.len());
        out.extend_from_slice(iv);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        out
    }

    fn encrypt_cbc<C>(key: &[u8], iv: &[u8], padded_pt: &[u8]) -> Vec<u8>
    where
        C: aes::cipher::BlockCipherEncrypt,
        cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
    {
        let enc = cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap();
        let mut ct = vec![0u8; padded_pt.len()];
        enc.encrypt_padded_b2b::<NoPadding>(padded_pt, &mut ct)
            .unwrap();
        let mut out = Vec::with_capacity(iv.len() + ct.len());
        out.extend_from_slice(iv);
        out.extend_from_slice(&ct);
        out
    }

    #[test]
    fn aes_gcm_and_cbc_round_trips_and_ct_length_check() {
        let pt = b"<saml:Assertion>hello</saml:Assertion>";
        let gcm_iv = [0x22u8; GCM_IV_LEN];
        let cbc_iv = [0x11u8; CBC_IV_LEN];

        for alg in [
            ContentEncryptionAlgorithm::Aes128Gcm,
            ContentEncryptionAlgorithm::Aes192Gcm,
            ContentEncryptionAlgorithm::Aes256Gcm,
        ] {
            let key = vec![0x44u8; alg.key_len()];
            let encoded = match alg {
                ContentEncryptionAlgorithm::Aes128Gcm => {
                    encrypt_gcm::<Aes128Gcm>(&key, &gcm_iv, pt)
                }
                ContentEncryptionAlgorithm::Aes192Gcm => {
                    encrypt_gcm::<Aes192Gcm>(&key, &gcm_iv, pt)
                }
                ContentEncryptionAlgorithm::Aes256Gcm => {
                    encrypt_gcm::<Aes256Gcm>(&key, &gcm_iv, pt)
                }
                _ => panic!("unexpected AES-GCM algorithm: {alg:?}"),
            };
            assert_eq!(
                decrypt_assertion_value_bytes(&encoded, alg, &key)
                    .unwrap()
                    .as_slice(),
                pt
            );
            assert_eq!(
                decrypt_assertion_value_bytes_ct(&encoded, alg, &key)
                    .unwrap()
                    .as_slice(),
                pt
            );
            assert!(matches!(
                decrypt_assertion_value_bytes_ct(&encoded, alg, &key[..key.len() - 1]),
                Err(CryptoError::DecryptionFailed)
            ));
            let mut tampered = encoded.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(matches!(
                decrypt_assertion_value_bytes(&tampered, alg, &key),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        // ISO 10126 padding (non-PKCS#7 random bytes) and rejection of bad pad bytes.
        for alg in [
            ContentEncryptionAlgorithm::Aes128Cbc,
            ContentEncryptionAlgorithm::Aes192Cbc,
            ContentEncryptionAlgorithm::Aes256Cbc,
        ] {
            let key = vec![0x33u8; alg.key_len()];
            let pad_len = CBC_BLOCK_SIZE - (pt.len() % CBC_BLOCK_SIZE);
            let mut padded = pt.to_vec();
            for i in 0..(pad_len - 1) {
                padded.push(0xa0 + i as u8);
            }
            padded.push(pad_len as u8);
            let encoded = match alg {
                ContentEncryptionAlgorithm::Aes128Cbc => {
                    encrypt_cbc::<Aes128>(&key, &cbc_iv, &padded)
                }
                ContentEncryptionAlgorithm::Aes192Cbc => {
                    encrypt_cbc::<Aes192>(&key, &cbc_iv, &padded)
                }
                ContentEncryptionAlgorithm::Aes256Cbc => {
                    encrypt_cbc::<Aes256>(&key, &cbc_iv, &padded)
                }
                _ => panic!("unexpected AES-CBC algorithm: {alg:?}"),
            };
            assert_eq!(
                decrypt_assertion_value_bytes(&encoded, alg, &key)
                    .unwrap()
                    .as_slice(),
                pt
            );
        }

        let key128 = [0x33u8; 16];
        for bad_pad in [0u8, 17, 255] {
            let mut block = [0x55u8; CBC_BLOCK_SIZE];
            block[CBC_BLOCK_SIZE - 1] = bad_pad;
            let encoded = encrypt_cbc::<Aes128>(&key128, &cbc_iv, &block);
            assert!(matches!(
                decrypt_assertion_value_bytes(
                    &encoded,
                    ContentEncryptionAlgorithm::Aes128Cbc,
                    &key128
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
        for bad_len in [0, 1, 15, 16, 17, 31, 33] {
            assert!(matches!(
                decrypt_assertion_value_bytes(
                    &vec![0u8; bad_len],
                    ContentEncryptionAlgorithm::Aes128Cbc,
                    &key128
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
        for bad_len in [0, 11, 12, 27] {
            assert!(matches!(
                decrypt_assertion_value_bytes(
                    &vec![0u8; bad_len],
                    ContentEncryptionAlgorithm::Aes128Gcm,
                    &key128
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }

    #[test]
    fn rsa_key_transport_policy_and_round_trips() {
        use rsa::traits::RandomizedEncryptor as _;
        use samael_core::cert_encoding::encode_base64_compact;

        let priv_key = PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap();
        let pub_key = priv_key.public_key();
        let crate::keys::PublicKeyInner::Rsa(rsa_pub) = pub_key.inner() else {
            panic!("expected RSA public key");
        };
        let cek = [0x42u8; 32];

        // XML-Enc 1.1 OAEP with SHA-256 digest and MGF1-SHA256 (works with or without sha1).
        let oaep256_ct = rsa::oaep::EncryptingKey::<Sha256, Sha256>::new(rsa_pub.clone())
            .encrypt_with_rng(&mut RandCoreAdapter::new(&mut SystemRng), &cek)
            .unwrap();
        let oaep256_b64 = encode_base64_compact(&oaep256_ct);
        let oaep256_params = KeyTransportParams::new(XMLENC_RSA_OAEP)
            .with_digest_method(Some(DigestAlgorithm::Sha256.uri()))
            .with_mgf(Some(MgfAlgorithm::Mgf1Sha256.uri()))
            .with_oaep_params(None)
            .with_allow_rsa_1_5(false);
        assert_eq!(
            decrypt_assertion_key_info(&oaep256_b64, &oaep256_params, &priv_key)
                .unwrap()
                .as_slice(),
            &cek
        );
        // Non-empty oaep_params rejected.
        assert!(matches!(
            decrypt_assertion_key_info(
                &oaep256_b64,
                &KeyTransportParams {
                    oaep_params: Some("AA=="),
                    ..oaep256_params
                },
                &priv_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));
        // SHA-224 digest rejected.
        assert!(matches!(
            decrypt_assertion_key_info(
                &oaep256_b64,
                &KeyTransportParams {
                    digest_method: Some(DigestAlgorithm::Sha224.uri()),
                    ..oaep256_params
                },
                &priv_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));

        // RSA-1_5 rejected by default.
        let pkcs1_ct = rsa_pub
            .pkcs1v15_encrypt_with_rng(&mut RandCoreAdapter::new(&mut SystemRng), &cek)
            .unwrap();
        let pkcs1_b64 = encode_base64_compact(&pkcs1_ct);
        let pkcs1_denied = KeyTransportParams {
            method: samael_core::ns::XMLENC_RSA_1_5,
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        };
        assert!(matches!(
            decrypt_assertion_key_info(&pkcs1_b64, &pkcs1_denied, &priv_key),
            Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
        ));
        let pkcs1_allowed = KeyTransportParams {
            allow_rsa_1_5: true,
            ..pkcs1_denied
        };
        #[cfg(feature = "rsa-1-5")]
        assert_eq!(
            decrypt_assertion_key_info(&pkcs1_b64, &pkcs1_allowed, &priv_key)
                .unwrap()
                .as_slice(),
            &cek
        );
        #[cfg(not(feature = "rsa-1-5"))]
        assert!(matches!(
            decrypt_assertion_key_info(&pkcs1_b64, &pkcs1_allowed, &priv_key),
            Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
        ));

        // RSA-OAEP-MGF1P (requires sha1 feature for MGF1-SHA1).
        let mgf1p_params = KeyTransportParams {
            method: samael_core::ns::XMLENC_RSA_OAEP_MGF1P,
            digest_method: Some(DigestAlgorithm::Sha512.uri()),
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        };
        #[cfg(feature = "sha1")]
        {
            let ct = rsa::oaep::EncryptingKey::<Sha512, sha1::Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut RandCoreAdapter::new(&mut SystemRng), &cek)
                .unwrap();
            let b64 = encode_base64_compact(&ct);
            assert_eq!(
                decrypt_assertion_key_info(&b64, &mgf1p_params, &priv_key)
                    .unwrap()
                    .as_slice(),
                &cek
            );
            assert!(matches!(
                decrypt_assertion_key_info(
                    &b64,
                    &KeyTransportParams {
                        mgf: Some(MgfAlgorithm::Mgf1Sha256.uri()),
                        ..mgf1p_params
                    },
                    &priv_key,
                ),
                Err(CryptoError::DecryptionFailed)
            ));
            // Any explicit <xenc11:MGF> is rejected on rsa-oaep-mgf1p, including mgf1sha1.
            assert!(matches!(
                decrypt_assertion_key_info(
                    &b64,
                    &KeyTransportParams {
                        mgf: Some(MgfAlgorithm::Mgf1Sha1.uri()),
                        ..mgf1p_params
                    },
                    &priv_key,
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
        #[cfg(not(feature = "sha1"))]
        {
            assert!(matches!(
                decrypt_assertion_key_info(&oaep256_b64, &mgf1p_params, &priv_key),
                Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
            ));
            // Omitted digest/MGF on rsa-oaep 1.1 defaults to SHA-1 and must fail closed.
            assert!(matches!(
                decrypt_assertion_key_info(
                    &oaep256_b64,
                    &KeyTransportParams {
                        digest_method: None,
                        mgf: None,
                        ..oaep256_params
                    },
                    &priv_key,
                ),
                Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
            ));
        }
    }

    #[test]
    fn supported_encryption_methods_excludes_rsa_1_5() {
        assert!(!SUPPORTED_ENCRYPTION_METHODS.contains(&samael_core::ns::XMLENC_RSA_1_5));
        #[cfg(feature = "sha1")]
        assert!(SUPPORTED_ENCRYPTION_METHODS.contains(&XMLENC_RSA_OAEP_MGF1P));
        #[cfg(not(feature = "sha1"))]
        assert!(!SUPPORTED_ENCRYPTION_METHODS.contains(&samael_core::ns::XMLENC_RSA_OAEP_MGF1P));
        assert!(SUPPORTED_ENCRYPTION_METHODS.contains(&XMLENC_RSA_OAEP));

        // Ensure RSA key & cert test vectors parse and OAEP-SHA256 works without sha1.
        let priv_key = PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap();
        let cert = crate::Certificate::from_der(RSA_CERT_DER).unwrap();
        assert!(cert.matches_key(&priv_key).unwrap());
    }

    #[test]
    fn ct_decrypt_rejects_all_zero_key_ciphertext_on_length_mismatch() {
        let pt = b"<saml:Assertion>secret</saml:Assertion>";
        let iv = [0x33u8; GCM_IV_LEN];
        let zero_key = [0u8; 32];
        let encoded = encrypt_gcm::<Aes256Gcm>(&zero_key, &iv, pt);

        assert_eq!(
            decrypt_assertion_value_bytes_ct(
                &encoded,
                ContentEncryptionAlgorithm::Aes256Gcm,
                &zero_key,
            )
            .unwrap()
            .as_slice(),
            pt
        );
        for bad_key in [&[][..], &[0u8; 16][..], &[0u8; 31][..], &[0u8; 33][..]] {
            assert!(matches!(
                decrypt_assertion_value_bytes_ct(
                    &encoded,
                    ContentEncryptionAlgorithm::Aes256Gcm,
                    bad_key,
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }

    #[test]
    fn key_info_and_cipher_edge_cases() {
        let rsa_key = PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap();
        let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();

        let oaep256_params = KeyTransportParams::new(XMLENC_RSA_OAEP)
            .with_digest_method(Some(DigestAlgorithm::Sha256.uri()))
            .with_mgf(Some(MgfAlgorithm::Mgf1Sha256.uri()))
            .with_oaep_params(None)
            .with_allow_rsa_1_5(false);

        // Empty oaep_params (`Some("")`) is rejected directly.
        assert!(matches!(
            decrypt_assertion_key_info(
                "AAAA",
                &KeyTransportParams {
                    oaep_params: Some(""),
                    ..oaep256_params
                },
                &rsa_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));
        #[cfg(feature = "sha1")]
        assert!(matches!(
            decrypt_assertion_key_info(
                "AAAA",
                &KeyTransportParams {
                    method: XMLENC_RSA_OAEP_MGF1P,
                    digest_method: Some(DigestAlgorithm::Sha256.uri()),
                    oaep_params: Some(""),
                    mgf: None,
                    allow_rsa_1_5: false,
                },
                &rsa_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));

        // Non-RSA (EC) private key is rejected before base64 decoding.
        assert!(matches!(
            decrypt_assertion_key_info("not!valid!base64", &oaep256_params, &ec_key),
            Err(CryptoError::DecryptionFailed)
        ));

        // Empty AES-GCM plaintext (12-byte IV + 16-byte tag = 28 bytes) round-trips.
        let key128 = [0x55u8; 16];
        let gcm_iv = [0x66u8; GCM_IV_LEN];
        let empty_gcm = encrypt_gcm::<Aes128Gcm>(&key128, &gcm_iv, b"");
        assert_eq!(empty_gcm.len(), 28);
        assert!(
            decrypt_assertion_value_bytes(
                &empty_gcm,
                ContentEncryptionAlgorithm::Aes128Gcm,
                &key128,
            )
            .unwrap()
            .as_slice()
            .is_empty()
        );

        // `decrypt_assertion_value_bytes_ct` with Aes128Cbc rejects wrong-length keys.
        let cbc_iv = [0x77u8; CBC_IV_LEN];
        let mut padded = [0x11u8; CBC_BLOCK_SIZE];
        padded[..5].copy_from_slice(b"hello");
        padded[CBC_BLOCK_SIZE - 1] = 11;
        let cbc_encoded = encrypt_cbc::<Aes128>(&key128, &cbc_iv, &padded);
        assert_eq!(
            decrypt_assertion_value_bytes_ct(
                &cbc_encoded,
                ContentEncryptionAlgorithm::Aes128Cbc,
                &key128,
            )
            .unwrap()
            .as_slice(),
            b"hello"
        );
        for bad_key in [
            &[][..],
            &[0x55u8; 15][..],
            &[0x55u8; 17][..],
            &[0x55u8; 32][..],
        ] {
            assert!(matches!(
                decrypt_assertion_value_bytes_ct(
                    &cbc_encoded,
                    ContentEncryptionAlgorithm::Aes128Cbc,
                    bad_key,
                ),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }

    #[cfg(feature = "rsa-1-5")]
    #[test]
    fn rsa_1_5_rejects_oaep_parameters() {
        let priv_key = PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap();
        let base = KeyTransportParams {
            method: samael_core::ns::XMLENC_RSA_1_5,
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: true,
        };
        for params in [
            KeyTransportParams {
                digest_method: Some(DigestAlgorithm::Sha256.uri()),
                ..base
            },
            KeyTransportParams {
                mgf: Some(MgfAlgorithm::Mgf1Sha256.uri()),
                ..base
            },
            KeyTransportParams {
                oaep_params: Some("AA=="),
                ..base
            },
            KeyTransportParams {
                oaep_params: Some(""),
                ..base
            },
        ] {
            assert!(matches!(
                decrypt_assertion_key_info("AAAA", &params, &priv_key),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }
}
