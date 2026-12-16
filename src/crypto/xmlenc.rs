use super::cert_encoding::decode_base64_xml_bounded;
use super::{
    decode_base64_xml, zeroize_bytes, CryptoError, KeyTransportParams, ZeroizingBytes,
    MAX_ENCRYPTED_VALUE_BYTES, XMLENC_AES128_CBC, XMLENC_AES128_GCM, XMLENC_AES192_CBC,
    XMLENC_AES192_GCM, XMLENC_AES256_CBC, XMLENC_AES256_GCM, XMLENC_RSA_OAEP,
    XMLENC_RSA_OAEP_MGF1P,
};
use crate::schema::CipherValue;
use openssl::md::{Md, MdRef};
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;
use openssl::symm::{Cipher, Crypter, Mode};

const KEY_TRANSPORT_RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const MGF1_SHA1: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
const MGF1_SHA256: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
const MGF1_SHA384: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha384";
const MGF1_SHA512: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha512";

/// Upper bound on base64-encoded RSA-encrypted transport key text before decoding.
/// A 16384-bit RSA ciphertext is 2048 bytes (~2732 base64 chars), so 16 KiB accommodates
/// arbitrary MIME wrapping and indentation while bounding allocation before decryption.
const MAX_ENCRYPTED_KEY_BASE64_BYTES: usize = 16 * 1024;

/// Upper bound on raw base64 text (including MIME line breaks and indentation) for an
/// encrypted assertion's `CipherValue` before whitespace stripping or decoding.
/// A full [`MAX_ENCRYPTED_VALUE_BYTES`] payload encodes to ~1.33x bytes in base64; `2x`
/// leaves headroom for wrapping/indentation while rejecting unbounded inputs up front.
const MAX_ENCRYPTED_VALUE_BASE64_BYTES: usize = MAX_ENCRYPTED_VALUE_BYTES * 2;

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const CBC_IV_LEN: usize = 16;
const CBC_BLOCK_SIZE: usize = 16;

pub(crate) fn decrypt_assertion_key_info(
    cipher_value: &CipherValue,
    params: &KeyTransportParams<'_>,
    decryption_key: &PKey<Private>,
) -> Result<ZeroizingBytes, CryptoError> {
    let (padding, oaep_mds) = match params.method {
        XMLENC_RSA_OAEP_MGF1P => {
            if params.oaep_params.is_some() || params.mgf.is_some_and(|mgf| mgf != MGF1_SHA1) {
                return Err(CryptoError::DecryptionFailed);
            }
            let oaep_md = match params.digest_method {
                None | Some(DIGEST_SHA1) => Md::sha1(),
                Some(DIGEST_SHA256) => Md::sha256(),
                Some(_) => return Err(CryptoError::DecryptionFailed),
            };
            (Padding::PKCS1_OAEP, Some((oaep_md, Md::sha1())))
        }
        XMLENC_RSA_OAEP => {
            if params.oaep_params.is_some() {
                return Err(CryptoError::DecryptionFailed);
            }
            let oaep_md = match params.digest_method {
                None => Md::sha1(),
                Some(uri) => parse_oaep_digest(uri).ok_or(CryptoError::DecryptionFailed)?,
            };
            let mgf_md = match params.mgf {
                None => Md::sha1(),
                Some(uri) => parse_oaep_mgf(uri).ok_or(CryptoError::DecryptionFailed)?,
            };
            (Padding::PKCS1_OAEP, Some((oaep_md, mgf_md)))
        }
        KEY_TRANSPORT_RSA_1_5 => {
            if !params.allow_rsa_1_5 {
                return Err(CryptoError::EncryptedAssertionKeyMethodUnsupported {
                    method: params.method.to_string(),
                });
            }
            (Padding::PKCS1, None)
        }
        other => {
            return Err(CryptoError::EncryptedAssertionKeyMethodUnsupported {
                method: other.to_string(),
            });
        }
    };

    if cipher_value.value.len() > MAX_ENCRYPTED_KEY_BASE64_BYTES {
        return Err(CryptoError::DecryptionFailed);
    }
    let encrypted_key =
        decode_base64_xml(&cipher_value.value).map_err(|_| CryptoError::DecryptionFailed)?;

    let mut ctx = PkeyCtx::new(decryption_key).map_err(|_| CryptoError::DecryptionFailed)?;
    ctx.decrypt_init()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    ctx.set_rsa_padding(padding)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if let Some((oaep_md, mgf_md)) = oaep_mds {
        ctx.set_rsa_oaep_md(oaep_md)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        ctx.set_rsa_mgf1_md(mgf_md)
            .map_err(|_| CryptoError::DecryptionFailed)?;
    }

    let max_len = ctx
        .decrypt(&encrypted_key, None)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let mut decrypted_key = ZeroizingBytes(vec![0u8; max_len]);
    let written = ctx
        .decrypt(&encrypted_key, Some(&mut decrypted_key.0))
        .map_err(|_| CryptoError::DecryptionFailed)?;
    zeroize_bytes(&mut decrypted_key.0[written..]);
    decrypted_key.0.truncate(written);
    Ok(decrypted_key)
}

pub(crate) fn decrypt_assertion_value_info(
    cipher_value: &CipherValue,
    method: &str,
    decryption_key: &[u8],
) -> Result<ZeroizingBytes, CryptoError> {
    let (cipher, is_gcm) = match method {
        XMLENC_AES128_CBC => (Cipher::aes_128_cbc(), false),
        XMLENC_AES192_CBC => (Cipher::aes_192_cbc(), false),
        XMLENC_AES256_CBC => (Cipher::aes_256_cbc(), false),
        XMLENC_AES128_GCM => (Cipher::aes_128_gcm(), true),
        XMLENC_AES192_GCM => (Cipher::aes_192_gcm(), true),
        XMLENC_AES256_GCM => (Cipher::aes_256_gcm(), true),
        other => {
            return Err(CryptoError::EncryptedAssertionValueMethodUnsupported {
                method: other.to_string(),
            });
        }
    };

    if decryption_key.len() != cipher.key_len() {
        return Err(CryptoError::DecryptionFailed);
    }
    if cipher_value.value.len() > MAX_ENCRYPTED_VALUE_BASE64_BYTES {
        return Err(CryptoError::DecryptionFailed);
    }

    let encoded = decode_base64_xml_bounded(&cipher_value.value, MAX_ENCRYPTED_VALUE_BYTES)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    if is_gcm {
        if encoded.len() < GCM_IV_LEN + GCM_TAG_LEN {
            return Err(CryptoError::DecryptionFailed);
        }
        let (iv, rest) = encoded.split_at(GCM_IV_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - GCM_TAG_LEN);
        // Decrypt into a `ZeroizingBytes` buffer via `Crypter` directly so unauthenticated
        // plaintext bytes produced before tag verification are wiped on tag mismatch.
        let mut crypter = Crypter::new(cipher, Mode::Decrypt, decryption_key, Some(iv))
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let mut out = ZeroizingBytes(vec![0u8; ciphertext.len() + cipher.block_size()]);
        let count = crypter
            .update(ciphertext, &mut out.0)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        crypter
            .set_tag(tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let rest_len = crypter
            .finalize(&mut out.0[count..])
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let total = count + rest_len;
        zeroize_bytes(&mut out.0[total..]);
        out.0.truncate(total);
        Ok(out)
    } else {
        if encoded.len() < CBC_IV_LEN + CBC_BLOCK_SIZE
            || !(encoded.len() - CBC_IV_LEN).is_multiple_of(CBC_BLOCK_SIZE)
        {
            return Err(CryptoError::DecryptionFailed);
        }
        let (iv, ciphertext) = encoded.split_at(CBC_IV_LEN);
        let mut crypter = Crypter::new(cipher, Mode::Decrypt, decryption_key, Some(iv))
            .map_err(|_| CryptoError::DecryptionFailed)?;
        crypter.pad(false);

        let mut out = ZeroizingBytes(vec![0u8; ciphertext.len() + CBC_BLOCK_SIZE]);
        let count = crypter
            .update(ciphertext, &mut out.0)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let rest_len = crypter
            .finalize(&mut out.0[count..])
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let total = count + rest_len;
        zeroize_bytes(&mut out.0[total..]);
        out.0.truncate(total);

        // XML-Enc §5.2 specifies ISO 10126 padding: trailing random bytes ending with the
        // total padding length in `1..=16`.
        let pad_len = out.0.last().copied().map(usize::from).unwrap_or(0);
        if !(1..=CBC_BLOCK_SIZE).contains(&pad_len) || pad_len > out.0.len() {
            return Err(CryptoError::DecryptionFailed);
        }
        let plaintext_len = out.0.len() - pad_len;
        zeroize_bytes(&mut out.0[plaintext_len..]);
        out.0.truncate(plaintext_len);
        Ok(out)
    }
}

fn parse_oaep_digest(uri: &str) -> Option<&'static MdRef> {
    match uri {
        DIGEST_SHA1 => Some(Md::sha1()),
        DIGEST_SHA256 => Some(Md::sha256()),
        DIGEST_SHA384 => Some(Md::sha384()),
        DIGEST_SHA512 => Some(Md::sha512()),
        _ => None,
    }
}

fn parse_oaep_mgf(uri: &str) -> Option<&'static MdRef> {
    match uri {
        MGF1_SHA1 => Some(Md::sha1()),
        MGF1_SHA256 => Some(Md::sha256()),
        MGF1_SHA384 => Some(Md::sha384()),
        MGF1_SHA512 => Some(Md::sha512()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CryptoProvider, XmlSec};
    use base64::{engine::general_purpose, Engine as _};
    use openssl::symm::encrypt_aead;

    const RSA_KEY_DER: &[u8] = include_bytes!("../../test_vectors/idp_private_key.der");
    const RSA_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");

    fn rsa_private_key() -> PKey<Private> {
        let rsa = openssl::rsa::Rsa::private_key_from_der(RSA_KEY_DER).unwrap();
        PKey::from_rsa(rsa).unwrap()
    }

    fn rsa_public_key() -> PKey<openssl::pkey::Public> {
        openssl::x509::X509::from_der(RSA_CERT_DER)
            .unwrap()
            .public_key()
            .unwrap()
    }

    fn encrypt_aes_cbc_raw(
        cipher: Cipher,
        key: &[u8],
        iv: &[u8],
        padded_plaintext: &[u8],
    ) -> String {
        let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(iv)).unwrap();
        crypter.pad(false);
        let mut out = vec![0u8; padded_plaintext.len() + CBC_BLOCK_SIZE];
        let count = crypter.update(padded_plaintext, &mut out).unwrap();
        let rest = crypter.finalize(&mut out[count..]).unwrap();
        out.truncate(count + rest);

        let mut payload = Vec::with_capacity(iv.len() + out.len());
        payload.extend_from_slice(iv);
        payload.extend_from_slice(&out);
        general_purpose::STANDARD.encode(payload)
    }

    fn encrypt_aes_gcm_raw(cipher: Cipher, key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut tag = [0u8; GCM_TAG_LEN];
        let ct = encrypt_aead(cipher, key, Some(iv), &[], plaintext, &mut tag).unwrap();
        let mut payload = Vec::with_capacity(iv.len() + ct.len() + tag.len());
        payload.extend_from_slice(iv);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&tag);
        payload
    }

    fn rsa_encrypt(
        padding: Padding,
        oaep_md: Option<&MdRef>,
        mgf_md: Option<&MdRef>,
        pt: &[u8],
    ) -> Vec<u8> {
        let pub_key = rsa_public_key();
        let mut ctx = PkeyCtx::new(&pub_key).unwrap();
        ctx.encrypt_init().unwrap();
        ctx.set_rsa_padding(padding).unwrap();
        if let Some(md) = oaep_md {
            ctx.set_rsa_oaep_md(md).unwrap();
        }
        if let Some(md) = mgf_md {
            ctx.set_rsa_mgf1_md(md).unwrap();
        }
        let len = ctx.encrypt(pt, None).unwrap();
        let mut out = vec![0u8; len];
        let written = ctx.encrypt(pt, Some(&mut out)).unwrap();
        out.truncate(written);
        out
    }

    #[test]
    fn rsa_key_transport_policy_and_round_trips() {
        let priv_key = rsa_private_key();
        let cek = [0x42u8; 32];

        // RSA-1_5 rejected by default, permitted only when explicitly opted in.
        let pkcs1_ct = rsa_encrypt(Padding::PKCS1, None, None, &cek);
        let pkcs1_cv = CipherValue {
            value: general_purpose::STANDARD.encode(&pkcs1_ct),
        };
        let pkcs1_denied = KeyTransportParams {
            method: KEY_TRANSPORT_RSA_1_5,
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        };
        assert!(matches!(
            XmlSec::decrypt_assertion_key_info(&pkcs1_cv, &pkcs1_denied, &priv_key),
            Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
        ));
        let pkcs1_allowed = KeyTransportParams {
            allow_rsa_1_5: true,
            ..pkcs1_denied
        };
        assert_eq!(
            XmlSec::decrypt_assertion_key_info(&pkcs1_cv, &pkcs1_allowed, &priv_key)
                .unwrap()
                .as_ref(),
            &cek
        );

        // OAEP-MGF1P with SHA-1 default and whitespace-indented CipherValue.
        let oaep_sha1_ct = rsa_encrypt(
            Padding::PKCS1_OAEP,
            Some(Md::sha1()),
            Some(Md::sha1()),
            &cek,
        );
        let b64 = general_purpose::STANDARD.encode(&oaep_sha1_ct);
        let indented_cv = CipherValue {
            value: format!("  \t{}\r\n  {}  \n", &b64[..16], &b64[16..]),
        };
        let oaep_params = KeyTransportParams {
            method: XMLENC_RSA_OAEP_MGF1P,
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        };
        assert_eq!(
            XmlSec::decrypt_assertion_key_info(&indented_cv, &oaep_params, &priv_key)
                .unwrap()
                .as_ref(),
            &cek
        );

        // OAEP-MGF1P rejects oaep_params, non-SHA1 MGF, and unsupported digest.
        assert!(matches!(
            XmlSec::decrypt_assertion_key_info(
                &indented_cv,
                &KeyTransportParams {
                    oaep_params: Some("AA=="),
                    ..oaep_params
                },
                &priv_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            XmlSec::decrypt_assertion_key_info(
                &indented_cv,
                &KeyTransportParams {
                    mgf: Some(MGF1_SHA256),
                    ..oaep_params
                },
                &priv_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            XmlSec::decrypt_assertion_key_info(
                &indented_cv,
                &KeyTransportParams {
                    digest_method: Some(DIGEST_SHA512),
                    ..oaep_params
                },
                &priv_key,
            ),
            Err(CryptoError::DecryptionFailed)
        ));

        // OAEP-MGF1P with SHA-256 digest and MGF1-SHA1.
        let oaep_256_ct = rsa_encrypt(
            Padding::PKCS1_OAEP,
            Some(Md::sha256()),
            Some(Md::sha1()),
            &cek,
        );
        let oaep_256_cv = CipherValue {
            value: general_purpose::STANDARD.encode(&oaep_256_ct),
        };
        assert_eq!(
            XmlSec::decrypt_assertion_key_info(
                &oaep_256_cv,
                &KeyTransportParams {
                    digest_method: Some(DIGEST_SHA256),
                    ..oaep_params
                },
                &priv_key,
            )
            .unwrap()
            .as_ref(),
            &cek
        );

        // XML-Enc 1.1 OAEP with SHA-256 digest and MGF1-SHA256.
        let oaep11_ct = rsa_encrypt(
            Padding::PKCS1_OAEP,
            Some(Md::sha256()),
            Some(Md::sha256()),
            &cek,
        );
        let oaep11_cv = CipherValue {
            value: general_purpose::STANDARD.encode(&oaep11_ct),
        };
        assert_eq!(
            XmlSec::decrypt_assertion_key_info(
                &oaep11_cv,
                &KeyTransportParams {
                    method: XMLENC_RSA_OAEP,
                    digest_method: Some(DIGEST_SHA256),
                    oaep_params: None,
                    mgf: Some(MGF1_SHA256),
                    allow_rsa_1_5: false,
                },
                &priv_key,
            )
            .unwrap()
            .as_ref(),
            &cek
        );
    }

    #[test]
    fn aes_cbc_and_gcm_round_trips_and_validation() {
        let plaintext = b"<saml:Assertion>hello</saml:Assertion>";
        let cbc_iv = [0x11u8; CBC_IV_LEN];
        let gcm_iv = [0x22u8; GCM_IV_LEN];

        for (uri, cipher) in [
            (XMLENC_AES128_CBC, Cipher::aes_128_cbc()),
            (XMLENC_AES192_CBC, Cipher::aes_192_cbc()),
            (XMLENC_AES256_CBC, Cipher::aes_256_cbc()),
        ] {
            let key = vec![0x33u8; cipher.key_len()];
            // ISO 10126 padding with arbitrary non-PKCS#7 padding bytes.
            let pad_len = CBC_BLOCK_SIZE - (plaintext.len() % CBC_BLOCK_SIZE);
            let mut padded = plaintext.to_vec();
            for i in 0..(pad_len - 1) {
                padded.push((0xa0 + i) as u8);
            }
            padded.push(pad_len as u8);

            let b64 = encrypt_aes_cbc_raw(cipher, &key, &cbc_iv, &padded);
            let cv = CipherValue {
                value: format!(" \n\t{b64}\r\n "),
            };
            assert_eq!(
                XmlSec::decrypt_assertion_value_info(&cv, uri, &key)
                    .unwrap()
                    .as_ref(),
                plaintext
            );

            // Wrong key length.
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&cv, uri, &key[..key.len() - 1]),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        // Short and misaligned CBC ciphertexts.
        let key128 = [0x33u8; 16];
        for bad_len in [0, 1, 15, 16, 17, 31, 33] {
            let cv = CipherValue {
                value: general_purpose::STANDARD.encode(vec![0u8; bad_len]),
            };
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&cv, XMLENC_AES128_CBC, &key128),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        // Invalid ISO 10126 padding lengths (`0`, `17`, `255`).
        for bad_pad in [0u8, 17u8, 255u8] {
            let mut block = [0x55u8; CBC_BLOCK_SIZE];
            block[CBC_BLOCK_SIZE - 1] = bad_pad;
            let cv = CipherValue {
                value: encrypt_aes_cbc_raw(Cipher::aes_128_cbc(), &key128, &cbc_iv, &block),
            };
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&cv, XMLENC_AES128_CBC, &key128),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        for (uri, cipher) in [
            (XMLENC_AES128_GCM, Cipher::aes_128_gcm()),
            (XMLENC_AES192_GCM, Cipher::aes_192_gcm()),
            (XMLENC_AES256_GCM, Cipher::aes_256_gcm()),
        ] {
            let key = vec![0x44u8; cipher.key_len()];
            let payload = encrypt_aes_gcm_raw(cipher, &key, &gcm_iv, plaintext);
            let cv = CipherValue {
                value: format!("  {}\n  ", general_purpose::STANDARD.encode(&payload)),
            };
            assert_eq!(
                XmlSec::decrypt_assertion_value_info(&cv, uri, &key)
                    .unwrap()
                    .as_ref(),
                plaintext
            );

            // Empty plaintext still succeeds when tag is valid.
            let empty_payload = encrypt_aes_gcm_raw(cipher, &key, &gcm_iv, &[]);
            let empty_cv = CipherValue {
                value: general_purpose::STANDARD.encode(&empty_payload),
            };
            assert_eq!(
                XmlSec::decrypt_assertion_value_info(&empty_cv, uri, &key)
                    .unwrap()
                    .as_ref(),
                b""
            );

            // Tampered authentication tag fails.
            let mut tampered = payload.clone();
            *tampered.last_mut().unwrap() ^= 0x01;
            let tampered_cv = CipherValue {
                value: general_purpose::STANDARD.encode(&tampered),
            };
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&tampered_cv, uri, &key),
                Err(CryptoError::DecryptionFailed)
            ));

            // Wrong key length.
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&cv, uri, &key[..key.len() - 1]),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        // Short GCM ciphertexts (< 12 + 16 = 28 bytes).
        for bad_len in [0, 11, 12, 27] {
            let cv = CipherValue {
                value: general_purpose::STANDARD.encode(vec![0u8; bad_len]),
            };
            assert!(matches!(
                XmlSec::decrypt_assertion_value_info(&cv, XMLENC_AES128_GCM, &key128),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }

    #[test]
    fn encrypted_value_rejects_oversize_base64_and_decoded_payloads() {
        let key128 = [0x44u8; 16];

        let oversize_raw = CipherValue {
            value: " ".repeat(MAX_ENCRYPTED_VALUE_BASE64_BYTES + 1),
        };
        assert!(matches!(
            XmlSec::decrypt_assertion_value_info(&oversize_raw, XMLENC_AES128_GCM, &key128),
            Err(CryptoError::DecryptionFailed)
        ));

        let oversize_decoded = CipherValue {
            value: general_purpose::STANDARD.encode(vec![0u8; MAX_ENCRYPTED_VALUE_BYTES + 1]),
        };
        assert!(matches!(
            XmlSec::decrypt_assertion_value_info(&oversize_decoded, XMLENC_AES128_GCM, &key128),
            Err(CryptoError::DecryptionFailed)
        ));
    }
}
