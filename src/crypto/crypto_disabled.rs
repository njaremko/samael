//! Fail-closed crypto provider used when the `xmlsec` feature is disabled.

use crate::crypto::{
    CertificateDer, CryptoError, CryptoProvider, KeyTransportParams, SignaturePolicy, VerifiedXml,
    ZeroizingBytes,
};
use crate::schema::CipherValue;
use openssl::pkey::{PKey, Private};

pub struct NoCrypto;

impl CryptoProvider for NoCrypto {
    fn is_enabled() -> bool {
        false
    }

    fn verify_and_extract_signed(
        _xml: &str,
        _certs_der: &[CertificateDer],
        _policy: &SignaturePolicy,
    ) -> Result<VerifiedXml, CryptoError> {
        Err(CryptoError::CryptoDisabled)
    }

    fn decrypt_assertion_key_info(
        _cipher_value: &CipherValue,
        _params: &KeyTransportParams<'_>,
        _decryption_key: &PKey<Private>,
    ) -> Result<ZeroizingBytes, CryptoError> {
        Err(CryptoError::CryptoDisabled)
    }

    fn decrypt_assertion_value_info(
        _cipher_value: &CipherValue,
        _method: &str,
        _decryption_key: &[u8],
    ) -> Result<ZeroizingBytes, CryptoError> {
        Err(CryptoError::CryptoDisabled)
    }

    fn sign_xml<Bytes: AsRef<[u8]>>(
        _xml: Bytes,
        _private_key_der: &[u8],
    ) -> Result<String, CryptoError> {
        Err(CryptoError::CryptoDisabled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_methods_fail_closed_when_crypto_is_disabled() {
        assert!(!NoCrypto::is_enabled());

        let cert = CertificateDer::from(Vec::new());
        let policy = SignaturePolicy::default();
        assert!(matches!(
            NoCrypto::verify_and_extract_signed("<Response/>", &[cert], &policy),
            Err(CryptoError::CryptoDisabled)
        ));

        let cipher_value = CipherValue {
            value: String::new(),
        };
        let params = KeyTransportParams {
            method: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        };
        let key_der = include_bytes!("../../test_vectors/idp_private_key.der");
        let rsa = openssl::rsa::Rsa::private_key_from_der(key_der).unwrap();
        let private_key = PKey::from_rsa(rsa).unwrap();
        assert!(matches!(
            NoCrypto::decrypt_assertion_key_info(&cipher_value, &params, &private_key),
            Err(CryptoError::CryptoDisabled)
        ));

        assert!(matches!(
            NoCrypto::decrypt_assertion_value_info(
                &cipher_value,
                "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
                &[],
            ),
            Err(CryptoError::CryptoDisabled)
        ));

        assert!(matches!(
            NoCrypto::sign_xml("<Response/>", key_der),
            Err(CryptoError::CryptoDisabled)
        ));
    }
}
