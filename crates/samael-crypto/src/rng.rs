//! Deterministic-simulation-friendly entropy source abstraction.
//!
//! This module is the sole location in `samael-crypto` that interacts directly with
//! `getrandom`. All public APIs without a `*_with_rng` suffix delegate to [`SystemRng`].

use std::borrow::Cow;
use std::fmt;

use getrandom::rand_core::{TryCryptoRng, TryRng};

use crate::error::CryptoError;

/// Error returned by an [`EntropySource`] when random bytes cannot be produced.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntropyError {
    message: Cow<'static, str>,
}

impl EntropyError {
    /// Creates an error with a static message.
    #[must_use]
    pub const fn new(message: &'static str) -> Self {
        Self {
            message: Cow::Borrowed(message),
        }
    }

    /// Creates an error from a static or owned message.
    #[must_use]
    pub fn custom(message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EntropyError {}

impl From<EntropyError> for CryptoError {
    fn from(err: EntropyError) -> Self {
        Self::RandomGenerationFailed(err.message.into_owned())
    }
}

/// Source of random bytes used by cryptographic and identifier-generation APIs.
///
/// # Security
/// Production callers **MUST** supply a cryptographically secure pseudorandom number generator
/// (CSPRNG), such as [`SystemRng`]. Predictable or low-entropy implementations (for example
/// seeded PRNGs used in deterministic simulation testing) compromise the unpredictability of
/// generated keys, X.509 serial numbers, RSA blinding factors, SAML identifiers, and ephemeral
/// XML-Enc dummy keys.
///
/// Fault-injection implementations **MUST** return `Err(_)` rather than an infinite stream of
/// degenerate bytes with `Ok(())`. The 64-attempt limit on zero ECDSA scalars does not bound
/// rejection sampling inside the underlying RSA or elliptic-curve libraries.
pub trait EntropySource {
    /// Fills `dest` completely with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError>;
}

impl<R: EntropySource + ?Sized> EntropySource for &mut R {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
        (**self).fill_bytes(dest)
    }
}

/// Operating-system CSPRNG backed by `getrandom`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SystemRng;

impl EntropySource for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(dest).map_err(|err| EntropyError::custom(err.to_string()))
    }
}

/// Marker error passed through `rand_core::TryRng`; the original [`EntropyError`] is stored on
/// [`RandCoreAdapter`] so upstream crates with unit RNG errors (such as `rsa::Error::Rng`) do
/// not discard the underlying message.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RngFailed;

impl fmt::Display for RngFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source failed")
    }
}

impl std::error::Error for RngFailed {}

/// Adapts any [`EntropySource`] to `getrandom::rand_core::{TryRng, TryCryptoRng}` while
/// retaining the last [`EntropyError`].
pub(crate) struct RandCoreAdapter<'a, R: EntropySource + ?Sized> {
    inner: &'a mut R,
    last_error: Option<EntropyError>,
}

impl<'a, R: EntropySource + ?Sized> RandCoreAdapter<'a, R> {
    pub(crate) fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            last_error: None,
        }
    }

    pub(crate) fn take_error(&mut self) -> EntropyError {
        self.last_error
            .take()
            .unwrap_or_else(|| EntropyError::new("entropy source failed"))
    }
}

impl<R: EntropySource + ?Sized> TryRng for RandCoreAdapter<'_, R> {
    type Error = RngFailed;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.fill_bytes(dst).map_err(|err| {
            self.last_error = Some(err);
            RngFailed
        })
    }
}

impl<R: EntropySource + ?Sized> TryCryptoRng for RandCoreAdapter<'_, R> {}

#[cfg(test)]
mod tests {
    use super::*;

    use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};
    use samael_core::ns::{TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N, XML_DSIG_NS};

    use crate::SignaturePolicy;
    use crate::error::UrlVerifierError;
    use crate::ids::{
        gen_saml_assertion_id_with_rng, gen_saml_request_id_with_rng, gen_saml_response_id_with_rng,
    };
    use crate::keys::{KeySpec, PrivateKey};
    use crate::url_verification::sign_url_with_alg_policy_and_rng;
    use crate::xmldsig::sign_xml_with_rng;

    const RSA_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");

    /// Deterministic SplitMix64 PRNG for unit tests only.
    #[derive(Clone)]
    struct SeededRng(u64);

    impl SeededRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    impl EntropySource for SeededRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
            for chunk in dest.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(())
        }
    }

    struct FailingRng {
        inner: SeededRng,
        remaining_ok: usize,
        message: &'static str,
    }

    impl FailingRng {
        fn immediately(message: &'static str) -> Self {
            Self::after(0, message)
        }

        fn after(remaining_ok: usize, message: &'static str) -> Self {
            Self {
                inner: SeededRng(0x5eed_cafe_1234_5678),
                remaining_ok,
                message,
            }
        }
    }

    impl EntropySource for FailingRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
            if self.remaining_ok == 0 {
                return Err(EntropyError::new(self.message));
            }
            self.remaining_ok -= 1;
            self.inner.fill_bytes(dest)
        }
    }

    #[test]
    fn entropy_error_and_system_rng_basics() {
        let static_err = EntropyError::new("boom");
        assert_eq!(static_err.message(), "boom");
        assert_eq!(static_err.to_string(), "boom");
        let custom_err = EntropyError::custom(String::from("boom"));
        assert_eq!(static_err, custom_err);
        let crypto_err: CryptoError = static_err.into();
        assert!(matches!(
            crypto_err,
            CryptoError::RandomGenerationFailed(msg) if msg == "boom"
        ));

        let mut buf = [0u8; 32];
        SystemRng.fill_bytes(&mut buf).unwrap();
        assert_ne!(buf, [0u8; 32]);

        let mut sys = SystemRng;
        let mut adapter = RandCoreAdapter::new(&mut sys);
        let _ = adapter.try_next_u32().unwrap();
        let _ = adapter.try_next_u64().unwrap();

        let hash_of = |rng: &SystemRng| {
            use std::hash::{Hash as _, Hasher as _};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            rng.hash(&mut hasher);
            hasher.finish()
        };
        assert_eq!(hash_of(&SystemRng), hash_of(&SystemRng));
    }

    #[test]
    fn deterministic_replay_matches_for_same_seed() {
        let mut r1 = SeededRng(42);
        let mut r2 = SeededRng(42);
        let mut r_other = SeededRng(43);

        // Exercise both `&mut R` directly and the `&mut R: EntropySource` blanket impl.
        let mut r1_ref: &mut dyn EntropySource = &mut r1;
        let req1 = gen_saml_request_id_with_rng(&mut r1_ref).unwrap();
        let req2 = gen_saml_request_id_with_rng(&mut r2).unwrap();
        let req_other = gen_saml_request_id_with_rng(&mut r_other).unwrap();
        assert_eq!(req1, req2);
        assert_ne!(req1, req_other);

        assert_eq!(
            gen_saml_response_id_with_rng(&mut r1).unwrap(),
            gen_saml_response_id_with_rng(&mut r2).unwrap()
        );
        assert_eq!(
            gen_saml_assertion_id_with_rng(&mut r1).unwrap(),
            gen_saml_assertion_id_with_rng(&mut r2).unwrap()
        );

        let key1 = PrivateKey::generate_with_rng(KeySpec::EcP256, &mut r1).unwrap();
        let key2 = PrivateKey::generate_with_rng(KeySpec::EcP256, &mut r2).unwrap();
        assert_eq!(key1.public_key(), key2.public_key());
        assert_eq!(
            key1.to_pkcs8_der().unwrap().as_slice(),
            key2.to_pkcs8_der().unwrap().as_slice()
        );

        #[cfg(feature = "cert-builder")]
        {
            use crate::credentials::SigningCredentials;
            use crate::x509::{Certificate, CertificateParams};

            let now: jiff::Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
            let params = CertificateParams::new("idp.example.com", 30);
            let cert1 = Certificate::self_signed_at_with_rng(&key1, &params, now, &mut r1).unwrap();
            let cert2 = Certificate::self_signed_at_with_rng(&key2, &params, now, &mut r2).unwrap();
            assert_eq!(cert1.as_der(), cert2.as_der());

            let creds1 = SigningCredentials::generate_self_signed_at_with_rng(
                KeySpec::EcP256,
                &params,
                now,
                &mut r1,
            )
            .unwrap();
            let creds2 = SigningCredentials::generate_self_signed_at_with_rng(
                KeySpec::EcP256,
                &params,
                now,
                &mut r2,
            )
            .unwrap();
            assert_eq!(
                creds1.private_key().to_pkcs8_der().unwrap().as_slice(),
                creds2.private_key().to_pkcs8_der().unwrap().as_slice()
            );
            assert_eq!(creds1.certificate().as_der(), creds2.certificate().as_der());
        }
    }

    #[test]
    fn fault_injection_propagates_entropy_errors() {
        let rsa_key = PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap();
        let policy = SignaturePolicy::default();

        assert!(matches!(
            gen_saml_request_id_with_rng(&mut FailingRng::immediately("boom")),
            Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
        ));
        assert!(matches!(
            PrivateKey::generate_with_rng(KeySpec::EcP256, &mut FailingRng::immediately("boom")),
            Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
        ));
        assert!(matches!(
            PrivateKey::generate_with_rng(KeySpec::Rsa2048, &mut FailingRng::immediately("boom")),
            Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
        ));

        #[cfg(feature = "cert-builder")]
        {
            use crate::x509::{Certificate, CertificateParams};

            let now: jiff::Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
            let params = CertificateParams::new("idp.example.com", 30);
            // Serial number fill fails on the first RNG call.
            assert!(matches!(
                Certificate::self_signed_at_with_rng(
                    &rsa_key,
                    &params,
                    now,
                    &mut FailingRng::immediately("boom"),
                ),
                Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
            ));
            // Serial number succeeds; RSA blinding fails on the second RNG call.
            assert!(matches!(
                Certificate::self_signed_at_with_rng(
                    &rsa_key,
                    &params,
                    now,
                    &mut FailingRng::after(1, "boom"),
                ),
                Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
            ));
        }

        let xml = format!(
            concat!(
                r#"<Root ID="r1"><ds:Signature xmlns:ds="{ds}">"#,
                r#"<ds:SignedInfo>"#,
                r#"<ds:CanonicalizationMethod Algorithm="{c14n}"/>"#,
                r#"<ds:SignatureMethod Algorithm="{sig}"/>"#,
                r##"<ds:Reference URI="#r1">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="{env}"/>"#,
                r#"<ds:Transform Algorithm="{c14n}"/>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="{dig}"/>"#,
                r#"<ds:DigestValue/>"#,
                r#"</ds:Reference>"#,
                r#"</ds:SignedInfo>"#,
                r#"<ds:SignatureValue/>"#,
                r#"</ds:Signature></Root>"#,
            ),
            ds = XML_DSIG_NS,
            c14n = TRANSFORM_EXCL_C14N,
            sig = SignatureAlgorithm::RsaSha256.uri(),
            env = TRANSFORM_ENVELOPED,
            dig = DigestAlgorithm::Sha256.uri(),
        );
        assert!(matches!(
            sign_xml_with_rng(&xml, &rsa_key, &policy, &mut FailingRng::immediately("boom")),
            Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
        ));

        assert!(matches!(
            sign_url_with_alg_policy_and_rng(
                "https://idp.example.com/sso?SAMLRequest=abc",
                &rsa_key,
                SignatureAlgorithm::RsaSha256,
                &policy,
                &mut FailingRng::immediately("boom"),
            ),
            Err(UrlVerifierError::Crypto(CryptoError::RandomGenerationFailed(msg))) if msg == "boom"
        ));

        #[cfg(feature = "xmlenc")]
        {
            use rsa::traits::RandomizedEncryptor as _;
            use samael_core::algorithms::{ContentEncryptionAlgorithm, MgfAlgorithm};
            use samael_core::cert_encoding::encode_base64_compact;
            use samael_core::ns::XMLENC_RSA_OAEP;

            use crate::KeyTransportParams;
            use crate::keys::PublicKeyInner;
            use crate::xmlenc::{
                decrypt_assertion_key_info_with_rng, decrypt_assertion_value_bytes_with_rng,
            };

            let pub_key = rsa_key.public_key();
            let PublicKeyInner::Rsa(rsa_pub) = pub_key.inner() else {
                panic!("expected RSA public key");
            };
            let mut seeded = SeededRng(7);
            let ct = rsa::oaep::EncryptingKey::<sha2::Sha256, sha2::Sha256>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut RandCoreAdapter::new(&mut seeded), &[0x42u8; 16])
                .unwrap();
            let ct_b64 = encode_base64_compact(&ct);
            let params = KeyTransportParams::new(XMLENC_RSA_OAEP)
                .with_digest_method(Some(DigestAlgorithm::Sha256.uri()))
                .with_mgf(Some(MgfAlgorithm::Mgf1Sha256.uri()));
            assert!(matches!(
                decrypt_assertion_key_info_with_rng(
                    &ct_b64,
                    &params,
                    &rsa_key,
                    &mut FailingRng::immediately("boom"),
                ),
                Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
            ));

            #[cfg(feature = "rsa-1-5")]
            {
                let pkcs1_ct = rsa_pub
                    .pkcs1v15_encrypt_with_rng(
                        &mut RandCoreAdapter::new(&mut seeded),
                        &[0x42u8; 16],
                    )
                    .unwrap();
                let pkcs1_params = KeyTransportParams::new(samael_core::ns::XMLENC_RSA_1_5)
                    .with_allow_rsa_1_5(true);
                assert!(matches!(
                    decrypt_assertion_key_info_with_rng(
                        &encode_base64_compact(&pkcs1_ct),
                        &pkcs1_params,
                        &rsa_key,
                        &mut FailingRng::immediately("boom"),
                    ),
                    Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
                ));
            }

            for len in [15, 16, 17] {
                assert!(matches!(
                    decrypt_assertion_value_bytes_with_rng(
                        &[0u8; 28],
                        ContentEncryptionAlgorithm::Aes128Gcm,
                        &[0x11u8; 17][..len],
                        &mut FailingRng::immediately("boom"),
                    ),
                    Err(CryptoError::RandomGenerationFailed(msg)) if msg == "boom"
                ));
            }
        }
    }
}
