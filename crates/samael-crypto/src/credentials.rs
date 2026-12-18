//! Validated signing key-and-certificate bundle with cached MIME base64 certificate encoding.

use std::fmt;
use std::sync::Arc;

#[cfg(feature = "cert-builder")]
use jiff::Timestamp;
use samael_core::algorithms::SignatureAlgorithm;

use crate::error::CryptoError;
#[cfg(feature = "cert-builder")]
use crate::keys::KeySpec;
use crate::keys::PrivateKey;
#[cfg(feature = "cert-builder")]
use crate::rng::{EntropySource, SystemRng};
use crate::x509::Certificate;
#[cfg(feature = "cert-builder")]
use crate::x509::{CertificateParams, SelfSignedKeyBounds, validate_self_signed_params};

struct SigningCredentialsInner {
    private_key: PrivateKey,
    certificate: Certificate,
    mime_cert: String,
    intermediates: Vec<Certificate>,
    mime_intermediates: Vec<String>,
}

/// A validated `(PrivateKey, Certificate)` pair with optional intermediate certificates
/// and pre-encoded 76-column CRLF base64 representations of the leaf and intermediate
/// certificates.
///
/// Cloning is `O(1)` via an internal `Arc`.
#[derive(Clone)]
pub struct SigningCredentials(Arc<SigningCredentialsInner>);

impl SigningCredentials {
    fn from_validated(private_key: PrivateKey, certificate: Certificate) -> Self {
        let mime_cert = certificate.to_base64_mime();
        Self(Arc::new(SigningCredentialsInner {
            private_key,
            certificate,
            mime_cert,
            intermediates: Vec::new(),
            mime_intermediates: Vec::new(),
        }))
    }

    /// Creates new signing credentials after verifying that `certificate` matches `private_key`.
    pub fn new(private_key: PrivateKey, certificate: Certificate) -> Result<Self, CryptoError> {
        if !certificate.matches_key(&private_key)? {
            return Err(CryptoError::CertificateKeyMismatch);
        }
        Ok(Self::from_validated(private_key, certificate))
    }

    /// Generates a new keypair of type `spec` and a matching self-signed certificate valid from now.
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate).
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn generate_self_signed(
        spec: KeySpec,
        params: &CertificateParams<'_>,
    ) -> Result<Self, CryptoError> {
        Self::generate_self_signed_at(spec, params, Timestamp::now())
    }

    /// Generates a new keypair of type `spec` and a matching self-signed certificate valid from `now`.
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate).
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn generate_self_signed_at(
        spec: KeySpec,
        params: &CertificateParams<'_>,
        now: Timestamp,
    ) -> Result<Self, CryptoError> {
        Self::generate_self_signed_at_inner(spec, params, now, &mut SystemRng)
    }

    /// Generates a new keypair of type `spec` and a matching self-signed certificate valid from
    /// `now` using `rng`.
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate). Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn generate_self_signed_at_with_rng<R: EntropySource + ?Sized>(
        spec: KeySpec,
        params: &CertificateParams<'_>,
        now: Timestamp,
        mut rng: &mut R,
    ) -> Result<Self, CryptoError> {
        Self::generate_self_signed_at_inner(spec, params, now, &mut rng)
    }

    #[cfg(feature = "cert-builder")]
    fn generate_self_signed_at_inner(
        spec: KeySpec,
        params: &CertificateParams<'_>,
        now: Timestamp,
        rng: &mut dyn EntropySource,
    ) -> Result<Self, CryptoError> {
        let validated =
            validate_self_signed_params(params, now, SelfSignedKeyBounds::from_spec(spec))?;
        let private_key = PrivateKey::generate_with_rng(spec, rng)?;
        let certificate =
            Certificate::self_signed_validated_with_rng(&private_key, validated, rng)?;
        Ok(Self::from_validated(private_key, certificate))
    }

    /// Attaches intermediate CA certificates to be included alongside the leaf certificate.
    #[must_use]
    pub fn with_intermediates(mut self, intermediates: impl Into<Vec<Certificate>>) -> Self {
        let intermediates = intermediates.into();
        let mime_intermediates = intermediates
            .iter()
            .map(Certificate::to_base64_mime)
            .collect();
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.intermediates = intermediates;
            inner.mime_intermediates = mime_intermediates;
            self
        } else {
            Self(Arc::new(SigningCredentialsInner {
                private_key: self.0.private_key.clone(),
                certificate: self.0.certificate.clone(),
                mime_cert: self.0.mime_cert.clone(),
                intermediates,
                mime_intermediates,
            }))
        }
    }

    /// Returns the signing private key.
    #[must_use]
    pub fn private_key(&self) -> &PrivateKey {
        &self.0.private_key
    }

    /// Returns the leaf signing certificate.
    #[must_use]
    pub fn certificate(&self) -> &Certificate {
        &self.0.certificate
    }

    /// Returns any attached intermediate certificates.
    #[must_use]
    pub fn intermediates(&self) -> &[Certificate] {
        &self.0.intermediates
    }

    /// Returns the cached 76-column CRLF-wrapped base64 encoding of the leaf certificate.
    #[must_use]
    pub fn certificate_mime_base64(&self) -> &str {
        &self.0.mime_cert
    }

    /// Returns the cached 76-column CRLF-wrapped base64 encodings of [`Self::intermediates`].
    #[must_use]
    pub fn intermediate_mime_base64(&self) -> &[String] {
        &self.0.mime_intermediates
    }

    /// Returns the default XMLDSig signature algorithm for the underlying private key.
    #[must_use]
    pub fn default_signature_algorithm(&self) -> SignatureAlgorithm {
        self.0.private_key.default_signature_algorithm()
    }
}

impl fmt::Debug for SigningCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningCredentials")
            .field("private_key", &self.0.private_key)
            .field("certificate", &self.0.certificate)
            .field("intermediates", &self.0.intermediates.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDP_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
    const IDP_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/idp_cert.der");
    const EC_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/ec_cert.der");
    const CERT_PEM: &[u8] = include_bytes!("../../../test_vectors/cert.pem");

    #[test]
    fn caches_intermediate_mime_base64_and_shares_state_on_clone() {
        let key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
        let leaf = Certificate::from_der(IDP_CERT_DER).unwrap();
        let inter_1 = Certificate::from_der(EC_CERT_DER).unwrap();
        let inter_2 = Certificate::from_pem(CERT_PEM).unwrap();

        let base = SigningCredentials::new(key, leaf).unwrap();
        assert!(base.intermediate_mime_base64().is_empty());

        let base_clone = base.clone();
        assert!(Arc::ptr_eq(&base.0, &base_clone.0));

        let with_chain = base_clone.with_intermediates(vec![inter_1.clone(), inter_2.clone()]);
        assert!(base.intermediates().is_empty());
        assert!(base.intermediate_mime_base64().is_empty());
        assert_eq!(
            with_chain.intermediate_mime_base64(),
            &[inter_1.to_base64_mime(), inter_2.to_base64_mime()]
        );

        let chain_clone = with_chain.clone();
        assert!(Arc::ptr_eq(&with_chain.0, &chain_clone.0));
        assert_eq!(
            chain_clone.intermediate_mime_base64(),
            with_chain.intermediate_mime_base64()
        );

        let via_array = base.clone().with_intermediates([inter_1.clone(), inter_2]);
        assert_eq!(
            via_array.intermediate_mime_base64(),
            with_chain.intermediate_mime_base64()
        );
        let via_slice = base.with_intermediates(std::slice::from_ref(&inter_1));
        assert_eq!(via_slice.intermediates(), &[inter_1]);
    }

    #[cfg(feature = "cert-builder")]
    #[test]
    fn generate_self_signed_rejects_invalid_params_before_consuming_entropy() {
        use crate::rng::EntropyError;

        struct CountingRng {
            calls: usize,
        }

        impl EntropySource for CountingRng {
            fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), EntropyError> {
                self.calls += 1;
                Err(EntropyError::new("unexpected entropy request"))
            }
        }

        let now: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let pre_epoch: Timestamp = "1969-12-31T23:59:59Z".parse().unwrap();
        let cases = [
            (CertificateParams::new("", "issuer.example.com", 30), now),
            (CertificateParams::new("subject.example.com", "", 30), now),
            (
                CertificateParams::new("subject.example.com", "issuer.example.com", 30),
                pre_epoch,
            ),
        ];

        for (params, ts) in cases {
            let mut rng = CountingRng { calls: 0 };
            let err = SigningCredentials::generate_self_signed_at_with_rng(
                KeySpec::EcP256,
                &params,
                ts,
                &mut rng,
            )
            .unwrap_err();
            assert!(matches!(err, CryptoError::CertificateBuildFailed { .. }));
            assert_eq!(rng.calls, 0);
        }
    }

    #[cfg(feature = "cert-builder")]
    #[test]
    fn near_max_der_names_fail_before_drawing_entropy() {
        use samael_core::ns::MAX_CERT_DER_BYTES;

        use crate::rng::EntropyError;

        struct CountingRng {
            calls: usize,
            bytes: usize,
        }

        impl EntropySource for CountingRng {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
                self.calls += 1;
                self.bytes += dest.len();
                Err(EntropyError::new("unexpected entropy request"))
            }
        }

        let now: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let cn = "a".repeat(MAX_CERT_DER_BYTES - 1);
        let params = CertificateParams::new(&cn, "b", 30);

        for spec in [
            KeySpec::EcP256,
            KeySpec::EcP384,
            KeySpec::EcP521,
            KeySpec::Rsa2048,
            KeySpec::Rsa3072,
            KeySpec::Rsa4096,
        ] {
            let mut rng = CountingRng { calls: 0, bytes: 0 };
            let err =
                SigningCredentials::generate_self_signed_at_with_rng(spec, &params, now, &mut rng)
                    .unwrap_err();
            assert!(matches!(
                err,
                CryptoError::CertificateBuildFailed {
                    reason: "certificate DER exceeds maximum size",
                }
            ));
            assert_eq!((rng.calls, rng.bytes), (0, 0), "{spec:?}");
        }

        let rsa_key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
        let mut rng = CountingRng { calls: 0, bytes: 0 };
        let err =
            Certificate::self_signed_at_with_rng(&rsa_key, &params, now, &mut rng).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::CertificateBuildFailed {
                reason: "certificate DER exceeds maximum size",
            }
        ));
        assert_eq!((rng.calls, rng.bytes), (0, 0));
    }
}
