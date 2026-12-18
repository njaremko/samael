//! SAML 2.0 Identity Provider (IdP) metadata handling, request verification, and response signing.

mod error;
mod response_builder;
mod sp_metadata;
mod verified_request;

#[cfg(test)]
mod tests;

use jiff::Timestamp;
use samael_core::timing::now_millis;
use samael_core::traits::ToXml;
use samael_crypto::{
    Certificate, EntropySource, PrivateKey, SignaturePolicy, SigningCredentials, SystemRng,
    default_policy, sign_xml_with_rng,
};
use samael_schema::Response;

use self::response_builder::build_response_template;

pub use self::error::Error;
pub use self::response_builder::{
    AuthnResponseParams, DEFAULT_AUTHN_CONTEXT_CLASS_REF, DEFAULT_NAME_ID_FORMAT,
    DEFAULT_RESPONSE_VALIDITY, ResponseAttribute,
};
pub use self::sp_metadata::{RequiredAttribute, SpMetadata};
pub use self::verified_request::{
    SelfSignedAuthnRequest, UnverifiedAuthnRequest, ValidatedAuthnRequest, VerifiedAuthnRequest,
};
pub use samael_crypto::CertificateParams;

/// SAML 2.0 Identity Provider response signer backed by validated [`SigningCredentials`].
#[derive(Clone, Debug)]
pub struct IdentityProvider {
    credentials: SigningCredentials,
}

impl IdentityProvider {
    /// Creates an [`IdentityProvider`] from pre-validated [`SigningCredentials`],
    /// deriving the signature and digest algorithms from `credentials.private_key()`.
    #[must_use]
    pub fn new(credentials: SigningCredentials) -> Self {
        Self { credentials }
    }

    /// Generates a self-signed X.509 certificate for `key` valid from the current system
    /// timestamp and returns an [`IdentityProvider`] using that pair.
    pub fn with_self_signed(
        key: PrivateKey,
        params: &CertificateParams<'_>,
    ) -> Result<Self, Error> {
        Self::with_self_signed_at(key, params, Timestamp::now())
    }

    /// Generates a self-signed X.509 certificate for `key` valid from `now` and returns
    /// an [`IdentityProvider`] using that pair.
    pub fn with_self_signed_at(
        key: PrivateKey,
        params: &CertificateParams<'_>,
        now: Timestamp,
    ) -> Result<Self, Error> {
        Self::with_self_signed_at_with_rng(key, params, now, &mut SystemRng)
    }

    /// Like [`Self::with_self_signed_at`], generating the certificate serial number and any
    /// required signing randomness from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn with_self_signed_at_with_rng<R: EntropySource + ?Sized>(
        key: PrivateKey,
        params: &CertificateParams<'_>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let certificate = Certificate::self_signed_at_with_rng(&key, params, now, rng)?;
        let credentials = SigningCredentials::new(key, certificate)?;
        Ok(Self::new(credentials))
    }

    /// Returns the underlying validated [`SigningCredentials`].
    #[must_use]
    pub fn credentials(&self) -> &SigningCredentials {
        &self.credentials
    }

    /// Returns the leaf signing [`Certificate`].
    #[must_use]
    pub fn certificate(&self) -> &Certificate {
        self.credentials.certificate()
    }

    /// Builds an unsigned SAML 2.0 `Response` containing an enveloped `<ds:Signature>`
    /// template at the current system timestamp (truncated to millisecond precision),
    /// reusing the cached MIME base64 encoding of the signing certificate and emitting
    /// any intermediate certificates attached to the credentials.
    pub fn build_response_template(
        &self,
        params: &AuthnResponseParams<'_>,
    ) -> Result<Response, Error> {
        self.build_response_template_at(params, now_millis())
    }

    /// Builds an unsigned SAML 2.0 `Response` containing an enveloped `<ds:Signature>`
    /// template at `now`, reusing the cached MIME base64 encoding of the signing
    /// certificate and emitting any intermediate certificates attached to the credentials.
    pub fn build_response_template_at(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
    ) -> Result<Response, Error> {
        self.build_response_template_at_with_rng(params, now, &mut SystemRng)
    }

    /// Like [`Self::build_response_template_at`], generating the `Response` and `Assertion`
    /// identifiers from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn build_response_template_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Response, Error> {
        let mut rng = rng;
        build_response_template(params, &self.credentials, now, &mut rng)
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at the current system timestamp (truncated to
    /// millisecond precision) using [`SignaturePolicy::default`], returning the exact signed XML
    /// document without re-parsing.
    pub fn sign_authn_response(&self, params: &AuthnResponseParams<'_>) -> Result<String, Error> {
        self.sign_authn_response_at(params, now_millis())
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at `now` using
    /// [`SignaturePolicy::default`], returning the exact signed XML document without
    /// re-parsing.
    pub fn sign_authn_response_at(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
    ) -> Result<String, Error> {
        self.sign_authn_response_with_policy_at(params, default_policy(), now)
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at the current system timestamp (truncated to
    /// millisecond precision) validated against `policy` (for example, to sign with a custom
    /// `min_rsa_bits` or XML size budget), returning the exact signed XML document without
    /// re-parsing.
    pub fn sign_authn_response_with_policy(
        &self,
        params: &AuthnResponseParams<'_>,
        policy: &SignaturePolicy,
    ) -> Result<String, Error> {
        self.sign_authn_response_with_policy_at(params, policy, now_millis())
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at `now` validated against `policy`
    /// (for example, to sign with a custom `min_rsa_bits` or XML size budget), returning
    /// the exact signed XML document without re-parsing.
    pub fn sign_authn_response_with_policy_at(
        &self,
        params: &AuthnResponseParams<'_>,
        policy: &SignaturePolicy,
        now: Timestamp,
    ) -> Result<String, Error> {
        self.sign_authn_response_with_policy_at_with_rng(params, policy, now, &mut SystemRng)
    }

    /// Like [`Self::sign_authn_response_with_policy_at`], drawing identifier and signing
    /// randomness from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn sign_authn_response_with_policy_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        params: &AuthnResponseParams<'_>,
        policy: &SignaturePolicy,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<String, Error> {
        let template = self.build_response_template_at_with_rng(params, now, rng)?;
        let unsigned_xml = template.to_xml_document()?;
        let signed_xml =
            sign_xml_with_rng(&unsigned_xml, self.credentials.private_key(), policy, rng)?;
        Ok(signed_xml)
    }
}
