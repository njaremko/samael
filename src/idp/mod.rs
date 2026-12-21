//! SAML 2.0 Identity Provider (IdP) metadata handling, request verification, and response signing.

mod error;
mod response_builder;
mod sp_metadata;
mod verified_request;

#[cfg(test)]
mod tests;

use jiff::Timestamp;
use samael_core::ns::MAX_ENTITY_ID_CHARS;
use samael_core::traits::ToXmlDocument;
use samael_crypto::{
    Certificate, EntropySource, PrivateKey, SignaturePolicy, SigningCredentials, SystemRng,
    sign_xml_with_rng,
};
use samael_schema::Response;

use self::response_builder::build_response_template;

pub use self::error::Error;
pub use self::response_builder::{
    AuthnResponseParams, DEFAULT_AUTHN_CONTEXT_CLASS_REF, DEFAULT_NAME_ID_FORMAT,
    DEFAULT_RESPONSE_VALIDITY, ResponseAttribute, ResponseSigning,
};
pub use self::sp_metadata::{RequiredAttribute, SpMetadata};
pub use self::verified_request::{
    SelfSignedAuthnRequest, UnverifiedAuthnRequest, ValidatedAuthnRequest, VerifiedAuthnRequest,
};
#[doc(no_inline)]
pub use crate::CertificateParams;

fn check_entity_id_length(entity_id: &str) -> Result<(), Error> {
    let actual = entity_id.chars().count();
    if actual > MAX_ENTITY_ID_CHARS {
        return Err(Error::EntityIdTooLong {
            actual,
            max: MAX_ENTITY_ID_CHARS,
        });
    }
    Ok(())
}

/// SAML 2.0 Identity Provider response signer backed by validated [`SigningCredentials`].
#[derive(Clone, Debug)]
pub struct IdentityProvider {
    credentials: SigningCredentials,
    signature_policy: SignaturePolicy,
}

impl IdentityProvider {
    /// Creates an [`IdentityProvider`] from pre-validated [`SigningCredentials`],
    /// deriving the signature and digest algorithms from `credentials.private_key()`.
    #[must_use]
    pub fn new(credentials: SigningCredentials) -> Self {
        Self {
            credentials,
            signature_policy: SignaturePolicy::default(),
        }
    }

    /// Sets the policy used to sign responses and assertions, including algorithm and size limits.
    #[must_use]
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// The signing policy, initially [`SignaturePolicy::default`].
    #[must_use]
    pub fn signature_policy(&self) -> &SignaturePolicy {
        &self.signature_policy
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

    /// Builds a SAML 2.0 `Response` containing the requested empty `<ds:Signature>`
    /// templates at the current system timestamp (truncated to millisecond precision),
    /// reusing the cached MIME base64 encoding of the signing certificate and emitting
    /// any intermediate certificates attached to the credentials.
    pub fn build_response_template(
        &self,
        params: &AuthnResponseParams<'_>,
    ) -> Result<Response, Error> {
        let (params, issue_instant) = params.at_system_time(Timestamp::now())?;
        self.build_response_template_at(&params, issue_instant)
    }

    /// Builds a SAML 2.0 `Response` containing the requested empty `<ds:Signature>`
    /// templates at `now`, reusing the cached MIME base64 encoding of the signing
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

    /// Signs the response at the current time (millisecond precision) using
    /// [`Self::signature_policy()`] and the selected [`ResponseSigning`] mode.
    pub fn sign_authn_response(&self, params: &AuthnResponseParams<'_>) -> Result<String, Error> {
        self.sign_authn_response_with_rng(params, &mut SystemRng)
    }

    /// Like [`Self::sign_authn_response`], drawing identifier and signing randomness
    /// from `rng` instead of [`SystemRng`]. Production callers must pass a CSPRNG.
    pub fn sign_authn_response_with_rng<R: EntropySource + ?Sized>(
        &self,
        params: &AuthnResponseParams<'_>,
        rng: &mut R,
    ) -> Result<String, Error> {
        let (params, issue_instant) = params.at_system_time(Timestamp::now())?;
        self.sign_authn_response_at_with_rng(&params, issue_instant, rng)
    }

    /// Like [`Self::sign_authn_response`], using `now` as the issue instant.
    ///
    /// Unlike [`Self::sign_authn_response`], this method preserves `now` verbatim (no millisecond
    /// truncation) and rejects `params.authn_instant > now`.
    pub fn sign_authn_response_at(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
    ) -> Result<String, Error> {
        self.sign_authn_response_at_with_rng(params, now, &mut SystemRng)
    }

    /// Like [`Self::sign_authn_response_at`], drawing identifier and signing randomness
    /// from `rng` instead of [`SystemRng`]. Production callers must pass a CSPRNG.
    pub fn sign_authn_response_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<String, Error> {
        let key = self.credentials.private_key();
        // The signer fills the deepest empty template first. The outer signature must
        // cover the completed assertion signature, without reserializing either element.
        let mut xml = self
            .build_response_template_at_with_rng(params, now, rng)?
            .to_xml_document()?;
        if params.signing == ResponseSigning::ResponseAndAssertion {
            xml = sign_xml_with_rng(&xml, key, &self.signature_policy, rng)?;
        }
        Ok(sign_xml_with_rng(&xml, key, &self.signature_policy, rng)?)
    }
}
