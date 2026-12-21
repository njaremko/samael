//! SAML 2.0 Service Provider (SP) configuration, request generation, and response verification.

mod authn_request;
mod builder;
mod error;
mod response;

#[cfg(test)]
mod tests;

pub use authn_request::{AuthnRequestBindingExt, PostBinding};
pub use builder::{DecryptionConfig, MAX_DECRYPTION_KEYS, ServiceProviderBuilder};
pub use error::{ConfigError, Error};
pub use response::{ExpectedRequest, VerifiedAssertion};

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use samael_core::key_info::{KeyInfo, X509Data};
#[cfg(feature = "sha1")]
use samael_core::ns::XMLENC_RSA_OAEP_MGF1P;
use samael_core::ns::{
    MAX_ENTITY_ID_CHARS, NAMEID_FORMAT_ENTITY, SAML_PROTOCOL_NS, XMLENC_AES128_CBC,
    XMLENC_AES128_GCM, XMLENC_AES192_CBC, XMLENC_AES192_GCM, XMLENC_AES256_CBC, XMLENC_AES256_GCM,
};
use samael_core::timing::{TimingPolicy, now_millis};
use samael_core::traits::non_empty_trimmed;
use samael_core::url::validate_http_url;
use samael_crypto::{
    Certificate, CryptoError, EntropySource, SignaturePolicy, SigningCredentials, SystemRng,
    gen_saml_request_id_with_rng,
};
use samael_metadata::{
    ContactPerson, EncryptionMethod, Endpoint, EntityDescriptor, HTTP_POST_BINDING,
    IndexedEndpoint, KeyDescriptor, NameIdFormat, SpSsoDescriptor,
};
use samael_schema::{AuthnRequest, Issuer, NameIdPolicy};

use crate::cert_cache::{ActiveCerts, MetadataCertCache};

pub(super) const DEFAULT_METADATA_VALID_DURATION: SignedDuration = SignedDuration::from_hours(48);

#[derive(Debug)]
pub(super) struct SpConfigInner {
    pub(super) entity_id: String,
    pub(super) acs_url: String,
    pub(super) slo_url: Option<String>,
    pub(super) signing_credentials: Option<SigningCredentials>,
    pub(super) decryption: Option<DecryptionConfig>,
    pub(super) authn_name_id_format: Option<String>,
    pub(super) metadata_valid_duration: SignedDuration,
    pub(super) force_authn: bool,
    pub(super) authn_requests_signed: bool,
    pub(super) want_assertions_signed: bool,
    pub(super) enforce_certificate_validity: bool,
    pub(super) require_assertions_signed: bool,
    pub(super) contact_person: Option<ContactPerson>,
    pub(super) timing_policy: TimingPolicy,
    pub(super) signature_policy: SignaturePolicy,
}

/// Validated, `O(1)`-cloneable Service Provider configuration shared across IdP tenants.
///
/// Use [`ServiceProviderBuilder::build_config`] to construct an `SpConfig` (for example to
/// generate SP metadata before exchanging metadata with an IdP), then call [`Self::with_idp`]
/// to bind an IdP [`EntityDescriptor`] in `O(1)` with respect to the SP configuration.
#[derive(Clone, Debug)]
pub struct SpConfig(Arc<SpConfigInner>);

impl SpConfig {
    pub(super) fn new(inner: SpConfigInner) -> Self {
        Self(Arc::new(inner))
    }

    /// Binds this SP configuration to `idp_metadata`, validating its `entityID` and signing
    /// certificates eagerly.
    pub fn with_idp(&self, idp_metadata: EntityDescriptor) -> Result<ServiceProvider, ConfigError> {
        ServiceProvider::from_config(self.clone(), idp_metadata)
    }

    /// Generates this SP's `<md:EntityDescriptor>` metadata valid from the current timestamp
    /// (truncated to millisecond precision).
    pub fn metadata(&self) -> Result<EntityDescriptor, Error> {
        self.metadata_at(now_millis())
    }

    /// Generates this SP's `<md:EntityDescriptor>` metadata valid from `now`.
    ///
    /// Emits `<md:KeyDescriptor use="signing">` only when signing credentials are configured,
    /// and `<md:KeyDescriptor use="encryption">` for each configured decryption key carrying a
    /// certificate.
    ///
    /// Each encryption descriptor advertises AES-{128,192,256}-GCM and
    /// [`EncryptionMethod::rsa_oaep_sha256`] (explicit SHA-256 digest and MGF1-SHA256, compatible
    /// with or without the `sha1` Cargo feature), plus `xmlenc#rsa-oaep-mgf1p` when the `sha1`
    /// Cargo feature is enabled. AES-{128,192,256}-CBC methods are advertised **only** when
    /// [`DecryptionConfig::allows_unsigned_cbc`] is `true`: unauthenticated AES-CBC is rejected
    /// by default on unsigned outer `Response`s to prevent XML-Enc CBC padding/timing oracles, so
    /// advertising CBC by default could cause IdPs sending unsigned outer `Response`s
    /// (sign-then-encrypt) to pick an algorithm the SP refuses. (AES-CBC remains accepted when
    /// delivered inside a signed outer `Response`.)
    ///
    /// When [`Self::authn_name_id_format`] is configured, it is emitted as `<md:NameIDFormat>`
    /// inside `<md:SPSSODescriptor>` in addition to outgoing `AuthnRequest` `<saml2p:NameIDPolicy>`.
    pub fn metadata_at(&self, now: Timestamp) -> Result<EntityDescriptor, Error> {
        let valid_until = Some(
            now.checked_add(self.0.metadata_valid_duration)
                .map_err(|_| Error::MetadataValidUntilOverflow)?,
        );

        let key_descriptor =
            |key_use: &str,
             cert: &Certificate,
             intermediates: &[Certificate],
             encryption_methods: Vec<EncryptionMethod>| {
                let mut certificates = Vec::with_capacity(1 + intermediates.len());
                certificates.push(cert.to_base64());
                for intermediate in intermediates {
                    certificates.push(intermediate.to_base64());
                }
                KeyDescriptor {
                    key_use: Some(key_use.to_owned()),
                    key_info: KeyInfo {
                        id: None,
                        x509_data: vec![X509Data { certificates }],
                    },
                    encryption_methods,
                }
            };

        let mut key_descriptors = Vec::new();
        if let Some(creds) = &self.0.signing_credentials {
            key_descriptors.push(key_descriptor(
                "signing",
                creds.certificate(),
                creds.intermediates(),
                Vec::new(),
            ));
        }
        if let Some(dec) = &self.0.decryption {
            let allow_unsigned_cbc = dec.allows_unsigned_cbc();
            let advertised_encryption_methods = || {
                let cap =
                    4 + usize::from(allow_unsigned_cbc) * 3 + usize::from(cfg!(feature = "sha1"));
                let mut methods = Vec::with_capacity(cap);
                methods.extend([
                    EncryptionMethod::new(XMLENC_AES128_GCM),
                    EncryptionMethod::new(XMLENC_AES192_GCM),
                    EncryptionMethod::new(XMLENC_AES256_GCM),
                ]);
                if allow_unsigned_cbc {
                    methods.extend([
                        EncryptionMethod::new(XMLENC_AES128_CBC),
                        EncryptionMethod::new(XMLENC_AES192_CBC),
                        EncryptionMethod::new(XMLENC_AES256_CBC),
                    ]);
                }
                methods.push(EncryptionMethod::rsa_oaep_sha256());
                #[cfg(feature = "sha1")]
                methods.push(EncryptionMethod::new(XMLENC_RSA_OAEP_MGF1P));
                assert_eq!(methods.len(), cap);
                methods
            };

            for entry in &dec.keys {
                if let Some(cert) = &entry.certificate {
                    key_descriptors.push(key_descriptor(
                        "encryption",
                        cert,
                        &entry.intermediates,
                        advertised_encryption_methods(),
                    ));
                }
            }
        }

        let single_logout_services = self.0.slo_url.as_ref().map_or_else(Vec::new, |slo_url| {
            vec![Endpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: slo_url.clone(),
                response_location: Some(slo_url.clone()),
            }]
        });

        let name_id_formats = self.0.authn_name_id_format.clone().into_iter().collect();

        let sp_sso_descriptor = SpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            key_descriptors,
            valid_until,
            single_logout_services,
            name_id_formats,
            authn_requests_signed: Some(self.0.authn_requests_signed),
            want_assertions_signed: Some(self.0.want_assertions_signed),
            assertion_consumer_services: vec![IndexedEndpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: self.0.acs_url.clone(),
                is_default: Some(true),
                ..IndexedEndpoint::default()
            }],
            ..SpSsoDescriptor::default()
        };

        Ok(EntityDescriptor {
            entity_id: self.0.entity_id.clone(),
            valid_until,
            sp_sso_descriptors: vec![sp_sso_descriptor],
            contact_people: self.0.contact_person.clone().into_iter().collect(),
            ..EntityDescriptor::default()
        })
    }

    /// Builds a new `<saml2p:AuthnRequest>` targeting `idp_sso_url` at the current timestamp
    /// (truncated to millisecond precision).
    ///
    /// Validates that `idp_sso_url` is a well-formed `http://` or `https://` URL.
    pub fn make_authn_request(&self, idp_sso_url: &str) -> Result<AuthnRequest, Error> {
        self.make_authn_request_at(idp_sso_url, now_millis())
    }

    /// Builds a new `<saml2p:AuthnRequest>` targeting `idp_sso_url` at `now`.
    ///
    /// Validates that `idp_sso_url` is a well-formed `http://` or `https://` URL.
    pub fn make_authn_request_at(
        &self,
        idp_sso_url: &str,
        now: Timestamp,
    ) -> Result<AuthnRequest, Error> {
        self.make_authn_request_at_with_rng(idp_sso_url, now, &mut SystemRng)
    }

    /// Like [`Self::make_authn_request_at`], generating the request identifier from `rng`
    /// instead of [`SystemRng`].
    ///
    /// Omits `NameIDPolicy/@AllowCreate` when [`Self::authn_name_id_format`] is
    /// [`NameIdFormat::Transient`] (SAML 2.0 Core Errata E14), and omits `ForceAuthn` when
    /// [`Self::force_authn`] is `false`.
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn make_authn_request_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        idp_sso_url: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<AuthnRequest, Error> {
        validate_http_url(idp_sso_url).map_err(Error::InvalidDestinationUrl)?;
        let id = gen_saml_request_id_with_rng(rng)?;
        let cfg = &self.0;

        Ok(AuthnRequest {
            assertion_consumer_service_url: Some(cfg.acs_url.clone()),
            destination: Some(idp_sso_url.to_owned()),
            protocol_binding: Some(HTTP_POST_BINDING.to_owned()),
            id,
            issue_instant: now,
            issuer: Some(Issuer {
                format: Some(NAMEID_FORMAT_ENTITY.to_owned()),
                value: Some(cfg.entity_id.clone()),
                ..Issuer::default()
            }),
            name_id_policy: cfg.authn_name_id_format.as_ref().map(|format| {
                // SAML 2.0 Core Errata E14: AllowCreate MUST NOT be set for transient NameIDs.
                let allow_create = (format != NameIdFormat::Transient.uri()).then_some(true);
                NameIdPolicy {
                    allow_create,
                    format: Some(format.clone()),
                    ..NameIdPolicy::default()
                }
            }),
            force_authn: cfg.force_authn.then_some(true),
            ..AuthnRequest::default()
        })
    }

    /// Encodes `req` for the HTTP-POST binding.
    ///
    /// When [`Self::authn_requests_signed`] is `true`, signs `req` with
    /// [`Self::signing_credentials`] under [`Self::signature_policy`]. When
    /// [`Self::authn_requests_signed`] is `false`, delegates to unsigned
    /// [`AuthnRequestBindingExt::post`] without applying [`Self::signature_policy`].
    ///
    /// Call [`PostBinding::to_html_form`] on the returned payload to render an auto-submitting
    /// HTML `<form>`.
    pub fn post_authn_request(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
    ) -> Result<PostBinding, Error> {
        self.post_authn_request_with_rng(req, relay_state, &mut SystemRng)
    }

    /// Like [`Self::post_authn_request`], drawing any required signing randomness from `rng`
    /// instead of [`SystemRng`] when [`Self::authn_requests_signed`] is `true` (otherwise
    /// delegates to unsigned [`AuthnRequestBindingExt::post`] without applying
    /// [`Self::signature_policy`]).
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn post_authn_request_with_rng<R: EntropySource + ?Sized>(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
        rng: &mut R,
    ) -> Result<PostBinding, Error> {
        if self.authn_requests_signed() {
            let creds = self.signing_credentials().expect(
                "validated SpConfig with authn_requests_signed always has signing_credentials",
            );
            req.signed_post_with_policy_and_rng(relay_state, creds, self.signature_policy(), rng)
        } else {
            req.post(relay_state)
        }
    }

    /// Encodes `req` as an HTTP-Redirect URL.
    ///
    /// When [`Self::authn_requests_signed`] is `true`, signs the query string with
    /// [`Self::signing_credentials`] (using the key's default signature algorithm) under
    /// [`Self::signature_policy`]. When [`Self::authn_requests_signed`] is `false`, delegates to
    /// unsigned [`AuthnRequestBindingExt::redirect`] without applying [`Self::signature_policy`].
    pub fn redirect_authn_request(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
    ) -> Result<String, Error> {
        self.redirect_authn_request_with_rng(req, relay_state, &mut SystemRng)
    }

    /// Like [`Self::redirect_authn_request`], drawing any required signing randomness from `rng`
    /// instead of [`SystemRng`] when [`Self::authn_requests_signed`] is `true` (otherwise
    /// delegates to unsigned [`AuthnRequestBindingExt::redirect`] without applying
    /// [`Self::signature_policy`]).
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn redirect_authn_request_with_rng<R: EntropySource + ?Sized>(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
        rng: &mut R,
    ) -> Result<String, Error> {
        if self.authn_requests_signed() {
            let creds = self.signing_credentials().expect(
                "validated SpConfig with authn_requests_signed always has signing_credentials",
            );
            let key = creds.private_key();
            req.signed_redirect_with_policy_and_rng(
                relay_state,
                key,
                key.default_signature_algorithm(),
                self.signature_policy(),
                rng,
            )
        } else {
            req.redirect(relay_state)
        }
    }

    /// Returns the SP's trimmed `entityID`.
    #[must_use]
    pub fn entity_id(&self) -> &str {
        &self.0.entity_id
    }

    /// Returns the SP's Assertion Consumer Service URL.
    #[must_use]
    pub fn acs_url(&self) -> &str {
        &self.0.acs_url
    }

    /// Returns the SP's own Single Logout Service URL, if configured.
    #[must_use]
    pub fn slo_url(&self) -> Option<&str> {
        self.0.slo_url.as_deref()
    }

    /// Returns the configured SP signing credentials, if any.
    #[must_use]
    pub fn signing_credentials(&self) -> Option<&SigningCredentials> {
        self.0.signing_credentials.as_ref()
    }

    /// Returns the configured assertion decryption settings, if any.
    #[must_use]
    pub fn decryption(&self) -> Option<&DecryptionConfig> {
        self.0.decryption.as_ref()
    }

    /// Returns the requested `NameIDFormat` URI, if configured.
    #[must_use]
    pub fn authn_name_id_format(&self) -> Option<&str> {
        self.0.authn_name_id_format.as_deref()
    }

    /// Returns the validity duration applied to generated SP metadata.
    #[must_use]
    pub fn metadata_valid_duration(&self) -> SignedDuration {
        self.0.metadata_valid_duration
    }

    /// Returns whether outgoing `AuthnRequest`s set `ForceAuthn="true"`.
    #[must_use]
    pub fn force_authn(&self) -> bool {
        self.0.force_authn
    }

    /// Returns whether [`Self::post_authn_request`] and [`Self::redirect_authn_request`] sign
    /// outgoing `AuthnRequest`s (also advertised as `AuthnRequestsSigned` in SP metadata).
    #[must_use]
    pub fn authn_requests_signed(&self) -> bool {
        self.0.authn_requests_signed
    }

    /// Returns the `WantAssertionsSigned` flag advertised in SP metadata.
    #[must_use]
    pub fn want_assertions_signed(&self) -> bool {
        self.0.want_assertions_signed
    }

    /// Returns whether active IdP signing certificates are filtered by X.509 `notBefore`/`notAfter`.
    #[must_use]
    pub fn enforces_certificate_validity(&self) -> bool {
        self.0.enforce_certificate_validity
    }

    /// Returns whether every accepted `Assertion` must carry its own verified IdP signature.
    #[must_use]
    pub fn requires_assertions_signed(&self) -> bool {
        self.0.require_assertions_signed
    }

    /// Returns the configured metadata contact person, if any.
    #[must_use]
    pub fn contact_person(&self) -> Option<&ContactPerson> {
        self.0.contact_person.as_ref()
    }

    /// Returns the validated timing policy.
    #[must_use]
    pub fn timing_policy(&self) -> TimingPolicy {
        self.0.timing_policy
    }

    /// Returns the maximum permitted `IssueInstant` age before clock skew.
    #[must_use]
    pub fn max_issue_delay(&self) -> SignedDuration {
        self.0.timing_policy.max_issue_delay()
    }

    /// Returns the symmetric clock-skew tolerance.
    #[must_use]
    pub fn max_clock_skew(&self) -> SignedDuration {
        self.0.timing_policy.max_clock_skew()
    }

    /// Returns the XML digital signature policy.
    #[must_use]
    pub fn signature_policy(&self) -> &SignaturePolicy {
        &self.0.signature_policy
    }
}

#[derive(Debug)]
struct ServiceProviderInner {
    config: SpConfig,
    idp_metadata: EntityDescriptor,
    idp_entity_id: String,
    idp_certs: MetadataCertCache,
}

/// A validated, `O(1)`-cloneable SAML 2.0 Service Provider bound to a single Identity Provider's
/// metadata.
#[derive(Clone, Debug)]
pub struct ServiceProvider(Arc<ServiceProviderInner>);

impl ServiceProvider {
    /// Creates a [`ServiceProviderBuilder`] requiring the SP `entity_id` and `acs_url`.
    #[must_use]
    pub fn builder(
        entity_id: impl Into<String>,
        acs_url: impl Into<String>,
    ) -> ServiceProviderBuilder {
        ServiceProviderBuilder::new(entity_id, acs_url)
    }

    /// Creates a [`ServiceProvider`] from a validated [`SpConfig`] and `idp_metadata`.
    ///
    /// Requires a non-empty `entityID` and at least one valid DER-encoded X.509 signing
    /// certificate across SAML 2.0 `IDPSSODescriptor`s. At most
    /// [`crate::MAX_METADATA_SIGNING_CERTS`] (128) signing-capable `<ds:X509Certificate>`
    /// entries are examined across all SAML 2.0 `IDPSSODescriptor`s (returning
    /// [`ConfigError::TooManyIdpSigningCertificates`] if exceeded); identical certificates within
    /// the same descriptor are deduplicated.
    pub fn from_config(
        config: SpConfig,
        idp_metadata: EntityDescriptor,
    ) -> Result<Self, ConfigError> {
        let idp_entity_id = non_empty_trimmed(Some(idp_metadata.entity_id.as_str()))
            .ok_or(ConfigError::MissingIdpEntityId)?
            .to_owned();
        let idp_entity_id_chars = idp_entity_id.chars().count();
        if idp_entity_id_chars > MAX_ENTITY_ID_CHARS {
            return Err(ConfigError::IdpEntityIdTooLong {
                actual: idp_entity_id_chars,
                max: MAX_ENTITY_ID_CHARS,
            });
        }
        let idp_certs =
            MetadataCertCache::from_idp_metadata(&idp_metadata).map_err(|err| match err {
                CryptoError::TooManyCertificates { actual, max } => {
                    ConfigError::TooManyIdpSigningCertificates { actual, max }
                }
                err @ CryptoError::InvalidCertificate { .. } => {
                    ConfigError::InvalidIdpCertificate(err)
                }
                other => ConfigError::Crypto(other),
            })?;
        if idp_certs.total_certs() == 0 {
            return Err(ConfigError::MissingIdpSigningCertificates);
        }
        Ok(Self(Arc::new(ServiceProviderInner {
            config,
            idp_metadata,
            idp_entity_id,
            idp_certs,
        })))
    }

    /// Returns the shared [`SpConfig`].
    #[must_use]
    pub fn config(&self) -> &SpConfig {
        &self.0.config
    }

    /// Rebinds this SP's shared [`SpConfig`] to `idp_metadata` in `O(1)` with respect to the
    /// SP configuration, validating the new IdP's `entityID` and signing certificates eagerly.
    pub fn with_idp(&self, idp_metadata: EntityDescriptor) -> Result<Self, ConfigError> {
        self.config().with_idp(idp_metadata)
    }

    /// Returns the SP's `entityID`.
    #[must_use]
    pub fn entity_id(&self) -> &str {
        self.0.config.entity_id()
    }

    /// Returns the SP's Assertion Consumer Service URL.
    #[must_use]
    pub fn acs_url(&self) -> &str {
        self.0.config.acs_url()
    }

    /// Returns the SP's own Single Logout Service URL, if configured.
    #[must_use]
    pub fn slo_url(&self) -> Option<&str> {
        self.0.config.slo_url()
    }

    /// Returns the bound IdP [`EntityDescriptor`].
    #[must_use]
    pub fn idp_metadata(&self) -> &EntityDescriptor {
        &self.0.idp_metadata
    }

    /// Returns the bound IdP's trimmed `entityID`.
    #[must_use]
    pub fn idp_entity_id(&self) -> &str {
        &self.0.idp_entity_id
    }

    /// Returns the configured SP signing credentials, if any.
    #[must_use]
    pub fn signing_credentials(&self) -> Option<&SigningCredentials> {
        self.0.config.signing_credentials()
    }

    /// Returns the configured assertion decryption settings, if any.
    #[must_use]
    pub fn decryption(&self) -> Option<&DecryptionConfig> {
        self.0.config.decryption()
    }

    /// Returns whether outgoing `AuthnRequest`s are signed (also advertised in SP metadata).
    #[must_use]
    pub fn authn_requests_signed(&self) -> bool {
        self.0.config.authn_requests_signed()
    }

    /// Returns whether active IdP signing certificates are filtered by X.509 `notBefore`/`notAfter`.
    #[must_use]
    pub fn enforces_certificate_validity(&self) -> bool {
        self.0.config.enforces_certificate_validity()
    }

    /// Returns whether every accepted `Assertion` must carry its own verified IdP signature.
    #[must_use]
    pub fn requires_assertions_signed(&self) -> bool {
        self.0.config.requires_assertions_signed()
    }

    /// Returns the validated timing policy.
    #[must_use]
    pub fn timing_policy(&self) -> TimingPolicy {
        self.0.config.timing_policy()
    }

    /// Returns the XML digital signature policy.
    #[must_use]
    pub fn signature_policy(&self) -> &SignaturePolicy {
        self.0.config.signature_policy()
    }

    /// Returns the first unexpired IdP `SingleSignOnService` location for `binding` at the
    /// current system timestamp.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string.
    #[must_use]
    pub fn idp_sso_url(&self, binding: impl AsRef<str>) -> Option<&str> {
        self.idp_sso_url_at(binding, Timestamp::now())
    }

    /// Returns the first unexpired IdP `SingleSignOnService` location for `binding` at `now`.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string. Returns `None` if the
    /// IdP's `EntityDescriptor` is expired at `now`, and skips expired `IDPSSODescriptor`s.
    /// Returns the raw, unvalidated `Location` attribute string from metadata; callers should
    /// validate it (for example via [`Self::make_authn_request_at`]) before treating it as a safe
    /// navigation target.
    #[must_use]
    pub fn idp_sso_url_at(&self, binding: impl AsRef<str>, now: Timestamp) -> Option<&str> {
        self.0.idp_metadata.sso_binding_location_at(binding, now)
    }

    /// Returns the first unexpired IdP `SingleLogoutService` location for `binding` at the
    /// current system timestamp.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string.
    #[must_use]
    pub fn idp_slo_url(&self, binding: impl AsRef<str>) -> Option<&str> {
        self.idp_slo_url_at(binding, Timestamp::now())
    }

    /// Returns the first unexpired IdP `SingleLogoutService` location for `binding` at `now`.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string. Returns `None` if the
    /// IdP's `EntityDescriptor` is expired at `now`, and skips expired `IDPSSODescriptor`s.
    /// Returns the raw, unvalidated `Location` attribute string from metadata; callers should
    /// validate it (for example with [`crate::url::validate_http_url`]) before treating it as a
    /// safe navigation target.
    #[must_use]
    pub fn idp_slo_url_at(&self, binding: impl AsRef<str>, now: Timestamp) -> Option<&str> {
        self.idp_slo_endpoint_at(binding, now)
            .map(|endpoint| endpoint.location.as_str())
    }

    /// Returns the first unexpired IdP `SingleLogoutService` endpoint (including any
    /// `ResponseLocation`) for `binding` at the current system timestamp.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string.
    #[must_use]
    pub fn idp_slo_endpoint(&self, binding: impl AsRef<str>) -> Option<&Endpoint> {
        self.idp_slo_endpoint_at(binding, Timestamp::now())
    }

    /// Returns the first unexpired IdP `SingleLogoutService` endpoint (including any
    /// `ResponseLocation`) for `binding` at `now`.
    ///
    /// Accepts a [`crate::Binding`] or any binding URI string. Returns `None` if the
    /// IdP's `EntityDescriptor` is expired at `now`, and skips expired `IDPSSODescriptor`s.
    /// Returned URLs are raw, unvalidated strings from metadata; callers should validate them
    /// (for example with [`crate::url::validate_http_url`]) before treating them as safe
    /// navigation targets.
    #[must_use]
    pub fn idp_slo_endpoint_at(
        &self,
        binding: impl AsRef<str>,
        now: Timestamp,
    ) -> Option<&Endpoint> {
        self.0.idp_metadata.slo_endpoint_at(binding, now)
    }

    /// Looks up a cached IdP signing certificate by its index within this [`ServiceProvider`]'s
    /// IdP metadata snapshot (as returned by [`VerifiedAssertion::signing_cert_index`]).
    ///
    /// Indices are stable only within the original IdP metadata snapshot and may shift after a
    /// metadata refresh (for example via [`Self::with_idp`]). Prefer
    /// [`VerifiedAssertion::signing_cert`] to identify the verifying certificate across metadata
    /// refreshes.
    #[must_use]
    pub fn idp_signing_cert(&self, index: usize) -> Option<&Certificate> {
        self.0.idp_certs.get(index)
    }

    /// Returns all signing-capable X.509 certificates from unexpired SAML 2.0
    /// `IDPSSODescriptor`s at the current system timestamp.
    pub fn idp_signing_certs(&self) -> Result<Vec<Certificate>, Error> {
        self.idp_signing_certs_at(Timestamp::now())
    }

    /// Returns all signing-capable X.509 certificates from unexpired SAML 2.0
    /// `IDPSSODescriptor`s at `now`.
    ///
    /// Whether each certificate's own X.509 `notBefore`/`notAfter` window is checked depends on
    /// [`ServiceProviderBuilder::enforce_certificate_validity`] (default `false`, enforcing only
    /// metadata `validUntil`).
    ///
    /// Returns [`Error::MetadataExpired`] when the outer `EntityDescriptor` is expired at
    /// `now`, or when all SAML 2.0 `IDPSSODescriptor`s are expired at `now`. Returns
    /// [`Error::MissingIdpSigningCertificates`] when no active signing certificates remain at
    /// `now`.
    pub fn idp_signing_certs_at(&self, now: Timestamp) -> Result<Vec<Certificate>, Error> {
        Ok(self.active_idp_certs_at(now)?.into_vec())
    }

    pub(super) fn active_idp_certs_at(&self, now: Timestamp) -> Result<ActiveCerts<'_>, Error> {
        let active = self
            .0
            .idp_certs
            .active_at(now, self.enforces_certificate_validity())
            .map_err(|valid_until| Error::MetadataExpired { valid_until })?;
        if active.is_empty() {
            return Err(Error::MissingIdpSigningCertificates);
        }
        Ok(active)
    }

    /// Generates this SP's `<md:EntityDescriptor>` metadata valid from the current timestamp.
    pub fn metadata(&self) -> Result<EntityDescriptor, Error> {
        self.0.config.metadata()
    }

    /// Generates this SP's `<md:EntityDescriptor>` metadata valid from `now`.
    ///
    /// See [`SpConfig::metadata_at`] for details on emitted key descriptors and encryption
    /// methods.
    pub fn metadata_at(&self, now: Timestamp) -> Result<EntityDescriptor, Error> {
        self.0.config.metadata_at(now)
    }

    /// Builds a new `<saml2p:AuthnRequest>` targeting `idp_sso_url` at the current timestamp
    /// (truncated to millisecond precision).
    ///
    /// Validates that `idp_sso_url` is a well-formed `http://` or `https://` URL.
    pub fn make_authn_request(&self, idp_sso_url: &str) -> Result<AuthnRequest, Error> {
        self.0.config.make_authn_request(idp_sso_url)
    }

    /// Builds a new `<saml2p:AuthnRequest>` targeting `idp_sso_url` at `now`.
    ///
    /// Validates that `idp_sso_url` is a well-formed `http://` or `https://` URL.
    pub fn make_authn_request_at(
        &self,
        idp_sso_url: &str,
        now: Timestamp,
    ) -> Result<AuthnRequest, Error> {
        self.0.config.make_authn_request_at(idp_sso_url, now)
    }

    /// Like [`Self::make_authn_request_at`], generating the request identifier from `rng`
    /// instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn make_authn_request_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        idp_sso_url: &str,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<AuthnRequest, Error> {
        self.0
            .config
            .make_authn_request_at_with_rng(idp_sso_url, now, rng)
    }

    /// Encodes `req` for the HTTP-POST binding.
    ///
    /// When [`Self::authn_requests_signed`] is `true`, signs `req` with
    /// [`Self::signing_credentials`] under [`Self::signature_policy`]. When
    /// [`Self::authn_requests_signed`] is `false`, delegates to unsigned
    /// [`AuthnRequestBindingExt::post`] without applying [`Self::signature_policy`].
    ///
    /// Call [`PostBinding::to_html_form`] on the returned payload to render an auto-submitting
    /// HTML `<form>`.
    pub fn post_authn_request(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
    ) -> Result<PostBinding, Error> {
        self.0.config.post_authn_request(req, relay_state)
    }

    /// Like [`Self::post_authn_request`], drawing any required signing randomness from `rng`
    /// instead of [`SystemRng`] when [`Self::authn_requests_signed`] is `true` (otherwise
    /// delegates to unsigned [`AuthnRequestBindingExt::post`] without applying
    /// [`Self::signature_policy`]).
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn post_authn_request_with_rng<R: EntropySource + ?Sized>(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
        rng: &mut R,
    ) -> Result<PostBinding, Error> {
        self.0
            .config
            .post_authn_request_with_rng(req, relay_state, rng)
    }

    /// Encodes `req` as an HTTP-Redirect URL.
    ///
    /// When [`Self::authn_requests_signed`] is `true`, signs the query string with
    /// [`Self::signing_credentials`] (using the key's default signature algorithm) under
    /// [`Self::signature_policy`]. When [`Self::authn_requests_signed`] is `false`, delegates to
    /// unsigned [`AuthnRequestBindingExt::redirect`] without applying [`Self::signature_policy`].
    pub fn redirect_authn_request(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
    ) -> Result<String, Error> {
        self.0.config.redirect_authn_request(req, relay_state)
    }

    /// Like [`Self::redirect_authn_request`], drawing any required signing randomness from `rng`
    /// instead of [`SystemRng`] when [`Self::authn_requests_signed`] is `true` (otherwise
    /// delegates to unsigned [`AuthnRequestBindingExt::redirect`] without applying
    /// [`Self::signature_policy`]).
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn redirect_authn_request_with_rng<R: EntropySource + ?Sized>(
        &self,
        req: &AuthnRequest,
        relay_state: &str,
        rng: &mut R,
    ) -> Result<String, Error> {
        self.0
            .config
            .redirect_authn_request_with_rng(req, relay_state, rng)
    }
}
