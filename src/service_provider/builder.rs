//! Validated builders for [`DecryptionConfig`], [`SpConfig`], and [`ServiceProvider`].

use jiff::SignedDuration;
use samael_core::ns::{MAX_ENTITY_ID_CHARS, NAMEID_FORMAT_ENCRYPTED};
use samael_core::timing::{DEFAULT_MAX_CLOCK_SKEW, DEFAULT_MAX_ISSUE_DELAY, TimingPolicy};
use samael_core::traits::non_empty_trimmed;
use samael_core::url::{is_valid_absolute_uri, validate_http_endpoint_url};
use samael_crypto::{Certificate, KeyAlgorithm, PrivateKey, SignaturePolicy, SigningCredentials};
use samael_metadata::{ContactPerson, EntityDescriptor};

use super::error::ConfigError;
use super::{DEFAULT_METADATA_VALID_DURATION, ServiceProvider, SpConfig, SpConfigInner};

/// Maximum number of RSA decryption keys (one primary plus up to three fallbacks) supported by
/// [`DecryptionConfig`].
pub const MAX_DECRYPTION_KEYS: usize = 4;

#[derive(Clone, Debug)]
pub(super) struct DecryptionKey {
    pub(super) private_key: PrivateKey,
    pub(super) certificate: Option<Certificate>,
    pub(super) intermediates: Vec<Certificate>,
}

fn ensure_rsa(private_key: &PrivateKey) -> Result<(), ConfigError> {
    if private_key.key_algorithm() != KeyAlgorithm::Rsa {
        return Err(ConfigError::UnsupportedDecryptionKeyAlgorithm(
            private_key.key_algorithm(),
        ));
    }
    Ok(())
}

fn verify_certificate_matches(
    private_key: &PrivateKey,
    certificate: &Certificate,
) -> Result<(), ConfigError> {
    match certificate.matches_key(private_key) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ConfigError::DecryptionCertificateMismatch),
        Err(err) => Err(ConfigError::Crypto(err)),
    }
}

/// Configuration for decrypting SAML 2.0 `<saml2:EncryptedAssertion>` elements.
///
/// Supports up to [`MAX_DECRYPTION_KEYS`] (4) RSA decryption keys (one primary key plus up to 3
/// fallback keys) for zero-downtime key rotation. Kept separate from SP signing credentials so
/// generated metadata only emits `<md:KeyDescriptor use="encryption">` for keys that carry an
/// explicit encryption certificate.
///
/// RSA key size is bounded solely by [`PrivateKey`]'s `1024..=8192`-bit parse-time check; unlike
/// [`SignaturePolicy::min_rsa_bits`] (which defaults to [`crate::crypto::DEFAULT_MIN_RSA_BITS`],
/// 2048 bits), decryption accepts any loaded RSA key of at least 1024 bits.
///
/// When exposing IdP-initiated endpoints with multiple large RSA decryption keys configured,
/// rate-limit incoming requests: on unsigned outer `Response`s (Case 3 of
/// [`ServiceProvider::parse_xml_response_at`]), verification evaluates up to
/// [`MAX_DECRYPTION_KEYS`] `* 8` `(key, EncryptedKey)` candidates without early exit.
#[derive(Clone, Debug)]
pub struct DecryptionConfig {
    /// Always non-empty; index `0` is the primary key from [`Self::new`] or
    /// [`Self::from_credentials`].
    pub(super) keys: Vec<DecryptionKey>,
    #[cfg(feature = "rsa-1-5")]
    allow_rsa_1_5: bool,
    pub(super) allow_unsigned_cbc: bool,
}

impl DecryptionConfig {
    fn empty() -> Self {
        Self {
            keys: Vec::with_capacity(1),
            #[cfg(feature = "rsa-1-5")]
            allow_rsa_1_5: false,
            allow_unsigned_cbc: false,
        }
    }

    fn push_key(
        &mut self,
        private_key: PrivateKey,
        certificate: Option<Certificate>,
        intermediates: Vec<Certificate>,
        verify_certificate: bool,
    ) -> Result<(), ConfigError> {
        ensure_rsa(&private_key)?;
        if self.keys.len() >= MAX_DECRYPTION_KEYS {
            return Err(ConfigError::TooManyDecryptionKeys {
                max: MAX_DECRYPTION_KEYS,
            });
        }
        if verify_certificate && let Some(ref cert) = certificate {
            verify_certificate_matches(&private_key, cert)?;
        }
        self.keys.push(DecryptionKey {
            private_key,
            certificate,
            intermediates,
        });
        Ok(())
    }

    /// Creates a decryption configuration from a primary RSA private key.
    ///
    /// Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for non-RSA keys.
    pub fn new(private_key: PrivateKey) -> Result<Self, ConfigError> {
        Self::empty().with_fallback_key(private_key)
    }

    /// Creates a decryption configuration reusing an RSA [`SigningCredentials`] bundle's
    /// private key, leaf certificate, and intermediates as the primary key.
    ///
    /// Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for non-RSA keys.
    pub fn from_credentials(credentials: &SigningCredentials) -> Result<Self, ConfigError> {
        Self::empty().with_fallback_credentials(credentials)
    }

    /// Attaches the X.509 certificate advertised under `<md:KeyDescriptor use="encryption">` for
    /// the primary key, validating that its public key matches [`Self::private_key`].
    pub fn with_certificate(mut self, certificate: Certificate) -> Result<Self, ConfigError> {
        verify_certificate_matches(&self.keys[0].private_key, &certificate)?;
        self.keys[0].certificate = Some(certificate);
        Ok(self)
    }

    /// Attaches intermediate certificates emitted alongside the primary key's encryption
    /// certificate in generated SP metadata.
    ///
    /// Applies only to the primary key and only when a certificate is configured for it.
    #[must_use]
    pub fn with_intermediates(mut self, intermediates: impl Into<Vec<Certificate>>) -> Self {
        self.keys[0].intermediates = intermediates.into();
        self
    }

    /// Appends a fallback RSA decryption private key (without an advertised metadata certificate)
    /// for key rotation, up to [`MAX_DECRYPTION_KEYS`] total keys including the primary key.
    ///
    /// Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for non-RSA keys or
    /// [`ConfigError::TooManyDecryptionKeys`] once [`MAX_DECRYPTION_KEYS`] keys are already
    /// configured.
    pub fn with_fallback_key(mut self, private_key: PrivateKey) -> Result<Self, ConfigError> {
        self.push_key(private_key, None, Vec::new(), false)?;
        Ok(self)
    }

    /// Appends a fallback RSA decryption private key and matching X.509 encryption certificate
    /// for key rotation, up to [`MAX_DECRYPTION_KEYS`] total keys including the primary key.
    ///
    /// Generated SP metadata emits an additional `<md:KeyDescriptor use="encryption">` for this
    /// fallback certificate. Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for
    /// non-RSA keys, [`ConfigError::TooManyDecryptionKeys`] once [`MAX_DECRYPTION_KEYS`] keys are
    /// already configured, or [`ConfigError::DecryptionCertificateMismatch`] if `certificate`'s
    /// public key does not match `private_key`.
    pub fn with_fallback_key_and_certificate(
        self,
        private_key: PrivateKey,
        certificate: Certificate,
    ) -> Result<Self, ConfigError> {
        self.with_fallback_key_and_certificate_chain(private_key, certificate, Vec::new())
    }

    /// Appends a fallback RSA decryption private key, matching X.509 encryption certificate, and
    /// intermediate certificates for key rotation, up to [`MAX_DECRYPTION_KEYS`] total keys
    /// including the primary key.
    ///
    /// Generated SP metadata emits an additional `<md:KeyDescriptor use="encryption">` carrying
    /// `certificate` followed by `intermediates`, allowing SPs with dedicated encryption keys
    /// (and no [`SigningCredentials`]) to publish complete encryption certificate chains.
    /// Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for non-RSA keys,
    /// [`ConfigError::TooManyDecryptionKeys`] once [`MAX_DECRYPTION_KEYS`] keys are already
    /// configured, or [`ConfigError::DecryptionCertificateMismatch`] if `certificate`'s public
    /// key does not match `private_key`.
    pub fn with_fallback_key_and_certificate_chain(
        mut self,
        private_key: PrivateKey,
        certificate: Certificate,
        intermediates: impl Into<Vec<Certificate>>,
    ) -> Result<Self, ConfigError> {
        self.push_key(private_key, Some(certificate), intermediates.into(), true)?;
        Ok(self)
    }

    /// Appends a fallback RSA [`SigningCredentials`] bundle (private key, leaf certificate, and
    /// intermediates) for key rotation, up to [`MAX_DECRYPTION_KEYS`] total keys including the
    /// primary key.
    ///
    /// Generated SP metadata emits an additional `<md:KeyDescriptor use="encryption">` for this
    /// fallback certificate. Returns [`ConfigError::UnsupportedDecryptionKeyAlgorithm`] for
    /// non-RSA keys or [`ConfigError::TooManyDecryptionKeys`] once [`MAX_DECRYPTION_KEYS`] keys
    /// are already configured.
    pub fn with_fallback_credentials(
        mut self,
        credentials: &SigningCredentials,
    ) -> Result<Self, ConfigError> {
        self.push_key(
            credentials.private_key().clone(),
            Some(credentials.certificate().clone()),
            credentials.intermediates().to_vec(),
            false,
        )?;
        Ok(self)
    }

    /// Controls whether deprecated `xmlenc#rsa-1_5` (PKCS#1 v1.5) key transport is permitted.
    /// Defaults to `false`.
    ///
    /// This option applies **only** to encrypted assertions inside a cryptographically signed
    /// outer `Response`. `rsa-1_5` is always refused on unsigned outer `Response`s with an opaque
    /// [`super::Error::DecryptionFailed`].
    #[cfg(feature = "rsa-1-5")]
    #[cfg_attr(docsrs, doc(cfg(feature = "rsa-1-5")))]
    #[must_use]
    pub fn allow_rsa_1_5(mut self, allow: bool) -> Self {
        self.allow_rsa_1_5 = allow;
        self
    }

    /// Controls whether unauthenticated AES-CBC content encryption
    /// (`xmlenc#aes{128,192,256}-cbc`) is permitted on encrypted assertions inside an unsigned
    /// outer `Response`. Defaults to `false`.
    ///
    /// When the outer `Response` is signed by the IdP, AES-CBC remains accepted regardless of
    /// this setting because the ciphertext is authenticated by the outer signature.
    ///
    /// # Security warning
    ///
    /// Enabling this option accepts unauthenticated AES-CBC ciphertext prior to verifying the
    /// inner signature, exposing the SP to XML-Enc CBC chosen-ciphertext and padding/XML timing
    /// oracles. Prefer AES-GCM or a signed outer `Response` whenever the IdP supports it.
    #[must_use]
    pub fn allow_unsigned_cbc(mut self, allow: bool) -> Self {
        self.allow_unsigned_cbc = allow;
        self
    }

    /// Returns the primary RSA decryption private key.
    #[must_use]
    pub fn private_key(&self) -> &PrivateKey {
        &self.keys[0].private_key
    }

    /// Returns the primary key's optional encryption certificate advertised in SP metadata.
    #[must_use]
    pub fn certificate(&self) -> Option<&Certificate> {
        self.keys[0].certificate.as_ref()
    }

    /// Returns any intermediate certificates attached to the primary decryption key.
    #[must_use]
    pub fn intermediates(&self) -> &[Certificate] {
        &self.keys[0].intermediates
    }

    /// Returns the total number of configured decryption keys (primary plus fallbacks).
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Returns the configured fallback RSA decryption private keys in registration order
    /// (excluding the primary key).
    pub fn fallback_keys(
        &self,
    ) -> impl ExactSizeIterator<Item = &PrivateKey> + DoubleEndedIterator + std::iter::FusedIterator
    {
        self.keys[1..].iter().map(|entry| &entry.private_key)
    }

    /// Returns `true` if `xmlenc#rsa-1_5` is permitted on signed outer `Response`s.
    ///
    /// Always returns `false` when the `rsa-1-5` Cargo feature is disabled.
    #[must_use]
    pub fn allows_rsa_1_5(&self) -> bool {
        #[cfg(feature = "rsa-1-5")]
        {
            self.allow_rsa_1_5
        }
        #[cfg(not(feature = "rsa-1-5"))]
        {
            false
        }
    }

    /// Returns `true` if AES-CBC is permitted on encrypted assertions inside unsigned `Response`s.
    #[must_use]
    pub fn allows_unsigned_cbc(&self) -> bool {
        self.allow_unsigned_cbc
    }
}

/// Builder for constructing a validated [`SpConfig`] or [`ServiceProvider`].
#[derive(Clone, Debug)]
pub struct ServiceProviderBuilder {
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    signing_credentials: Option<SigningCredentials>,
    decryption: Option<DecryptionConfig>,
    authn_name_id_format: Option<String>,
    metadata_valid_duration: SignedDuration,
    force_authn: bool,
    authn_requests_signed: bool,
    want_assertions_signed: bool,
    enforce_certificate_validity: bool,
    require_assertions_signed: bool,
    contact_person: Option<ContactPerson>,
    max_issue_delay: SignedDuration,
    max_clock_skew: SignedDuration,
    signature_policy: SignaturePolicy,
}

impl ServiceProviderBuilder {
    /// Creates a new builder requiring the SP `entity_id` and Assertion Consumer Service
    /// `acs_url` (`http://` or `https://`, without a `#fragment`).
    #[must_use]
    pub fn new(entity_id: impl Into<String>, acs_url: impl Into<String>) -> Self {
        Self {
            entity_id: entity_id.into(),
            acs_url: acs_url.into(),
            slo_url: None,
            signing_credentials: None,
            decryption: None,
            authn_name_id_format: None,
            metadata_valid_duration: DEFAULT_METADATA_VALID_DURATION,
            force_authn: false,
            authn_requests_signed: false,
            want_assertions_signed: true,
            enforce_certificate_validity: false,
            require_assertions_signed: false,
            contact_person: None,
            max_issue_delay: DEFAULT_MAX_ISSUE_DELAY,
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
            signature_policy: SignaturePolicy::default(),
        }
    }

    /// Sets the SP's Single Logout Service URL (`http://` or `https://`, without a `#fragment`).
    #[must_use]
    pub fn slo_url(mut self, value: impl Into<String>) -> Self {
        self.slo_url = Some(value.into());
        self
    }

    /// Sets the SP's signing credentials, advertised under `<md:KeyDescriptor use="signing">`.
    #[must_use]
    pub fn signing_credentials(mut self, value: SigningCredentials) -> Self {
        self.signing_credentials = Some(value);
        self
    }

    /// Sets the SP's decryption configuration.
    #[must_use]
    pub fn decryption(mut self, value: DecryptionConfig) -> Self {
        self.decryption = Some(value);
        self
    }

    /// Sets the requested `<saml2p:NameIDPolicy Format="..."/>` URI for outgoing `AuthnRequest`s
    /// and `<md:NameIDFormat>` advertised in generated SP metadata.
    ///
    /// Accepts either a raw URI string or a [`crate::NameIdFormat`]. Empty or
    /// whitespace-only values are rejected with [`ConfigError::EmptyNameIdFormat`], invalid or
    /// relative URIs (SAML 2.0 Core §1.3.2) are rejected with
    /// [`ConfigError::InvalidNameIdFormat`], and
    /// `urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted` is rejected with
    /// [`ConfigError::UnsupportedNameIdFormat`] because `<saml2:EncryptedID>` decryption is
    /// unsupported.
    #[must_use]
    pub fn authn_name_id_format(mut self, value: impl Into<String>) -> Self {
        self.authn_name_id_format = Some(value.into());
        self
    }

    /// Sets the validity duration applied to generated SP metadata (default: 48 hours).
    ///
    /// Negative durations are rejected with [`ConfigError::NegativeMetadataValidDuration`].
    /// A duration of [`SignedDuration::ZERO`] is accepted and emits `validUntil == now`
    /// (which consumers treat as already expired at `now`).
    #[must_use]
    pub fn metadata_valid_duration(mut self, value: SignedDuration) -> Self {
        self.metadata_valid_duration = value;
        self
    }

    /// Sets whether outgoing `AuthnRequest`s emit `ForceAuthn="true"` (default: `false`,
    /// which omits the `ForceAuthn` attribute).
    ///
    /// Callers requiring fresh authentication should also compare
    /// [`super::VerifiedAssertion::authn_instant`] against the outgoing request's issuance time,
    /// because SAML response verification cannot confirm whether an IdP honored `ForceAuthn`.
    #[must_use]
    pub fn force_authn(mut self, value: bool) -> Self {
        self.force_authn = value;
        self
    }

    /// Sets the `AuthnRequestsSigned` attribute advertised in generated SP metadata and
    /// controls whether [`SpConfig::post_authn_request`], [`SpConfig::redirect_authn_request`],
    /// [`ServiceProvider::post_authn_request`], and [`ServiceProvider::redirect_authn_request`]
    /// sign outgoing requests (default: `false`).
    ///
    /// Setting this to `true` requires [`Self::signing_credentials`]; otherwise
    /// [`Self::build_config`] returns [`ConfigError::MissingSigningCredentials`].
    #[must_use]
    pub fn authn_requests_signed(mut self, value: bool) -> Self {
        self.authn_requests_signed = value;
        self
    }

    /// Sets the `WantAssertionsSigned` attribute advertised in generated SP metadata
    /// (default: `true`).
    ///
    /// This flag is advertised in metadata only and is not enforced on incoming signed
    /// `Response`s, which accept unsigned inner `Assertion`s per SAML 2.0 Profiles §4.1.4.2.
    /// To require every accepted `Assertion` to carry its own verified signature, also call
    /// [`Self::require_assertions_signed`]. Setting `want_assertions_signed(false)` together
    /// with `require_assertions_signed(true)` is rejected with
    /// [`ConfigError::ConflictingAssertionSigningPolicy`].
    #[must_use]
    pub fn want_assertions_signed(mut self, value: bool) -> Self {
        self.want_assertions_signed = value;
        self
    }

    /// Controls whether IdP X.509 signing certificates are filtered by their `notBefore` and
    /// `notAfter` validity window at verification time (default: `false`).
    ///
    /// Following SAML2Int metadata conventions, the default (`false`) ignores X.509
    /// `notBefore`/`notAfter` and enforces only metadata `validUntil`. Setting this to `true`
    /// restricts active IdP signing certificates to those satisfying
    /// `not_before <= now && now <= not_after`.
    #[must_use]
    pub fn enforce_certificate_validity(mut self, enforce: bool) -> Self {
        self.enforce_certificate_validity = enforce;
        self
    }

    /// Requires every accepted `Assertion` to carry its own verified IdP signature, even when
    /// delivered inside a signed outer `Response` (default: `false`).
    ///
    /// When `true`, a signed outer `Response` wrapping an unsigned plain or encrypted `Assertion`
    /// fails with [`super::Error::AssertionNotSigned`]. Requires `want_assertions_signed(true)`
    /// (the default); combining `require_assertions_signed(true)` with
    /// `want_assertions_signed(false)` fails [`Self::build_config`] with
    /// [`ConfigError::ConflictingAssertionSigningPolicy`].
    #[must_use]
    pub fn require_assertions_signed(mut self, require: bool) -> Self {
        self.require_assertions_signed = require;
        self
    }

    /// Sets the `<md:ContactPerson>` emitted in generated SP metadata.
    #[must_use]
    pub fn contact_person(mut self, value: ContactPerson) -> Self {
        self.contact_person = Some(value);
        self
    }

    /// Sets the maximum permitted age of an `IssueInstant` before adding `max_clock_skew`
    /// (default: 90 seconds).
    #[must_use]
    pub fn max_issue_delay(mut self, value: SignedDuration) -> Self {
        self.max_issue_delay = value;
        self
    }

    /// Sets the symmetric clock-skew tolerance applied to SAML timestamps (default: 180 seconds).
    #[must_use]
    pub fn max_clock_skew(mut self, value: SignedDuration) -> Self {
        self.max_clock_skew = value;
        self
    }

    /// Replaces both `max_issue_delay` and `max_clock_skew` from a validated [`TimingPolicy`].
    #[must_use]
    pub fn timing_policy(mut self, value: TimingPolicy) -> Self {
        self.max_issue_delay = value.max_issue_delay();
        self.max_clock_skew = value.max_clock_skew();
        self
    }

    /// Sets the XML digital signature verification policy (default: [`SignaturePolicy::default`]).
    ///
    /// This policy also bounds `max_xml_bytes` and `max_canonical_bytes` during incoming response
    /// decoding and parsing. When [`Self::authn_requests_signed`] is `true`, it is applied
    /// automatically by [`SpConfig::post_authn_request`], [`SpConfig::redirect_authn_request`],
    /// [`ServiceProvider::post_authn_request`], and [`ServiceProvider::redirect_authn_request`]
    /// (and their `_with_rng` variants); when `authn_requests_signed` is `false`, those methods
    /// delegate to unsigned [`super::AuthnRequestBindingExt::post`] /
    /// [`super::AuthnRequestBindingExt::redirect`] without applying this policy. Direct calls to
    /// [`super::AuthnRequestBindingExt::signed_post`] or
    /// [`super::AuthnRequestBindingExt::signed_redirect`] use [`SignaturePolicy::default`]
    /// unless the `_with_policy` variants are used.
    #[must_use]
    pub fn signature_policy(mut self, value: SignaturePolicy) -> Self {
        self.signature_policy = value;
        self
    }

    /// Validates all SP-side configuration fields and returns a shareable [`SpConfig`].
    pub fn build_config(self) -> Result<SpConfig, ConfigError> {
        let entity_id = non_empty_trimmed(Some(&self.entity_id))
            .ok_or(ConfigError::EmptyEntityId)?
            .to_owned();
        let entity_id_chars = entity_id.chars().count();
        if entity_id_chars > MAX_ENTITY_ID_CHARS {
            return Err(ConfigError::EntityIdTooLong {
                actual: entity_id_chars,
                max: MAX_ENTITY_ID_CHARS,
            });
        }

        validate_http_endpoint_url(&self.acs_url).map_err(ConfigError::InvalidAcsUrl)?;

        if let Some(ref slo_url) = self.slo_url {
            validate_http_endpoint_url(slo_url).map_err(ConfigError::InvalidSloUrl)?;
        }

        if self.authn_requests_signed && self.signing_credentials.is_none() {
            return Err(ConfigError::MissingSigningCredentials);
        }

        if self.require_assertions_signed && !self.want_assertions_signed {
            return Err(ConfigError::ConflictingAssertionSigningPolicy);
        }

        let authn_name_id_format = self
            .authn_name_id_format
            .as_deref()
            .map(|raw| {
                let trimmed = non_empty_trimmed(Some(raw)).ok_or(ConfigError::EmptyNameIdFormat)?;
                if !is_valid_absolute_uri(trimmed) {
                    return Err(ConfigError::InvalidNameIdFormat {
                        format: trimmed.to_owned(),
                    });
                }
                if trimmed == NAMEID_FORMAT_ENCRYPTED {
                    return Err(ConfigError::UnsupportedNameIdFormat {
                        format: trimmed.to_owned(),
                    });
                }
                Ok(trimmed.to_owned())
            })
            .transpose()?;

        if self.metadata_valid_duration < SignedDuration::ZERO {
            return Err(ConfigError::NegativeMetadataValidDuration);
        }

        let timing_policy = TimingPolicy::new(self.max_issue_delay, self.max_clock_skew)?;

        Ok(SpConfig::new(SpConfigInner {
            entity_id,
            acs_url: self.acs_url,
            slo_url: self.slo_url,
            signing_credentials: self.signing_credentials,
            decryption: self.decryption,
            authn_name_id_format,
            metadata_valid_duration: self.metadata_valid_duration,
            force_authn: self.force_authn,
            authn_requests_signed: self.authn_requests_signed,
            want_assertions_signed: self.want_assertions_signed,
            enforce_certificate_validity: self.enforce_certificate_validity,
            require_assertions_signed: self.require_assertions_signed,
            contact_person: self.contact_person,
            timing_policy,
            signature_policy: self.signature_policy,
        }))
    }

    /// Validates all SP-side configuration fields and binds them to `idp_metadata`.
    pub fn build_with_idp(
        self,
        idp_metadata: EntityDescriptor,
    ) -> Result<ServiceProvider, ConfigError> {
        self.build_config()?.with_idp(idp_metadata)
    }
}
