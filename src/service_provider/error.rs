//! Error types for service provider configuration and SAML 2.0 protocol operations.

use std::fmt;

use jiff::Timestamp;
use samael_core::timing::NegativeDurationError;
use samael_core::traits::{ParseError, XmlWriteError};
use samael_core::url::UrlError;
use samael_crypto::{CryptoError, KeyAlgorithm, UrlVerifierError};
use thiserror::Error;

use crate::SignXmlError;

/// Error returned while constructing [`super::DecryptionConfig`], [`super::SpConfig`],
/// or [`super::ServiceProvider`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The configured SP entity ID is empty or whitespace-only.
    #[error("SP entity ID must not be empty")]
    EmptyEntityId,
    /// The configured SP entity ID exceeds the SAML 2.0 1,024-character limit.
    #[error("SP entity ID is {actual} characters; maximum is {max}")]
    EntityIdTooLong {
        /// Actual character count of the trimmed SP entity ID.
        actual: usize,
        /// Maximum permitted character count (1,024).
        max: usize,
    },
    /// The configured Assertion Consumer Service (ACS) URL is not a valid HTTP or HTTPS endpoint URL.
    #[error("invalid ACS URL: {0}")]
    InvalidAcsUrl(#[source] UrlError),
    /// The configured Single Logout (SLO) URL is not a valid HTTP or HTTPS endpoint URL.
    #[error("invalid SLO URL: {0}")]
    InvalidSloUrl(#[source] UrlError),
    /// The configured `AuthnRequest` `NameIDFormat` is empty or whitespace-only.
    #[error("AuthnRequest NameIDFormat must not be empty")]
    EmptyNameIdFormat,
    /// The configured `AuthnRequest` `NameIDFormat` is not an absolute URI with a scheme
    /// (SAML 2.0 Core §1.3.2).
    #[error("AuthnRequest NameIDFormat must be an absolute URI: {format}")]
    InvalidNameIdFormat {
        /// The trimmed invalid `NameIDFormat` value.
        format: String,
    },
    /// The configured `AuthnRequest` `NameIDFormat` is not supported by [`super::ServiceProvider`]
    /// (for example `urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted`, since `<EncryptedID>`
    /// decryption is unsupported).
    #[error("unsupported AuthnRequest NameIDFormat: {format}")]
    UnsupportedNameIdFormat {
        /// The trimmed unsupported `NameIDFormat` URI.
        format: String,
    },
    /// The configured `metadata_valid_duration` is negative.
    #[error("metadata_valid_duration must not be negative")]
    NegativeMetadataValidDuration,
    /// A timing policy duration is negative.
    #[error("{0}")]
    InvalidTimingPolicy(#[from] NegativeDurationError),
    /// `authn_requests_signed(true)` was configured without providing signing credentials.
    #[error("authn_requests_signed requires signing_credentials to be configured")]
    MissingSigningCredentials,
    /// `require_assertions_signed(true)` conflicts with `want_assertions_signed(false)`.
    #[error("require_assertions_signed(true) conflicts with want_assertions_signed(false)")]
    ConflictingAssertionSigningPolicy,
    /// The supplied decryption private key is not an RSA key; contains the unsupported algorithm.
    #[error("decryption private key must be an RSA key (got {0})")]
    UnsupportedDecryptionKeyAlgorithm(KeyAlgorithm),
    /// The supplied decryption certificate's public key does not match the private key.
    #[error("decryption certificate public key does not match private key")]
    DecryptionCertificateMismatch,
    /// More than the allowed number of decryption keys were configured.
    #[error("at most {max} decryption keys may be configured")]
    TooManyDecryptionKeys {
        /// Maximum number of decryption keys permitted (see [`super::MAX_DECRYPTION_KEYS`]).
        max: usize,
    },
    /// The IdP metadata `entityID` is missing, empty, or whitespace-only.
    #[error("IdP metadata entityID is missing or empty")]
    MissingIdpEntityId,
    /// The IdP metadata `entityID` exceeds the SAML 2.0 1,024-character limit.
    #[error("IdP metadata entityID is {actual} characters; maximum is {max}")]
    IdpEntityIdTooLong {
        /// Actual character count of the trimmed IdP entity ID.
        actual: usize,
        /// Maximum permitted character count (1,024).
        max: usize,
    },
    /// The IdP metadata does not contain any signing-capable X.509 certificates.
    #[error("IdP metadata does not contain any signing certificates")]
    MissingIdpSigningCertificates,
    /// The IdP metadata contains more signing-capable X.509 certificates than permitted
    /// (see [`crate::MAX_METADATA_SIGNING_CERTS`]).
    ///
    /// Counting stops once the limit is exceeded, so `actual` may stop at `max + 1` rather than
    /// the full number of certificates present in the metadata.
    #[error("IdP metadata contains {actual} signing X.509 certificates, exceeding maximum {max}")]
    TooManyIdpSigningCertificates {
        /// Number of signing-capable certificates examined (may stop at `max + 1`).
        actual: usize,
        /// Maximum number of signing-capable certificates permitted.
        max: usize,
    },
    /// An X.509 certificate in the IdP metadata could not be decoded or parsed.
    #[error("IdP metadata certificate: {0}")]
    InvalidIdpCertificate(#[source] CryptoError),
    /// A cryptographic error occurred while validating configuration.
    #[error("cryptographic configuration error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Error returned by [`super::ServiceProvider`], [`super::SpConfig`], and
/// [`super::AuthnRequestBindingExt`] operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The SAML `Response` `Destination` attribute is missing (when required) or does not match the SP's ACS URL.
    #[error(
        "SAML response destination does not match SP ACS URL: {response_destination:?} != {sp_acs_url:?}"
    )]
    DestinationValidationError {
        /// The `Destination` attribute received on the `Response`, if present.
        response_destination: Option<String>,
        /// The SP's configured ACS URL.
        sp_acs_url: String,
    },
    /// The SAML `Assertion` `IssueInstant` is older than permitted by the timing policy.
    #[error("SAML Assertion expired at: {time}")]
    AssertionExpired {
        /// Effective expiration deadline derived from `IssueInstant` and the timing policy.
        time: Timestamp,
    },
    /// The SAML `Assertion` `IssueInstant` is further in the future than allowed by clock skew.
    #[error("SAML Assertion IssueInstant is in the future: {time}")]
    AssertionIssuedInFuture {
        /// The `IssueInstant` timestamp from the `Assertion`.
        time: Timestamp,
    },
    /// The SAML `Assertion` does not contain a bearer `SubjectConfirmation`.
    #[error("SAML Assertion is missing a bearer SubjectConfirmation")]
    AssertionBearerSubjectConfirmationMissing,
    /// A bearer `SubjectConfirmation` is missing `SubjectConfirmationData`.
    #[error("SAML Assertion is missing SubjectConfirmationData")]
    AssertionSubjectConfirmationMissing,
    /// A bearer `SubjectConfirmationData` is missing its required `NotOnOrAfter` attribute.
    #[error("SAML Assertion SubjectConfirmationData is missing NotOnOrAfter")]
    AssertionSubjectConfirmationNotOnOrAfterMissing,
    /// A bearer `SubjectConfirmationData` contains a forbidden `NotBefore` attribute
    /// (SAML 2.0 Profiles §4.1.4.2).
    #[error("SAML Assertion bearer SubjectConfirmationData must not contain NotBefore")]
    AssertionSubjectConfirmationNotBeforeForbidden,
    /// The bearer `SubjectConfirmationData` `NotOnOrAfter` timestamp has passed.
    #[error("SAML Assertion SubjectConfirmation expired at: {time}")]
    AssertionSubjectConfirmationExpired {
        /// Effective expiration timestamp after applying maximum clock skew.
        time: Timestamp,
    },
    /// The SAML `Assertion` `Issuer` is missing or does not match the configured IdP entity ID.
    #[error("SAML Assertion Issuer does not match IDP entity ID: {issuer:?} != {entity_id:?}")]
    AssertionIssuerMismatch {
        /// The `Issuer` value from the `Assertion`, if present.
        issuer: Option<String>,
        /// The configured IdP entity ID.
        entity_id: String,
    },
    /// A SAML `Issuer` element specifies a `Format` other than the SAML 2.0 `entity` URI.
    #[error("SAML Issuer has an invalid Format attribute: {format}")]
    InvalidIssuerFormat {
        /// The unexpected `Format` attribute value.
        format: String,
    },
    /// An entity-format SAML `Issuer` specifies `NameQualifier`, `SPNameQualifier`, or
    /// `SPProvidedID` (SAML 2.0 Core §§2.2.5 and 8.3.6).
    #[error(
        "SAML entity-format Issuer must not carry NameQualifier, SPNameQualifier, or SPProvidedID"
    )]
    InvalidIssuerQualifier,
    /// The SAML `Assertion` is missing a `Conditions` element.
    #[error("SAML Assertion is missing Conditions")]
    AssertionMissingConditions,
    /// The SAML `Assertion` `Conditions` element contains no `AudienceRestriction`.
    #[error("SAML Assertion is missing AudienceRestriction")]
    AssertionMissingAudienceRestriction,
    /// The SAML `Assertion` `Conditions` element contains an unrecognized `Condition`.
    #[error("SAML Assertion contains an unsupported Condition element")]
    AssertionUnsupportedCondition,
    /// The SAML `Assertion` has `NotBefore >= NotOnOrAfter` in `Conditions`.
    #[error("SAML Assertion has an invalid validity window")]
    AssertionInvalidValidityWindow,
    /// The SAML `Assertion` `Conditions` `NotOnOrAfter` timestamp has passed.
    #[error("SAML Assertion Condition expired at: {time}")]
    AssertionConditionExpired {
        /// Effective expiration timestamp after applying maximum clock skew.
        time: Timestamp,
    },
    /// The SAML `Assertion` `Conditions` `NotBefore` timestamp is still in the future.
    #[error("SAML Assertion Condition is not valid until: {time}")]
    AssertionConditionNotYetValid {
        /// Earliest valid timestamp after subtracting maximum clock skew.
        time: Timestamp,
    },
    /// At least one `AudienceRestriction` does not list the SP's entity ID.
    #[error("SAML Assertion Condition has unfulfilled AudienceRequirement: {requirement}")]
    AssertionConditionAudienceRestrictionFailed {
        /// The SP's configured entity ID that was not matched.
        requirement: String,
    },
    /// The SAML `Assertion` does not contain an `AuthnStatement`.
    #[error("SAML Assertion is missing an AuthnStatement")]
    AssertionMissingAuthnStatement,
    /// An `AuthnStatement` is missing its required `AuthnInstant` attribute.
    #[error("SAML Assertion AuthnStatement is missing an AuthnInstant")]
    AssertionMissingAuthnInstant,
    /// An `AuthnStatement` is missing its required `AuthnContext` element.
    #[error("SAML Assertion AuthnStatement is missing an AuthnContext")]
    AssertionMissingAuthnContext,
    /// An `AuthnStatement` `AuthnInstant` is further in the future than allowed by clock skew.
    #[error("SAML Assertion AuthnInstant is in the future: {time}")]
    AssertionAuthnInstantInFuture {
        /// The `AuthnInstant` timestamp from the `AuthnStatement`.
        time: Timestamp,
    },
    /// An `AuthnStatement` `SessionNotOnOrAfter` timestamp has passed.
    #[error("SAML Assertion session expired at: {time}")]
    AssertionSessionExpired {
        /// Effective session expiration timestamp after applying maximum clock skew.
        time: Timestamp,
    },
    /// The bearer `SubjectConfirmationData` `Recipient` is missing or does not match the SP's ACS URL.
    #[error(
        "SAML Assertion Recipient does not match SP ACS URL: {assertion_recipient:?} != {sp_acs_url:?}"
    )]
    AssertionRecipientMismatch {
        /// The `Recipient` attribute from `SubjectConfirmationData`, if present.
        assertion_recipient: Option<String>,
        /// The SP's configured ACS URL.
        sp_acs_url: String,
    },
    /// The bearer `SubjectConfirmationData` `InResponseTo` did not match the expected policy or signed `Response` `InResponseTo`.
    #[error(
        "SAML Assertion 'InResponseTo' does not match expected request policy or signed Response 'InResponseTo'"
    )]
    AssertionInResponseToInvalid {
        /// The `InResponseTo` attribute from `SubjectConfirmationData`, if present.
        received: Option<String>,
    },
    /// The SAML `Response` `InResponseTo` did not match the expected request policy.
    #[error("SAML Response 'InResponseTo' does not match expected request policy")]
    ResponseInResponseToInvalid {
        /// The `InResponseTo` attribute from the `Response`, if present.
        received: Option<String>,
    },
    /// A signed or encrypted SAML `Response` is missing its required `Issuer` element.
    #[error("SAML Response is missing required Issuer element")]
    MissingResponseIssuer,
    /// The SAML `Response` `Issuer` does not match the configured IdP entity ID.
    #[error("SAML Response Issuer does not match IDP entity ID: {issuer:?} != {entity_id:?}")]
    ResponseIssuerMismatch {
        /// The `Issuer` value from the `Response`, if present.
        issuer: Option<String>,
        /// The configured IdP entity ID.
        entity_id: String,
    },
    /// The SAML `Response` `IssueInstant` is older than permitted by the timing policy.
    #[error("SAML Response expired at: {time}")]
    ResponseExpired {
        /// Effective expiration deadline derived from `IssueInstant` and the timing policy.
        time: Timestamp,
    },
    /// The SAML `Response` `IssueInstant` is further in the future than allowed by clock skew.
    #[error("SAML Response IssueInstant is in the future: {time}")]
    ResponseIssuedInFuture {
        /// The `IssueInstant` timestamp from the `Response`.
        time: Timestamp,
    },
    /// The SAML `Response` `StatusCode` value is empty or whitespace-only.
    #[error("SAML Response is missing a StatusCode value")]
    ResponseMissingStatus,
    /// The IdP returned a non-success SAML `StatusCode`.
    ///
    /// The [`fmt::Display`] implementation intentionally omits `message` to avoid leaking
    /// untrusted or verbose IdP status text into logs; inspect the `message` field directly when
    /// needed.
    #[error("{}", BadStatusCodeDisplay { code, sub_code: sub_code.as_deref() })]
    ResponseBadStatusCode {
        /// Top-level SAML `StatusCode` URI returned by the IdP.
        code: String,
        /// Optional nested second-level `StatusCode` URI, if present.
        sub_code: Option<String>,
        /// Optional `StatusMessage` text returned by the IdP (omitted from [`fmt::Display`]).
        message: Option<String>,
    },
    /// The SAML `Response` contains both a plaintext `Assertion` and an `EncryptedAssertion`.
    #[error("SAML Response contains both an Assertion and an EncryptedAssertion")]
    ResponseContainsMultipleAssertions,
    /// The SAML `Response` contains neither an `Assertion` nor an `EncryptedAssertion`.
    #[error("SAML Response is missing an Assertion or EncryptedAssertion")]
    ResponseMissingAssertion,
    /// A SAML `Response` or `Assertion` specifies a `Version` other than `"2.0"`.
    #[error("Unsupported SAML protocol version: {version}")]
    InvalidProtocolVersion {
        /// The unsupported protocol version string.
        version: String,
    },
    /// A SAML `Response` or `Assertion` is missing a non-empty `ID` attribute.
    #[error("SAML element is missing a non-empty ID attribute")]
    MissingElementId,
    /// XML digital signature verification failed or a required signature was missing.
    #[error("SAML signature validation failed: {0}")]
    SignatureValidation(#[source] CryptoError),
    /// An individual `Assertion` was not signed when assertion signatures are required.
    #[error("SAML Assertion is not signed")]
    AssertionNotSigned,
    /// An `EncryptedAssertion` was received, but no decryption key is configured on the SP.
    #[error("Missing decryption key on service provider")]
    MissingDecryptionKey,
    /// The `EncryptedAssertion` uses an unsupported key-transport encryption algorithm.
    #[error("Unsupported key encryption method for encrypted assertion: {method}")]
    EncryptedAssertionKeyMethodUnsupported {
        /// The unsupported key-encryption algorithm URI.
        method: String,
    },
    /// The `EncryptedAssertion` uses an unsupported content encryption algorithm.
    #[error("Unsupported value encryption method for encrypted assertion: {method}")]
    EncryptedAssertionValueMethodUnsupported {
        /// The unsupported content-encryption algorithm URI.
        method: String,
    },
    /// Decrypting or authenticating an `EncryptedAssertion` failed.
    #[error("Failed to decrypt assertion")]
    DecryptionFailed,
    /// Decoding or parsing a SAML `Response` failed.
    #[error("Failed to parse SAMLResponse: {0}")]
    ParseSamlResponse(#[source] ParseError),
    /// Parsing a SAML `Assertion` failed.
    #[error("Failed to parse SAML assertion: {0}")]
    ParseSamlAssertion(#[source] ParseError),
    /// No active IdP signing certificates are available at the evaluation timestamp.
    #[error("IdP metadata does not contain any active signing certificates")]
    MissingIdpSigningCertificates,
    /// The IdP metadata (or all of its SAML 2.0 `IDPSSODescriptor`s) has expired.
    #[error("IdP metadata expired at: {valid_until}")]
    MetadataExpired {
        /// The `validUntil` timestamp at which the metadata expired.
        valid_until: Timestamp,
    },
    /// Computing SP metadata `validUntil` overflowed the [`Timestamp`] range.
    #[error("Metadata validUntil overflows timestamp range")]
    MetadataValidUntilOverflow,
    /// The `AuthnRequest` is missing a `Destination` URL.
    #[error("AuthnRequest is missing a Destination URL")]
    MissingDestination,
    /// A destination URL is not a valid HTTP or HTTPS URL.
    #[error("Invalid destination URL: {0}")]
    InvalidDestinationUrl(#[source] UrlError),
    /// The destination URL query string contains a reserved SAML redirect parameter name (or `";"`).
    #[error("{}", ReservedParamDisplay(.0))]
    DestinationContainsReservedParams(String),
    /// Outbound `RelayState` exceeds the SAML 2.0 Bindings §3.4.3 / §3.5.3 80-byte limit.
    #[error("RelayState is {actual} bytes; maximum is 80 bytes")]
    RelayStateTooLong {
        /// Actual byte length of `RelayState` in UTF-8 octets.
        actual: usize,
    },
    /// Outbound HTTP-POST `RelayState` contains a NUL (`\0`) byte or an unpaired CR (`\r`) or LF
    /// (`\n`). HTML5 tokenizers unconditionally replace `\0` (and `&#x00;`) in attribute values
    /// with `U+FFFD` (expanding 1 byte to 3 UTF-8 bytes), and HTML form submission normalizes
    /// unpaired CR/LF to CRLF (`\r\n`), mutating opaque state and potentially exceeding the
    /// 80-byte SAML 2.0 Bindings §3.5.3 limit.
    #[error("HTTP-POST RelayState must not contain NUL or unpaired CR or LF characters")]
    InvalidPostRelayState,
    /// A cryptographic operation failed.
    #[error("Cryptographic error: {0}")]
    Crypto(#[source] CryptoError),
    /// Serializing or XML-signing an `AuthnRequest` failed.
    #[error("Failed to sign AuthnRequest XML: {0}")]
    SignXml(#[from] SignXmlError),
    /// Serializing a SAML structure to XML failed.
    #[error("Failed to serialize XML: {0}")]
    XmlWrite(#[from] XmlWriteError),
    /// Signing an HTTP-Redirect `AuthnRequest` URL failed.
    #[error("Failed to sign redirect URL: {0}")]
    UrlSign(#[from] UrlVerifierError),
}

struct BadStatusCodeDisplay<'a> {
    code: &'a str,
    sub_code: Option<&'a str>,
}

impl fmt::Display for BadStatusCodeDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SAML Response StatusCode is not successful: {}",
            self.code
        )?;
        if let Some(sub) = self.sub_code {
            write!(f, " ({sub})")?;
        }
        Ok(())
    }
}

struct ReservedParamDisplay<'a>(&'a str);

impl fmt::Display for ReservedParamDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == ";" {
            f.write_str("Destination URL query string must not contain ';'")
        } else {
            write!(
                f,
                "Destination URL must not already contain query parameter '{}'",
                self.0
            )
        }
    }
}

impl From<CryptoError> for Error {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::EncryptedAssertionKeyMethodUnsupported { method } => {
                Self::EncryptedAssertionKeyMethodUnsupported { method }
            }
            CryptoError::EncryptedAssertionValueMethodUnsupported { method } => {
                Self::EncryptedAssertionValueMethodUnsupported { method }
            }
            CryptoError::DecryptionFailed => Self::DecryptionFailed,
            other => Self::Crypto(other),
        }
    }
}
