use crate::crypto::{CryptoError, UrlVerifierError};
use crate::traits::XmlWriteError;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error(
        "SAML response destination does not match SP ACS URL: {:?} != {:?}",
        response_destination,
        sp_acs_url
    )]
    DestinationValidationError {
        response_destination: Option<String>,
        sp_acs_url: Option<String>,
    },
    #[error("SAML Assertion expired at: {time}")]
    AssertionExpired { time: String },
    #[error("SAML Assertion IssueInstant is in the future: {time}")]
    AssertionIssuedInFuture { time: String },
    #[error("SAML Assertion is missing a bearer SubjectConfirmation")]
    AssertionBearerSubjectConfirmationMissing,
    #[error("SAML Assertion is missing SubjectConfirmationData")]
    AssertionSubjectConfirmationMissing,
    #[error("SAML Assertion SubjectConfirmation expired at: {time}")]
    AssertionSubjectConfirmationExpired { time: String },
    #[error(
        "SAML Assertion Issuer does not match IDP entity ID: {:?} != {:?}",
        issuer,
        entity_id
    )]
    AssertionIssuerMismatch {
        issuer: Option<String>,
        entity_id: Option<String>,
    },
    #[error("SAML Issuer has an invalid Format attribute: {format}")]
    AssertionInvalidIssuerFormat { format: String },
    #[error("SAML Assertion is missing Conditions")]
    AssertionMissingConditions,
    #[error("SAML Assertion is missing AudienceRestriction")]
    AssertionMissingAudienceRestriction,
    #[error("SAML Assertion contains an unsupported Condition element")]
    AssertionUnsupportedCondition,
    #[error("SAML Assertion has an invalid validity window")]
    AssertionInvalidValidityWindow,
    #[error("SAML Assertion Condition expired at: {time}")]
    AssertionConditionExpired { time: String },
    #[error("SAML Assertion Condition is not valid until: {time}")]
    AssertionConditionExpiredBefore { time: String },
    #[error("SAML Assertion Condition has unfulfilled AudienceRequirement: {requirement}")]
    AssertionConditionAudienceRestrictionFailed { requirement: String },
    #[error("SAML Assertion is missing an AuthnStatement")]
    AssertionMissingAuthnStatement,
    #[error("SAML Assertion session expired at: {time}")]
    AssertionSessionExpired { time: String },
    #[error(
        "SAML Assertion Recipient does not match SP ACS URL: {:?} != {:?}",
        assertion_recipient,
        sp_acs_url
    )]
    AssertionRecipientMismatch {
        assertion_recipient: Option<String>,
        sp_acs_url: Option<String>,
    },
    #[error("SAML Assertion 'InResponseTo' did not match any expected request ID")]
    AssertionInResponseToInvalid { received: Option<String> },
    #[error("SAML Response 'InResponseTo' did not match any expected request ID")]
    ResponseInResponseToInvalid { received: Option<String> },
    #[error(
        "SAML Response Issuer does not match IDP entity ID: {:?} != {:?}",
        issuer,
        entity_id
    )]
    ResponseIssuerMismatch {
        issuer: Option<String>,
        entity_id: Option<String>,
    },
    #[error("SAML Response expired at: {time}")]
    ResponseExpired { time: String },
    #[error("SAML Response IssueInstant is in the future: {time}")]
    ResponseIssuedInFuture { time: String },
    #[error("SAML Response is missing a Status or StatusCode")]
    ResponseMissingStatus,
    #[error("SAML Response StatusCode is not successful: {code}")]
    ResponseBadStatusCode { code: String },
    #[error("SAML Response contains both an Assertion and an EncryptedAssertion")]
    ResponseContainsMultipleAssertions,
    #[error("SAML Response is missing an Assertion or EncryptedAssertion")]
    ResponseMissingAssertion,
    #[error("Unsupported SAML protocol version: {version}")]
    InvalidProtocolVersion { version: String },
    #[error("SAML element is missing a non-empty ID attribute")]
    MissingElementId,
    #[error("SAML signature validation failed: {0}")]
    FailedToValidateSignature(#[source] CryptoError),
    #[error("Failed to parse X.509 certificate (expected base64-encoded DER)")]
    FailedToParseCert,
    #[error("Missing private key on service provider")]
    MissingPrivateKeySP,
    #[error("Unsupported key encryption method for encrypted assertion: {method}")]
    EncryptedAssertionKeyMethodUnsupported { method: String },
    #[error("Unsupported value encryption method for encrypted assertion: {method}")]
    EncryptedAssertionValueMethodUnsupported { method: String },
    #[error("Crypto provider error: {0}")]
    CryptoProviderError(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("The xmlsec crypto provider is not enabled")]
    CryptoDisabled,
    #[error("Failed to decrypt assertion")]
    FailedToDecryptAssertion,
    #[error("Failed to parse SAMLResponse: {0}")]
    FailedToParseSamlResponse(#[source] quick_xml::DeError),
    #[error("Failed to parse SAML assertion: {0}")]
    FailedToParseSamlAssertion(#[source] quick_xml::DeError),
    #[error("Error in the crypto provider XML handling: {0}")]
    CryptoXmlError(#[source] CryptoError),
    #[error("IdP metadata does not contain any signing certificates")]
    MissingIdpSigningCertificates,
    #[error("SP entity_id or metadata_url is required for audience validation")]
    MissingSpAudience,
    #[error("ACS URL is missing")]
    MissingAcsUrl,
    #[error("IdP metadata entityID is missing")]
    MissingIdpEntityId,
    #[error("Invalid service provider configuration: {0}")]
    InvalidConfiguration(String),
    #[error("IdP metadata expired at: {time}")]
    MetadataExpired { time: String },
    #[error("Invalid destination URL: {0}")]
    InvalidDestinationUrl(String),
    #[error("Failed to serialize XML: {0}")]
    XmlWrite(#[from] XmlWriteError),
    #[error("Failed to sign redirect URL: {0}")]
    UrlSign(#[from] UrlVerifierError),
    #[error("Failed to parse URL: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid UTF-8 in SAML response: {0}")]
    Utf8(#[from] std::str::Utf8Error),
}

impl From<CryptoError> for Error {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::CryptoDisabled => Error::CryptoDisabled,
            CryptoError::EncryptedAssertionKeyMethodUnsupported { method } => {
                Error::EncryptedAssertionKeyMethodUnsupported { method }
            }
            CryptoError::EncryptedAssertionValueMethodUnsupported { method } => {
                Error::EncryptedAssertionValueMethodUnsupported { method }
            }
            CryptoError::DecryptionFailed => Error::FailedToDecryptAssertion,
            CryptoError::CryptoProviderError(error) => Error::CryptoProviderError(error),
            CryptoError::RandomGenerationFailed(_) => Error::CryptoProviderError(Box::new(value)),
            other => Error::CryptoXmlError(other),
        }
    }
}
