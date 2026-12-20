use jiff::Timestamp;
use samael_core::traits::{ParseError, XmlWriteError};
use samael_crypto::{CryptoError, UrlVerifierError};
use thiserror::Error;

/// Error returned by Identity Provider operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The SAML `AuthnRequest` does not contain a digital signature (either an enveloped XML
    /// signature or HTTP-Redirect `SigAlg`/`Signature` query parameters).
    #[error("SAML AuthnRequest does not contain a digital signature")]
    NoSignature,
    /// A signed or partially signed request was submitted for unsigned validation.
    #[error("signed SAML AuthnRequest requires signature verification")]
    SignatureVerificationRequired,
    /// The SP metadata declares `AuthnRequestsSigned="true"`.
    #[error("SP metadata requires signed AuthnRequests")]
    UnsignedRequestNotAllowed,
    /// A detached HTTP-Redirect signature has no embedded X.509 certificate.
    #[error("self-signed verification requires an XML signature with embedded KeyInfo")]
    SelfSignedVerificationRequiresXml,
    /// No active signing X.509 certificate was available to verify the request.
    #[error("no signing X.509 certificate found")]
    NoCertificate,
    /// An XML digital signature or SP metadata contained more X.509 certificates than permitted.
    ///
    /// Counting stops once the limit is exceeded, so `actual` may stop at `max + 1` rather than
    /// the full number of certificates present in the input.
    #[error("contains {actual} X.509 certificates, exceeding maximum {max}")]
    TooManyCertificates {
        /// Number of X.509 certificates examined (may stop at `max + 1`).
        actual: usize,
        /// Maximum number of X.509 certificates permitted.
        max: usize,
    },
    /// The SP metadata does not contain any SAML 2.0 `SPSSODescriptor`.
    #[error("SP metadata does not contain a SAML 2.0 SPSSODescriptor")]
    NoSpSsoDescriptors,
    /// An X.509 certificate in SP metadata or an XML signature is invalidly encoded.
    #[error("{0}")]
    InvalidCertificateEncoding(#[source] CryptoError),

    /// The SP metadata `entityID` is missing, empty, or whitespace-only.
    #[error("SP metadata is missing an entityID")]
    MissingEntityId,
    /// An SP or IdP entity ID (`xs:anyURI`, counted after XML whitespace trimming) or an
    /// entity-format `NameID` (`xs:string`, counted verbatim) exceeds the SAML 2.0 length limit.
    #[error("entity ID is {actual} characters; maximum is {max}")]
    EntityIdTooLong {
        /// Evaluated character count of the entity ID or entity-format `NameID`.
        actual: usize,
        /// Maximum permitted character count.
        max: usize,
    },
    /// The SP metadata does not contain any `AssertionConsumerService` endpoint.
    #[error("SP metadata does not contain an AssertionConsumerService URL")]
    MissingAcsUrl,
    /// The SP metadata contains no `AssertionConsumerService` using the `HTTP-POST` binding.
    #[error("SP metadata does not contain an AssertionConsumerService with HTTP-POST binding")]
    NonHttpPostBindingUnsupported,

    /// The SAML `AuthnRequest` specifies a `Version` other than `"2.0"`; contains the received version.
    #[error("invalid SAML protocol version: {0:?}")]
    InvalidProtocolVersion(String),
    /// The SAML `AuthnRequest` ID is not an XML NCName.
    #[error("SAML AuthnRequest ID must be a valid XML NCName")]
    InvalidRequestId,
    /// The SAML `AuthnRequest` `IssueInstant` is older than permitted by the timing policy.
    #[error("SAML AuthnRequest has expired")]
    RequestExpired,
    /// The SAML `AuthnRequest` `IssueInstant` is further in the future than allowed by clock skew.
    #[error("SAML AuthnRequest IssueInstant is too far in the future")]
    RequestIssuedInFuture,
    /// The SAML `AuthnRequest` `Destination` is missing or does not match the expected IdP endpoint.
    #[error("SAML AuthnRequest Destination does not match expected endpoint")]
    DestinationMismatch,
    /// The SAML `AuthnRequest` `Issuer` is missing or does not match the SP metadata `entityID`.
    #[error("SAML AuthnRequest Issuer does not match SP metadata entityID")]
    IssuerMismatch,
    /// The SP used for verification has a different entity ID than the SP used for validation.
    #[error("AuthnRequest was verified against a different SP entityID")]
    VerifiedSpMismatch,
    /// Entity-format issuers must not specify qualifiers or `SPProvidedID` (Core §8.3.6).
    #[error("entity-format Issuer must not carry NameQualifier, SPNameQualifier or SPProvidedID")]
    InvalidIssuerQualifier,
    /// Web Browser SSO requests cannot specify subject confirmations (Profiles §4.1.4.1).
    #[error("SAML AuthnRequest Subject must not contain SubjectConfirmation")]
    UnexpectedSubjectConfirmation,
    /// The SAML `AuthnRequest` `Issuer` specifies a `Format` other than `entity`; contains the received format.
    #[error("SAML AuthnRequest Issuer has an invalid Format attribute: {0:?}")]
    InvalidIssuerFormat(String),
    /// The requested `AssertionConsumerService` is invalid, violates mutual-exclusion rules, or is absent from SP metadata.
    #[error("SAML AuthnRequest AssertionConsumerService does not match SP metadata")]
    InvalidAcsUrl,
    /// The signed XML document does not have a SAML 2.0 `AuthnRequest` root element.
    #[error("signed XML document does not have a SAML 2.0 AuthnRequest root element")]
    UnexpectedRootElement,
    /// The SP metadata (or all of its SAML 2.0 `SPSSODescriptor`s) has expired.
    #[error("SP metadata expired at {valid_until}")]
    MetadataExpired {
        /// The `validUntil` timestamp at which the metadata expired.
        valid_until: Timestamp,
    },
    /// The authentication event cannot occur after the response was issued.
    #[error("AuthnInstant must not be later than the response IssueInstant")]
    AuthnInstantInFuture,
    /// The returned subject identifier does not satisfy the requested `NameIDPolicy`.
    #[error("response NameID format does not match the requested NameIDPolicy Format")]
    NameIdFormatMismatch,
    /// The builder can only emit an unqualified, plaintext `NameID`.
    #[error("response cannot fulfill a NameIDPolicy requiring EncryptedID or SPNameQualifier")]
    NameIdPolicyMismatch,
    /// The returned subject `NameID` does not strongly match the requested `AuthnRequest`
    /// `Subject` (Core §§3.3.4, 3.4.1.4).
    #[error("response Subject NameID does not match the requested AuthnRequest Subject")]
    SubjectMismatch,
    /// The returned class does not satisfy an exact authentication context request.
    #[error("response AuthnContextClassRef does not satisfy the exact RequestedAuthnContext")]
    AuthnContextMismatch,
    /// An IdP or response-building parameter is invalid; contains a description.
    #[error("invalid IdP configuration: {0}")]
    InvalidConfiguration(String),

    /// Parsing SP metadata XML failed.
    #[error("failed to parse SP metadata: {0}")]
    ParseMetadata(#[source] ParseError),
    /// Decoding or parsing a SAML `AuthnRequest` failed.
    #[error("failed to parse SAML AuthnRequest: {0}")]
    ParseAuthnRequest(#[source] ParseError),
    /// Serializing a SAML structure to XML failed.
    #[error("XML serialization error: {0}")]
    XmlWrite(#[from] XmlWriteError),
    /// Verifying or parsing an HTTP-Redirect query failed.
    #[error("HTTP-Redirect error: {0}")]
    RedirectVerification(#[from] UrlVerifierError),
    /// A cryptographic operation failed.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn error_is_send_sync_static() {
        fn assert_bounds<T: std::error::Error + Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }
}
