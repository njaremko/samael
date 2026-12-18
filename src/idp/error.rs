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
    /// The SP metadata does not contain any `AssertionConsumerService` endpoint.
    #[error("SP metadata does not contain an AssertionConsumerService URL")]
    MissingAcsUrl,
    /// The SP metadata contains no `AssertionConsumerService` using the `HTTP-POST` binding.
    #[error("SP metadata does not contain an AssertionConsumerService with HTTP-POST binding")]
    NonHttpPostBindingUnsupported,

    /// The SAML `AuthnRequest` specifies a `Version` other than `"2.0"`; contains the received version.
    #[error("invalid SAML protocol version: {0:?}")]
    InvalidProtocolVersion(String),
    /// The SAML `AuthnRequest` is missing a non-empty `ID` attribute.
    #[error("SAML AuthnRequest is missing a non-empty ID")]
    MissingRequestId,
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
    /// The SAML `AuthnRequest` `Issuer` specifies a `Format` other than `entity`; contains the received format.
    #[error("SAML AuthnRequest Issuer has an invalid Format attribute: {0:?}")]
    InvalidIssuerFormat(String),
    /// The requested `AssertionConsumerService` is invalid, violates mutual-exclusion rules, or is absent from SP metadata.
    #[error("SAML AuthnRequest AssertionConsumerService does not match SP metadata")]
    InvalidAcsUrl,
    /// The signed XML document does not have a SAML 2.0 `AuthnRequest` root element.
    #[error("signed XML document does not have a SAML 2.0 AuthnRequest root element")]
    UnexpectedRootElement,
    /// The XML digital signature does not cover the root `AuthnRequest` element.
    #[error("XML digital signature does not cover the root AuthnRequest element")]
    RootNotSigned,
    /// The SP metadata (or all of its SAML 2.0 `SPSSODescriptor`s) has expired.
    #[error("SP metadata expired at {valid_until}")]
    MetadataExpired {
        /// The `validUntil` timestamp at which the metadata expired.
        valid_until: Timestamp,
    },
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
