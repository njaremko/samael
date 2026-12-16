use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("SAML AuthnRequest does not contain a digital signature")]
    NoSignature,
    #[error("XML digital signature does not contain a KeyInfo element")]
    NoKeyInfo,
    #[error("no signing X.509 certificate found")]
    NoCertificate,
    #[error(
        "XML digital signature contains {actual} embedded certificates, exceeding maximum {max}"
    )]
    TooManyCertificates { actual: usize, max: usize },
    #[error("SP metadata does not contain a SAML 2.0 SPSSODescriptor")]
    NoSPSsoDescriptors,
    #[error("invalid X.509 certificate encoding")]
    InvalidCertificateEncoding,

    #[error("SP metadata is missing an entityID")]
    MissingEntityId,
    #[error("SP metadata does not contain an AssertionConsumerService URL")]
    MissingAcsUrl,
    #[error("SP metadata does not contain an AssertionConsumerService with HTTP-POST binding")]
    NonHttpPostBindingUnsupported,

    #[error("unsupported private key type or elliptic curve")]
    UnsupportedKeyType,
    #[error("invalid SAML protocol version: {0:?}")]
    InvalidProtocolVersion(String),
    #[error("SAML AuthnRequest is missing a non-empty ID")]
    MissingRequestId,
    #[error("SAML AuthnRequest has expired")]
    RequestExpired,
    #[error("SAML AuthnRequest IssueInstant is too far in the future")]
    RequestIssuedInFuture,
    #[error("SAML AuthnRequest Destination does not match expected endpoint")]
    DestinationMismatch,
    #[error("SAML AuthnRequest Issuer does not match SP metadata entityID")]
    IssuerMismatch,
    #[error("SAML AuthnRequest Issuer has an invalid Format attribute: {0:?}")]
    InvalidIssuerFormat(String),
    #[error("SAML AuthnRequest AssertionConsumerService does not match SP metadata")]
    InvalidAcsUrl,
    #[error("signed XML document does not have a SAML 2.0 AuthnRequest root element")]
    UnexpectedRootElement,
    #[error("XML digital signature does not cover the root AuthnRequest element")]
    RootNotSigned,
    #[error("SP metadata has expired")]
    MetadataExpired,
    #[error("invalid IdP configuration: {0}")]
    InvalidConfiguration(String),

    #[error("XML serialization error: {0}")]
    XmlWrite(#[from] crate::traits::XmlWriteError),

    #[error("XML parsing error: {0}")]
    XmlParse(#[from] quick_xml::Error),

    #[error("failed to parse SP metadata: {0}")]
    MetadataParse(#[from] crate::metadata::Error),

    #[error("invalid AuthnRequest: {error}")]
    InvalidAuthnRequest {
        #[from]
        error: crate::schema::authn_request::Error,
    },

    #[error("OpenSSL error: {stack}")]
    OpenSSLError {
        #[from]
        stack: openssl::error::ErrorStack,
    },

    #[error("signature verification error: {error}")]
    VerificationError {
        #[from]
        error: crate::crypto::CryptoError,
    },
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
