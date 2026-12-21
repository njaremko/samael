//! Typed error types for cryptographic, X.509, XMLDSig, XML-Enc, and HTTP-Redirect operations.

use samael_core::url::UrlError;
use thiserror::Error;

/// Error returned by cryptographic, key/certificate, XMLDSig, and XML-Enc operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CryptoError {
    /// An XML signature or reference digest failed cryptographic verification, or the
    /// signature structure or placement is invalid. Examples include duplicate root
    /// signatures, nested signatures, and multiple signatures targeting the same element.
    #[error("Encountered an invalid signature")]
    InvalidSignature,

    /// The XML document contains no digital signature (or, for root-only helpers, the root
    /// element lacks a direct-child `<ds:Signature>`).
    #[error("Missing XML digital signature")]
    MissingSignature,

    /// No verification certificates or public keys are available (for example, an empty
    /// certificate/key list was supplied or a self-signed XML signature carries no embedded
    /// `<ds:X509Certificate>`).
    #[error("No verification certificates or public keys available")]
    EmptyCertificates,

    /// The signature algorithm is not permitted by policy or is not compiled in.
    #[error("Signature algorithm is not allowed: {algorithm}")]
    SignatureAlgorithmNotAllowed {
        /// Disallowed signature algorithm URI.
        algorithm: String,
    },

    /// The reference digest algorithm is not permitted by policy or is not compiled in.
    #[error("Digest algorithm is not allowed: {algorithm}")]
    DigestAlgorithmNotAllowed {
        /// Disallowed digest algorithm URI.
        algorithm: String,
    },

    /// An XMLDSig `<ds:SignedInfo>/<ds:CanonicalizationMethod>` method is not permitted by policy,
    /// or a `<ds:Reference>` transform is missing or not permitted by policy.
    #[error("XML transform is not allowed: {transform}")]
    TransformNotAllowed {
        /// Disallowed canonicalization method or transform URI, or a diagnostic string such as
        /// `"missing required enveloped-signature transform"` when a required transform is absent.
        transform: String,
    },

    /// The XML input contains a disallowed `DOCTYPE` or DTD declaration.
    #[error("XML DOCTYPE / DTD declarations are not allowed")]
    DtdNotAllowed,

    /// Buffered or streamed XML exceeds the configured size limit.
    #[error("XML size ({actual} bytes observed) exceeds configured maximum {max}")]
    InputTooLarge {
        /// Exact size in bytes for buffered inputs. Streaming writers stop at the first
        /// chunk that exceeds the limit, so this is a lower bound (`>= max + 1`).
        actual: usize,
        /// Configured maximum XML size in bytes.
        max: usize,
    },

    /// XML element nesting depth exceeds the configured maximum.
    #[error("XML nesting depth exceeds configured maximum {max}")]
    XmlDepthExceeded {
        /// Configured maximum XML nesting depth.
        max: usize,
    },

    /// The XML node count exceeds the configured maximum.
    #[error("XML node count exceeds configured maximum {max}")]
    TooManyXmlNodes {
        /// Configured maximum XML node count.
        max: u32,
    },

    /// Cumulative canonicalized XML output exceeds the configured maximum.
    #[error("Canonicalized XML output exceeds configured maximum {max} bytes")]
    CanonicalOutputTooLarge {
        /// Configured maximum canonicalized output size in bytes.
        max: usize,
    },

    /// The number of `<ds:Signature>` elements exceeds the configured maximum.
    #[error("XML signature count {actual} exceeds configured maximum {max}")]
    TooManySignatures {
        /// Actual number of `<ds:Signature>` elements found.
        actual: usize,
        /// Configured maximum signature count.
        max: usize,
    },

    /// A signature contains more than one `<ds:Reference>` element.
    #[error("XML signature reference count {actual} exceeds maximum {max}")]
    TooManyReferences {
        /// Actual number of `<ds:Reference>` elements found.
        actual: usize,
        /// Maximum reference count per signature.
        max: usize,
    },

    /// The number of embedded X.509 certificates exceeds the configured maximum.
    #[error("Embedded certificate count {actual} exceeds configured maximum {max}")]
    TooManyCertificates {
        /// Actual number of embedded certificates found.
        actual: usize,
        /// Configured maximum embedded certificate count.
        max: usize,
    },

    /// A `<ds:Reference>` `URI` attribute is missing, malformed, or disallowed.
    #[error("Invalid or disallowed XML signature reference URI: {uri}")]
    InvalidReferenceUri {
        /// Rejected reference URI value, or `"<missing>"` when `<ds:Reference>` omits `URI`.
        uri: String,
    },

    /// An XML `ID` or `xml:id` attribute value is malformed.
    #[error("Malformed XML ID attribute value: {id}")]
    InvalidIdAttribute {
        /// Malformed `ID` or `xml:id` attribute value.
        id: String,
    },

    /// Duplicate `ID` or `xml:id` attribute value across elements or on the same element.
    #[error("Duplicate XML ID attribute value: {id}")]
    DuplicateIdAttribute {
        /// Duplicated `ID` or `xml:id` attribute value.
        id: String,
    },

    /// The XML document has no root element.
    #[error("The given XML is missing a root element")]
    XmlMissingRootElement,

    /// The XML input is malformed or violates structural limits.
    #[error("Invalid XML: {0}")]
    InvalidXml(String),

    /// The `<ds:Signature>` template supplied for signing is invalid.
    #[error("Invalid XML signature template: {0}")]
    InvalidSignatureTemplate(String),

    /// PEM input could not be decoded or had an unexpected label.
    #[error("Invalid PEM encoding: {reason}")]
    InvalidPem {
        /// Static description of the PEM decoding failure.
        reason: &'static str,
    },

    /// Private key bytes could not be parsed or failed validation.
    #[error("Invalid private key: {reason}")]
    InvalidPrivateKey {
        /// Static description of the private key failure.
        reason: &'static str,
    },

    /// Public key bytes could not be parsed or failed validation.
    #[error("Invalid public key: {reason}")]
    InvalidPublicKey {
        /// Static description of the public key failure.
        reason: &'static str,
    },

    /// X.509 certificate bytes could not be parsed or exceeded size limits.
    #[error("Invalid X.509 certificate: {reason}")]
    InvalidCertificate {
        /// Static description of the certificate failure.
        reason: &'static str,
    },

    /// The key's ASN.1 algorithm OID is not supported.
    #[error("Unsupported key algorithm OID: {oid}")]
    UnsupportedKeyAlgorithm {
        /// Unsupported dotted-decimal algorithm OID.
        oid: String,
    },

    /// The key encoding or container format is not supported.
    #[error("Unsupported key format: {reason}")]
    UnsupportedKeyFormat {
        /// Static description of the unsupported key format.
        reason: &'static str,
    },

    /// An RSA key modulus is smaller than the configured minimum.
    #[error("RSA key size {bits} bits is below configured minimum {min_bits} bits")]
    KeyTooSmall {
        /// Actual RSA modulus size in bits.
        bits: usize,
        /// Configured minimum RSA modulus size in bits.
        min_bits: usize,
    },

    /// The key family or curve does not match the signature algorithm.
    #[error("Key algorithm does not match signature algorithm")]
    KeyAlgorithmMismatch,

    /// The certificate's public key does not match the supplied private key.
    #[error("Certificate public key does not match private key")]
    CertificateKeyMismatch,

    /// Generating a new asymmetric key pair failed.
    #[error("Key generation failed")]
    KeyGenerationFailed,

    /// Building or signing an X.509 certificate failed.
    #[error("Failed to build X.509 certificate: {reason}")]
    CertificateBuildFailed {
        /// Static description of the certificate build failure.
        reason: &'static str,
    },

    /// Encoding a key to DER or PEM failed.
    #[error("Failed to encode key")]
    KeyEncodingFailed,

    /// Computing a digital signature failed.
    #[error("Signing operation failed")]
    SigningFailed,

    /// Decrypting an encrypted assertion failed.
    #[error("Failed to decrypt encrypted assertion")]
    DecryptionFailed,

    /// The encrypted assertion's key-transport encryption method is not supported.
    #[error("The encryption method {method} is not supported for the assertion key")]
    EncryptedAssertionKeyMethodUnsupported {
        /// Unsupported key-transport encryption method URI.
        method: String,
    },

    /// The encrypted assertion's content encryption method is not supported.
    #[error("The encryption method {method} is not supported for the assertion value")]
    EncryptedAssertionValueMethodUnsupported {
        /// Unsupported content-encryption method URI.
        method: String,
    },

    /// Obtaining cryptographically secure random bytes failed.
    #[error("Cryptographic random generation failed: {0}")]
    RandomGenerationFailed(String),
}

/// Error returned by HTTP-Redirect URL signing and verification.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum UrlVerifierError {
    /// The HTTP-Redirect `Signature` failed verification.
    #[error("Invalid HTTP-Redirect signature")]
    InvalidSignature,

    /// The URL lacks a `SAMLRequest` or `SAMLResponse` query parameter to sign.
    #[error("No SAMLRequest or SAMLResponse query parameter to sign")]
    NoQueryToSign,

    /// A required HTTP-Redirect query parameter is missing.
    #[error("Missing required query parameter: {0}")]
    MissingParameter(&'static str),

    /// A reserved HTTP-Redirect query parameter appears more than once (also returned by
    /// [`sign_url`](crate::sign_url), [`sign_url_with`](crate::sign_url_with), and
    /// [`sign_url_with_rng`](crate::sign_url_with_rng) when `SigAlg` or `Signature` is already
    /// present once).
    #[error("Duplicate query parameter: {0}")]
    DuplicateParameter(&'static str),

    /// The `SigAlg` URI is invalid, disallowed by policy, or not compiled in.
    #[error("Invalid or unsupported signature algorithm: {0}")]
    InvalidSignatureAlgorithm(String),

    /// The key family or curve does not match the signature algorithm.
    #[error("Key type does not match signature algorithm")]
    KeyAlgorithmMismatch,

    /// An RSA key modulus is smaller than the configured minimum.
    #[error("RSA key size {bits} bits is below configured minimum {min_bits} bits")]
    KeyTooSmall {
        /// Actual RSA modulus size in bits.
        bits: usize,
        /// Configured minimum RSA modulus size in bits.
        min_bits: usize,
    },

    /// The `Signature` parameter could not be decoded as standard base64.
    #[error("Invalid base64 in signature: {0}")]
    InvalidBase64(String),

    /// The URL or percent-encoding is malformed.
    #[error("Invalid URL: {0}")]
    InvalidUrl(#[from] UrlError),

    /// The HTTP-Redirect URL or query violates binding syntax or length limits.
    #[error("Invalid HTTP-Redirect URL or query: {0}")]
    InvalidRedirectUrl(String),

    /// Outbound HTTP-Redirect `RelayState` exceeds the SAML Bindings §3.4.3 limit.
    #[error("RelayState is {actual} bytes; maximum is 80 bytes")]
    RelayStateTooLong {
        /// Number of decoded octets.
        actual: usize,
    },

    /// An underlying cryptographic operation failed.
    #[error("Cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    #[test]
    fn errors_are_send_sync_static() {
        assert_send_sync_static::<CryptoError>();
        assert_send_sync_static::<UrlVerifierError>();
    }
}
