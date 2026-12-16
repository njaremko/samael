mod cert_encoding;
mod crypto_disabled;
mod ids;
mod url_verification;
#[cfg(feature = "xmlsec")]
mod xmlenc;
#[cfg(feature = "xmlsec")]
mod xmlsec;

use crate::schema::CipherValue;
use openssl::pkey::{PKey, Private};
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{compiler_fence, Ordering};
use thiserror::Error;

pub use cert_encoding::{decode_base64_xml, decode_x509_cert, mime_encode_x509_cert};
pub use crypto_disabled::NoCrypto;
pub use ids::{gen_saml_assertion_id, gen_saml_request_id, gen_saml_response_id};
pub(crate) use url_verification::rfc3986_percent_encode;
pub use url_verification::{sign_url, UrlVerifier, UrlVerifierError};
#[cfg(feature = "xmlsec")]
pub use xmlsec::XmlSec;

#[cfg(feature = "xmlsec")]
pub type Crypto = XmlSec;
#[cfg(not(feature = "xmlsec"))]
pub type Crypto = NoCrypto;

/// Canonical SAML 2.0 XML namespaces used across signature and schema boundaries.
pub const SAML_PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const SAML_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const XML_DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const XML_ENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";

/// XML-Enc content encryption and key transport algorithm URIs.
pub const XMLENC_AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
pub const XMLENC_AES192_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes192-gcm";
pub const XMLENC_AES256_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
pub const XMLENC_AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
pub const XMLENC_AES192_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
pub const XMLENC_AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
pub const XMLENC_RSA_OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
pub const XMLENC_RSA_OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";

/// All supported XML-Enc content encryption and RSA-OAEP key transport algorithm URIs.
pub const SUPPORTED_ENCRYPTION_METHODS: &[&str] = &[
    XMLENC_AES128_GCM,
    XMLENC_AES192_GCM,
    XMLENC_AES256_GCM,
    XMLENC_AES128_CBC,
    XMLENC_AES192_CBC,
    XMLENC_AES256_CBC,
    XMLENC_RSA_OAEP_MGF1P,
    XMLENC_RSA_OAEP,
];

/// Returns `true` when `method` is a supported AES-128/192/256 GCM or CBC content encryption URI.
pub fn is_supported_content_encryption_method(method: &str) -> bool {
    matches!(
        method,
        XMLENC_AES128_GCM
            | XMLENC_AES192_GCM
            | XMLENC_AES256_GCM
            | XMLENC_AES128_CBC
            | XMLENC_AES192_CBC
            | XMLENC_AES256_CBC
    )
}

/// Returns `true` when `method` is an unauthenticated AES-128/192/256 CBC content encryption URI.
pub fn is_unauthenticated_cbc_method(method: &str) -> bool {
    matches!(
        method,
        XMLENC_AES128_CBC | XMLENC_AES192_CBC | XMLENC_AES256_CBC
    )
}

/// Default configurable operational limits for XML signature verification.
///
/// SAML 2.0 messages are typically a few KiB to tens of KiB. Callers with larger
/// legitimate payloads may adjust these fields on [`SignaturePolicy`].
pub const DEFAULT_MAX_XML_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_SIGNATURES: usize = 8;
pub const DEFAULT_MAX_REFERENCES: usize = 8;

/// Maximum accepted decoded byte length for an encrypted assertion `CipherValue`.
pub const MAX_ENCRYPTED_VALUE_BYTES: usize = DEFAULT_MAX_XML_BYTES;

/// Default strong signature algorithms accepted by [`SignaturePolicy::default`].
pub const DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS: &[AllowedSignatureAlgorithm] = &[
    AllowedSignatureAlgorithm::RsaSha256,
    AllowedSignatureAlgorithm::RsaSha384,
    AllowedSignatureAlgorithm::RsaSha512,
    AllowedSignatureAlgorithm::EcdsaSha256,
    AllowedSignatureAlgorithm::EcdsaSha384,
    AllowedSignatureAlgorithm::EcdsaSha512,
];

/// Default strong digest algorithms accepted by [`SignaturePolicy::default`].
pub const DEFAULT_ALLOWED_DIGEST_ALGORITHMS: &[AllowedDigestAlgorithm] = &[
    AllowedDigestAlgorithm::Sha256,
    AllowedDigestAlgorithm::Sha384,
    AllowedDigestAlgorithm::Sha512,
];

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Encountered an invalid signature")]
    InvalidSignature,

    #[error("Missing XML digital signature")]
    MissingSignature,

    #[error("No trusted verification certificates were supplied")]
    EmptyCertificates,

    #[error("Signature algorithm is not allowed: {algorithm}")]
    SignatureAlgorithmNotAllowed { algorithm: String },

    #[error("Digest algorithm is not allowed: {algorithm}")]
    DigestAlgorithmNotAllowed { algorithm: String },

    #[error("XML transform is not allowed: {transform}")]
    TransformNotAllowed { transform: String },

    #[error("XML DOCTYPE / DTD declarations are not allowed")]
    DtdNotAllowed,

    #[error("XML input size {actual} exceeds configured maximum {max}")]
    InputTooLarge { actual: usize, max: usize },

    #[error("XML signature count {actual} exceeds configured maximum {max}")]
    TooManySignatures { actual: usize, max: usize },

    #[error("XML signature reference count {actual} exceeds configured maximum {max}")]
    TooManyReferences { actual: usize, max: usize },

    #[error("Invalid or disallowed XML signature reference URI: {uri}")]
    InvalidReferenceUri { uri: String },

    #[error("Malformed XML ID attribute value: {id}")]
    InvalidIdAttribute { id: String },

    #[error("Duplicate XML ID attribute value: {id}")]
    DuplicateIdAttribute { id: String },

    #[error("Base64 decoding error: {error}")]
    Base64Error {
        #[from]
        error: base64::DecodeError,
    },

    #[error("The given XML is missing a root element")]
    XmlMissingRootElement,

    #[error("Crypto provider error: {0}")]
    CryptoProviderError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Failed to decrypt encrypted assertion")]
    DecryptionFailed,

    #[error("The encryption method {method} is not supported for the assertion key")]
    EncryptedAssertionKeyMethodUnsupported { method: String },

    #[error("The encryption method {method} is not supported for the assertion value")]
    EncryptedAssertionValueMethodUnsupported { method: String },

    #[error("Cryptographic random generation failed: {0}")]
    RandomGenerationFailed(String),

    #[error("The xmlsec crypto provider is not enabled")]
    CryptoDisabled,
}

/// Byte buffer whose contents are zeroized on drop and redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingBytes(pub Vec<u8>);

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingBytes(<redacted>)")
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for ZeroizingBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// UTF-8 string whose contents are zeroized on drop and redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingString(pub String);

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingString(<redacted>)")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: `zeroize_bytes` overwrites every byte with `0u8`, which is valid UTF-8,
        // preserving `String`'s UTF-8 invariant before its backing buffer is freed.
        unsafe { zeroize_bytes(self.0.as_bytes_mut()) };
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for ZeroizingString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ZeroizingString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// A certificate encoded in DER format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDer(Vec<u8>);

impl CertificateDer {
    pub fn der_data(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for CertificateDer {
    fn from(cert_der: Vec<u8>) -> Self {
        Self(cert_der)
    }
}

/// Allowed XML Signature `SignatureMethod` algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedSignatureAlgorithm {
    /// RSA-SHA256
    RsaSha256,
    /// ECDSA-SHA256
    EcdsaSha256,
    /// RSA-SHA224
    RsaSha224,
    /// RSA-SHA384
    RsaSha384,
    /// RSA-SHA512
    RsaSha512,
    /// ECDSA-SHA224
    EcdsaSha224,
    /// ECDSA-SHA384
    EcdsaSha384,
    /// ECDSA-SHA512
    EcdsaSha512,
    /// DSA-SHA256
    DsaSha256,
    /// RSA-SHA1 (deprecated; excluded from [`SignaturePolicy::default`], explicit opt-in only)
    RsaSha1,
}

impl AllowedSignatureAlgorithm {
    /// Returns the XMLDSig `SignatureMethod` URI.
    pub const fn uri(&self) -> &'static str {
        match self {
            Self::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Self::EcdsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            Self::RsaSha224 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
            Self::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            Self::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            Self::EcdsaSha224 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224",
            Self::EcdsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            Self::EcdsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
            Self::DsaSha256 => "http://www.w3.org/2009/xmldsig11#dsa-sha256",
            Self::RsaSha1 => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        }
    }
}

/// Allowed XML Signature `DigestMethod` algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedDigestAlgorithm {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    /// SHA-1 (deprecated; excluded from [`SignaturePolicy::default`], explicit opt-in only)
    Sha1,
}

impl AllowedDigestAlgorithm {
    /// Returns the XMLDSig/XMLEnc `DigestMethod` URI.
    pub const fn uri(&self) -> &'static str {
        match self {
            Self::Sha224 => "http://www.w3.org/2001/04/xmldsig-more#sha224",
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Self::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Self::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
            Self::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
        }
    }
}

/// Policy controlling XML digital signature verification and resource bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePolicy {
    pub signature_algorithms: Vec<AllowedSignatureAlgorithm>,
    pub digest_algorithms: Vec<AllowedDigestAlgorithm>,
    /// Maximum accepted XML document length in bytes before parsing.
    pub max_xml_bytes: usize,
    /// Maximum number of `<ds:Signature>` elements accepted in a single document.
    pub max_signatures: usize,
    /// Maximum number of `<ds:Reference>` elements accepted across all signatures.
    pub max_references: usize,
}

impl Default for SignaturePolicy {
    fn default() -> Self {
        Self {
            signature_algorithms: DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS.to_vec(),
            digest_algorithms: DEFAULT_ALLOWED_DIGEST_ALGORITHMS.to_vec(),
            max_xml_bytes: DEFAULT_MAX_XML_BYTES,
            max_signatures: DEFAULT_MAX_SIGNATURES,
            max_references: DEFAULT_MAX_REFERENCES,
        }
    }
}

/// Verified pre-digest XML output returned by [`CryptoProvider::verify_and_extract_signed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedXml {
    /// Exact canonicalized pre-digest XML of the verified target element as digested by xmlsec.
    pub xml: String,
    /// `true` when the outer document root element itself was signed (e.g. `samlp:Response`,
    /// `samlp:AuthnRequest`, or a standalone decrypted `saml:Assertion`).
    /// `false` when the outer document root was an unsigned `samlp:Response` and the single
    /// verified signature covered a direct-child `saml:Assertion`.
    pub root_was_signed: bool,
    /// Index in `certs_der` of the certificate that verified the extracted element's signature.
    pub matched_cert_index: usize,
    /// Local name of the extracted verified element.
    pub(crate) root_local_name: String,
    /// Namespace URI of the extracted verified element, if any.
    pub(crate) root_namespace: Option<String>,
    /// `true` when the outer `Response` element contains a direct-child
    /// `EncryptedAssertion` in [`SAML_ASSERTION_NS`].
    pub(crate) has_encrypted_assertion: bool,
}

/// Parameters controlling XML-Enc symmetric key decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyTransportParams<'a> {
    pub method: &'a str,
    pub digest_method: Option<&'a str>,
    pub oaep_params: Option<&'a str>,
    pub mgf: Option<&'a str>,
    /// Whether deprecated `xmlenc#rsa-1_5` (PKCS#1 v1.5) key transport is permitted.
    /// Defaults to `false`.
    pub allow_rsa_1_5: bool,
}

/// Best-effort volatile zeroization of sensitive key bytes.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub trait CryptoProvider {
    /// Returns `true` when this provider is enabled and performs cryptographic operations.
    fn is_enabled() -> bool;

    /// Parses `xml`, rejects DTDs and excessive size/counts, enforces `policy` at the
    /// xmlsec library level, verifies every `<ds:Signature>` against `certs_der`, enforces
    /// enveloped-signature structural binding, and returns the verified pre-digest XML.
    ///
    /// Callers must deserialize exclusively from the returned [`VerifiedXml::xml`].
    fn verify_and_extract_signed(
        xml: &str,
        certs_der: &[CertificateDer],
        policy: &SignaturePolicy,
    ) -> Result<VerifiedXml, CryptoError>;

    /// Decrypts the wrapped symmetric key from an `<xenc:EncryptedKey>`.
    fn decrypt_assertion_key_info(
        cipher_value: &CipherValue,
        params: &KeyTransportParams<'_>,
        decryption_key: &PKey<Private>,
    ) -> Result<ZeroizingBytes, CryptoError>;

    /// Decrypts the symmetric ciphertext from an `<xenc:EncryptedData>`, validating
    /// lengths, key size, and (for CBC) ISO 10126 padding.
    fn decrypt_assertion_value_info(
        cipher_value: &CipherValue,
        method: &str,
        decryption_key: &[u8],
    ) -> Result<ZeroizingBytes, CryptoError>;

    /// Signs a SAML XML document containing an enveloped `<ds:Signature>` template.
    fn sign_xml<Bytes: AsRef<[u8]>>(
        xml: Bytes,
        private_key_der: &[u8],
    ) -> Result<String, CryptoError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_wrappers_redact_debug_and_zeroize() {
        let bytes = ZeroizingBytes::from(b"super-secret".to_vec());
        assert_eq!(format!("{bytes:?}"), "ZeroizingBytes(<redacted>)");
        assert_eq!(&*bytes, b"super-secret");
        assert_eq!(bytes.as_ref(), b"super-secret");
        assert_eq!(bytes, ZeroizingBytes(b"super-secret".to_vec()));

        let text = ZeroizingString::from("super-secret".to_string());
        assert_eq!(format!("{text:?}"), "ZeroizingString(<redacted>)");
        assert_eq!(&*text, "super-secret");
        assert_eq!(text.as_ref(), "super-secret");
        assert_eq!(text, ZeroizingString("super-secret".to_string()));

        let mut raw = [0xabu8; 16];
        zeroize_bytes(&mut raw);
        assert_eq!(raw, [0u8; 16]);
    }

    #[test]
    fn encryption_method_helpers_classify_uris() {
        assert_eq!(SUPPORTED_ENCRYPTION_METHODS.len(), 8);
        for gcm in [XMLENC_AES128_GCM, XMLENC_AES192_GCM, XMLENC_AES256_GCM] {
            assert!(SUPPORTED_ENCRYPTION_METHODS.contains(&gcm));
            assert!(is_supported_content_encryption_method(gcm));
            assert!(!is_unauthenticated_cbc_method(gcm));
        }
        for cbc in [XMLENC_AES128_CBC, XMLENC_AES192_CBC, XMLENC_AES256_CBC] {
            assert!(SUPPORTED_ENCRYPTION_METHODS.contains(&cbc));
            assert!(is_supported_content_encryption_method(cbc));
            assert!(is_unauthenticated_cbc_method(cbc));
        }
        for kt in [XMLENC_RSA_OAEP_MGF1P, XMLENC_RSA_OAEP] {
            assert!(SUPPORTED_ENCRYPTION_METHODS.contains(&kt));
            assert!(!is_supported_content_encryption_method(kt));
            assert!(!is_unauthenticated_cbc_method(kt));
        }
        for unsupported in [
            "",
            "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
            "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
        ] {
            assert!(!is_supported_content_encryption_method(unsupported));
            assert!(!is_unauthenticated_cbc_method(unsupported));
        }
        assert_eq!(MAX_ENCRYPTED_VALUE_BYTES, DEFAULT_MAX_XML_BYTES);
    }
}
