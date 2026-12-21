#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Pure-Rust cryptography, X.509 handling, C14N 1.0, XMLDSig, HTTP-Redirect signing,
//! and optional XML-Enc support for `samael`. Most SAML consumers should depend on
//! `samael` rather than this crate directly.
//!
//! # Features
//!
//! | Feature | Effect |
//! | --- | --- |
//! | `default` | Enables `xmlenc` and `sha1`. |
//! | `xmlenc` | Enables XML-Enc decryption of assertion keys and values. |
//! | `sha1` | Compiles in SHA-1 for signatures, digests, and XML-Enc RSA-OAEP. |
//! | `cert-builder` | Enables self-signed X.509 certificate generation. |
//! | `rsa-1-5` | Implies `xmlenc` and adds legacy RSA PKCS#1 v1.5 key transport. |
//!
//! Enabling `sha1` never adds SHA-1 to [`SignaturePolicy::default`]. With `xmlenc`,
//! it enables SHA-1 directly for RSA-OAEP digests and MGF1, independent of signature policy.
//!
//! `rsa-1-5` also requires runtime opt-in via `KeyTransportParams::with_allow_rsa_1_5(true)`.

use std::borrow::Cow;
use std::sync::OnceLock;

mod credentials;
mod error;
mod ids;
mod keys;
mod rng;
mod secrets;
mod signing;
mod url_verification;
mod x509;
mod xmldsig;
#[cfg(feature = "xmlenc")]
mod xmlenc;

#[doc(no_inline)]
pub use samael_core::Timestamp;
pub use samael_core::algorithms::*;
pub use samael_core::cert_encoding::{
    Base64DecodeError, decode_base64_xml, decode_base64_xml_bounded, mime_encode_x509_cert,
};
pub use samael_core::ns::{
    DEFAULT_MAX_CANONICAL_BYTES, DEFAULT_MAX_SIGNATURES, DEFAULT_MAX_XML_BYTES,
    DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES, MAX_CERT_DER_BYTES, MAX_ENCRYPTED_VALUE_BYTES,
    MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_NS_IN_SCOPE, MAX_XML_NS_PER_ELEMENT, MAX_XMLNS_URI_BYTES,
    SAML_ASSERTION_NS, SAML_PROTOCOL_NS, TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N,
    TRANSFORM_EXCL_C14N_WITH_COMMENTS, TRANSFORM_INCL_C14N, TRANSFORM_INCL_C14N_WITH_COMMENTS,
    XML_DSIG_NS, XML_ENC_NS, XML_ENC11_NS, XML_EXC_C14N_NS, XML_NAMESPACE, XMLENC_AES128_CBC,
    XMLENC_AES128_GCM, XMLENC_AES192_CBC, XMLENC_AES192_GCM, XMLENC_AES256_CBC, XMLENC_AES256_GCM,
    XMLENC_ELEMENT_TYPE, XMLENC_RSA_1_5, XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P,
};
pub use samael_core::url::{UrlError, percent_decode_form_strict, rfc3986_percent_encode};

pub use crate::credentials::SigningCredentials;
pub use crate::error::{CryptoError, UrlVerifierError};
pub use crate::ids::{
    gen_saml_assertion_id, gen_saml_assertion_id_with_rng, gen_saml_request_id,
    gen_saml_request_id_with_rng, gen_saml_response_id, gen_saml_response_id_with_rng,
};
pub use crate::keys::{KeyAlgorithm, KeySpec, PrivateKey, PublicKey};
pub use crate::rng::{EntropyError, EntropySource, SystemRng};
pub use crate::secrets::{SecretBytes, SecretString};
#[doc(hidden)]
pub use crate::url_verification::{
    RedirectRequestParts, extract_redirect_request_query, extract_redirect_request_url,
    sign_redirect_request_params_with_alg_policy_and_rng, verify_redirect_request_parts,
};
pub use crate::url_verification::{
    UrlVerifier, VerifiedRedirectQuery, sign_url, sign_url_with, sign_url_with_rng,
};
pub use crate::x509::Certificate;
#[cfg(feature = "cert-builder")]
#[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
pub use crate::x509::CertificateParams;
#[doc(hidden)]
pub use crate::xmldsig::{VerifyResponseOutcome, verify_and_extract_signed_or_unsigned_encrypted};
pub use crate::xmldsig::{
    sign_xml, sign_xml_with_rng, verify_and_extract_self_signed, verify_and_extract_signed,
    verify_and_extract_signed_with_keys,
};
#[cfg(feature = "xmlenc")]
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub use crate::xmlenc::{
    SUPPORTED_ENCRYPTION_METHODS, decode_encrypted_value, decrypt_assertion_key_info,
    decrypt_assertion_key_info_with_rng, decrypt_assertion_value_bytes,
    decrypt_assertion_value_bytes_with_rng,
};

/// Default minimum RSA modulus size in bits accepted by [`SignaturePolicy::default`].
pub const DEFAULT_MIN_RSA_BITS: usize = 2048;

/// Policy controlling XML digital signature verification, signing, HTTP-Redirect
/// verification, and operational resource bounds.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignaturePolicy {
    /// Allowed XMLDSig / HTTP-Redirect signature algorithms.
    pub signature_algorithms: Vec<SignatureAlgorithm>,
    /// Allowed XMLDSig reference digest algorithms.
    pub digest_algorithms: Vec<DigestAlgorithm>,
    /// Allowed canonicalization algorithms, including implicit Inclusive C14N 1.0
    /// when a reference specifies only the enveloped-signature transform.
    pub canonicalization_algorithms: Vec<C14nAlgorithm>,
    /// Byte limit for XMLDSig documents and HTTP-Redirect payloads.
    ///
    /// XMLDSig accepts at most `min(max_xml_bytes, i32::MAX)` bytes before parsing.
    /// The parser caps normalized text at this limit, nodes at `max_xml_nodes`, and
    /// attributes (including namespace declarations) at `min(max_xml_nodes * 8, 65_536)`.
    /// At the default 4 MiB and 131,072 nodes on 64-bit targets, the DOM retains up to
    /// about 11.6 MiB, with a peak near 4.7 times the byte limit during reallocation.
    ///
    /// HTTP-Redirect uses `max_xml_bytes` without the `i32::MAX` cap for the combined
    /// encoded lengths of the SAML payload and `RelayState`.
    pub max_xml_bytes: usize,
    /// Maximum number of XML nodes parsed from a single document.
    ///
    /// Counts the synthetic document root plus element, text, comment, and processing-instruction
    /// nodes (unlike XML deserialization, which counts elements only and remains capped at
    /// [`DEFAULT_MAX_XML_NODES`] = `131_072`).
    pub max_xml_nodes: u32,
    /// Maximum element nesting depth in an XML document.
    pub max_xml_depth: usize,
    /// Cumulative maximum canonicalized byte output across a single verify or sign call.
    pub max_canonical_bytes: usize,
    /// Maximum number of `<ds:Signature>` elements accepted in a single document.
    pub max_signatures: usize,
    /// Minimum accepted RSA modulus size in bits.
    ///
    /// [`PrivateKey`] and [`PublicKey`] enforce `1024..=8192` bits at parse time, so values
    /// below `1024` have no effect and values above `8192` reject all loadable RSA keys.
    pub min_rsa_bits: usize,
}

impl Default for SignaturePolicy {
    fn default() -> Self {
        Self {
            signature_algorithms: DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS.to_vec(),
            digest_algorithms: DEFAULT_ALLOWED_DIGEST_ALGORITHMS.to_vec(),
            canonicalization_algorithms: DEFAULT_ALLOWED_C14N_ALGORITHMS.to_vec(),
            max_xml_bytes: DEFAULT_MAX_XML_BYTES,
            max_xml_nodes: DEFAULT_MAX_XML_NODES,
            max_xml_depth: DEFAULT_MAX_XML_DEPTH,
            max_canonical_bytes: DEFAULT_MAX_CANONICAL_BYTES,
            max_signatures: DEFAULT_MAX_SIGNATURES,
            min_rsa_bits: DEFAULT_MIN_RSA_BITS,
        }
    }
}

impl SignaturePolicy {
    /// Replaces the list of allowed signature algorithms.
    ///
    /// Allowing [`SignatureAlgorithm::RsaSha1`] also requires enabling the `sha1` Cargo feature.
    #[must_use]
    pub fn with_signature_algorithms(mut self, algs: impl Into<Vec<SignatureAlgorithm>>) -> Self {
        self.signature_algorithms = algs.into();
        self
    }

    /// Adds a signature algorithm to the allowlist if not already present.
    ///
    /// Allowing [`SignatureAlgorithm::RsaSha1`] also requires enabling the `sha1` Cargo feature.
    #[must_use]
    pub fn allow_signature_algorithm(mut self, alg: SignatureAlgorithm) -> Self {
        if !self.signature_algorithms.contains(&alg) {
            self.signature_algorithms.push(alg);
        }
        self
    }

    /// Replaces the list of allowed digest algorithms.
    ///
    /// Allowing [`DigestAlgorithm::Sha1`] also requires enabling the `sha1` Cargo feature.
    #[must_use]
    pub fn with_digest_algorithms(mut self, algs: impl Into<Vec<DigestAlgorithm>>) -> Self {
        self.digest_algorithms = algs.into();
        self
    }

    /// Adds a digest algorithm to the allowlist if not already present.
    ///
    /// Allowing [`DigestAlgorithm::Sha1`] also requires enabling the `sha1` Cargo feature.
    #[must_use]
    pub fn allow_digest_algorithm(mut self, alg: DigestAlgorithm) -> Self {
        if !self.digest_algorithms.contains(&alg) {
            self.digest_algorithms.push(alg);
        }
        self
    }

    /// Replaces the list of allowed canonicalization algorithms.
    #[must_use]
    pub fn with_canonicalization_algorithms(mut self, algs: impl Into<Vec<C14nAlgorithm>>) -> Self {
        self.canonicalization_algorithms = algs.into();
        self
    }

    /// Adds a canonicalization algorithm to the allowlist if not already present.
    #[must_use]
    pub fn allow_canonicalization_algorithm(mut self, alg: C14nAlgorithm) -> Self {
        if !self.canonicalization_algorithms.contains(&alg) {
            self.canonicalization_algorithms.push(alg);
        }
        self
    }

    /// Sets the XMLDSig and HTTP-Redirect byte limit.
    ///
    /// XMLDSig parses at most `min(max_xml_bytes, i32::MAX)` bytes. HTTP-Redirect uses
    /// the full `max_xml_bytes` for the encoded SAML payload and `RelayState` combined.
    #[must_use]
    pub fn with_max_xml_bytes(mut self, max_xml_bytes: usize) -> Self {
        self.max_xml_bytes = max_xml_bytes;
        self
    }

    /// Sets the maximum number of parsed XML nodes.
    ///
    /// Counts the synthetic document root plus element, text, comment, and processing-instruction
    /// nodes (unlike XML deserialization, which counts elements only). Higher-level XML
    /// deserialization in `samael` remains capped at [`DEFAULT_MAX_XML_NODES`] (`131_072`).
    #[must_use]
    pub fn with_max_xml_nodes(mut self, max_xml_nodes: u32) -> Self {
        self.max_xml_nodes = max_xml_nodes;
        self
    }

    /// Sets the maximum XML element nesting depth.
    ///
    /// Higher-level XML deserialization in `samael` enforces [`DEFAULT_MAX_XML_DEPTH`] (`128`).
    #[must_use]
    pub fn with_max_xml_depth(mut self, max_xml_depth: usize) -> Self {
        self.max_xml_depth = max_xml_depth;
        self
    }

    /// Sets the cumulative maximum canonicalized output size in bytes.
    #[must_use]
    pub fn with_max_canonical_bytes(mut self, max_canonical_bytes: usize) -> Self {
        self.max_canonical_bytes = max_canonical_bytes;
        self
    }

    /// Sets the maximum number of `<ds:Signature>` elements in a document.
    #[must_use]
    pub fn with_max_signatures(mut self, max_signatures: usize) -> Self {
        self.max_signatures = max_signatures;
        self
    }

    /// Sets the minimum accepted RSA modulus size in bits.
    ///
    /// [`PrivateKey`] and [`PublicKey`] enforce `1024..=8192` bits at parse time, so values
    /// below `1024` have no effect and values above `8192` reject all loadable RSA keys.
    #[must_use]
    pub fn with_min_rsa_bits(mut self, min_rsa_bits: usize) -> Self {
        self.min_rsa_bits = min_rsa_bits;
        self
    }

    /// Returns `true` if `alg` is permitted by this policy and compiled into this build.
    #[must_use]
    pub fn allows_signature(&self, alg: SignatureAlgorithm) -> bool {
        #[cfg(not(feature = "sha1"))]
        if alg == SignatureAlgorithm::RsaSha1 {
            return false;
        }
        self.signature_algorithms.contains(&alg)
    }

    /// Returns `true` if `alg` is permitted by this policy and compiled into this build.
    #[must_use]
    pub fn allows_digest(&self, alg: DigestAlgorithm) -> bool {
        #[cfg(not(feature = "sha1"))]
        if alg == DigestAlgorithm::Sha1 {
            return false;
        }
        self.digest_algorithms.contains(&alg)
    }

    /// Returns `true` if `alg` is permitted by this policy.
    #[must_use]
    pub fn allows_c14n(&self, alg: C14nAlgorithm) -> bool {
        self.canonicalization_algorithms.contains(&alg)
    }

    pub(crate) fn check_rsa_bits(&self, rsa_bits: Option<usize>) -> Result<(), CryptoError> {
        if let Some(bits) = rsa_bits
            && bits < self.min_rsa_bits
        {
            return Err(CryptoError::KeyTooSmall {
                bits,
                min_bits: self.min_rsa_bits,
            });
        }
        Ok(())
    }

    /// Returns `true` if `key` satisfies this policy's minimum key size requirement.
    #[must_use]
    pub fn allows_key_size(&self, key: &PublicKey) -> bool {
        self.check_rsa_bits(key.rsa_bits()).is_ok()
    }
}

/// Returns a lazily initialized shared reference to [`SignaturePolicy::default`].
#[doc(hidden)]
#[must_use]
pub fn default_policy() -> &'static SignaturePolicy {
    static DEFAULT: OnceLock<SignaturePolicy> = OnceLock::new();
    DEFAULT.get_or_init(SignaturePolicy::default)
}

/// Verified canonicalized pre-digest XML output returned by [`verify_and_extract_signed`],
/// [`verify_and_extract_signed_with_keys`], and [`verify_and_extract_self_signed`].
///
/// Callers must deserialize exclusively from [`VerifiedXml::xml`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedXml {
    pub(crate) xml: String,
    pub(crate) root_was_signed: bool,
    pub(crate) matched_cert_index: usize,
    pub(crate) root_local_name: Cow<'static, str>,
    pub(crate) root_namespace: Option<Cow<'static, str>>,
    pub(crate) has_encrypted_assertion: bool,
    pub(crate) has_signed_direct_assertion: bool,
}

impl VerifiedXml {
    /// Returns the exact canonicalized pre-digest XML of the verified target element.
    ///
    /// When the primary reference uses `URI=""`, this also retains any canonicalized processing
    /// instructions outside the document root element (separated by `\n`).
    #[must_use]
    pub fn xml(&self) -> &str {
        &self.xml
    }

    /// Consumes this wrapper and returns the verified canonicalized XML string.
    #[must_use]
    pub fn into_xml(self) -> String {
        self.xml
    }

    /// Returns `true` when the outer document root element itself was signed.
    ///
    /// Returns `false` when the outer document root was an unsigned `samlp:Response` and the
    /// single verified signature covered a direct-child `saml:Assertion`.
    #[must_use]
    pub fn root_was_signed(&self) -> bool {
        self.root_was_signed
    }

    /// Returns the index in the supplied certificate or key slice that verified the extracted
    /// element's signature.
    #[must_use]
    pub fn matched_cert_index(&self) -> usize {
        self.matched_cert_index
    }

    /// Returns the local name of the extracted verified element.
    #[must_use]
    pub fn root_local_name(&self) -> &str {
        &self.root_local_name
    }

    /// Returns the namespace URI of the extracted verified element, if any.
    #[must_use]
    pub fn root_namespace(&self) -> Option<&str> {
        self.root_namespace.as_deref()
    }

    /// Returns `true` when the outer `samlp:Response` element contains a direct-child
    /// `saml:EncryptedAssertion` (including when `!root_was_signed()`).
    #[must_use]
    pub fn has_encrypted_assertion(&self) -> bool {
        self.has_encrypted_assertion
    }

    /// Returns `true` when the outer `samlp:Response` element contains at least one direct-child
    /// `saml:Assertion` carrying a verified enveloped `<ds:Signature>` (including when
    /// `!root_was_signed()`).
    #[must_use]
    pub fn has_signed_direct_assertion(&self) -> bool {
        self.has_signed_direct_assertion
    }
}

/// Parameters controlling XML-Enc symmetric key decryption.
///
/// RSA-OAEP SHA-1 support (including `xmlenc#rsa-oaep-mgf1p` / MGF1-SHA1 and `xmlenc11#rsa-oaep`
/// with an explicit or omitted default SHA-1 digest or MGF) is governed exclusively by the `sha1`
/// Cargo feature, not by [`SignaturePolicy`].
#[cfg(feature = "xmlenc")]
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyTransportParams<'a> {
    /// Key transport algorithm URI (from `<xenc:EncryptionMethod Algorithm="..."/>`).
    pub method: &'a str,
    /// Optional OAEP digest algorithm URI (from `<ds:DigestMethod Algorithm="..."/>`).
    pub digest_method: Option<&'a str>,
    /// RSA-OAEP accepts absent, empty or XML-whitespace-only `<xenc:OAEPparams>`.
    /// RSA PKCS#1 v1.5 rejects the element even when empty.
    pub oaep_params: Option<&'a str>,
    /// Optional XML-Enc 1.1 MGF algorithm URI (from `<xenc11:MGF Algorithm="..."/>`).
    pub mgf: Option<&'a str>,
    /// Whether deprecated `xmlenc#rsa-1_5` (PKCS#1 v1.5) key transport is permitted.
    ///
    /// Also requires the `rsa-1-5` Cargo feature. Set to `false` unless explicitly opting in for
    /// signed outer Responses.
    pub allow_rsa_1_5: bool,
}

#[cfg(feature = "xmlenc")]
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
impl<'a> KeyTransportParams<'a> {
    /// Creates key transport parameters for `method` with optional fields unset and
    /// `allow_rsa_1_5` disabled.
    #[must_use]
    pub const fn new(method: &'a str) -> Self {
        Self {
            method,
            digest_method: None,
            oaep_params: None,
            mgf: None,
            allow_rsa_1_5: false,
        }
    }

    /// Sets the optional OAEP digest algorithm URI.
    #[must_use]
    pub const fn with_digest_method(mut self, digest_method: Option<&'a str>) -> Self {
        self.digest_method = digest_method;
        self
    }

    /// Sets the optional `<xenc:OAEPparams>` value.
    #[must_use]
    pub const fn with_oaep_params(mut self, oaep_params: Option<&'a str>) -> Self {
        self.oaep_params = oaep_params;
        self
    }

    /// Sets the optional XML-Enc 1.1 MGF algorithm URI.
    #[must_use]
    pub const fn with_mgf(mut self, mgf: Option<&'a str>) -> Self {
        self.mgf = mgf;
        self
    }

    /// Controls whether deprecated `xmlenc#rsa-1_5` key transport is permitted.
    ///
    /// Enabling this method also requires the `rsa-1-5` Cargo feature. Without it,
    /// [`decrypt_assertion_key_info`] and [`decrypt_assertion_key_info_with_rng`] return
    /// [`CryptoError::EncryptedAssertionKeyMethodUnsupported`] for this method.
    #[must_use]
    pub const fn with_allow_rsa_1_5(mut self, allow_rsa_1_5: bool) -> Self {
        self.allow_rsa_1_5 = allow_rsa_1_5;
        self
    }
}
