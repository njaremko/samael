//! Canonical XML namespaces, SAML 2.0 / XMLDSig / XML-Enc URIs, and default limits.

/// SAML 2.0 protocol namespace (`saml2p`).
pub const SAML_PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 assertion namespace (`saml2`).
pub const SAML_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 metadata namespace (`md`).
pub const SAML_METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// XML Signature namespace (`ds`).
pub const XML_DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XML Encryption 1.0 namespace (`xenc`).
pub const XML_ENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
/// XML Encryption 1.1 namespace (`xenc11`).
pub const XML_ENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
/// Exclusive XML Canonicalization 1.0 namespace (`ec`).
pub const XML_EXC_C14N_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Reserved XML 1.0 `xml:` prefix namespace.
pub const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
/// Reserved XML 1.0 `xmlns:` prefix namespace.
pub const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";
/// XML Schema namespace (`xs`).
pub const XML_XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
/// XML Schema Instance namespace (`xsi`).
pub const XML_XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// REFEDS metadata extension namespace (`remd`).
pub const REMD_NAMESPACE: &str = "http://refeds.org/metadata";
/// SAML 2.0 Metadata Extensions for Login and Discovery UI namespace (`mdui`).
pub const MDUI_NAMESPACE: &str = "urn:oasis:names:tc:SAML:metadata:ui";

/// SAML 2.0 bearer `SubjectConfirmation` method URI.
pub const SUBJECT_CONFIRMATION_METHOD_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// SAML 2.0 `Success` status code URI.
pub const SAML_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// SAML 2.0 basic attribute name format URI (Core §8.2.3).
#[doc(hidden)]
pub const ATTRNAME_FORMAT_BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
/// SAML 2.0 entity `NameID` format URI.
pub const NAMEID_FORMAT_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
/// SAML 2.0 encrypted `NameID` format URI (Core §3.4.1.1).
pub const NAMEID_FORMAT_ENCRYPTED: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted";
/// SAML 2.0 persistent `NameID` format URI (Core §8.3.7).
pub const NAMEID_FORMAT_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
/// SAML 2.0 transient `NameID` format URI (Core §8.3.8).
pub const NAMEID_FORMAT_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
/// Maximum SAML 2.0 entity identifier length in Unicode characters (Metadata §2.2.1 / Core §8.3.6).
pub const MAX_ENTITY_ID_CHARS: usize = 1024;
/// Maximum SAML 2.0 persistent or transient `NameID` value length in Unicode characters (Core §§8.3.7–8.3.8).
pub const MAX_NAME_ID_CHARS: usize = 256;

/// XMLDSig enveloped-signature transform URI.
pub const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// Exclusive XML Canonicalization 1.0 (omits comments) URI.
pub const TRANSFORM_EXCL_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Exclusive XML Canonicalization 1.0 (with comments) URI.
pub const TRANSFORM_EXCL_C14N_WITH_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
/// Inclusive XML Canonicalization 1.0 (omits comments) URI.
pub const TRANSFORM_INCL_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
/// Inclusive XML Canonicalization 1.0 (with comments) URI.
pub const TRANSFORM_INCL_C14N_WITH_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

/// XML-Enc 1.1 AES-128-GCM content encryption URI.
pub const XMLENC_AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
/// XML-Enc 1.1 AES-192-GCM content encryption URI.
pub const XMLENC_AES192_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes192-gcm";
/// XML-Enc 1.1 AES-256-GCM content encryption URI.
pub const XMLENC_AES256_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
/// XML-Enc 1.0 AES-128-CBC content encryption URI.
pub const XMLENC_AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
/// XML-Enc 1.0 AES-192-CBC content encryption URI.
pub const XMLENC_AES192_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
/// XML-Enc 1.0 AES-256-CBC content encryption URI.
pub const XMLENC_AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
/// XML-Enc 1.0 RSA-OAEP (MGF1-SHA1) key transport URI.
pub const XMLENC_RSA_OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
/// XML-Enc 1.1 RSA-OAEP key transport URI.
pub const XMLENC_RSA_OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
/// Legacy XML-Enc 1.0 RSAES-PKCS1-v1_5 key transport URI.
pub const XMLENC_RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
/// XML-Enc 1.0 encrypted element type URI.
pub const XMLENC_ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";

/// Default maximum input XML size in bytes (4 MiB).
pub const DEFAULT_MAX_XML_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of XML nodes parsed from a single document.
pub const DEFAULT_MAX_XML_NODES: u32 = 131_072;
/// Default maximum element nesting depth in an XML document.
pub const DEFAULT_MAX_XML_DEPTH: usize = 128;
/// Default cumulative canonicalized output limit in bytes (8 MiB).
pub const DEFAULT_MAX_CANONICAL_BYTES: usize = 8 * 1024 * 1024;
/// Default maximum number of `<ds:Signature>` elements per document.
pub const DEFAULT_MAX_SIGNATURES: usize = 8;
/// Maximum number of attributes (including `xmlns` declarations) allowed on a single XML element.
pub const MAX_XML_ATTRS_PER_ELEMENT: usize = 2048;
/// Maximum number of `xmlns` / `xmlns:*` declarations allowed on a single XML element.
pub const MAX_XML_NS_PER_ELEMENT: usize = 256;
/// Maximum number of simultaneously in-scope `xmlns` declarations (counted conservatively).
pub const MAX_XML_NS_IN_SCOPE: usize = 1024;
/// Maximum raw byte length of a single `xmlns` or `xmlns:*` attribute value.
pub const MAX_XMLNS_URI_BYTES: usize = 2048;
/// Maximum accepted DER-encoded X.509 certificate length in bytes (64 KiB).
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;
/// Maximum accepted decoded byte length for an encrypted assertion `CipherValue`.
pub const MAX_ENCRYPTED_VALUE_BYTES: usize = DEFAULT_MAX_XML_BYTES;
