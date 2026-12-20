#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! Pure-Rust SAML 2.0 library (Service Provider, Identity Provider, Metadata, Schema, XMLDSig,
//! and XML-Enc) with zero C/FFI dependencies.
//!
//! # Crate Organization
//!
//! - `service_provider` (`sp` feature): SAML 2.0 Service Provider configuration, metadata
//!   generation, `AuthnRequest` construction and HTTP-POST / HTTP-Redirect bindings, response
//!   verification, assertion decryption, and validation.
//! - `idp` (`idp` feature): SAML 2.0 Identity Provider `AuthnRequest` parsing, signature
//!   verification, SP metadata validation, and signed `Response` / `Assertion` construction.
//! - `metadata` (`metadata` feature): SAML 2.0 Metadata (`EntityDescriptor`,
//!   `EntitiesDescriptor`, `NameIdFormat`, `Binding`, MDUI) AST and bounded XML parsing.
//! - `schema` (`schema` feature): SAML 2.0 Core and Protocol (`AuthnRequest`, `Response`,
//!   `Assertion`, `EncryptedAssertion`, `LogoutRequest`, `LogoutResponse`) AST types.
//! - `crypto` (`crypto` feature): Pure-Rust X.509 certificates, RSA/ECDSA keys, C14N 1.0,
//!   XMLDSig, HTTP-Redirect signing/verification, and optional XML-Enc (`xmlenc`).
//! - [`prelude`]: Curated re-exports of the most commonly used types and extension traits.
//!
//! # Default Features
//!
//! By default, `samael` enables `sp`, `idp`, `xmlenc`, `cert-builder`, and `sha1`.
//! Disable default features to depend only on the layers you need (for example
//! `features = ["sp", "xmlenc"]` or `features = ["idp"]`). Legacy `rsa-1-5` key transport is
//! off by default and requires explicit opt-in at both compile time and runtime.

#[cfg(all(doctest, feature = "sp", feature = "idp"))]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

pub use samael_core::{algorithms, attribute, encryption, ns, signature, timing, traits, url};

/// XMLDSig and XML-Enc `KeyInfo` AST types.
pub mod key_info {
    pub use samael_core::key_info::*;
    #[cfg(feature = "schema")]
    #[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
    pub use samael_schema::{EncryptedKeyInfo, RetrievalMethod};
}

pub use samael_core::algorithms::{
    AlgorithmUri, C14nAlgorithm, ContentEncryptionAlgorithm, DigestAlgorithm,
    KeyTransportAlgorithm, MgfAlgorithm, SignatureAlgorithm,
};
pub use samael_core::encryption::{EncryptionMethod, Mgf};
pub use samael_core::ns::DEFAULT_MAX_XML_BYTES;
pub use samael_core::timing::{NegativeDurationError, TimingPolicy};
pub use samael_core::traits::{ParseError, ToXml, ToXmlDocument, XmlWriteError, XmlWriter};
pub use samael_core::url::UrlError;
pub use samael_core::{SignedDuration, Timestamp};

#[cfg(feature = "metadata")]
#[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
pub use samael_metadata as metadata;
#[cfg(feature = "metadata")]
#[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
pub use samael_metadata::{Binding, EntitiesDescriptor, EntityDescriptor, NameIdFormat};

#[cfg(feature = "schema")]
#[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
pub use samael_schema as schema;
#[cfg(feature = "schema")]
#[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
pub use samael_schema::{
    Assertion, AuthnContextComparison, AuthnContextRefs, AuthnRequest, EncryptedAssertion,
    LogoutRequest, LogoutResponse, NameId, RequestedAuthnContext, Response,
};

#[cfg(feature = "crypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "crypto")))]
pub use samael_crypto as crypto;
#[cfg(feature = "crypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "crypto")))]
pub use samael_crypto::{
    Certificate, CryptoError, EntropyError, EntropySource, KeyAlgorithm, KeySpec, PrivateKey,
    PublicKey, SecretBytes, SecretString, SignaturePolicy, SigningCredentials, SystemRng,
    UrlVerifier, UrlVerifierError, VerifiedRedirectQuery, VerifiedXml, sign_url, sign_url_with,
    sign_url_with_alg_policy_and_rng, sign_xml, sign_xml_with_rng, verify_and_extract_self_signed,
    verify_and_extract_signed,
};

#[cfg(feature = "xmlenc")]
#[cfg_attr(docsrs, doc(cfg(feature = "xmlenc")))]
pub use samael_crypto::KeyTransportParams;

#[cfg(feature = "cert-builder")]
#[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
pub use samael_crypto::CertificateParams;

#[cfg(all(feature = "schema", feature = "crypto"))]
mod ext;

#[cfg(all(feature = "schema", feature = "crypto"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
pub use crate::ext::{AuthnRequestSignExt, SignXmlError};

#[cfg(all(feature = "schema", feature = "xmlenc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "xmlenc"))))]
pub use crate::ext::EncryptedAssertionExt;

#[cfg(any(feature = "sp", feature = "idp"))]
mod cert_cache;

#[cfg(any(feature = "sp", feature = "idp"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "sp", feature = "idp"))))]
pub use crate::cert_cache::MAX_METADATA_SIGNING_CERTS;

#[cfg(feature = "sp")]
#[cfg_attr(docsrs, doc(cfg(feature = "sp")))]
pub mod service_provider;
#[cfg(feature = "sp")]
#[cfg_attr(docsrs, doc(cfg(feature = "sp")))]
pub use crate::service_provider::{
    AuthnRequestBindingExt, ConfigError, DecryptionConfig, Error as SpError, ExpectedRequest,
    MAX_DECRYPTION_KEYS, PostBinding, ServiceProvider, ServiceProviderBuilder, SpConfig,
    VerifiedAssertion,
};

#[cfg(feature = "idp")]
#[cfg_attr(docsrs, doc(cfg(feature = "idp")))]
pub mod idp;
#[cfg(feature = "idp")]
#[cfg_attr(docsrs, doc(cfg(feature = "idp")))]
pub use crate::idp::{
    AuthnResponseParams, Error as IdpError, IdentityProvider, RequiredAttribute, ResponseAttribute,
    ResponseSigning, SelfSignedAuthnRequest, SpMetadata, UnverifiedAuthnRequest,
    ValidatedAuthnRequest, VerifiedAuthnRequest,
};

/// Curated re-exports of the most commonly used `samael` types and extension traits.
///
/// Low-level XMLDSig/URL free functions (`sign_xml`, `sign_url`, `verify_and_extract_signed`,
/// etc.) and custom-RNG traits (`EntropySource`, `SystemRng`) remain available at the crate root
/// and under `samael::crypto`.
pub mod prelude {
    pub use crate::{
        C14nAlgorithm, DigestAlgorithm, MgfAlgorithm, NegativeDurationError, ParseError,
        SignatureAlgorithm, SignedDuration, Timestamp, TimingPolicy, ToXml, ToXmlDocument,
        UrlError, XmlWriteError, XmlWriter,
    };

    #[cfg(feature = "metadata")]
    #[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
    pub use crate::{Binding, EntitiesDescriptor, EntityDescriptor, NameIdFormat};

    #[cfg(feature = "schema")]
    #[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
    pub use crate::{
        Assertion, AuthnContextComparison, AuthnContextRefs, AuthnRequest, EncryptedAssertion,
        LogoutRequest, LogoutResponse, NameId, RequestedAuthnContext, Response,
    };

    #[cfg(feature = "crypto")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crypto")))]
    pub use crate::{
        Certificate, CryptoError, KeyAlgorithm, KeySpec, PrivateKey, PublicKey, SecretBytes,
        SecretString, SignaturePolicy, SigningCredentials, UrlVerifier, UrlVerifierError,
        VerifiedRedirectQuery, VerifiedXml,
    };

    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub use crate::CertificateParams;

    #[cfg(all(feature = "schema", feature = "crypto"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
    pub use crate::{AuthnRequestSignExt, SignXmlError};

    #[cfg(all(feature = "schema", feature = "xmlenc"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "xmlenc"))))]
    pub use crate::EncryptedAssertionExt;

    #[cfg(feature = "sp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sp")))]
    pub use crate::{
        AuthnRequestBindingExt, ConfigError, DecryptionConfig, ExpectedRequest, PostBinding,
        ServiceProvider, ServiceProviderBuilder, SpConfig, SpError, VerifiedAssertion,
    };

    #[cfg(feature = "idp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "idp")))]
    pub use crate::{
        AuthnResponseParams, IdentityProvider, IdpError, RequiredAttribute, ResponseAttribute,
        ResponseSigning, SelfSignedAuthnRequest, SpMetadata, UnverifiedAuthnRequest,
        ValidatedAuthnRequest, VerifiedAuthnRequest,
    };
}
