#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(all(feature = "sp", feature = "idp"), doc = include_str!("../README.md"))]
#![cfg_attr(
    not(all(feature = "sp", feature = "idp")),
    doc = "A pure-Rust SAML 2.0 library."
)]

pub use samael_core::{algorithms, attribute, ns, signature, timing, traits, url};

/// XMLDSig and XML-Enc `KeyInfo` AST types.
pub mod key_info {
    pub use samael_core::key_info::*;
    #[cfg(feature = "schema")]
    #[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
    pub use samael_schema::{EncryptedKeyInfo, RetrievalMethod};
}

pub use samael_core::algorithms::{
    C14nAlgorithm, ContentEncryptionAlgorithm, DigestAlgorithm, KeyTransportAlgorithm,
    SignatureAlgorithm,
};
pub use samael_core::timing::{NegativeDurationError, TimingPolicy};
pub use samael_core::traits::{IgnoredElement, ParseError, ToXml, XmlWriteError, XmlWriter};
pub use samael_core::url::UrlError;
pub use samael_core::{SignedDuration, Timestamp};

#[cfg(feature = "metadata")]
#[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
pub use samael_metadata as metadata;
#[cfg(feature = "metadata")]
#[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
pub use samael_metadata::{Binding, EntitiesDescriptor, EntityDescriptor};

#[cfg(feature = "schema")]
#[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
pub use samael_schema as schema;
#[cfg(feature = "schema")]
#[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
pub use samael_schema::{
    Assertion, AuthnContextComparison, AuthnContextRefs, AuthnRequest, EncryptedAssertion, NameId,
    RequestedAuthnContext, Response,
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
    SelfSignedAuthnRequest, SpMetadata, UnverifiedAuthnRequest, ValidatedAuthnRequest,
    VerifiedAuthnRequest,
};

/// Curated re-exports of the most commonly used `samael` types and extension traits.
pub mod prelude {
    pub use crate::{
        C14nAlgorithm, DigestAlgorithm, NegativeDurationError, ParseError, SignatureAlgorithm,
        SignedDuration, Timestamp, TimingPolicy, ToXml, UrlError, XmlWriteError, XmlWriter,
    };

    #[cfg(feature = "metadata")]
    #[cfg_attr(docsrs, doc(cfg(feature = "metadata")))]
    pub use crate::{Binding, EntitiesDescriptor, EntityDescriptor};

    #[cfg(feature = "schema")]
    #[cfg_attr(docsrs, doc(cfg(feature = "schema")))]
    pub use crate::{
        Assertion, AuthnContextComparison, AuthnContextRefs, AuthnRequest, EncryptedAssertion,
        NameId, RequestedAuthnContext, Response,
    };

    #[cfg(feature = "crypto")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crypto")))]
    pub use crate::{
        Certificate, CryptoError, KeyAlgorithm, KeySpec, PrivateKey, PublicKey, SecretBytes,
        SecretString, SignaturePolicy, SigningCredentials, UrlVerifier, UrlVerifierError,
        VerifiedRedirectQuery, VerifiedXml, sign_url, sign_url_with, sign_xml,
        verify_and_extract_self_signed, verify_and_extract_signed,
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
        SelfSignedAuthnRequest, SpMetadata, UnverifiedAuthnRequest, ValidatedAuthnRequest,
        VerifiedAuthnRequest,
    };
}
