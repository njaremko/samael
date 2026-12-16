//!
//! XmlSec High Level Error handling
//!
use thiserror::Error;

/// Wrapper project-wide `Result` type alias.
pub type XmlSecResult<T> = Result<T, XmlSecError>;

/// Wrapper project-wide errors enumeration.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum XmlSecError {
    /// Linked xmlsec1 library ABI does not match the compiled headers.
    #[error("XmlSec ABI version mismatch")]
    XmlSecAbiMismatch,
    /// Core xmlsec1 initialization failed.
    #[error("Internal XmlSec Init Error")]
    XmlSecInitError,
    /// Allocation or initialization of a signature context failed.
    #[error("Internal XmlSec Context Error")]
    ContextInitError,
    /// Initialization of the xmlsec1 OpenSSL crypto engine failed.
    #[error("Internal XmlSec Crypto OpenSSL Init Error")]
    CryptoInitOpenSSLError,
    /// Initialization of the xmlsec1 OpenSSL crypto app subsystem failed.
    #[error("Internal XmlSec Crypto OpenSSLApp Init Error")]
    CryptoInitOpenSSLAppError,

    /// Input or xmlsec output string was not valid UTF-8.
    #[error("Input value is not a valid string")]
    InvalidInputString,
    /// Configuring or enabling allowed XML security transforms failed.
    #[error("Failed to enable allowed XML security transforms")]
    TransformEnableError,
    /// Signature context was already configured and cannot be configured twice.
    #[error("XML signature context has already been configured")]
    ContextAlreadyConfigured,
    /// Signature context was already used or poisoned by a failed configuration.
    #[error("XML signature context has already been used")]
    ContextAlreadyUsed,

    /// Required signing or verification key has not been inserted into the context.
    #[error("Key has not yet been loaded and is required")]
    KeyNotLoaded,
    /// Loading a key or certificate from memory failed.
    #[error("Failed to load key")]
    KeyLoadError,

    /// XML document has no root element.
    #[error("Failed to find document root")]
    RootNotFound,
    /// Expected `<ds:Signature>` template node was not found.
    #[error("Failed to find node")]
    NodeNotFound,
    /// Provided XML node is not a `<ds:Signature>` element.
    #[error("Node is not a signature node")]
    NotASignatureNode,

    /// xmlsec1 returned an error while signing the document.
    #[error("An error has occurred while attempting to sign document")]
    SigningError,
    /// xmlsec1 returned an error while verifying the signature.
    #[error("Verification failed")]
    VerifyError,
}
