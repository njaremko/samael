//
// Source of wrapper adapted from a separate project: https://github.com/voipir/rust-xmlsec
// MIT Licence (Voipir Group): https://github.com/voipir/rust-xmlsec/blob/master/LICENSE

//!
//! Bindings for XmlSec1
//!
//! Modules reflect the header names of the bound xmlsec1 library
//!
#![deny(missing_docs)]

#[doc(hidden)]
pub use libxml::tree::document::Document as XmlDocument;

mod bindings;
mod error;
mod keys;
mod xmldsig;
mod xmlsec_internal;

// exports
pub use self::error::{XmlSecError, XmlSecResult};
pub use self::keys::{XmlSecKey, XmlSecKeyFormat};
pub use self::xmldsig::{resolve_verification_transforms, XmlSecSignatureContext};
pub use self::xmlsec_internal::guarantee_xmlsec_init;
