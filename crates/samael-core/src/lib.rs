#![forbid(unsafe_code)]

//! Shared SAML 2.0 types and XML helpers for `samael`.
//!
//! Most SAML applications should depend on the root `samael` crate. This crate
//! provides the following primitives without depending on a cryptographic backend
//! or the `url` crate:
//!
//! - [`algorithms`] — algorithm identifiers and support for unknown algorithm URIs.
//! - [`attribute`] — SAML attributes and their values.
//! - [`cert_encoding`] — Base64 encoding and decoding for XML data and X.509 certificates.
//! - [`encryption`] — XML Encryption methods and their parameters.
//! - [`key_info`] — XML signature key information and X.509 certificate lists.
//! - [`ns`] — XML namespaces, protocol URIs, and default limits.
//! - [`signature`] — XML signature elements and template builders.
//! - [`timing`] — SAML timestamps and timing tolerances.
//! - [`traits`] — XML serialization traits, a streaming writer, and error types.
//! - [`url`] — HTTP(S) URL validation, percent encoding, and query handling.

pub mod algorithms;
pub mod attribute;
pub mod cert_encoding;
pub mod encryption;
pub mod key_info;
pub mod ns;
pub mod signature;
pub mod timing;
pub mod traits;
pub mod url;
mod xml_de;

#[doc(no_inline)]
pub use jiff::{SignedDuration, Timestamp};
