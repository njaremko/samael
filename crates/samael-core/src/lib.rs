#![forbid(unsafe_code)]

//! Core protocol-independent primitives for `samael`.
//!
//! This crate intentionally contains no cryptographic dependencies and no `url`
//! parser so downstream crates can compile in parallel with a minimal dependency
//! graph.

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

pub use jiff::{SignedDuration, Timestamp};
