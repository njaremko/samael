//! Pure-Rust XML Canonicalization 1.0 (Exclusive & Inclusive) and SAML 2.0 XMLDSig
//! signature verification and single-parse template signing.

mod c14n;
mod dom;
mod parse;
mod sign;
#[cfg(test)]
mod tests;
mod verify;

pub use parse::extract_root_signature_certs;
pub use sign::{sign_xml, sign_xml_with_rng};
pub use verify::{
    VerifyResponseOutcome, verify_and_extract_self_signed, verify_and_extract_signed,
    verify_and_extract_signed_or_unsigned_encrypted, verify_and_extract_signed_with_keys,
};
