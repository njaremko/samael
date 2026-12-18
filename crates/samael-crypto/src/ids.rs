//! Random SAML 2.0 identifier generation backed by the operating system CSPRNG, with
//! `*_with_rng` entry points for caller-supplied [`EntropySource`](crate::EntropySource)
//! implementations.

use crate::error::CryptoError;
use crate::rng::{EntropySource, SystemRng};

/// 160 bits of randomness, meeting SAML 2.0 Core §1.3.4 identifier requirements.
const ID_RANDOM_BYTES: usize = 20;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn gen_prefixed_id(prefix: &str, rng: &mut dyn EntropySource) -> Result<String, CryptoError> {
    let mut bytes = [0u8; ID_RANDOM_BYTES];
    rng.fill_bytes(&mut bytes)?;

    let mut id = String::with_capacity(prefix.len() + ID_RANDOM_BYTES * 2);
    id.push_str(prefix);
    for byte in bytes {
        id.push(HEX_LOWER[(byte >> 4) as usize] as char);
        id.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    Ok(id)
}

/// Generates a random SAML request identifier (`id-` followed by 40 lowercase hex chars).
pub fn gen_saml_request_id() -> Result<String, CryptoError> {
    gen_prefixed_id("id-", &mut SystemRng)
}

/// Generates a SAML request identifier (`id-` followed by 40 lowercase hex chars) using `rng`.
///
/// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
pub fn gen_saml_request_id_with_rng<R: EntropySource + ?Sized>(
    mut rng: &mut R,
) -> Result<String, CryptoError> {
    gen_prefixed_id("id-", &mut rng)
}

/// Generates a random SAML response identifier (`id` followed by 40 lowercase hex chars).
pub fn gen_saml_response_id() -> Result<String, CryptoError> {
    gen_prefixed_id("id", &mut SystemRng)
}

/// Generates a SAML response identifier (`id` followed by 40 lowercase hex chars) using `rng`.
///
/// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
pub fn gen_saml_response_id_with_rng<R: EntropySource + ?Sized>(
    mut rng: &mut R,
) -> Result<String, CryptoError> {
    gen_prefixed_id("id", &mut rng)
}

/// Generates a random SAML assertion identifier (`_` followed by 40 lowercase hex chars).
pub fn gen_saml_assertion_id() -> Result<String, CryptoError> {
    gen_prefixed_id("_", &mut SystemRng)
}

/// Generates a SAML assertion identifier (`_` followed by 40 lowercase hex chars) using `rng`.
///
/// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
pub fn gen_saml_assertion_id_with_rng<R: EntropySource + ?Sized>(
    mut rng: &mut R,
) -> Result<String, CryptoError> {
    gen_prefixed_id("_", &mut rng)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_hex_suffix(id: &str, prefix: &str) {
        let suffix = id.strip_prefix(prefix).expect("expected ID prefix");
        assert_eq!(suffix.len(), 40);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn generated_ids_have_valid_prefixes_and_entropy_length() {
        let req = gen_saml_request_id().unwrap();
        let resp = gen_saml_response_id().unwrap();
        let assertion = gen_saml_assertion_id().unwrap();

        assert_hex_suffix(&req, "id-");
        assert_hex_suffix(&resp, "id");
        assert_hex_suffix(&assertion, "_");
    }

    #[test]
    fn generated_ids_are_distinct() {
        assert_ne!(
            gen_saml_request_id().unwrap(),
            gen_saml_request_id().unwrap()
        );
        assert_ne!(
            gen_saml_response_id().unwrap(),
            gen_saml_response_id().unwrap()
        );
        assert_ne!(
            gen_saml_assertion_id().unwrap(),
            gen_saml_assertion_id().unwrap()
        );
    }
}
