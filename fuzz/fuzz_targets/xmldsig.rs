#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use samael_crypto::{
    Certificate, DEFAULT_MAX_SIGNATURES, SignaturePolicy, verify_and_extract_self_signed,
    verify_and_extract_signed, verify_and_extract_signed_or_unsigned_encrypted,
};

const IDP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");

static FIXTURE: OnceLock<([Certificate; 1], SignaturePolicy)> = OnceLock::new();

fuzz_target!(|data: &str| {
    let (certs, policy) = FIXTURE.get_or_init(|| {
        let cert = Certificate::from_der(IDP_CERT_DER).expect("valid IdP test certificate DER");
        ([cert], SignaturePolicy::default())
    });

    let _ = verify_and_extract_signed(data, certs, policy);
    let _ = verify_and_extract_self_signed(data, DEFAULT_MAX_SIGNATURES, policy);
    let _ = verify_and_extract_signed_or_unsigned_encrypted(data, certs, policy);
});
