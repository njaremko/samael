#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use samael_crypto::{Certificate, UrlVerifier};

const IDP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");

static VERIFIER: OnceLock<UrlVerifier> = OnceLock::new();

fuzz_target!(|data: &str| {
    let verifier = VERIFIER.get_or_init(|| {
        let cert = Certificate::from_der(IDP_CERT_DER).expect("valid IdP test certificate DER");
        UrlVerifier::from_certificate(&cert).expect("valid IdP test certificate public key")
    });

    let _ = verifier.verify_request_url(data);
    let _ = verifier.verify_response_url(data);
    let _ = verifier.verify_request_query(data);
    let _ = verifier.verify_response_query(data);
});
