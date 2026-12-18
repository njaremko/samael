#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use samael_crypto::{
    Certificate, SignaturePolicy, UrlVerifier, extract_redirect_request_query,
    extract_redirect_request_url, verify_redirect_request_parts,
};

const IDP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");
const MAX_REDIRECT_BYTES: usize = 64 * 1024;

static FIXTURE: OnceLock<(UrlVerifier, [Certificate; 1], SignaturePolicy)> = OnceLock::new();

fuzz_target!(|data: &str| {
    let (verifier, certs, policy) = FIXTURE.get_or_init(|| {
        let cert = Certificate::from_der(IDP_CERT_DER).expect("valid IdP test certificate DER");
        let verifier =
            UrlVerifier::from_certificate(&cert).expect("valid IdP test certificate public key");
        (verifier, [cert], SignaturePolicy::default())
    });

    let _ = verifier.verify_request_url(data);
    let _ = verifier.verify_response_url(data);
    let _ = verifier.verify_request_query(data);
    let _ = verifier.verify_response_query(data);

    for parts in [
        extract_redirect_request_url(data, MAX_REDIRECT_BYTES),
        extract_redirect_request_query(data, MAX_REDIRECT_BYTES),
    ]
    .into_iter()
    .flatten()
    {
        if let (Some(sig_alg), Some(signature)) = (parts.sig_alg, parts.signature) {
            let _ = verify_redirect_request_parts(
                data.len(),
                parts.payload,
                parts.relay_state,
                sig_alg,
                signature,
                certs,
                policy,
            );
        }
    }
});
