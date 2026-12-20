#![no_main]

use libfuzzer_sys::fuzz_target;
use samael::SignaturePolicy;
use samael::idp::{Error as IdpError, UnverifiedAuthnRequest};

const MAX_BYTES: usize = 64 * 1024;

fn exercise(req: UnverifiedAuthnRequest<'_>) {
    let parsed = req.unverified_request().clone();
    let issuer = req.unverified_issuer().map(str::to_owned);
    let relay_state = req.unverified_raw_relay_state().map(str::to_owned);
    let is_redirect = req.is_redirect();
    let has_signature = req.has_signature();

    let owned = req.into_owned();
    assert_eq!(owned.unverified_request(), &parsed);
    assert_eq!(owned.unverified_issuer(), issuer.as_deref());
    assert_eq!(owned.unverified_raw_relay_state(), relay_state.as_deref());
    assert_eq!(owned.is_redirect(), is_redirect);
    assert_eq!(owned.has_signature(), has_signature);

    if is_redirect {
        let result = owned.verify_self_signed(&SignaturePolicy::default());
        if has_signature {
            assert!(matches!(
                result,
                Err(IdpError::SelfSignedVerificationRequiresXml)
            ));
        } else {
            assert!(matches!(result, Err(IdpError::NoSignature)));
        }
    }
}

fuzz_target!(|s: &str| {
    if let Ok(req) = UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(s, MAX_BYTES) {
        exercise(req);
    }
    if let Ok(req) = UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(s, MAX_BYTES) {
        exercise(req);
    }
    if let Ok(req) = UnverifiedAuthnRequest::from_post_with_max_bytes(s, MAX_BYTES) {
        exercise(req);
    }
    if let Ok(req) = UnverifiedAuthnRequest::from_xml_with_max_bytes(s, MAX_BYTES) {
        exercise(req);
    }
});
