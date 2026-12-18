#![no_main]

use libfuzzer_sys::fuzz_target;
use samael::idp::UnverifiedAuthnRequest;

const MAX_BYTES: usize = 64 * 1024;

fn exercise(req: UnverifiedAuthnRequest<'_>) {
    let _ = req.unverified_issuer();
    let _ = req.unverified_raw_relay_state();
    let _ = req.is_redirect();
    let _ = req.into_owned();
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
});
