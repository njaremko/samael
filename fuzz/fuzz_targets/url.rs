#![no_main]

use libfuzzer_sys::fuzz_target;
use samael_core::url::{
    percent_decode_form_strict, rfc3986_percent_encode, validate_http_endpoint_url,
    validate_http_url,
};

fuzz_target!(|data: &str| {
    let _ = validate_http_url(data);
    let _ = validate_http_endpoint_url(data);
    let _ = percent_decode_form_strict(data);

    let encoded = rfc3986_percent_encode(data);
    assert_eq!(percent_decode_form_strict(&encoded).as_deref(), Ok(data));
});
