#![no_main]

use libfuzzer_sys::fuzz_target;
use samael_core::cert_encoding::decode_base64_xml_bounded;
use samael_core::ns::DEFAULT_MAX_XML_BYTES;
use samael_metadata::{EntitiesDescriptor, EntityDescriptor};
use samael_schema::{Assertion, AuthnRequest, LogoutRequest, LogoutResponse, Response};

const MAX_BASE64_DECODED_BYTES: usize = 64 * 1024;

fuzz_target!(|s: &str| {
    let _ = EntityDescriptor::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = EntitiesDescriptor::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = Response::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = AuthnRequest::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = Assertion::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = LogoutRequest::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = LogoutResponse::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = decode_base64_xml_bounded(s, MAX_BASE64_DECODED_BYTES);
});
