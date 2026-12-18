#![no_main]

use libfuzzer_sys::fuzz_target;
use samael_core::cert_encoding::decode_base64_xml_bounded;
use samael_core::ns::{DEFAULT_MAX_XML_BYTES, SAML_ASSERTION_NS, SAML_PROTOCOL_NS};
use samael_core::traits::deserialize_xml_bounded_strict_root;
use samael_metadata::{EntitiesDescriptor, EntityDescriptor};
use samael_schema::{Assertion, AuthnRequest, LogoutRequest, LogoutResponse, Response};

const MAX_BASE64_DECODED_BYTES: usize = 64 * 1024;
const MAX_STRICT_ROOT_BYTES: usize = 64 * 1024;

fuzz_target!(|s: &str| {
    let _ = EntityDescriptor::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = EntitiesDescriptor::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = Response::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = AuthnRequest::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = Assertion::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = LogoutRequest::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = LogoutResponse::from_xml_with_max_bytes(s, DEFAULT_MAX_XML_BYTES);
    let _ = deserialize_xml_bounded_strict_root::<AuthnRequest>(
        s,
        MAX_STRICT_ROOT_BYTES,
        &["AuthnRequest"],
        SAML_PROTOCOL_NS,
    );
    let _ = deserialize_xml_bounded_strict_root::<Assertion>(
        s,
        MAX_STRICT_ROOT_BYTES,
        &["Assertion"],
        SAML_ASSERTION_NS,
    );
    let _ = decode_base64_xml_bounded(s, MAX_BASE64_DECODED_BYTES);
});
