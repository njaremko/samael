use std::borrow::Cow;
use std::fmt::Write as _;

use base64::{Engine as _, engine::general_purpose};

use samael_core::algorithms::{C14nAlgorithm, DigestAlgorithm, SignatureAlgorithm};
use samael_core::cert_encoding::encode_base64_compact;
use samael_core::ns::{
    DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES,
    MAX_XML_ATTRS_PER_ELEMENT as MAX_ATTRS_PER_ELEMENT, MAX_XML_NS_IN_SCOPE as MAX_XMLNS_IN_SCOPE,
    MAX_XML_NS_PER_ELEMENT as MAX_XMLNS_PER_ELEMENT, MAX_XMLNS_URI_BYTES, SAML_ASSERTION_NS,
    SAML_METADATA_NS, SAML_PROTOCOL_NS, TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N,
    TRANSFORM_EXCL_C14N_WITH_COMMENTS, TRANSFORM_INCL_C14N, XML_DSIG_NS, XML_EXC_C14N_NS,
    XML_NAMESPACE,
};

use crate::error::CryptoError;
use crate::keys::{KeySpec, PrivateKey};
use crate::x509::Certificate;
use crate::{SignaturePolicy, signing};

use super::c14n::{
    BoundedVecSink, C14nBudget, C14nMode, C14nOptions, C14nWorkspace, PrefixList, canonicalize,
};
use super::dom::{
    Node, XmlDoc, parse_xml, parse_xml_or_missing_signature, parse_xml_validate_only,
};
use super::parse::{
    MAX_TOTAL_XML_ATTRS, decode_node_base64_bounded, extract_root_signature_certs,
    is_element_qname, scan_document, unprefixed_attr,
};
use super::{
    VerifyResponseOutcome, sign_xml, verify_and_extract_self_signed, verify_and_extract_signed,
    verify_and_extract_signed_or_unsigned_encrypted, verify_and_extract_signed_with_keys,
};

const RSA_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/idp_private_key.der"
));
const RSA_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/idp_cert.der"
));
const ALT_RSA_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/private.der"
));
const ALT_RSA_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/public.der"
));
const CERT_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/cert.pem"
));
const EC_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/ec_cert.der"
));
const EC_SIGNED_RESPONSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/response_signed_by_idp_ecdsa.xml"
));
#[cfg(feature = "sha1")]
const RSA_SHA1_RESPONSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/response_signed_by_idp_2.xml"
));
const MULTI_SIGNED_RESPONSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/multi_saml_response_signed_2.xml"
));
const XPATH_ATTACK_XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/xpath_transform.xml"
));
const XPOINTER_ATTACK_XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/xpointer_attack_signed.xml"
));
const OBJECT_ATTACK_XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/object_attack_response.xml"
));
const ANCESTOR_ATTACK_XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test_vectors/ancestor_attack_signed.xml"
));

const DIGEST_SHA256: &str = DigestAlgorithm::Sha256.uri();

fn rsa_key() -> PrivateKey {
    PrivateKey::from_rsa_pkcs1_der(RSA_KEY_DER).unwrap()
}

fn rsa_cert() -> Certificate {
    Certificate::from_der(RSA_CERT_DER).unwrap()
}

fn alt_rsa_key() -> PrivateKey {
    PrivateKey::from_rsa_pkcs1_der(ALT_RSA_KEY_DER).unwrap()
}

fn alt_rsa_cert() -> Certificate {
    Certificate::from_der(ALT_RSA_CERT_DER).unwrap()
}

fn ec_cert() -> Certificate {
    Certificate::from_der(EC_CERT_DER).unwrap()
}

fn sig_template(
    ref_uri: &str,
    c14n: &str,
    sig_alg: &str,
    transforms: &[&str],
    digest: &str,
) -> String {
    let transform_xml: String = transforms
        .iter()
        .map(|t| format!(r#"<ds:Transform Algorithm="{t}"/>"#))
        .collect();
    format!(
        r#"<ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{c14n}"/><ds:SignatureMethod Algorithm="{sig_alg}"/><ds:Reference URI="{ref_uri}"><ds:Transforms>{transform_xml}</ds:Transforms><ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"#
    )
}

fn standard_sig_template(ref_uri: &str) -> String {
    sig_template(
        ref_uri,
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DIGEST_SHA256,
    )
}

fn signed_response_xml() -> String {
    let sig = standard_sig_template("#resp1");
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{sig}<saml:Issuer>https://idp.example.com</saml:Issuer></samlp:Response>"#
    );
    sign_xml(&xml, &rsa_key(), &SignaturePolicy::default()).unwrap()
}

fn parse_check(
    xml: &str,
    max_bytes: usize,
    max_nodes: u32,
    max_depth: usize,
) -> Result<(), CryptoError> {
    parse_xml(xml, max_bytes, max_nodes, max_depth)?;
    Ok(())
}

fn c14n_elem_with_ws<'d>(
    doc: &'d XmlDoc<'d>,
    target: Node<'d>,
    mode: C14nMode,
    with_comments: bool,
    prefix_list: &str,
    include_doc_root_misc: bool,
    ws: &mut C14nWorkspace<'d>,
) -> String {
    let prefixes = PrefixList::parse(prefix_list).unwrap();
    let mut budget = C14nBudget::new(1024 * 1024);
    let mut sink = BoundedVecSink::new(doc.input_text().len(), &mut budget);
    let opts = C14nOptions {
        mode,
        with_comments,
        inclusive_prefixes: &prefixes,
        excluded: None,
        include_doc_root_misc,
        max_depth: 128,
        inject_text: None,
    };
    canonicalize(doc, target, &opts, &mut sink, ws).unwrap();
    String::from_utf8(sink.into_vec()).unwrap()
}

fn c14n_elem(
    doc: &XmlDoc<'_>,
    target: Node<'_>,
    mode: C14nMode,
    with_comments: bool,
    prefix_list: &str,
    include_doc_root_misc: bool,
) -> String {
    let mut ws = C14nWorkspace::new();
    c14n_elem_with_ws(
        doc,
        target,
        mode,
        with_comments,
        prefix_list,
        include_doc_root_misc,
        &mut ws,
    )
}

fn c14n_node(
    xml: &str,
    target_id: Option<&str>,
    mode: C14nMode,
    with_comments: bool,
    prefix_list: &str,
    include_doc_root_misc: bool,
) -> String {
    let doc = parse_xml(xml, 1024 * 1024, 100_000, 128).unwrap();
    let target = match target_id {
        Some(id) => doc
            .descendants()
            .find(|n| n.is_element() && unprefixed_attr(*n, "ID") == Some(id))
            .expect("target ID not found"),
        None => doc.root_element(),
    };
    c14n_elem(
        &doc,
        target,
        mode,
        with_comments,
        prefix_list,
        include_doc_root_misc,
    )
}

fn c14n_str(
    xml: &str,
    mode: C14nMode,
    with_comments: bool,
    prefix_list: &str,
    include_doc_root_misc: bool,
) -> String {
    c14n_node(
        xml,
        None,
        mode,
        with_comments,
        prefix_list,
        include_doc_root_misc,
    )
}

fn c14n_by_id(
    xml: &str,
    target_id: &str,
    mode: C14nMode,
    with_comments: bool,
    prefix_list: &str,
) -> String {
    c14n_node(
        xml,
        Some(target_id),
        mode,
        with_comments,
        prefix_list,
        false,
    )
}

#[test]
fn verifies_signed_root_and_signed_assertion_and_dual_signed_response() {
    let policy = SignaturePolicy::default();
    let legacy_policy = SignaturePolicy::default().with_min_rsa_bits(1024);
    let certs = [rsa_cert()];

    let resp = signed_response_xml();
    let verified = verify_and_extract_signed(&resp, &certs, &policy).unwrap();
    assert!(verified.root_was_signed());
    assert_eq!(verified.matched_cert_index(), 0);
    assert_eq!(verified.root_local_name(), "Response");
    assert_eq!(verified.root_namespace(), Some(SAML_PROTOCOL_NS));
    assert!(!verified.has_encrypted_assertion());
    assert!(!verified.has_signed_direct_assertion());
    assert!(verified.xml().contains("resp1"));

    // Case 1 with an unsigned direct-child Assertion still reports `has_signed_direct_assertion() == false`.
    let resp_with_unsigned_assertion_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{sig}<saml:Assertion ID="a1"/></samlp:Response>"#,
        sig = standard_sig_template("#resp1"),
    );
    let resp_with_unsigned_assertion =
        sign_xml(&resp_with_unsigned_assertion_tpl, &rsa_key(), &policy).unwrap();
    let verified_case1_unsigned =
        verify_and_extract_signed(&resp_with_unsigned_assertion, &certs, &policy).unwrap();
    assert!(verified_case1_unsigned.root_was_signed());
    assert!(!verified_case1_unsigned.has_signed_direct_assertion());

    // Verify directly with PublicKey slice.
    let via_keys =
        verify_and_extract_signed_with_keys(&resp, &[rsa_key().public_key()], &policy).unwrap();
    assert_eq!(via_keys.xml(), verified.xml());

    let assertion_sig = standard_sig_template("#assert1");
    let unsigned_resp_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Assertion ID="assert1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{assertion_sig}<saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion></samlp:Response>"#
    );
    // 1024-bit key rejected under default min_rsa_bits = 2048 during sign_xml.
    assert!(matches!(
        sign_xml(&unsigned_resp_template, &alt_rsa_key(), &policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));

    let assertion_signed =
        sign_xml(&unsigned_resp_template, &alt_rsa_key(), &legacy_policy).unwrap();
    let verified_assertion = verify_and_extract_signed(
        &assertion_signed,
        &[rsa_cert(), alt_rsa_cert()],
        &legacy_policy,
    )
    .unwrap();
    assert!(!verified_assertion.root_was_signed());
    assert_eq!(verified_assertion.matched_cert_index(), 1);
    assert_eq!(verified_assertion.root_local_name(), "Assertion");
    assert_eq!(verified_assertion.root_namespace(), Some(SAML_ASSERTION_NS));
    assert!(!verified_assertion.has_encrypted_assertion());
    assert!(verified_assertion.has_signed_direct_assertion());
    assert!(verified_assertion.xml().contains("assert1"));
    assert!(!verified_assertion.xml().contains("samlp:Response"));

    // Dual-signed response: outer Response signature with `rsa_key()` (index 1).
    let resp_sig = standard_sig_template("#resp1");
    let dual_template = assertion_signed.replacen(
        "><saml:Assertion",
        &format!(">{resp_sig}<saml:Assertion"),
        1,
    );
    let dual_signed = sign_xml(&dual_template, &rsa_key(), &legacy_policy).unwrap();
    let verified_dual =
        verify_and_extract_signed(&dual_signed, &[alt_rsa_cert(), rsa_cert()], &legacy_policy)
            .unwrap();
    assert!(verified_dual.root_was_signed());
    assert!(verified_dual.has_signed_direct_assertion());
    assert_eq!(verified_dual.matched_cert_index(), 1);
    assert_eq!(verified_dual.root_local_name(), "Response");
    assert!(verified_dual.into_xml().contains("resp1"));
}

#[test]
fn detects_direct_child_encrypted_assertion_in_saml_namespace_only() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let sig = standard_sig_template("#resp1");

    let with_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{sig}<saml:EncryptedAssertion/></samlp:Response>"#
    );
    let signed_enc = sign_xml(&with_enc, &rsa_key(), &policy).unwrap();
    assert!(
        verify_and_extract_signed(&signed_enc, &certs, &policy)
            .unwrap()
            .has_encrypted_assertion()
    );

    // Also reports `has_encrypted_assertion == true` when `!root_was_signed()`.
    let asig = standard_sig_template("#a1");
    let unsigned_outer_with_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1"><saml:Assertion ID="a1">{asig}</saml:Assertion><saml:EncryptedAssertion/></samlp:Response>"#
    );
    let signed_inner = sign_xml(&unsigned_outer_with_enc, &rsa_key(), &policy).unwrap();
    let verified_inner = verify_and_extract_signed(&signed_inner, &certs, &policy).unwrap();
    assert!(!verified_inner.root_was_signed());
    assert!(verified_inner.has_encrypted_assertion());

    let nested_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{sig}<Wrapper><saml:EncryptedAssertion/></Wrapper></samlp:Response>"#
    );
    let signed_nested = sign_xml(&nested_enc, &rsa_key(), &policy).unwrap();
    assert!(
        !verify_and_extract_signed(&signed_nested, &certs, &policy)
            .unwrap()
            .has_encrypted_assertion()
    );

    let wrong_ns_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:other="urn:example:other" ID="resp1">{sig}<other:EncryptedAssertion/></samlp:Response>"#
    );
    let signed_wrong_ns = sign_xml(&wrong_ns_enc, &rsa_key(), &policy).unwrap();
    assert!(
        !verify_and_extract_signed(&signed_wrong_ns, &certs, &policy)
            .unwrap()
            .has_encrypted_assertion()
    );
}

#[test]
fn rejects_malformed_xml_interior_nul_and_non_utf8_encoding() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    assert!(matches!(
        verify_and_extract_signed(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Unclosed></samlp:Response>"#,
            &certs,
            &policy,
        ),
        Err(CryptoError::InvalidXml(_))
    ));

    // Non-UTF-8 encoding declaration is rejected (with or without leading UTF-8 BOM).
    assert!(matches!(
        parse_check(
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><Root/>"#,
            1024,
            100,
            DEFAULT_MAX_XML_DEPTH,
        ),
        Err(CryptoError::InvalidXml(_))
    ));
    assert!(matches!(
        parse_check(
            "\u{FEFF}<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><Root/>",
            1024,
            100,
            DEFAULT_MAX_XML_DEPTH,
        ),
        Err(CryptoError::InvalidXml(_))
    ));
    assert!(matches!(
        parse_check(
            r#"<?xml version="1.1"?><Root/>"#,
            1024,
            100,
            DEFAULT_MAX_XML_DEPTH,
        ),
        Err(CryptoError::InvalidXml(_))
    ));
    assert!(
        parse_check(
            r#"<?xml version="1.0" encoding="utf-8"?><Root>café</Root>"#,
            1024,
            100,
            DEFAULT_MAX_XML_DEPTH,
        )
        .is_ok()
    );

    // Interior NUL bytes are rejected in both verify and sign.
    assert!(matches!(
        verify_and_extract_signed("<Root>\0</Root>", &certs, &policy),
        Err(CryptoError::InvalidXml(_))
    ));
    assert!(matches!(
        sign_xml("<Root>\0</Root>", &rsa_key(), &policy),
        Err(CryptoError::InvalidXml(_))
    ));
}

#[test]
fn sign_xml_rejects_dtd_duplicate_id_external_uri_and_xslt() {
    let policy = SignaturePolicy::default();
    let key = rsa_key();
    let sig = standard_sig_template("#r1");

    let dtd = format!(
        r#"<!DOCTYPE foo><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&dtd, &key, &policy),
        Err(CryptoError::DtdNotAllowed)
    ));

    let dup_id = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{sig}<Child ID="r1"/></samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&dup_id, &key, &policy),
        Err(CryptoError::DuplicateIdAttribute { .. })
    ));

    let ext_sig = standard_sig_template("file:///etc/passwd");
    let ext = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{ext_sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&ext, &key, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    let xslt_sig = sig_template(
        "#r1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[
            TRANSFORM_ENVELOPED,
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
        ],
        DIGEST_SHA256,
    );
    let xslt = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{xslt_sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&xslt, &key, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
}

#[test]
fn rejects_xslt_xpath_inclusive_c14n_and_invalid_transform_sequences() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    let xslt_sig = sig_template(
        "#resp1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[
            TRANSFORM_ENVELOPED,
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
        ],
        DIGEST_SHA256,
    );
    let xslt_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{xslt_sig}</samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&xslt_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    assert!(matches!(
        verify_and_extract_signed(XPATH_ATTACK_XML, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    let incl_c14n_sig = sig_template(
        "#resp1",
        TRANSFORM_INCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DIGEST_SHA256,
    );
    let incl_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{incl_c14n_sig}</samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&incl_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    for bad_transforms in [
        &[][..],
        &[TRANSFORM_EXCL_C14N][..],
        &[TRANSFORM_EXCL_C14N, TRANSFORM_ENVELOPED][..],
        &[TRANSFORM_ENVELOPED, TRANSFORM_ENVELOPED][..],
        &[
            TRANSFORM_ENVELOPED,
            TRANSFORM_EXCL_C14N,
            TRANSFORM_EXCL_C14N,
        ][..],
    ] {
        let sig = sig_template(
            "#resp1",
            TRANSFORM_EXCL_C14N,
            SignatureAlgorithm::RsaSha256.uri(),
            bad_transforms,
            DIGEST_SHA256,
        );
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{sig}</samlp:Response>"#
        );
        assert!(
            matches!(
                verify_and_extract_signed(&xml, &certs, &policy),
                Err(CryptoError::TransformNotAllowed { .. })
            ),
            "expected TransformNotAllowed for {bad_transforms:?}"
        );
    }

    let no_transforms_xml = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#resp1"><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        verify_and_extract_signed(&no_transforms_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    // Single `enveloped-signature` uses implicit Inclusive C14N (without comments) and retains unused xmlns.
    let single_tf_sig = sig_template(
        "#resp1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED],
        DIGEST_SHA256,
    );
    let single_tf_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:unused="urn:unused" ID="resp1">{single_tf_sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&single_tf_xml, &rsa_key(), &policy),
        Err(CryptoError::TransformNotAllowed { transform }) if transform == TRANSFORM_INCL_C14N
    ));
    let inclusive = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let signed_single = sign_xml(&single_tf_xml, &rsa_key(), &inclusive).unwrap();
    assert!(matches!(
        verify_and_extract_signed(&signed_single, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { transform }) if transform == TRANSFORM_INCL_C14N
    ));
    let verified = verify_and_extract_signed(&signed_single, &certs, &inclusive).unwrap();
    assert!(verified.xml().contains(r#"xmlns:unused="urn:unused""#));
}

#[test]
fn rejects_multiple_references_omitted_uri_and_type_attr() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let rsa_alg = SignatureAlgorithm::RsaSha256.uri();

    let root_sig = standard_sig_template("#resp1");
    let two_ref_child_sig = format!(
        r##"<ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#a1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference><ds:Reference URI="#a1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    );
    let multi_ref_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{root_sig}<saml:Assertion ID="a1">{two_ref_child_sig}</saml:Assertion></samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&multi_ref_xml, &certs, &policy),
        Err(CryptoError::TooManyReferences { actual: 2, max: 1 })
    ));

    let missing_uri_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&missing_uri_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    let typed_ref_xml = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#resp1" Type="http://www.w3.org/2000/09/xmldsig#Object"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&typed_ref_xml, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn rejects_dtd_duplicate_id_xml_id_and_xpointer_and_ignores_namespaced_id() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    for dtd in [
        format!(r#"<!DOCTYPE foo><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"/>"#),
        format!(
            r#"<!DOCTYPE foo SYSTEM "http://example.com/a.dtd"><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"/>"#
        ),
        format!(
            r#"<!DOCTYPE foo PUBLIC "-//X//Y//EN" "http://example.com/a.dtd"><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"/>"#
        ),
        format!(
            r#"<!DOCTYPE foo [<!ENTITY x "y">]><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"/>"#
        ),
        "<a><!DOCTYPE x></a>".to_owned(),
        "<a/><!DOCTYPE x>".to_owned(),
        "<a><!DOCTYPE x [</a>".to_owned(),
        "<!DOCTYPE x><a/>".to_owned(),
    ] {
        assert!(
            matches!(
                verify_and_extract_signed(&dtd, &certs, &policy),
                Err(CryptoError::DtdNotAllowed)
            ),
            "expected DtdNotAllowed for {dtd:?}"
        );
    }

    for dup_xml in [
        format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="dup"><Child ID="dup"/></samlp:Response>"#
        ),
        format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xml:id="dup"><Child ID="dup"/></samlp:Response>"#
        ),
        format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="dup"><Child xml:id="dup"/></samlp:Response>"#
        ),
        format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="dup" xml:id="dup"/>"#),
        format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xml:id="dup"><Child xml:id="dup"/></samlp:Response>"#
        ),
    ] {
        assert!(matches!(
            verify_and_extract_signed(&dup_xml, &certs, &policy),
            Err(CryptoError::DuplicateIdAttribute { .. })
        ));
    }

    assert!(matches!(
        verify_and_extract_signed(
            &format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="element(/1/2)"/>"#),
            &certs,
            &policy
        ),
        Err(CryptoError::InvalidIdAttribute { .. })
    ));
    assert!(matches!(
        verify_and_extract_signed(XPOINTER_ATTACK_XML, &certs, &policy),
        Err(CryptoError::InvalidIdAttribute { .. })
    ));

    let xpointer_sig = standard_sig_template("#xpointer(id('root'))");
    let xpointer_ref_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="root">{xpointer_sig}</samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&xpointer_ref_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    let sig = standard_sig_template("#nsonly");
    let ns_only_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:x="urn:example:x" x:ID="nsonly">{sig}</samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&ns_only_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    let sig_resp = standard_sig_template("#resp1");
    let ns_shadow_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:x="urn:example:x" ID="resp1">{sig_resp}<Child x:ID="resp1"/></samlp:Response>"#
    );
    let ns_shadow_signed = sign_xml(&ns_shadow_template, &rsa_key(), &policy).unwrap();
    assert!(verify_and_extract_signed(&ns_shadow_signed, &certs, &policy).is_ok());
}

#[test]
fn enforces_bounds_and_enveloped_structure_and_rejects_attack_vectors() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let resp = signed_response_xml();

    assert!(matches!(
        verify_and_extract_signed(&resp, &[], &policy),
        Err(CryptoError::EmptyCertificates)
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &certs, &policy.clone().with_max_xml_bytes(10)),
        Err(CryptoError::InputTooLarge { .. })
    ));
    assert!(matches!(
        verify_and_extract_signed("<Root/>", &certs, &policy),
        Err(CryptoError::MissingSignature)
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &certs, &policy.clone().with_max_signatures(0)),
        Err(CryptoError::TooManySignatures { .. })
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &certs, &policy.clone().with_max_xml_depth(2)),
        Err(CryptoError::XmlDepthExceeded { max: 2 })
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &certs, &policy.clone().with_max_xml_nodes(3)),
        Err(CryptoError::TooManyXmlNodes { max: 3 })
    ));
    // Unsigned docs hitting max_xml_nodes still report TooManyXmlNodes (not MissingSignature
    // or total-attribute errors when max_xml_nodes == 0).
    assert!(matches!(
        verify_and_extract_signed(
            "<r><a/><b/><c/></r>",
            &certs,
            &policy.clone().with_max_xml_nodes(2)
        ),
        Err(CryptoError::TooManyXmlNodes { max: 2 })
    ));
    assert!(matches!(
        verify_and_extract_signed(
            "<r a=\"1\"/>",
            &certs,
            &policy.clone().with_max_xml_nodes(0)
        ),
        Err(CryptoError::TooManyXmlNodes { max: 0 })
    ));
    // Unsigned validation (`BUILD_DOM = false`) enforces `max_xml_nodes` identically across
    // non-element nodes (text, comments, PIs, CDATA), with or without `ID`/`xml:id`.
    assert!(matches!(
        verify_and_extract_signed(
            "<r>text<!--comment--><?pi x?><![CDATA[data]]></r>",
            &certs,
            &policy.clone().with_max_xml_nodes(2)
        ),
        Err(CryptoError::TooManyXmlNodes { max: 2 })
    ));
    assert!(matches!(
        verify_and_extract_signed(
            "<r ID=\"r1\">text<!--comment--><?pi x?><![CDATA[data]]></r>",
            &certs,
            &policy.clone().with_max_xml_nodes(2)
        ),
        Err(CryptoError::TooManyXmlNodes { max: 2 })
    ));

    let non_enveloped_sig = standard_sig_template("#a1");
    let non_enveloped = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="r1">{non_enveloped_sig}<saml:Assertion ID="a1"/></samlp:Response>"#
    );
    assert!(matches!(
        verify_and_extract_signed(&non_enveloped, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let wrapped_sig = standard_sig_template("#a1");
    let wrapped_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="r1"><Wrapper><saml:Assertion ID="a1">{wrapped_sig}</saml:Assertion></Wrapper></samlp:Response>"#
    );
    let wrapped_signed = sign_xml(&wrapped_template, &rsa_key(), &policy).unwrap();
    assert!(matches!(
        verify_and_extract_signed(&wrapped_signed, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Nested `<ds:Signature>` inside `<ds:KeyInfo>` is rejected.
    let nested_sig_xml = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:Signature/></ds:KeyInfo></ds:Signature></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        verify_and_extract_signed(&nested_sig_xml, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Existing attack vectors.
    assert!(matches!(
        verify_and_extract_signed(
            OBJECT_ATTACK_XML,
            &certs,
            &policy.clone().with_min_rsa_bits(1024)
        ),
        Err(CryptoError::InvalidSignature)
    ));
    assert!(matches!(
        verify_and_extract_signed(
            ANCESTOR_ATTACK_XML,
            &certs,
            &policy.clone().with_min_rsa_bits(1024)
        ),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn verifies_existing_test_vectors_and_rollover() {
    let rsa_xml = signed_response_xml();
    let default_policy = SignaturePolicy::default();

    assert_eq!(
        verify_and_extract_signed(&rsa_xml, &[ec_cert(), rsa_cert()], &default_policy)
            .unwrap()
            .matched_cert_index(),
        1
    );
    assert_eq!(
        verify_and_extract_signed(&rsa_xml, &[rsa_cert(), ec_cert()], &default_policy)
            .unwrap()
            .matched_cert_index(),
        0
    );

    // Undersized 1024-bit cert is skipped during rollover rather than aborting.
    assert_eq!(
        verify_and_extract_signed(&rsa_xml, &[alt_rsa_cert(), rsa_cert()], &default_policy)
            .unwrap()
            .matched_cert_index(),
        1
    );
    assert!(matches!(
        verify_and_extract_signed(&rsa_xml, &[alt_rsa_cert()], &default_policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));

    // Tampered signed body fails.
    let tampered = rsa_xml.replacen("idp.example.com", "evil.example.com", 1);
    assert!(matches!(
        verify_and_extract_signed(&tampered, &[ec_cert(), rsa_cert()], &default_policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Dual-signed SHA-256 fixture (signed with 1024-bit `private.der` / `cert.pem`).
    let multi_cert = Certificate::from_pem(CERT_PEM).unwrap();
    let multi_verified = verify_and_extract_signed(
        MULTI_SIGNED_RESPONSE,
        &[rsa_cert(), multi_cert],
        &SignaturePolicy::default().with_min_rsa_bits(1024),
    )
    .unwrap();
    assert!(multi_verified.root_was_signed());
    assert_eq!(multi_verified.matched_cert_index(), 1);

    let extracted =
        extract_root_signature_certs(EC_SIGNED_RESPONSE, 1024 * 1024, DEFAULT_MAX_XML_NODES, 8)
            .unwrap();
    assert_eq!(extracted, vec![ec_cert()]);
    assert!(matches!(
        extract_root_signature_certs(EC_SIGNED_RESPONSE, 1024 * 1024, DEFAULT_MAX_XML_NODES, 0),
        Err(CryptoError::TooManyCertificates { actual: 1, max: 0 })
    ));

    #[cfg(feature = "sha1")]
    {
        let ec_policy = SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1);
        assert_eq!(
            verify_and_extract_signed(EC_SIGNED_RESPONSE, &[rsa_cert(), ec_cert()], &ec_policy)
                .unwrap()
                .matched_cert_index(),
            1
        );
        assert_eq!(
            verify_and_extract_signed(EC_SIGNED_RESPONSE, &[ec_cert(), rsa_cert()], &ec_policy)
                .unwrap()
                .matched_cert_index(),
            0
        );

        let sha1_rsa_policy = SignaturePolicy::default()
            .allow_signature_algorithm(SignatureAlgorithm::RsaSha1)
            .allow_digest_algorithm(DigestAlgorithm::Sha1)
            .with_min_rsa_bits(1024);
        assert!(
            verify_and_extract_signed(RSA_SHA1_RESPONSE, &[alt_rsa_cert()], &sha1_rsa_policy)
                .is_ok()
        );
    }

    #[cfg(not(feature = "sha1"))]
    {
        let sha1_opt_in = SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1);
        assert!(matches!(
            verify_and_extract_signed(EC_SIGNED_RESPONSE, &[ec_cert()], &sha1_opt_in),
            Err(CryptoError::DigestAlgorithmNotAllowed { .. })
        ));
    }
}

#[test]
fn w3c_c14n_and_exc_c14n_vectors_and_boundaries() {
    // W3C C14N 1.0 §3.1: PIs, comments, outside-root `\n`, XML decl omitted.
    let s31 = "<?xml version=\"1.0\"?>\n\n<?pi1   val?>\n<!-- c1 -->\n<doc>Hello</doc><!-- c2 -->\n<?pi2?>\n";
    assert_eq!(
        c14n_str(s31, C14nMode::Inclusive, false, "", true),
        "<?pi1 val?>\n<doc>Hello</doc>\n<?pi2?>"
    );
    assert_eq!(
        c14n_str(s31, C14nMode::Inclusive, true, "", true),
        "<?pi1 val?>\n<!-- c1 -->\n<doc>Hello</doc>\n<!-- c2 -->\n<?pi2?>"
    );
    // `include_doc_root_misc = false` (URI="#id") omits outside-root PIs/comments.
    assert_eq!(
        c14n_str(s31, C14nMode::Inclusive, true, "", false),
        "<doc>Hello</doc>"
    );

    // W3C C14N 1.0 §3.3: sorting of namespaces and attributes, empty tags expanded.
    let s33 = r#"<doc xmlns:b="http://b" xmlns="http://default" xmlns:a="http://a"><e b:k="1" a:k="2" z="3" a="4" b:a="5"/></doc>"#;
    assert_eq!(
        c14n_str(s33, C14nMode::Inclusive, false, "", false),
        r#"<doc xmlns="http://default" xmlns:a="http://a" xmlns:b="http://b"><e a="4" z="3" a:k="2" b:a="5" b:k="1"></e></doc>"#
    );

    // W3C C14N 1.0 §3.4: escaping & normalization (including `\r\n` in comments and PIs).
    let s34 = "<doc a=\"a&amp;b&lt;c&gt;&quot;d'e&#x9;&#xA;&#xD;\">a&amp;b&lt;c>d&#xD;<!--x\r\ny\rz--><?p a\r\nb?><?q?></doc>";
    assert_eq!(
        c14n_str(s34, C14nMode::Inclusive, true, "", false),
        "<doc a=\"a&amp;b&lt;c>&quot;d'e&#x9;&#xA;&#xD;\">a&amp;b&lt;c&gt;d&#xD;<!--x\ny\nz--><?p a\nb?><?q?></doc>"
    );

    // Aliased prefixes keep their exact source prefix (not `lookup_prefix`).
    let aliased = r#"<a xmlns:p="urn:u" xmlns:q="urn:u"><q:b p:k="1"/></a>"#;
    assert_eq!(
        c14n_str(aliased, C14nMode::Exclusive, false, "", false),
        r#"<a><q:b xmlns:p="urn:u" xmlns:q="urn:u" p:k="1"></q:b></a>"#
    );

    // Classic Exc-C14N `xmlns=""` deferral with and without `#default`.
    let deferral = r#"<a xmlns="urn:u" xmlns:p="urn:v"><p:b xmlns=""><c/></p:b></a>"#;
    assert_eq!(
        c14n_str(deferral, C14nMode::Exclusive, false, "", false),
        r#"<a xmlns="urn:u"><p:b xmlns:p="urn:v"><c xmlns=""></c></p:b></a>"#
    );
    assert_eq!(
        c14n_str(deferral, C14nMode::Exclusive, false, "#default", false),
        r#"<a xmlns="urn:u"><p:b xmlns="" xmlns:p="urn:v"><c></c></p:b></a>"#
    );

    // Inclusive C14N inherits all `xml:*` (incl. `xml:id`, verbatim `xml:base`, empty `xml:lang=""`).
    let xml_inherit = r#"<a xml:lang="en" xml:space="preserve" xml:base="http://ex.com/a/" xml:id="root"><b xml:lang=""><c ID="target"/></b></a>"#;
    assert_eq!(
        c14n_by_id(xml_inherit, "target", C14nMode::Inclusive, false, ""),
        r#"<c ID="target" xml:base="http://ex.com/a/" xml:id="root" xml:lang="" xml:space="preserve"></c>"#
    );
    assert_eq!(
        c14n_by_id(xml_inherit, "target", C14nMode::Exclusive, false, ""),
        r#"<c ID="target"></c>"#
    );

    // `PrefixList` cap of 256 counted before `dedup()`.
    let ok_256 = vec!["a"; 256].join(" ");
    assert_eq!(PrefixList::parse(&ok_256).unwrap().as_slice(), &["a"]);
    let bad_257 = vec!["a"; 257].join(" ");
    assert!(matches!(
        PrefixList::parse(&bad_257),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn exc_c14n_merlin_one_xml_space_and_prefix_list() {
    // Mirrors W3C `merlin-exc-c14n-one`: `PrefixList="bar #default"` pulls `xmlns` and `xmlns:bar`
    // onto the apex across omitted ancestors without inheriting `xml:space="preserve"` or unused
    // `xmlns:baz`; Inclusive C14N inherits all in-scope namespaces and `xml:space`.
    let merlin = r#"<doc xmlns="http://example.org/default" xmlns:bar="http://example.org/bar" xmlns:baz="http://example.org/baz" xml:space="preserve"><mid xmlns:foo="http://example.org/foo"><foo:target ID="target"><baz:inner/></foo:target></mid></doc>"#;
    assert_eq!(
        c14n_by_id(merlin, "target", C14nMode::Exclusive, false, "bar #default"),
        r#"<foo:target xmlns="http://example.org/default" xmlns:bar="http://example.org/bar" xmlns:foo="http://example.org/foo" ID="target"><baz:inner xmlns:baz="http://example.org/baz"></baz:inner></foo:target>"#
    );
    assert_eq!(
        c14n_by_id(merlin, "target", C14nMode::Exclusive, false, ""),
        r#"<foo:target xmlns:foo="http://example.org/foo" ID="target"><baz:inner xmlns:baz="http://example.org/baz"></baz:inner></foo:target>"#
    );
    assert_eq!(
        c14n_by_id(merlin, "target", C14nMode::Inclusive, false, ""),
        r#"<foo:target xmlns="http://example.org/default" xmlns:bar="http://example.org/bar" xmlns:baz="http://example.org/baz" xmlns:foo="http://example.org/foo" ID="target" xml:space="preserve"><baz:inner></baz:inner></foo:target>"#
    );

    // An intermediate `xmlns=""` clears the default namespace so `#default` does not re-emit it.
    let merlin_undecl = r#"<doc xmlns="http://example.org/default" xmlns:bar="http://example.org/bar"><mid xmlns="" xml:space="preserve"><bar:target ID="target"><plain/></bar:target></mid></doc>"#;
    assert_eq!(
        c14n_by_id(
            merlin_undecl,
            "target",
            C14nMode::Exclusive,
            false,
            "bar #default"
        ),
        r#"<bar:target xmlns:bar="http://example.org/bar" ID="target"><plain></plain></bar:target>"#
    );
}

#[test]
fn namespace_amplification_bomb_and_template_edge_cases() {
    let policy = SignaturePolicy::default();
    let key = rsa_key();
    let certs = [rsa_cert()];

    // Exc-C14N namespace-repetition amplification bomb bounded by `max_canonical_bytes`.
    let big_uri = format!("urn:{}", "x".repeat(500));
    let mut bomb = format!(r#"<r xmlns:a="{big_uri}">"#);
    for _ in 0..100 {
        bomb.push_str("<a:x/>");
    }
    bomb.push_str("</r>");
    let doc = parse_xml(&bomb, 1024 * 1024, 10_000, 128).unwrap();
    let empty_prefixes = PrefixList::empty();
    let mut budget = C14nBudget::new(4096);
    let mut sink = BoundedVecSink::new(bomb.len(), &mut budget);
    let opts = C14nOptions {
        mode: C14nMode::Exclusive,
        with_comments: false,
        inclusive_prefixes: &empty_prefixes,
        excluded: None,
        include_doc_root_misc: false,
        max_depth: 128,
        inject_text: None,
    };
    let mut ws = C14nWorkspace::new();
    assert!(matches!(
        canonicalize(&doc, doc.root_element(), &opts, &mut sink, &mut ws),
        Err(CryptoError::CanonicalOutputTooLarge { max: 4096 })
    ));

    // `>` inside attribute value on `<ds:DigestValue>` / `<ds:SignatureValue>` splices cleanly.
    let attr_gt = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N_WITH_COMMENTS}"><ec:InclusiveNamespaces xmlns:ec="{XML_EXC_C14N_NS}" PrefixList="#default samlp"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue data-x="a>b" /></ds:Reference></ds:SignedInfo><ds:SignatureValue Id="sv1" data-y="c>d">   </ds:SignatureValue></ds:Signature><!-- stripped --></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    let signed_gt = sign_xml(&attr_gt, &key, &policy).unwrap();
    let verified_gt = verify_and_extract_signed(&signed_gt, &certs, &policy).unwrap();
    assert!(!verified_gt.xml().contains("stripped"));

    // Comment-split `<ds:DigestValue>` still verifies.
    let split_dv = signed_gt.replacen(
        "<ds:DigestValue data-x=\"a>b\">",
        "<ds:DigestValue data-x=\"a>b\"><!--c-->",
        1,
    );
    assert!(verify_and_extract_signed(&split_dv, &certs, &policy).is_ok());

    // Half-filled signature template is rejected by `sign_xml`.
    let half_filled = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        sign_xml(&half_filled, &key, &policy),
        Err(CryptoError::InvalidSignatureTemplate(_))
    ));

    // Comment inside empty template slot is rejected by `sign_xml`.
    let comment_slot = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue><!--x--></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        sign_xml(&comment_slot, &key, &policy),
        Err(CryptoError::InvalidSignatureTemplate(_))
    ));

    // Non-whitespace text inside structural container is rejected.
    let garbage_si = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo>junk<ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##,
        SignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        verify_and_extract_signed(&garbage_si, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Opt-in Inclusive C14N and `URI=""` vs `URI="#r1"` outside-root PI handling.
    let incl_policy =
        SignaturePolicy::default().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let empty_uri_sig = sig_template(
        "",
        TRANSFORM_INCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_INCL_C14N],
        DIGEST_SHA256,
    );
    let empty_uri_xml = format!(r#"<?pi-before?><Root ID="r1">{empty_uri_sig}</Root><?pi-after?>"#);
    let signed_empty_uri = sign_xml(&empty_uri_xml, &key, &incl_policy).unwrap();
    let verified_empty_uri =
        verify_and_extract_signed(&signed_empty_uri, &certs, &incl_policy).unwrap();
    assert!(verified_empty_uri.xml().starts_with("<?pi-before?>\n"));
    assert!(verified_empty_uri.xml().ends_with("\n<?pi-after?>"));

    let id_uri_xml = format!(
        r#"<?pi-before?><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{}</samlp:Response><?pi-after?>"#,
        standard_sig_template("#r1")
    );
    let signed_id_uri = sign_xml(&id_uri_xml, &key, &policy).unwrap();
    let verified_id_uri = verify_and_extract_signed(&signed_id_uri, &certs, &policy).unwrap();
    assert!(!verified_id_uri.xml().contains("pi-before"));
    assert!(!verified_id_uri.xml().contains("pi-after"));
}

#[test]
fn ecdsa_accepts_both_low_s_and_high_s_signatures() {
    fn flip_p256_s(sig: &[u8]) -> Vec<u8> {
        // NIST P-256 curve order n.
        const P256_N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let mut flipped = sig.to_vec();
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let diff = u16::from(P256_N[i])
                .wrapping_sub(u16::from(sig[32 + i]))
                .wrapping_sub(borrow);
            flipped[32 + i] = diff as u8;
            borrow = (diff >> 15) & 1;
        }
        flipped
    }

    let key = PrivateKey::generate(KeySpec::EcP256).unwrap();
    let pub_key = key.public_key();
    let msg = b"saml-high-s-interop-test";
    let sig = signing::sign(&key, SignatureAlgorithm::EcdsaSha256, msg).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(signing::verify(&pub_key, SignatureAlgorithm::EcdsaSha256, msg, &sig).unwrap());

    let flipped = flip_p256_s(&sig);
    assert_ne!(&flipped[32..], &sig[32..]);
    assert!(signing::verify(&pub_key, SignatureAlgorithm::EcdsaSha256, msg, &flipped).unwrap());

    // Also verify flipped high-S signature embedded in XMLDSig `<ds:SignatureValue>`.
    let tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{}</samlp:Response>"#,
        sig_template(
            "#r1",
            TRANSFORM_EXCL_C14N,
            SignatureAlgorithm::EcdsaSha256.uri(),
            &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
            DIGEST_SHA256,
        )
    );
    let signed = sign_xml(&tpl, &key, &SignaturePolicy::default()).unwrap();
    let start = signed.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
    let end = signed[start..].find("</ds:SignatureValue>").unwrap() + start;
    let raw = general_purpose::STANDARD
        .decode(&signed[start..end])
        .unwrap();
    let flipped_xml_sig = flip_p256_s(&raw);
    let mutated = format!(
        "{}{}{}",
        &signed[..start],
        encode_base64_compact(&flipped_xml_sig),
        &signed[end..]
    );
    verify_and_extract_signed_with_keys(&mutated, &[pub_key], &SignaturePolicy::default()).unwrap();
}

#[test]
fn prescan_rejects_xmlns_expansion_in_scope_and_attr_dos() {
    let default_nodes = DEFAULT_MAX_XML_NODES;

    // With per-element literal `own_ns` (no copied inherited namespace tables), 5 nested
    // ancestors * 100 xmlns + 2,200 `<x xmlns:q="urn:b"/>` leaves stays linear and succeeds cleanly
    // within `MAX_XMLNS_IN_SCOPE` (501 <= 1024) and `MAX_TOTAL_XML_ATTRS` (2,700 <= 65,536).
    let mut expanded = String::with_capacity(48 * 1024);
    for depth in 0..5 {
        let _ = write!(&mut expanded, "<n{depth}");
        for k in 0..100 {
            let _ = write!(&mut expanded, " xmlns:p{depth}_{k}=\"urn:ns\"");
        }
        expanded.push('>');
    }
    for _ in 0..2_200 {
        expanded.push_str("<x xmlns:q=\"urn:b\"/>");
    }
    for depth in (0..5).rev() {
        let _ = write!(&mut expanded, "</n{depth}>");
    }
    assert!(
        parse_check(
            &expanded,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );

    // R4-M1: per-element xmlns cap (`MAX_XMLNS_PER_ELEMENT` accepted, `+ 1` rejected).
    let mut at_elem_ns_cap = String::from("<r");
    for i in 0..MAX_XMLNS_PER_ELEMENT {
        let _ = write!(&mut at_elem_ns_cap, " xmlns:p{i}=\"urn:n\"");
    }
    let ok_elem_ns = format!("{at_elem_ns_cap}/>");
    assert!(
        parse_check(
            &ok_elem_ns,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH,
        )
        .is_ok()
    );
    let over_elem_ns = format!("{at_elem_ns_cap} xmlns:extra=\"urn:e\"/>");
    assert!(matches!(
        parse_check(
            &over_elem_ns,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH,
        ),
        Err(CryptoError::InvalidXml(_))
    ));

    // H1: in-scope xmlns cap (`MAX_XMLNS_IN_SCOPE` accepted across nested elements, `+ 1` rejected).
    let mut at_ns_cap = String::new();
    let levels = MAX_XMLNS_IN_SCOPE.div_ceil(MAX_XMLNS_PER_ELEMENT);
    for level in 0..levels {
        let _ = write!(&mut at_ns_cap, "<n{level}");
        let start = level * MAX_XMLNS_PER_ELEMENT;
        let end = (start + MAX_XMLNS_PER_ELEMENT).min(MAX_XMLNS_IN_SCOPE);
        for i in start..end {
            let _ = write!(&mut at_ns_cap, " xmlns:p{i}=\"urn:n\"");
        }
        at_ns_cap.push('>');
    }
    at_ns_cap.push_str("<leaf/>");
    for level in (0..levels).rev() {
        let _ = write!(&mut at_ns_cap, "</n{level}>");
    }
    assert!(
        parse_check(
            &at_ns_cap,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );

    let over_ns_cap = at_ns_cap.replacen("<leaf/>", "<leaf xmlns:extra=\"urn:e\"/>", 1);
    assert!(matches!(
        parse_check(
            &over_ns_cap,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        ),
        Err(CryptoError::InvalidXml(_))
    ));

    // M5: per-element attribute cap (`MAX_ATTRS_PER_ELEMENT` accepted, `+ 1` rejected).
    let mut at_attr_cap = String::from("<r");
    for i in 0..MAX_ATTRS_PER_ELEMENT {
        let _ = write!(&mut at_attr_cap, " a{i}=\"1\"");
    }
    let ok_attrs = format!("{at_attr_cap}/>");
    assert!(
        parse_check(
            &ok_attrs,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );

    let over_attrs = format!("{at_attr_cap} extra=\"1\"/>");
    assert!(matches!(
        parse_check(
            &over_attrs,
            4 * 1024 * 1024,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        ),
        Err(CryptoError::InvalidXml(_))
    ));
}

#[test]
fn c14n_skips_xmlns_free_leaves_and_tracks_real_xmlns_decls() {
    let policy = SignaturePolicy::default();
    let sig = standard_sig_template("#r1");

    // H2: 500 unused xmlns bindings split across two nested elements + 10,000 `<x/>` leaves, plus
    // a decoy attribute value containing `xmlns` and a real nested `xmlns:k` declaration (plus
    // default undeclaration).
    let mut xml = format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}""#);
    for i in 0..250 {
        let _ = write!(&mut xml, " xmlns:u{i}=\"urn:u:{i}\"");
    }
    xml.push_str(r#" ID="r1">"#);
    xml.push_str(&sig);
    xml.push_str("<w");
    for i in 250..500 {
        let _ = write!(&mut xml, " xmlns:u{i}=\"urn:u:{i}\"");
    }
    xml.push('>');
    xml.push_str(r#"<x a="xmlns" b='xmlns:fake="urn:f"'/>"#);
    xml.push_str(r#"<x xmlns:k="urn:k"><k:y/></x>"#);
    xml.push_str(r#"<x xmlns="urn:d"><y xmlns=""/></x>"#);
    for _ in 0..10_000 {
        xml.push_str("<x/>");
    }
    xml.push_str("</w></samlp:Response>");

    let signed = sign_xml(&xml, &rsa_key(), &policy).unwrap();
    let verified = verify_and_extract_signed(&signed, &[rsa_cert()], &policy).unwrap();
    assert!(
        verified
            .xml()
            .contains(r#"<x a="xmlns" b="xmlns:fake=&quot;urn:f&quot;"></x>"#)
    );
    assert!(
        verified
            .xml()
            .contains(r#"<x><k:y xmlns:k="urn:k"></k:y></x>"#)
    );
    assert!(
        verified
            .xml()
            .contains(r#"<x xmlns="urn:d"><y xmlns=""></y></x>"#)
    );
    assert!(!verified.xml().contains("xmlns:u0"));
    assert!(!verified.xml().contains("xmlns:u250"));
    assert!(!verified.xml().contains(r#"xmlns:fake="urn:f""#));
}

#[test]
fn extract_root_signature_certs_counts_before_decode_and_enforces_nodes() {
    let xml = format!(
        r#"<r><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>!!!not-base64!!!</ds:X509Certificate><ds:X509Certificate>AAAA</ds:X509Certificate><ds:X509Certificate>BBBB</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></r>"#
    );
    // Count check must fire before base64 decoding cert #0.
    assert!(matches!(
        extract_root_signature_certs(&xml, 1024 * 1024, DEFAULT_MAX_XML_NODES, 2),
        Err(CryptoError::TooManyCertificates { actual: 3, max: 2 })
    ));
    assert!(matches!(
        extract_root_signature_certs(&xml, 1024 * 1024, DEFAULT_MAX_XML_NODES, 3),
        Err(CryptoError::InvalidCertificate { .. })
    ));
    assert!(matches!(
        extract_root_signature_certs(&xml, 1024 * 1024, 3, 8),
        Err(CryptoError::TooManyXmlNodes { max: 3 })
    ));
}

#[test]
fn rejects_empty_prefixed_xmlns_and_xmlns_prefix_binding() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let key = rsa_key();

    for bad in [
        r#"<r xmlns:p=""/>"#,
        r#"<r><c xmlns:p=""/></r>"#,
        r#"<r xmlns:xmlns="urn:foo"/>"#,
        r#"<r><c xmlns:xmlns="urn:foo"/></r>"#,
        r#"<a b:xmlns="x"/>"#,
        r#"<r><c x:xmlns="urn:a"/></r>"#,
    ] {
        assert!(
            matches!(
                verify_and_extract_signed(bad, &certs, &policy),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml in verify for {bad}"
        );
        assert!(
            matches!(
                sign_xml(bad, &key, &policy),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml in sign for {bad}"
        );
        assert!(
            matches!(
                extract_root_signature_certs(bad, 1024 * 1024, DEFAULT_MAX_XML_NODES, 8),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml in extract_root_signature_certs for {bad}"
        );
    }

    // The default namespace can be reset. A bound `p:xmlns` is an ordinary attribute,
    // so its value is not subject to the absolute namespace URI requirement.
    for unsigned in [
        r#"<r xmlns="urn:a"><c xmlns=""/></r>"#,
        r#"<r xmlns:p="urn:p" p:xmlns="1"/>"#,
    ] {
        assert!(matches!(
            verify_and_extract_signed(unsigned, &certs, &policy),
            Err(CryptoError::MissingSignature)
        ));
        assert!(matches!(
            sign_xml(unsigned, &key, &policy),
            Err(CryptoError::MissingSignature)
        ));
        assert!(matches!(
            extract_root_signature_certs(unsigned, 1024 * 1024, DEFAULT_MAX_XML_NODES, 8),
            Err(CryptoError::MissingSignature)
        ));
    }
}

#[test]
fn normalizes_bare_cr_adjacent_to_references_and_preserves_char_ref() {
    assert_eq!(
        c14n_str("<doc>a\r&amp;</doc>", C14nMode::Inclusive, false, "", false),
        "<doc>a\n&amp;</doc>"
    );
    assert_eq!(
        c14n_str("<doc>&amp;\r</doc>", C14nMode::Inclusive, false, "", false),
        "<doc>&amp;\n</doc>"
    );
    assert_eq!(
        c14n_str("<doc>&#xD;\r</doc>", C14nMode::Inclusive, false, "", false),
        "<doc>&#xD;\n</doc>"
    );
    assert_eq!(
        c14n_str(
            "<doc>&#xD;\r\n</doc>",
            C14nMode::Inclusive,
            false,
            "",
            false
        ),
        "<doc>&#xD;\n</doc>"
    );

    // Round-trip `sign_xml` + `verify_and_extract_signed` with leading BOM and bare `\r`.
    let policy = SignaturePolicy::default();
    let sig = standard_sig_template("#r1");
    let raw = format!(
        "\u{FEFF}<samlp:Response xmlns:samlp=\"{SAML_PROTOCOL_NS}\" xmlns:saml=\"{SAML_ASSERTION_NS}\" ID=\"r1\">{sig}<saml:Issuer>a\r&amp;|&amp;\r|&#xD;\r</saml:Issuer></samlp:Response>"
    );
    let signed = sign_xml(&raw, &rsa_key(), &policy).unwrap();
    assert!(!signed.starts_with('\u{FEFF}'));
    assert!(signed.contains("a\r&amp;|&amp;\r|&#xD;\r"));
    let verified = verify_and_extract_signed(&signed, &[rsa_cert()], &policy).unwrap();
    let expected_issuer = format!(
        "<saml:Issuer xmlns:saml=\"{SAML_ASSERTION_NS}\">a\n&amp;|&amp;\n|&#xD;\n</saml:Issuer>"
    );
    assert!(
        verified.xml().contains(&expected_issuer),
        "unexpected canonical XML: {}",
        verified.xml()
    );
}

#[test]
fn sign_xml_rejects_duplicate_target() {
    let policy = SignaturePolicy::default();
    let key = rsa_key();
    let filled = signed_response_xml();
    let extra = standard_sig_template("#resp1");

    let filled_then_empty = filled.replacen("<saml:Issuer>", &format!("{extra}<saml:Issuer>"), 1);
    assert!(matches!(
        sign_xml(&filled_then_empty, &key, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let empty_then_filled = filled.replacen("<ds:Signature ", &format!("{extra}<ds:Signature "), 1);
    assert!(matches!(
        sign_xml(&empty_then_filled, &key, &policy),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn signs_innermost_first_and_pins_all_embedded_signatures_to_root_signer() {
    let policy = SignaturePolicy::default().with_min_rsa_bits(1024);
    let outer = standard_sig_template("#r").replace("</ds:Signature>", &format!(
        "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        alt_rsa_cert().to_base64(), rsa_cert().to_base64()));
    let inner = standard_sig_template("#a");
    let root = format!(
        r#"<p:Response xmlns:p="{SAML_PROTOCOL_NS}" xmlns:s="{SAML_ASSERTION_NS}" ID="r">"#
    );
    let assertion = format!(r#"<s:Assertion ID="a">{inner}</s:Assertion>"#);
    let xml = format!("{root}{outer}{assertion}</p:Response>");
    let first = sign_xml(&xml, &rsa_key(), &policy).unwrap();
    assert!(first.contains(&outer));
    assert!(!first.contains(&inner));
    let both = sign_xml(&first, &rsa_key(), &policy).unwrap();
    let (verified, cert) = verify_and_extract_self_signed(&both, 2, &policy).unwrap();
    assert!(verified.root_was_signed() && verified.has_signed_direct_assertion());
    assert_eq!(verified.matched_cert_index(), 0);
    assert_eq!(cert, rsa_cert());

    // A root signature later in document order still determines the signer.
    let reversed = format!("{root}{assertion}{outer}</p:Response>");
    let first = sign_xml(&reversed, &alt_rsa_key(), &policy).unwrap();
    let mixed = sign_xml(&first, &rsa_key(), &policy).unwrap();
    verify_and_extract_signed(&mixed, &[alt_rsa_cert(), rsa_cert()], &policy).unwrap();
    assert!(matches!(
        verify_and_extract_self_signed(&mixed, 2, &policy),
        Err(CryptoError::InvalidSignature)
    ));
    let filled_outer = mixed.split_once("</s:Assertion>").unwrap().1;
    let blocked = format!("{root}{assertion}{filled_outer}");
    assert!(matches!(
        sign_xml(&blocked, &rsa_key(), &policy),
        Err(CryptoError::InvalidSignatureTemplate(_))
    ));
}

#[test]
fn same_depth_templates_keep_document_order_across_wide_siblings() {
    let first = standard_sig_template("#first");
    let second = standard_sig_template("#second");
    let wide = "<n/>".repeat(4096);
    let xml = format!(r#"<root><a ID="first">{wide}{first}</a><b ID="second">{second}</b></root>"#);
    let signed = sign_xml(&xml, &rsa_key(), &SignaturePolicy::default()).unwrap();
    assert!(!signed.contains(&first));
    assert!(signed.contains(&second));
}

#[test]
fn saml_messages_assertions_and_metadata_require_id_references() {
    let policy = SignaturePolicy::default();
    for (ns, name) in [
        (SAML_PROTOCOL_NS, "Response"),
        (SAML_PROTOCOL_NS, "AuthnRequest"),
        (SAML_ASSERTION_NS, "Assertion"),
        (SAML_METADATA_NS, "EntityDescriptor"),
        (SAML_METADATA_NS, "EntitiesDescriptor"),
    ] {
        let xml = format!(
            r#"<{name} xmlns="{ns}" ID="t">{}</{name}>"#,
            standard_sig_template("")
        );
        assert!(
            matches!(sign_xml(&xml, &rsa_key(), &policy), Err(CryptoError::InvalidReferenceUri { uri }) if uri.is_empty())
        );
        assert!(
            matches!(verify_and_extract_signed(&xml, &[rsa_cert()], &policy), Err(CryptoError::InvalidReferenceUri { uri }) if uri.is_empty())
        );
    }
}

#[test]
fn namespace_declarations_require_absolute_uris_except_default_reset() {
    for uri in [
        "relative",
        "../a",
        "/a:b",
        "//example.org",
        ":empty",
        "1a:b",
        "a_b:c",
        "é:x",
    ] {
        for attr in ["xmlns", "xmlns:p"] {
            let xml = format!(r#"<r {attr}="{uri}"/>"#);
            assert!(matches!(
                parse_check(&xml, 1024, 64, 8),
                Err(CryptoError::InvalidXml(_))
            ));
            assert!(matches!(
                parse_xml_validate_only(&xml, 1024, 64, 8),
                Err(CryptoError::InvalidXml(_))
            ));
        }
    }
    for uri in [
        "",
        "urn:ok",
        "http://a",
        "https://b",
        "A+0.z-:a",
        "urn&#58;normalized",
    ] {
        parse_check(&format!(r#"<r xmlns="{uri}"/>"#), 1024, 64, 8).unwrap();
    }
}

#[test]
fn prescan_rejects_leading_colon_names_and_unclosed_tag_floods() {
    let default_nodes = DEFAULT_MAX_XML_NODES;
    let default_bytes = 4 * 1024 * 1024;

    // R2-H1: leading-colon element, attribute, and close tag names rejected immediately.
    let mut amp = String::from("<r");
    for i in 0..100 {
        let _ = write!(&mut amp, " xmlns:p{i}=\"urn:u\"");
    }
    amp.push('>');
    for _ in 0..200 {
        amp.push_str("<c :xmlns=\"urn:u\"/>");
    }
    amp.push_str("</r>");

    for bad in [
        r#"<c :xmlns="u"/>"#,
        amp.as_str(),
        r#"<e :ID="x"/>"#,
        "<:foo/>",
        "<foo></:foo>",
        "<:foo></foo>",
    ] {
        assert!(
            matches!(
                parse_check(bad, default_bytes, default_nodes, DEFAULT_MAX_XML_DEPTH),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected immediate InvalidXml in parse_check for {bad}"
        );
    }

    // R2-H2: unclosed start tags exceeding MAX_XMLNS_IN_SCOPE or MAX_ATTRS_PER_ELEMENT.
    let mut ns_flood = String::from("<r");
    for i in 0..=MAX_XMLNS_IN_SCOPE {
        let _ = write!(&mut ns_flood, " xmlns:p{i}=\"urn:u\"");
    }
    let ns_flood_trailing = format!("{ns_flood} x=\"");
    for bad in [ns_flood.as_str(), ns_flood_trailing.as_str()] {
        assert!(matches!(
            parse_check(bad, default_bytes, default_nodes, DEFAULT_MAX_XML_DEPTH),
            Err(CryptoError::InvalidXml(_))
        ));
    }

    let mut attr_flood = String::from("<r");
    for i in 0..=MAX_ATTRS_PER_ELEMENT {
        let _ = write!(&mut attr_flood, " a{i}=\"1\"");
    }
    let attr_flood_trailing = format!("{attr_flood} x=\"");
    let mut attr_exact = String::from("<r");
    for i in 0..MAX_ATTRS_PER_ELEMENT {
        let _ = write!(&mut attr_exact, " a{i}=\"1\"");
    }
    let attr_exact_trailing = format!("{attr_exact} x=\"");
    for bad in [
        attr_flood.as_str(),
        attr_flood_trailing.as_str(),
        attr_exact_trailing.as_str(),
    ] {
        assert!(matches!(
            parse_check(bad, default_bytes, default_nodes, DEFAULT_MAX_XML_DEPTH),
            Err(CryptoError::InvalidXml(_))
        ));
    }
}

#[test]
fn parser_enforces_xmlns_uri_len_and_depth_without_quadratic_bombs() {
    let default_nodes = DEFAULT_MAX_XML_NODES;
    let default_bytes = 4 * 1024 * 1024;

    // Single `xmlns` URI length bound.
    let ok_uri = format!("urn:{}", "a".repeat(MAX_XMLNS_URI_BYTES - 4));
    let too_long_uri = format!("{ok_uri}a");
    assert!(
        parse_check(
            &format!(r#"<r xmlns:p="{ok_uri}"/>"#),
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH,
        )
        .is_ok()
    );
    for bad in [
        format!(r#"<r xmlns="{too_long_uri}"/>"#),
        format!(r#"<r xmlns:p="{too_long_uri}"/>"#),
    ] {
        assert!(matches!(
            parse_check(&bad, default_bytes, default_nodes, DEFAULT_MAX_XML_DEPTH),
            Err(CryptoError::InvalidXml(_))
        ));
    }

    // Many distinct and repeated sibling `xmlns` bindings both parse cleanly in linear time
    // (bounded by `MAX_TOTAL_XML_ATTRS` rather than a `sorted_order` `memmove` cap).
    let mut distinct = String::from("<r>");
    for i in 0..=4096 {
        let _ = write!(&mut distinct, "<x xmlns:p{i}=\"urn:u\"/>");
    }
    distinct.push_str("</r>");
    assert!(
        parse_check(
            &distinct,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );

    let mut repeated = String::from("<r>");
    for _ in 0..4596 {
        repeated.push_str(r#"<x xmlns:p="urn:same"/>"#);
    }
    repeated.push_str("</r>");
    assert!(
        parse_check(
            &repeated,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH,
        )
        .is_ok()
    );

    // Many prefixed attributes sharing a long URI are deduplicated in amortized O(1) via
    // `AttrScratch` and parse cleanly even when `max_xml_bytes = usize::MAX`.
    let long_prefix = format!("urn:{}", "a".repeat(2000));
    let mut cmp_bomb = format!(r#"<r xmlns:p="{long_prefix}">"#);
    for _ in 0..2 {
        cmp_bomb.push_str("<e");
        for i in 0..200 {
            let _ = write!(&mut cmp_bomb, " p:a{i}=\"1\"");
        }
        cmp_bomb.push_str("/>");
    }
    cmp_bomb.push_str("</r>");
    assert!(
        parse_check(
            &cmp_bomb,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );
    assert!(parse_check(&cmp_bomb, usize::MAX, default_nodes, DEFAULT_MAX_XML_DEPTH).is_ok());

    // `own_ns` does not copy ancestor namespaces into leaves, so this succeeds cleanly even with
    // `max_xml_nodes = u32::MAX`.
    let mut scaled = String::from("<r");
    for i in 0..100 {
        let _ = write!(&mut scaled, " xmlns:p{i}=\"urn:u\"");
    }
    scaled.push('>');
    for _ in 0..200 {
        scaled.push_str(r#"<x xmlns:q="urn:b"/>"#);
    }
    scaled.push_str("</r>");
    assert!(parse_check(&scaled, usize::MAX, u32::MAX, DEFAULT_MAX_XML_DEPTH).is_ok());

    // Parser enforces `max_xml_depth` directly.
    let ok_128 = format!("{}{}", "<a>".repeat(128), "</a>".repeat(128));
    assert!(parse_check(&ok_128, default_bytes, default_nodes, 128).is_ok());
    let deep_200 = format!("{}{}", "<a>".repeat(200), "</a>".repeat(200));
    assert!(matches!(
        parse_check(&deep_200, default_bytes, default_nodes, 128),
        Err(CryptoError::XmlDepthExceeded { max: 128 })
    ));
}

#[test]
fn ignores_prefixed_xmldsig_attrs_and_preserves_key_too_small_error() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let rsa_alg = SignatureAlgorithm::RsaSha256.uri();

    // R2-M1: `evil:URI` does not satisfy required unprefixed `URI`.
    let evil_uri = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference evil:URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&evil_uri, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    // R2-M1: `evil:Algorithm` does not satisfy required unprefixed `Algorithm`.
    let evil_alg_sig = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod evil:Algorithm="{rsa_alg}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&evil_alg_sig, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));
    let evil_alg_c14n = evil_alg_sig
        .replacen(
            &format!(r#"<ds:SignatureMethod evil:Algorithm="{rsa_alg}"/>"#),
            &format!(r#"<ds:SignatureMethod Algorithm="{rsa_alg}"/>"#),
            1,
        )
        .replacen(
            &format!(r#"<ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/>"#),
            &format!(r#"<ds:CanonicalizationMethod evil:Algorithm="{TRANSFORM_EXCL_C14N}"/>"#),
            1,
        );
    assert!(matches!(
        verify_and_extract_signed(&evil_alg_c14n, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let evil_alg_tf = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform evil:Algorithm="{TRANSFORM_ENVELOPED}" Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&evil_alg_tf, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    let evil_alg_digest = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod evil:Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&evil_alg_digest, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // R2-M1: `evil:PrefixList` does not satisfy required unprefixed `PrefixList`.
    let evil_plist = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"><ec:InclusiveNamespaces xmlns:ec="{XML_EXC_C14N_NS}" evil:PrefixList="samlp"/></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    assert!(matches!(
        verify_and_extract_signed(&evil_plist, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // R2-M1: `evil:Type` is ignored (unlike unprefixed `Type`, which is rejected).
    let evil_type_tpl = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:evil="urn:evil" ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#r1" evil:Type="http://www.w3.org/2000/09/xmldsig#Object"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    let evil_type_signed = sign_xml(&evil_type_tpl, &rsa_key(), &policy).unwrap();
    assert!(verify_and_extract_signed(&evil_type_signed, &certs, &policy).is_ok());

    // R2-M13: algorithm-mismatched EC key must not mask `KeyTooSmall` from an RSA-1024 key.
    let resp = signed_response_xml();
    assert!(matches!(
        verify_and_extract_signed(&resp, &[alt_rsa_cert(), ec_cert()], &policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &[ec_cert(), alt_rsa_cert()], &policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));
    // Unsupported key algorithms (e.g. Ed25519) must not mask `KeyTooSmall` in either order.
    let ed_cert = {
        use der::Encode as _;
        use der::asn1::BitStringRef;
        use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};

        let ed_spki = SubjectPublicKeyInfoRef {
            algorithm: AlgorithmIdentifierRef {
                oid: der::oid::ObjectIdentifier::new_unwrap("1.3.101.112"),
                parameters: None,
            },
            subject_public_key: BitStringRef::from_bytes(&[0x42u8; 32]).unwrap(),
        }
        .to_der()
        .unwrap();
        let der = crate::x509::tests::build_test_cert(RSA_CERT_DER, None, Some(&ed_spki), None);
        Certificate::from_der(der).unwrap()
    };
    assert!(matches!(
        verify_and_extract_signed(&resp, &[alt_rsa_cert(), ed_cert.clone()], &policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));
    assert!(matches!(
        verify_and_extract_signed(&resp, &[ed_cert, alt_rsa_cert()], &policy),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048
        })
    ));

    // Conversely, an unrelated RSA-1024 cert must not report `KeyTooSmall` on an ECDSA signature.
    let ec_alg = SignatureAlgorithm::EcdsaSha256.uri();
    let ec_tpl = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r-ec"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{ec_alg}"/><ds:Reference URI="#r-ec"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##
    );
    let ec_priv = PrivateKey::generate(crate::KeySpec::EcP256).unwrap();
    let ec_signed = sign_xml(&ec_tpl, &ec_priv, &policy).unwrap();
    assert!(matches!(
        verify_and_extract_signed(&ec_signed, &[alt_rsa_cert(), rsa_cert()], &policy),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn decode_node_base64_bounded_streams_chunks_and_rejects_midstream_padding() {
    let decode = |xml: &str, max_decoded: usize| {
        let doc = parse_xml(xml, 64 * 1024, 64, 8).unwrap();
        decode_node_base64_bounded(doc.root_element(), 64 * 1024, max_decoded)
    };

    let payload: Vec<u8> = (0..4000usize).map(|i| (i * 31 + 7) as u8).collect();
    let b64 = general_purpose::STANDARD.encode(&payload);
    assert!(b64.len() > 4096 && b64.ends_with("=="));
    let mut wrapped = String::new();
    for (idx, chunk) in b64.as_bytes().chunks(73).enumerate() {
        if idx == 10 {
            wrapped.push_str("<!--split-->");
        }
        wrapped.push_str(std::str::from_utf8(chunk).unwrap());
        wrapped.push_str([" ", "\t", "&#xD;", "\n"][idx % 4]);
    }
    let xml = format!("<v>{wrapped}</v>");
    assert_eq!(decode(&xml, 4000).unwrap(), payload);
    assert!(decode(&xml, 3999).is_err());

    // Exact 4096-byte base64 payload ending in `==` (3070 raw bytes) with surrounding whitespace.
    let exact_payload = vec![0x5au8; 3070];
    let exact_b64 = general_purpose::STANDARD.encode(&exact_payload);
    assert_eq!(exact_b64.len(), 4096);
    assert!(exact_b64.ends_with("=="));
    assert_eq!(
        decode(&format!("<v> {exact_b64}\n</v>"), 4096).unwrap(),
        exact_payload
    );

    // Padding at the end of a full 4096-byte chunk followed by another quantum is rejected.
    assert!(decode(&format!("<v>{exact_b64}\nAAAA</v>"), 4096).is_err());
    assert!(decode("<v>AAA </v>", 64).is_err());
    assert!(decode("<v> \r\n\t </v>", 64).unwrap().is_empty());
}

#[test]
fn verify_and_extract_self_signed_and_sign_xml_edge_cases() {
    let policy = SignaturePolicy::default();
    let key = rsa_key();
    let cert = rsa_cert();
    let rsa_b64 = encode_base64_compact(RSA_CERT_DER);
    let ec_b64 = encode_base64_compact(EC_CERT_DER);

    // Self-signed round-trip with multiple embedded certs (picks matched cert).
    let sig_with_keyinfo = standard_sig_template("#resp1").replacen(
        "</ds:Signature>",
        &format!(
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{ec_b64}</ds:X509Certificate><ds:X509Certificate>{rsa_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"
        ),
        1,
    );
    let tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{sig_with_keyinfo}</samlp:Response>"#
    );
    let signed = sign_xml(&tpl, &key, &policy).unwrap();
    let (verified, extracted) = verify_and_extract_self_signed(&signed, 4, &policy).unwrap();
    assert!(verified.root_was_signed());
    assert!(matches!(
        verified.root_local_name,
        Cow::Borrowed("Response")
    ));
    assert!(matches!(
        verified.root_namespace,
        Some(Cow::Borrowed(SAML_PROTOCOL_NS))
    ));
    assert!(!verified.has_signed_direct_assertion());
    assert!(verified.xml().contains("resp1"));
    assert_eq!(extracted, cert);

    // Self-signed dual-signed response (outer Response + direct-child Assertion) reports `true`.
    let self_assertion_sig = standard_sig_template("#a1");
    let self_assertion_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1"><saml:Assertion ID="a1">{self_assertion_sig}</saml:Assertion></samlp:Response>"#
    );
    let self_assertion_signed = sign_xml(&self_assertion_tpl, &key, &policy).unwrap();
    let self_dual_tpl = self_assertion_signed.replacen(
        "><saml:Assertion",
        &format!(">{sig_with_keyinfo}<saml:Assertion"),
        1,
    );
    let self_dual_signed = sign_xml(&self_dual_tpl, &key, &policy).unwrap();
    let (self_dual_verified, self_dual_cert) =
        verify_and_extract_self_signed(&self_dual_signed, 4, &policy).unwrap();
    assert!(self_dual_verified.root_was_signed());
    assert!(self_dual_verified.has_signed_direct_assertion());
    assert_eq!(self_dual_cert, cert);

    assert!(matches!(
        verify_and_extract_self_signed(&signed, 1, &policy),
        Err(CryptoError::TooManyCertificates { actual: 2, max: 1 })
    ));
    assert!(matches!(
        verify_and_extract_self_signed(&signed_response_xml(), 4, &policy),
        Err(CryptoError::EmptyCertificates)
    ));
    assert!(matches!(
        verify_and_extract_self_signed(
            &format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"/>"#),
            4,
            &policy
        ),
        Err(CryptoError::MissingSignature)
    ));
    let bad_cert_xml = signed.replacen(&ec_b64, "!!!not-base64!!!", 1);
    assert!(matches!(
        verify_and_extract_self_signed(&bad_cert_xml, 4, &policy),
        Err(CryptoError::InvalidCertificate { .. })
    ));
    let dup_id_bad_cert = bad_cert_xml.replacen(
        "</samlp:Response>",
        "<Child ID=\"resp1\"/></samlp:Response>",
        1,
    );
    assert!(matches!(
        verify_and_extract_self_signed(&dup_id_bad_cert, 4, &policy),
        Err(CryptoError::DuplicateIdAttribute { ref id }) if id == "resp1"
    ));
    assert!(matches!(
        verify_and_extract_self_signed(r#"<r ID="a"><c ID="a"/></r>"#, 4, &policy),
        Err(CryptoError::DuplicateIdAttribute { ref id }) if id == "a"
    ));
    assert!(matches!(
        verify_and_extract_self_signed(r#"<r ID="1bad"/>"#, 4, &policy),
        Err(CryptoError::InvalidIdAttribute { ref id }) if id == "1bad"
    ));
    let single_sig_policy = policy.clone().with_max_signatures(1);
    assert!(matches!(
        verify_and_extract_self_signed(&self_dual_signed, 0, &single_sig_policy),
        Err(CryptoError::TooManySignatures { actual: 2, max: 1 })
    ));

    // `sign_xml` rejects an existing sibling SHA-1 signature under default policy.
    let sha1_filled = sig_template(
        "#a1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha1.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DigestAlgorithm::Sha1.uri(),
    )
    .replacen(
        "<ds:DigestValue/>",
        "<ds:DigestValue>AAAA</ds:DigestValue>",
        1,
    )
    .replacen(
        "<ds:SignatureValue/>",
        "<ds:SignatureValue>BBBB</ds:SignatureValue>",
        1,
    );
    let outer_tpl = standard_sig_template("#resp1");
    let sibling_sha1 = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{outer_tpl}<saml:Assertion ID="a1">{sha1_filled}</saml:Assertion></samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&sibling_sha1, &key, &policy),
        Err(CryptoError::SignatureAlgorithmNotAllowed { .. })
    ));

    // BOM + bare `\r` *before* self-closing template slots splices at exact offsets.
    let bom_cr_before = format!(
        "\u{FEFF}<samlp:Response xmlns:samlp=\"{SAML_PROTOCOL_NS}\" xmlns:saml=\"{SAML_ASSERTION_NS}\" ID=\"resp1\"><saml:Issuer>a\r&amp;\rb</saml:Issuer>{outer_tpl}</samlp:Response>"
    );
    let signed_bom_cr = sign_xml(&bom_cr_before, &key, &policy).unwrap();
    assert!(!signed_bom_cr.starts_with('\u{FEFF}'));
    assert!(signed_bom_cr.contains("a\r&amp;\rb"));
    let verified_bom_cr =
        verify_and_extract_signed(&signed_bom_cr, std::slice::from_ref(&cert), &policy).unwrap();
    assert!(verified_bom_cr.xml().contains("a\n&amp;\nb"));

    // Whitespace-only slots are treated as empty and replaced cleanly.
    let ws_sig = standard_sig_template("#resp1")
        .replacen(
            "<ds:DigestValue/>",
            "<ds:DigestValue> \t\r\n </ds:DigestValue>",
            1,
        )
        .replacen(
            "<ds:SignatureValue/>",
            "<ds:SignatureValue>\n  </ds:SignatureValue>",
            1,
        );
    let ws_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{ws_sig}</samlp:Response>"#
    );
    let signed_ws = sign_xml(&ws_tpl, &key, &policy).unwrap();
    assert!(verify_and_extract_signed(&signed_ws, &[cert], &policy).is_ok());

    // Processing instruction inside an empty slot is rejected.
    let pi_dv_sig = standard_sig_template("#resp1").replacen(
        "<ds:DigestValue/>",
        "<ds:DigestValue><?pi data?></ds:DigestValue>",
        1,
    );
    let pi_dv_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{pi_dv_sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&pi_dv_tpl, &key, &policy),
        Err(CryptoError::InvalidSignatureTemplate(_))
    ));
    let pi_sv_sig = standard_sig_template("#resp1").replacen(
        "<ds:SignatureValue/>",
        "<ds:SignatureValue><?pi?></ds:SignatureValue>",
        1,
    );
    let pi_sv_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{pi_sv_sig}</samlp:Response>"#
    );
    assert!(matches!(
        sign_xml(&pi_sv_tpl, &key, &policy),
        Err(CryptoError::InvalidSignatureTemplate(_))
    ));
}

#[test]
fn handles_long_attr_and_xmlns_prefix_inputs_in_linear_time() {
    let default_bytes = 4 * 1024 * 1024;
    let default_nodes = DEFAULT_MAX_XML_NODES;

    // 500 unprefixed 500-byte attributes (~252 KiB input): closed succeeds via hash-backed
    // `AttrScratch`, unclosed is rejected as `InvalidXml`.
    let attr_pad = "a".repeat(496);
    let mut long_attrs = String::from("<r");
    for i in 0..500 {
        let _ = write!(&mut long_attrs, " {attr_pad}{i:04}=\"1\"");
    }
    let long_attrs_closed = format!("{long_attrs}/>");
    assert!(
        parse_check(
            &long_attrs_closed,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );
    assert!(matches!(
        parse_check(
            &long_attrs,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        ),
        Err(CryptoError::InvalidXml(_))
    ));

    // 256 shared-prefix 2000-byte `xmlns:` declarations (~515 KiB input): closed succeeds,
    // unclosed is rejected as `InvalidXml`.
    let ns_pad = "p".repeat(1996);
    let mut long_xmlns = String::from("<r");
    for i in 0..MAX_XMLNS_PER_ELEMENT {
        let _ = write!(&mut long_xmlns, " xmlns:{ns_pad}{i:04}=\"urn:u\"");
    }
    let long_xmlns_closed = format!("{long_xmlns}/>");
    assert!(
        parse_check(
            &long_xmlns_closed,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );
    assert!(matches!(
        parse_check(
            &long_xmlns,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        ),
        Err(CryptoError::InvalidXml(_))
    ));

    // Unprefixed leaves under `MAX_XMLNS_IN_SCOPE` resolve the default namespace in O(1) via
    // `NsScope` without scanning ancestor prefixes.
    let mut ns_open = String::new();
    let mut ns_close = String::new();
    let levels = MAX_XMLNS_IN_SCOPE / MAX_XMLNS_PER_ELEMENT;
    assert_eq!(levels * MAX_XMLNS_PER_ELEMENT, MAX_XMLNS_IN_SCOPE);
    for level in 0..levels {
        ns_open.push_str("<r");
        for i in 0..MAX_XMLNS_PER_ELEMENT {
            let idx = level * MAX_XMLNS_PER_ELEMENT + i;
            let _ = write!(&mut ns_open, " xmlns:p{idx}=\"urn:u\"");
        }
        ns_open.push('>');
        ns_close.push_str("</r>");
    }
    let single_unprefixed = format!("{ns_open}<a/>{ns_close}");
    assert!(
        parse_check(
            &single_unprefixed,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );
    let many_unprefixed = format!("{ns_open}{}{ns_close}", "<a/>".repeat(15_000));
    assert!(
        parse_check(
            &many_unprefixed,
            default_bytes,
            default_nodes,
            DEFAULT_MAX_XML_DEPTH
        )
        .is_ok()
    );
}

#[test]
fn handles_pi_targets_xml_decl_whitespace_duplicate_xmlns_xml_and_misc_edge_cases() {
    let policy = SignaturePolicy::default();
    let key = rsa_key();
    let cert = rsa_cert();

    // Invalid PI targets rejected in both prolog and body.
    for bad in [
        "<?pi=1?><r/>",
        "<r><?pi=1?></r>",
        "<?pi?x?><r/>",
        "<r><?pi?x?></r>",
        "<?pi:sub?><r/>",
        "<r><?pi:sub?></r>",
        "<?xml=1?><r/>",
        "<r><?xml?></r>",
        "<?pi\u{00A0}x?><r/>",
        "<r><?pi©x?></r>",
        "<?xml\u{00A0}x?><r/>",
        "<?1pi?><r/>",
        "<?-pi?><r/>",
        "<?.pi?><r/>",
    ] {
        assert!(
            matches!(
                parse_check(bad, 4096, DEFAULT_MAX_XML_NODES, DEFAULT_MAX_XML_DEPTH),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml for {bad}"
        );
    }

    // Valid non-space XML declaration whitespace is accepted and preserved by `sign_xml`.
    for ok in [
        "<?xml\nversion=\"1.0\"?><r/>",
        "<?xml\tversion=\"1.0\"?><r/>",
        "<?xml\r\nversion=\"1.0\"?><r/>",
    ] {
        assert!(
            parse_check(ok, 4096, DEFAULT_MAX_XML_NODES, DEFAULT_MAX_XML_DEPTH).is_ok(),
            "expected Ok for {ok:?}"
        );
    }
    let sig = standard_sig_template("#r1");
    let nl_decl_tpl = format!("<?xml\nversion=\"1.0\"?><Root ID=\"r1\">{sig}</Root>");
    let nl_decl_signed = sign_xml(&nl_decl_tpl, &key, &policy).unwrap();
    assert!(nl_decl_signed.starts_with("<?xml\nversion=\"1.0\"?>"));
    let nl_decl_verified =
        verify_and_extract_signed(&nl_decl_signed, std::slice::from_ref(&cert), &policy).unwrap();
    assert_eq!(nl_decl_verified.root_namespace(), None);

    // Duplicate `xmlns:xml` on the same element is rejected; redeclaration on a child is allowed.
    let dup_xml_ns = format!(r#"<r xmlns:xml="{XML_NAMESPACE}" xmlns:xml="{XML_NAMESPACE}"/>"#);
    assert!(matches!(
        parse_check(
            &dup_xml_ns,
            4096,
            DEFAULT_MAX_XML_NODES,
            DEFAULT_MAX_XML_DEPTH
        ),
        Err(CryptoError::InvalidXml(_))
    ));
    let nested_xml_ns =
        format!(r#"<r xmlns:xml="{XML_NAMESPACE}"><c xmlns:xml="{XML_NAMESPACE}"/></r>"#);
    assert!(
        parse_check(
            &nested_xml_ns,
            4096,
            DEFAULT_MAX_XML_NODES,
            DEFAULT_MAX_XML_DEPTH,
        )
        .is_ok()
    );

    // `<Root xmlns="">` reports `root_namespace() == None` rather than `Some("")`.
    let empty_ns_tpl = format!(r#"<Root xmlns="" ID="r1">{sig}</Root>"#);
    let empty_ns_signed = sign_xml(&empty_ns_tpl, &key, &policy).unwrap();
    let empty_ns_verified = verify_and_extract_signed(&empty_ns_signed, &[cert], &policy).unwrap();
    assert!(empty_ns_verified.root_was_signed());
    assert_eq!(empty_ns_verified.root_local_name(), "Root");
    assert_eq!(empty_ns_verified.root_namespace(), None);

    // `sign_xml` reports `KeyAlgorithmMismatch` before `KeyTooSmall` for RSA-1024 + ECDSA-SHA256.
    let ec_sig = sig_template(
        "#r1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::EcdsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DIGEST_SHA256,
    );
    let ec_tpl = format!(r#"<Root ID="r1">{ec_sig}</Root>"#);
    assert!(matches!(
        sign_xml(&ec_tpl, &alt_rsa_key(), &policy),
        Err(CryptoError::KeyAlgorithmMismatch)
    ));
}

#[test]
fn rsa_sha224_and_inclusive_with_comments_round_trip() {
    use samael_core::ns::TRANSFORM_INCL_C14N_WITH_COMMENTS;

    let key = rsa_key();
    let cert = rsa_cert();
    let policy = SignaturePolicy::default()
        .allow_signature_algorithm(SignatureAlgorithm::RsaSha224)
        .allow_digest_algorithm(DigestAlgorithm::Sha224)
        .allow_canonicalization_algorithm(C14nAlgorithm::InclusiveWithComments);

    let sig = sig_template(
        "#r224",
        TRANSFORM_INCL_C14N_WITH_COMMENTS,
        SignatureAlgorithm::RsaSha224.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_INCL_C14N_WITH_COMMENTS],
        DigestAlgorithm::Sha224.uri(),
    );
    let tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r224">{sig}<!-- ref comment --></samlp:Response>"#
    );
    // Default policy rejects RsaSha224.
    assert!(matches!(
        sign_xml(&tpl, &key, &SignaturePolicy::default()),
        Err(CryptoError::SignatureAlgorithmNotAllowed { .. })
    ));
    let signed = sign_xml(&tpl, &key, &policy).unwrap();
    let verified = verify_and_extract_signed(&signed, &[cert], &policy).unwrap();
    assert!(verified.root_was_signed());
    assert!(!verified.xml().contains("ref comment"));

    // Comment inside SignedInfo is signed under InclusiveWithComments; mutating it invalidates sig.
    let si_comment_tpl = tpl.replace("<ds:Reference ", "<!-- si-comment --><ds:Reference ");
    let si_comment_signed = sign_xml(&si_comment_tpl, &key, &policy).unwrap();
    assert!(verify_and_extract_signed(&si_comment_signed, &[rsa_cert()], &policy).is_ok());
    let si_comment_tampered = si_comment_signed.replace("si-comment", "tampered!!");
    assert!(matches!(
        verify_and_extract_signed(&si_comment_tampered, &[rsa_cert()], &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // P-521 XMLDSig sign_prehash / verify_prehash with raw 64-byte SHA-512 digest.
    let p521_key = PrivateKey::generate(KeySpec::EcP521).unwrap();
    let p521_sig = sig_template(
        "#r521",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::EcdsaSha512.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DigestAlgorithm::Sha512.uri(),
    );
    let p521_tpl = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r521">{p521_sig}</samlp:Response>"#
    );
    let p521_signed = sign_xml(&p521_tpl, &p521_key, &SignaturePolicy::default()).unwrap();
    assert!(
        verify_and_extract_signed_with_keys(
            &p521_signed,
            &[p521_key.public_key()],
            &SignaturePolicy::default(),
        )
        .is_ok()
    );
}

#[test]
fn inclusive_c14n_many_inherited_xml_attrs_is_linear_and_overrides_apex() {
    let key = rsa_key();
    let cert = rsa_cert();
    let policy =
        SignaturePolicy::default().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);

    let mut xml = format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}">"#);
    let depth = 8usize;
    let attrs_per_level = 200usize;
    for level in 0..depth {
        write!(xml, "<n{level}").unwrap();
        for i in 0..attrs_per_level {
            let idx = level * attrs_per_level + i;
            write!(xml, r#" xml:a{idx}="v{idx}""#).unwrap();
        }
        xml.push('>');
    }
    let sig = sig_template(
        "#t1",
        TRANSFORM_EXCL_C14N,
        SignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED],
        DIGEST_SHA256,
    );
    write!(
        xml,
        r#"<Target ID="t1" xml:a0="overridden" xml:a1599="last-override">{sig}ok</Target>"#
    )
    .unwrap();
    for level in (0..depth).rev() {
        write!(xml, "</n{level}>").unwrap();
    }
    xml.push_str("</samlp:Response>");

    let canon = c14n_by_id(&xml, "t1", C14nMode::Inclusive, false, "");
    assert!(canon.contains(r#"xml:a0="overridden""#));
    assert!(!canon.contains(r#"xml:a0="v0""#));
    assert!(canon.contains(r#"xml:a1599="last-override""#));
    assert!(canon.contains(r#"xml:a500="v500""#));

    let signed = sign_xml(&xml, &key, &policy).unwrap();
    // Target is not a direct-child Assertion, so structurally rejected after verifying digest/sig.
    assert!(matches!(
        verify_and_extract_signed(&signed, &[cert], &policy),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn verify_and_extract_signed_or_unsigned_encrypted_outcomes() {
    let cert = rsa_cert();
    let policy = SignaturePolicy::default();

    let signed = signed_response_xml();
    assert!(matches!(
        verify_and_extract_signed_or_unsigned_encrypted(
            &signed,
            std::slice::from_ref(&cert),
            &policy
        ),
        Ok(VerifyResponseOutcome::Verified(_))
    ));

    let unsigned_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}"><saml:EncryptedAssertion/></samlp:Response>"#
    );
    assert_eq!(
        verify_and_extract_signed_or_unsigned_encrypted(
            &unsigned_enc,
            std::slice::from_ref(&cert),
            &policy
        )
        .unwrap(),
        VerifyResponseOutcome::UnsignedEncryptedResponse
    );

    // Excess depth anywhere precludes unsigned encrypted fallback.
    let deep_policy = SignaturePolicy::default().with_max_xml_depth(DEFAULT_MAX_XML_DEPTH + 16);
    let extra = DEFAULT_MAX_XML_DEPTH + 2;
    let deep = format!("{}{}", "<d>".repeat(extra), "</d>".repeat(extra));
    for content in [
        format!("{deep}<saml:EncryptedAssertion/>"),
        format!("<saml:EncryptedAssertion/>{deep}"),
    ] {
        let xml = unsigned_enc.replace("<saml:EncryptedAssertion/>", &content);
        assert!(matches!(
            verify_and_extract_signed_or_unsigned_encrypted(
                &xml,
                std::slice::from_ref(&cert),
                &deep_policy
            ),
            Err(CryptoError::MissingSignature)
        ));
    }
}

#[test]
fn prescan_enforces_total_attribute_cap_and_fast_path_contracts() {
    let default_bytes = SignaturePolicy::default().max_xml_bytes;

    // Scaled cap: `(max_xml_nodes * 8)` -> 10 * 8 = 80 accepted, 81 rejected across elements.
    let mut at_scaled = String::from("<r>");
    for _ in 0..4 {
        at_scaled.push_str("<e");
        for i in 0..20 {
            let _ = write!(&mut at_scaled, " a{i}=\"1\"");
        }
        at_scaled.push_str("/>");
    }
    let ok_scaled = format!("{at_scaled}</r>");
    assert!(parse_check(&ok_scaled, default_bytes, 10, DEFAULT_MAX_XML_DEPTH).is_ok());

    let over_scaled = format!("{at_scaled}<e extra=\"1\"/></r>");
    assert!(matches!(
        parse_check(&over_scaled, default_bytes, 10, DEFAULT_MAX_XML_DEPTH),
        Err(CryptoError::InvalidXml(msg)) if msg.contains("total attribute")
    ));

    // Unclosed start tag exceeding total attribute cap is rejected immediately as `InvalidXml`.
    let unclosed = format!("{at_scaled}<e extra=\"1\"");
    assert!(matches!(
        parse_check(&unclosed, default_bytes, 10, DEFAULT_MAX_XML_DEPTH),
        Err(CryptoError::InvalidXml(_))
    ));

    // Hard ceiling: `MAX_TOTAL_XML_ATTRS` (65_536) accepted, `+ 1` rejected even with u32::MAX nodes.
    let elems = MAX_TOTAL_XML_ATTRS / 4;
    let mut at_ceiling = String::with_capacity(elems * 27 + 64);
    at_ceiling.push_str("<r>");
    for _ in 0..elems {
        at_ceiling.push_str(r#"<e a="1" b="2" c="3" d="4"/>"#);
    }
    let ok_ceiling = format!("{at_ceiling}</r>");
    assert!(parse_check(&ok_ceiling, default_bytes, u32::MAX, DEFAULT_MAX_XML_DEPTH).is_ok());
    let over_ceiling = format!("{at_ceiling}<e x=\"1\"/></r>");
    assert!(matches!(
        parse_check(&over_ceiling, default_bytes, u32::MAX, DEFAULT_MAX_XML_DEPTH),
        Err(CryptoError::InvalidXml(msg)) if msg.contains("total attribute")
    ));

    // Unsigned fast-path preserves `MissingSignature` on cleanly closed unsigned docs and
    // preserves `InvalidXml` / `XmlMissingRootElement` on malformed unsigned docs.
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    assert!(matches!(
        verify_and_extract_signed(
            "<r><!--<Signature/>--><![CDATA[<Signature/>]]></r>",
            &certs,
            &policy
        ),
        Err(CryptoError::MissingSignature)
    ));
    assert!(matches!(
        extract_root_signature_certs(
            r#"<r ID="r1"><c ID="r1"/></r>"#,
            default_bytes,
            DEFAULT_MAX_XML_NODES,
            8
        ),
        Err(CryptoError::MissingSignature)
    ));
    assert!(matches!(
        verify_and_extract_signed("   ", &certs, &policy),
        Err(CryptoError::XmlMissingRootElement)
    ));
    for malformed in ["<r></x>", "<r/><s/>", "<r/>trailing", "<r><!-- unclosed"] {
        assert!(
            matches!(
                verify_and_extract_signed(malformed, &certs, &policy),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml for {malformed}"
        );
    }
}

#[test]
fn flat_arena_dom_bounds_ranges_and_unsigned_probe_strictness() {
    assert_eq!(XmlDoc::node_size(), 44);

    // 4 MiB `=`-dense text stays borrowed with only minimal `nodes` arena capacity (~176 B).
    let payload_len = 4 * 1024 * 1024 - 7;
    let mut eq_dense = String::with_capacity(4 * 1024 * 1024);
    eq_dense.push_str("<a>");
    eq_dense.extend(std::iter::repeat_n('=', payload_len));
    eq_dense.push_str("</a>");
    let doc = parse_xml(
        &eq_dense,
        4 * 1024 * 1024,
        DEFAULT_MAX_XML_NODES,
        DEFAULT_MAX_XML_DEPTH,
    )
    .unwrap();
    assert_eq!(
        doc.heap_bytes(),
        176,
        "expected exact 4 * 44 B allocation for `=`-dense 4 MiB input, got {} bytes",
        doc.heap_bytes()
    );
    assert_eq!(
        doc.root_element()
            .children()
            .next()
            .and_then(Node::text)
            .map(str::len),
        Some(payload_len)
    );

    // `Node::range()` includes trailing whitespace inside `</tag   >` and offsets are 0-based
    // into the single-BOM-stripped `input_text()`.
    let spaced = "\u{FEFF}<!--p--><tag a=\"1\"><inner/></tag   >";
    let spaced_doc = parse_xml(spaced, 1024, 16, 8).unwrap();
    let root = spaced_doc.root_element();
    assert_eq!(
        &spaced_doc.input_text()[root.range()],
        "<tag a=\"1\"><inner/></tag   >"
    );
    let inner = root.children().next().unwrap();
    assert_eq!(&spaced_doc.input_text()[inner.range()], "<inner/>");

    // Empty CDATA produces no text node; adjacent Text/CData/GeneralRef coalesce while preserving
    // `&#xD;` as `'\r'` and normalizing literal `\r\n` / `\r` to `'\n'`.
    let empty_cdata = parse_xml("<e><![CDATA[]]></e>", 1024, 16, 8).unwrap();
    assert_eq!(empty_cdata.root_element().children().count(), 0);

    let coalesced = parse_xml("<e>a\r\n<![CDATA[b\rc]]>&#xD;d</e>", 1024, 16, 8).unwrap();
    let children: Vec<_> = coalesced.root_element().children().collect();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].text(), Some("a\nb\nc\rd"));

    // PI parsing strips leading XML whitespace after target and preserves trailing whitespace.
    let pi_doc = parse_xml("<e><?t   val  ?><?empty   ?></e>", 1024, 16, 8).unwrap();
    let mut pis = pi_doc.root_element().children();
    let pi_val = pis.next().and_then(Node::pi).unwrap();
    assert_eq!(pi_val.target, "t");
    assert_eq!(pi_val.value, Some("val  "));
    let pi_empty = pis.next().and_then(Node::pi).unwrap();
    assert_eq!(pi_empty.target, "empty");
    assert_eq!(pi_empty.value, None);

    // Unsigned probe (`BUILD_DOM = false`, no `Signature`/`EncryptedAssertion`/`ID`/`xml:id`)
    // still rejects duplicate expanded attributes, `]]>` in text, unbound prefixes, disallowed
    // character references, misplaced XML declarations, and duplicate UTF-8 BOMs.
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    for bad in [
        r#"<e xmlns:a="urn:u" xmlns:b="urn:u" a:x="1" b:x="2"/>"#,
        r#"<e a:x="1" b:x="2" xmlns:a="urn:u" xmlns:b="urn:u"/>"#,
        "<e>foo]]>bar</e>",
        "<p:e/>",
        r#"<e p:x="1"/>"#,
        "<e>&#x1;</e>",
        "<e>&#x0;</e>",
        "<e><?xml version=\"1.0\"?></e>",
        "<e/><?xml version=\"1.0\"?>",
        "\u{FEFF}\u{FEFF}<e/>",
    ] {
        assert!(
            matches!(
                verify_and_extract_signed(bad, &certs, &policy),
                Err(CryptoError::InvalidXml(_))
            ),
            "expected InvalidXml on unsigned probe for {bad:?}"
        );
    }
    assert!(matches!(
        verify_and_extract_signed("<e>foo]]&gt;bar</e>", &certs, &policy),
        Err(CryptoError::MissingSignature)
    ));
    assert!(matches!(
        extract_root_signature_certs(
            r#"<r ID="123-bad"/>"#,
            policy.max_xml_bytes,
            DEFAULT_MAX_XML_NODES,
            8
        ),
        Err(CryptoError::MissingSignature)
    ));
}

mod prop_tests {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::sync::OnceLock;

    use hegel::TestCase;
    use hegel::generators as gs;
    use samael_core::attribute::Attribute as CoreAttribute;
    use samael_core::cert_encoding::decode_base64_xml_bounded;
    use samael_core::traits::{
        IgnoredElement, deserialize_xml, deserialize_xml_bounded_strict_root,
    };

    use super::*;

    fn shared_cert() -> &'static Certificate {
        static CERT: OnceLock<Certificate> = OnceLock::new();
        CERT.get_or_init(rsa_cert)
    }

    fn assert_verify_never_panics(input: &str) {
        let cert = shared_cert();
        let policy = SignaturePolicy::default()
            .with_max_xml_bytes(1024)
            .with_max_xml_nodes(128)
            .with_max_xml_depth(16)
            .with_max_canonical_bytes(2048);
        let _ = verify_and_extract_signed(input, std::slice::from_ref(cert), &policy);
        let _ = verify_and_extract_self_signed(input, 4, &policy);
        let _ = verify_and_extract_signed_or_unsigned_encrypted(
            input,
            std::slice::from_ref(cert),
            &policy,
        );
    }

    fn draw_xml_like(tc: &TestCase) -> String {
        const TOKENS: &[&str] = &[
            "<",
            ">",
            "/>",
            "</",
            "a",
            "ds:Signature",
            "samlp:Response",
            "saml:Assertion",
            "saml:EncryptedAssertion",
            "SignedInfo",
            "Reference",
            "Transforms",
            "Transform",
            "DigestMethod",
            "DigestValue",
            "SignatureValue",
            "KeyInfo",
            "X509Certificate",
            "ID",
            "URI",
            "Algorithm",
            "xmlns",
            "xmlns:ds",
            "xmlns:samlp",
            "xmlns:saml",
            "=",
            "\"",
            "'",
            " ",
            "\r",
            "\n",
            "&",
            "&amp;",
            "&lt;",
            "&#xD;",
            "<!--",
            "-->",
            "<?",
            "?>",
            "<!DOCTYPE",
            "#a",
            XML_DSIG_NS,
            SAML_PROTOCOL_NS,
            SAML_ASSERTION_NS,
            "<![CDATA[",
            "]]>",
            "\u{FEFF}",
            "xml:id",
            "xmlns:",
            "xmlns:xml",
            "p:a",
            "q:a",
            "&#x0;",
            "&#x1;",
            "\t",
            "\r\n",
            "</a   >",
        ];
        tc.draw(gs::vecs(gs::sampled_from(TOKENS)).max_size(40))
            .concat()
    }

    const PREFIXES: &[&str] = &["", "p", "q", "r"];
    const NAMES: &[&str] = &["a", "b", "c"];
    const URIS: &[&str] = &["urn:one", "urn:two", "urn:three"];
    const PREFIX_LISTS: &[&str] = &["", "#default", "p", "p q", "#default r missing"];

    #[derive(Clone, Debug)]
    enum AttrSpec {
        Normal {
            prefix: &'static str,
            name: &'static str,
            val: String,
            single_quote: bool,
        },
        XmlLang(&'static str),
        XmlSpace(&'static str),
    }

    #[derive(Clone, Debug)]
    struct ElemSpec {
        decls: Vec<(&'static str, Option<&'static str>)>,
        prefix: &'static str,
        name: &'static str,
        attrs: Vec<AttrSpec>,
        self_closing: bool,
        children: Vec<ChildSpec>,
    }

    #[derive(Clone, Debug)]
    enum ChildSpec {
        Elem(ElemSpec),
        Text(String),
        Comment(&'static str),
    }

    fn draw_attr_val(tc: &TestCase) -> String {
        const PARTS: &[&str] = &[
            "x", " ", "&amp;", "&lt;", ">", "&quot;", "&apos;", "\r", "\n", "\t", "&#xD;", "&#xA;",
        ];
        tc.draw(gs::vecs(gs::sampled_from(PARTS)).max_size(8))
            .concat()
    }

    fn draw_text(tc: &TestCase) -> String {
        const PARTS: &[&str] = &[
            "txt", " ", "&amp;", "&lt;", "&gt;", ">", "\"", "'", "\r", "\n", "\r\n", "&#xD;",
        ];
        tc.draw(gs::vecs(gs::sampled_from(PARTS)).max_size(8))
            .concat()
    }

    fn draw_attr_spec(tc: &TestCase) -> AttrSpec {
        match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(4)) {
            0..=2 => AttrSpec::Normal {
                prefix: tc.draw(gs::sampled_from(PREFIXES)),
                name: tc.draw(gs::sampled_from(NAMES)),
                val: draw_attr_val(tc),
                single_quote: tc.draw(gs::booleans()),
            },
            3 => AttrSpec::XmlLang(tc.draw(gs::sampled_from(&["en", "fr", "en-US", ""][..]))),
            _ => AttrSpec::XmlSpace(tc.draw(gs::sampled_from(&["default", "preserve"][..]))),
        }
    }

    fn draw_elem_spec(tc: &TestCase, depth: usize, budget: &mut usize) -> ElemSpec {
        const MAX_DEPTH: usize = 4;
        let decl_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
        let mut decls = Vec::with_capacity(decl_count);
        for _ in 0..decl_count {
            let prefix = tc.draw(gs::sampled_from(PREFIXES));
            let uri = tc.draw(gs::optional(gs::sampled_from(URIS)));
            decls.push((prefix, uri));
        }
        let prefix = tc.draw(gs::sampled_from(PREFIXES));
        let name = tc.draw(gs::sampled_from(NAMES));
        let attr_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
        let mut attrs = Vec::with_capacity(attr_count);
        for _ in 0..attr_count {
            attrs.push(draw_attr_spec(tc));
        }
        let self_closing = tc.draw(gs::booleans());
        let mut children = Vec::new();
        if depth < MAX_DEPTH && *budget > 0 {
            let child_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
            children.reserve(child_count);
            for _ in 0..child_count {
                if *budget == 0 {
                    break;
                }
                *budget -= 1;
                let child = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(4)) {
                    0..=1 => ChildSpec::Elem(draw_elem_spec(tc, depth + 1, budget)),
                    2..=3 => ChildSpec::Text(draw_text(tc)),
                    _ => ChildSpec::Comment(
                        tc.draw(gs::sampled_from(&["", " note ", "a-b", "line1\rline2"][..])),
                    ),
                };
                children.push(child);
            }
        }
        ElemSpec {
            decls,
            prefix,
            name,
            attrs,
            self_closing,
            children,
        }
    }

    fn render_elem(
        elem: &ElemSpec,
        parent_bound: &HashMap<&'static str, &'static str>,
        flip_style: bool,
        out: &mut String,
    ) {
        let mut bound = parent_bound.clone();
        let mut seen_decls = HashSet::new();
        let mut items = Vec::new();
        let default_q = if flip_style { '\'' } else { '"' };
        for &(prefix, uri) in &elem.decls {
            if !seen_decls.insert(prefix) {
                continue;
            }
            if prefix.is_empty() {
                let u = match uri {
                    Some(u) => {
                        bound.insert("", u);
                        u
                    }
                    None => {
                        bound.remove("");
                        ""
                    }
                };
                items.push(format!(" xmlns={default_q}{u}{default_q}"));
            } else if let Some(u) = uri {
                // XML Namespaces 1.0 forbids unbinding a non-default prefix with `""`.
                bound.insert(prefix, u);
                items.push(format!(" xmlns:{prefix}={default_q}{u}{default_q}"));
            }
        }

        let tag = if !elem.prefix.is_empty() && bound.contains_key(elem.prefix) {
            format!("{}:{}", elem.prefix, elem.name)
        } else {
            elem.name.to_owned()
        };

        let mut seen_attrs: HashSet<(&str, &str)> = HashSet::new();
        for attr in &elem.attrs {
            match attr {
                AttrSpec::Normal {
                    prefix,
                    name,
                    val,
                    single_quote,
                } => {
                    let (qname, ns_uri) = if !prefix.is_empty()
                        && let Some(&u) = bound.get(prefix)
                    {
                        (format!("{prefix}:{name}"), u)
                    } else {
                        ((*name).to_owned(), "")
                    };
                    if !seen_attrs.insert((ns_uri, *name)) {
                        continue;
                    }
                    let q = if *single_quote ^ flip_style {
                        '\''
                    } else {
                        '"'
                    };
                    items.push(format!(" {qname}={q}{val}{q}"));
                }
                AttrSpec::XmlLang(lang) => {
                    if !seen_attrs.insert((XML_NAMESPACE, "lang")) {
                        continue;
                    }
                    items.push(format!(" xml:lang={default_q}{lang}{default_q}"));
                }
                AttrSpec::XmlSpace(space) => {
                    if !seen_attrs.insert((XML_NAMESPACE, "space")) {
                        continue;
                    }
                    items.push(format!(" xml:space={default_q}{space}{default_q}"));
                }
            }
        }
        if flip_style {
            items.reverse();
        }

        out.push('<');
        out.push_str(&tag);
        for item in &items {
            out.push_str(item);
        }

        if elem.children.is_empty() && (elem.self_closing ^ flip_style) {
            out.push_str("/>");
            return;
        }
        out.push('>');
        for child in &elem.children {
            match child {
                ChildSpec::Elem(child_elem) => render_elem(child_elem, &bound, flip_style, out),
                ChildSpec::Text(text) => out.push_str(text),
                ChildSpec::Comment(body) => {
                    out.push_str("<!--");
                    out.push_str(body);
                    out.push_str("-->");
                }
            }
        }
        out.push_str("</");
        out.push_str(&tag);
        out.push('>');
    }

    #[hegel::test]
    fn verify_never_panics_on_arbitrary_utf8(tc: TestCase) {
        let input = tc.draw(gs::text().max_size(256));
        assert_verify_never_panics(&input);
    }

    #[hegel::test]
    fn verify_never_panics_on_xml_like_strings(tc: TestCase) {
        let input = draw_xml_like(&tc);
        assert_verify_never_panics(&input);
    }

    #[hegel::test]
    fn c14n_is_idempotent_for_inclusive_and_exclusive(tc: TestCase) {
        let mut budget = 24;
        let root = draw_elem_spec(&tc, 0, &mut budget);
        let with_comments = tc.draw(gs::booleans());
        let prefix_list = tc.draw(gs::sampled_from(PREFIX_LISTS));

        let empty = HashMap::new();
        let mut xml = String::new();
        let mut flipped_xml = String::new();
        render_elem(&root, &empty, false, &mut xml);
        render_elem(&root, &empty, true, &mut flipped_xml);

        let doc = parse_xml(&xml, 1024 * 1024, 100_000, 128).unwrap();
        let first_child = doc.root_element().children().find(Node::is_element);

        for (mode, plist) in [
            (C14nMode::Inclusive, ""),
            (C14nMode::Exclusive, prefix_list),
        ] {
            let once = c14n_elem(&doc, doc.root_element(), mode, with_comments, plist, false);
            let twice = c14n_str(&once, mode, with_comments, plist, false);
            let flipped = c14n_str(&flipped_xml, mode, with_comments, plist, false);
            if !with_comments {
                assert!(
                    !once.contains("<!--"),
                    "C14N emitted comment with with_comments=false (mode={mode:?}, plist={plist:?}) for:\n{xml}"
                );
            }
            assert_eq!(
                &once, &twice,
                "C14N not idempotent (mode={mode:?}, with_comments={with_comments}, plist={plist:?}) for:\n{xml}"
            );
            assert_eq!(
                &once, &flipped,
                "C14N not style-invariant (mode={mode:?}, with_comments={with_comments}, plist={plist:?}) for:\nA={xml}\nB={flipped_xml}"
            );

            if let Some(child) = first_child {
                let child_once = c14n_elem(&doc, child, mode, with_comments, plist, false);
                let child_twice = c14n_str(&child_once, mode, with_comments, plist, false);
                if !with_comments {
                    assert!(
                        !child_once.contains("<!--"),
                        "child C14N emitted comment with with_comments=false (mode={mode:?}, plist={plist:?}) for:\n{xml}"
                    );
                }
                assert_eq!(
                    child_once, child_twice,
                    "child C14N not idempotent (mode={mode:?}, with_comments={with_comments}, plist={plist:?}) for:\n{xml}"
                );
            }
        }
    }

    #[hegel::test]
    fn decode_node_base64_bounded_matches_core_and_streams_boundary(tc: TestCase) {
        let is_boundary = tc.draw(gs::booleans());
        let raw = if is_boundary {
            let len = tc.draw(gs::integers::<usize>().min_value(3065).max_value(3085));
            let pattern = tc.draw(gs::binary().min_size(1).max_size(32));
            let tail = tc.draw(gs::binary().max_size(4));
            let mut buf: Vec<u8> = pattern.into_iter().cycle().take(len).collect();
            let tail_start = len - tail.len();
            buf[tail_start..].copy_from_slice(&tail);
            buf
        } else {
            tc.draw(gs::binary().max_size(64))
        };

        let b64 = if tc.draw(gs::booleans()) {
            let mut encoded = encode_base64_compact(&raw);
            let ws_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
            for _ in 0..ws_count {
                let pos = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(encoded.len()),
                );
                let ws = tc.draw(gs::sampled_from(&[" ", "\t", "\n", "\r\n", "\r"][..]));
                encoded.insert_str(pos, ws);
            }
            encoded
        } else if is_boundary {
            let mut encoded = encode_base64_compact(&raw);
            match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
                0 => encoded.push_str("AAAA"),
                1 => {
                    let pos = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(encoded.len() - 1),
                    );
                    encoded.replace_range(pos..=pos, "!");
                }
                _ => {
                    let drop_n = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
                    encoded.truncate(encoded.len() - drop_n);
                }
            }
            encoded
        } else {
            tc.draw(gs::text().alphabet("ABZabz09+/= \t\n\r!-_").max_size(64))
        };

        let chunk_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(6));
        let mut cuts = Vec::with_capacity(chunk_count - 1);
        for _ in 1..chunk_count {
            cuts.push(tc.draw(gs::integers::<usize>().min_value(0).max_value(b64.len())));
        }
        cuts.sort_unstable();
        let mut inner = String::with_capacity(b64.len() + 64);
        let mut prev = 0usize;
        for cut in cuts {
            inner.push_str(&b64[prev..cut]);
            let sep = tc.draw(gs::sampled_from(
                &[
                    "<!--c-->",
                    "<?pi?>",
                    " ",
                    "\t",
                    "\n",
                    "\r\n",
                    "<![CDATA[]]>",
                    "<![CDATA[ ]]>",
                    "<![CDATA[\r\n]]>",
                    "&#xA;",
                    "&#xD;",
                    "&#x20;",
                ][..],
            ));
            inner.push_str(sep);
            prev = cut;
        }
        inner.push_str(&b64[prev..]);

        let xml = format!("<v>{inner}</v>");
        let doc = parse_xml(&xml, 64 * 1024, 64, 8).unwrap();
        let root = doc.root_element();

        let mut joined = String::new();
        for child in root.children() {
            if child.is_text() {
                joined.push_str(child.text().unwrap_or(""));
            }
        }

        let max_decoded = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
            0 => raw.len(),
            1 => raw.len().saturating_sub(1),
            _ => raw.len().saturating_add(3),
        };
        let max_raw = joined.len().saturating_add(16);
        if joined.len() <= max_decoded.saturating_mul(2).max(256) {
            assert_eq!(
                decode_node_base64_bounded(root, max_raw, max_decoded).ok(),
                decode_base64_xml_bounded(&joined, max_decoded).ok(),
            );
        }
        if !joined.is_empty() {
            assert_eq!(
                decode_node_base64_bounded(root, joined.len() - 1, max_decoded),
                Err(()),
            );
        }

        let with_elem_xml = format!("<v>{inner}<x/></v>");
        let with_elem_doc = parse_xml(&with_elem_xml, 64 * 1024, 64, 8).unwrap();
        assert_eq!(
            decode_node_base64_bounded(with_elem_doc.root_element(), max_raw, max_decoded),
            Err(()),
        );
    }

    fn dom_err_key(err: &CryptoError) -> (&'static str, usize, usize) {
        match err {
            CryptoError::DtdNotAllowed => ("DtdNotAllowed", 0, 0),
            CryptoError::InputTooLarge { actual, max } => ("InputTooLarge", *actual, *max),
            CryptoError::XmlDepthExceeded { max } => ("XmlDepthExceeded", 0, *max),
            CryptoError::TooManyXmlNodes { max } => ("TooManyXmlNodes", 0, *max as usize),
            CryptoError::XmlMissingRootElement => ("XmlMissingRootElement", 0, 0),
            CryptoError::InvalidXml(_) => ("InvalidXml", 0, 0),
            CryptoError::MissingSignature => ("MissingSignature", 0, 0),
            _ => ("Other", 0, 0),
        }
    }

    fn normalize_eol(s: &str) -> String {
        s.replace("\r\n", "\n").replace('\r', "\n")
    }

    fn inject_closing_tag_ws(xml: &str, ws: &str) -> String {
        if ws.is_empty() {
            return xml.to_owned();
        }
        let mut out = String::with_capacity(xml.len());
        let mut rest = xml;
        while let Some(pos) = rest.find("</") {
            out.push_str(&rest[..pos + 2]);
            rest = &rest[pos + 2..];
            if let Some(gt) = rest.find('>') {
                out.push_str(&rest[..gt]);
                out.push_str(ws);
                out.push('>');
                rest = &rest[gt + 1..];
            }
        }
        out.push_str(rest);
        out
    }

    #[hegel::test]
    fn dom_build_and_validate_only_match(tc: TestCase) {
        let input = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
            0 => tc.draw(gs::text().max_size(256)),
            1 => draw_xml_like(&tc),
            _ => {
                let mut budget = 24;
                let root = draw_elem_spec(&tc, 0, &mut budget);
                let mut xml = String::new();
                render_elem(&root, &HashMap::new(), tc.draw(gs::booleans()), &mut xml);
                xml
            }
        };
        let max_bytes = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(3)) {
            0 => input.len().saturating_sub(1),
            1 => input.len(),
            2 => input.len().saturating_add(1),
            _ => 4096,
        };
        let max_nodes = if tc.draw(gs::booleans()) {
            tc.draw(gs::integers::<u32>().min_value(0).max_value(32))
        } else {
            1024
        };
        let max_depth = if tc.draw(gs::booleans()) {
            tc.draw(gs::integers::<usize>().min_value(0).max_value(6))
        } else {
            64
        };

        let built = parse_xml(&input, max_bytes, max_nodes, max_depth);
        let validated = parse_xml_validate_only(&input, max_bytes, max_nodes, max_depth);
        match (&built, &validated) {
            (Ok(_), Ok(())) => {}
            (Err(e1), Err(e2)) => {
                assert_eq!(std::mem::discriminant(e1), std::mem::discriminant(e2));
                assert_eq!(dom_err_key(e1), dom_err_key(e2));
            }
            (a, b) => panic!(
                "parse_xml={a:?} vs validate_only={b:?} for {input:?} (b={max_bytes}, n={max_nodes}, d={max_depth})"
            ),
        }

        for allow_encrypted in [false, true] {
            for check_ids in [false, true] {
                let probed = parse_xml_or_missing_signature(
                    &input,
                    max_bytes,
                    max_nodes,
                    max_depth,
                    allow_encrypted,
                    check_ids,
                );
                match (&built, &probed) {
                    (Ok(_), Ok(_)) => {}
                    (Ok(doc), Err(CryptoError::MissingSignature)) => {
                        if check_ids {
                            let scan = scan_document(doc, max_depth)
                                .expect("validate-only probe must not skip ID/xml:id validation");
                            assert!(scan.signature_nodes.is_empty());
                            if allow_encrypted {
                                assert!(!scan.root_has_encrypted_assertion);
                            }
                        } else {
                            for node in doc.descendants() {
                                assert!(!is_element_qname(node, XML_DSIG_NS, "Signature"));
                                if allow_encrypted {
                                    assert!(!is_element_qname(
                                        node,
                                        SAML_ASSERTION_NS,
                                        "EncryptedAssertion"
                                    ));
                                }
                            }
                        }
                    }
                    (Err(e1), Err(e2)) => {
                        assert_eq!(std::mem::discriminant(e1), std::mem::discriminant(e2));
                        assert_eq!(dom_err_key(e1), dom_err_key(e2));
                    }
                    (a, b) => panic!(
                        "parse_xml={a:?} vs probe(enc={allow_encrypted}, ids={check_ids})={b:?} for {input:?}"
                    ),
                }
            }
        }
    }

    #[hegel::test]
    fn c14n_deep_subtree_matches_ast_ancestor_oracle(tc: TestCase) {
        let ancestor_depth = tc.draw(gs::integers::<usize>().min_value(2).max_value(4));
        let force_undecl = tc.draw(gs::booleans());
        let with_comments = tc.draw(gs::booleans());
        let prefix_list = tc.draw(gs::sampled_from(PREFIX_LISTS));

        let mut ancestors = Vec::with_capacity(ancestor_depth);
        for _ in 0..ancestor_depth {
            let mut zero = 0;
            ancestors.push(draw_elem_spec(&tc, 4, &mut zero));
        }
        if force_undecl {
            ancestors[0].decls.insert(0, ("", Some("urn:one")));
            ancestors[1].decls.insert(0, ("", None));
        }
        let mut budget = 16;
        let mut target = draw_elem_spec(&tc, 0, &mut budget);
        target.attrs.push(AttrSpec::Normal {
            prefix: "",
            name: "ID",
            val: "target".to_owned(),
            single_quote: false,
        });

        let apply_decls =
            |decls: &[(&'static str, Option<&'static str>)],
             ns: &mut BTreeMap<&'static str, &'static str>| {
                let mut seen = HashSet::new();
                for &(prefix, uri) in decls {
                    if !seen.insert(prefix) {
                        continue;
                    }
                    if prefix.is_empty() {
                        match uri {
                            Some(u) => {
                                ns.insert("", u);
                            }
                            None => {
                                ns.remove("");
                            }
                        }
                    } else if let Some(u) = uri {
                        ns.insert(prefix, u);
                    }
                }
            };
        let apply_xml_attrs =
            |attrs: &[AttrSpec], out: &mut BTreeMap<&'static str, &'static str>| {
                let mut seen = HashSet::new();
                for attr in attrs {
                    match attr {
                        AttrSpec::XmlLang(v) if seen.insert("lang") => {
                            out.insert("lang", *v);
                        }
                        AttrSpec::XmlSpace(v) if seen.insert("space") => {
                            out.insert("space", *v);
                        }
                        _ => {}
                    }
                }
            };

        let mut oracle_ns = BTreeMap::new();
        let mut oracle_xml = BTreeMap::new();
        let mut target_own_xml = BTreeMap::new();
        for anc in &ancestors {
            apply_decls(&anc.decls, &mut oracle_ns);
            apply_xml_attrs(&anc.attrs, &mut oracle_xml);
        }
        apply_decls(&target.decls, &mut oracle_ns);
        apply_xml_attrs(&target.attrs, &mut oracle_xml);
        apply_xml_attrs(&target.attrs, &mut target_own_xml);

        let mut excl_ns: BTreeMap<&'static str, &'static str> = BTreeMap::new();
        let elem_prefix = if !target.prefix.is_empty() && oracle_ns.contains_key(target.prefix) {
            target.prefix
        } else {
            ""
        };
        if let Some(&u) = oracle_ns.get(elem_prefix) {
            excl_ns.insert(elem_prefix, u);
        }
        let mut seen_attrs: HashSet<(&str, &str)> = HashSet::new();
        for attr in &target.attrs {
            match attr {
                AttrSpec::Normal { prefix, name, .. } => {
                    let (p, ns_uri) = if !prefix.is_empty()
                        && let Some(&u) = oracle_ns.get(prefix)
                    {
                        (*prefix, u)
                    } else {
                        ("", "")
                    };
                    if seen_attrs.insert((ns_uri, *name)) && !p.is_empty() {
                        excl_ns.insert(p, ns_uri);
                    }
                }
                AttrSpec::XmlLang(_) => {
                    seen_attrs.insert((XML_NAMESPACE, "lang"));
                }
                AttrSpec::XmlSpace(_) => {
                    seen_attrs.insert((XML_NAMESPACE, "space"));
                }
            }
        }
        let parsed_pl = PrefixList::parse(prefix_list).unwrap();
        for &p in parsed_pl.as_slice() {
            if let Some(&u) = oracle_ns.get(p) {
                excl_ns.insert(p, u);
            }
        }

        let mut root = target;
        for mut anc in ancestors.into_iter().rev() {
            anc.children.push(ChildSpec::Elem(root));
            root = anc;
        }
        let mut xml = String::new();
        let mut flipped_xml = String::new();
        render_elem(&root, &HashMap::new(), false, &mut xml);
        render_elem(&root, &HashMap::new(), true, &mut flipped_xml);

        let doc = parse_xml(&xml, 1024 * 1024, 100_000, 128).unwrap();
        let flipped_doc = parse_xml(&flipped_xml, 1024 * 1024, 100_000, 128).unwrap();
        let target_node = doc
            .descendants()
            .find(|n| n.is_element() && unprefixed_attr(*n, "ID") == Some("target"))
            .unwrap();
        let flipped_target = flipped_doc
            .descendants()
            .find(|n| n.is_element() && unprefixed_attr(*n, "ID") == Some("target"))
            .unwrap();

        let mut ws = C14nWorkspace::new();
        let mut flipped_ws = C14nWorkspace::new();
        for (mode, plist, expected_ns, expected_xml) in [
            (C14nMode::Inclusive, "", &oracle_ns, &oracle_xml),
            (C14nMode::Exclusive, prefix_list, &excl_ns, &target_own_xml),
        ] {
            let once = c14n_elem_with_ws(
                &doc,
                target_node,
                mode,
                with_comments,
                plist,
                false,
                &mut ws,
            );
            if !with_comments {
                assert!(!once.contains("<!--"));
            }
            let once_doc = parse_xml(&once, 1024 * 1024, 100_000, 128).unwrap();
            let apex = once_doc.root_element();
            let got_ns: BTreeMap<&str, &str> = apex.own_namespaces().collect();
            let got_xml: BTreeMap<&str, &str> = apex
                .attributes()
                .filter(|a| a.namespace() == Some(XML_NAMESPACE))
                .map(|a| (a.name(), a.value()))
                .collect();
            assert_eq!(
                got_ns, *expected_ns,
                "mode={mode:?} plist={plist:?} xml={xml}"
            );
            assert_eq!(
                got_xml, *expected_xml,
                "mode={mode:?} plist={plist:?} xml={xml}"
            );
            assert_eq!(once, c14n_str(&once, mode, with_comments, plist, false));
            assert_eq!(
                once,
                c14n_elem_with_ws(
                    &flipped_doc,
                    flipped_target,
                    mode,
                    with_comments,
                    plist,
                    false,
                    &mut flipped_ws
                )
            );
        }
    }

    const RELATIVE_NAMESPACE_ERROR: &str = "invalid XML value: relative namespace URI";

    #[test]
    fn dom_rejects_relative_namespace_accepted_by_xml_de() {
        let xml = r#"<a xmlns="a"/>"#;
        deserialize_xml_bounded_strict_root::<IgnoredElement>(xml, xml.len(), &["a"], "a").unwrap();
        assert!(matches!(
            parse_xml(xml, xml.len(), DEFAULT_MAX_XML_NODES, DEFAULT_MAX_XML_DEPTH),
            Err(CryptoError::InvalidXml(msg)) if msg == RELATIVE_NAMESPACE_ERROR
        ));
    }

    #[hegel::test]
    fn dom_matches_xml_de_rejection_and_normalization(tc: TestCase) {
        let prolog = tc.draw(gs::sampled_from(
            &[
                "",
                " ",
                "\u{FEFF}",
                "\u{FEFF}\u{FEFF}",
                "<?xml version=\"1.0\"?>",
            ][..],
        ));
        let body = if tc.draw(gs::booleans()) {
            draw_xml_like(&tc).replace("<!DOCTYPE", "")
        } else {
            let mut budget = 16;
            let elem = draw_elem_spec(&tc, 0, &mut budget);
            let mut out = String::new();
            render_elem(&elem, &HashMap::new(), tc.draw(gs::booleans()), &mut out);
            out
        };
        let xml = format!("{prolog}<r xmlns=\"urn:root\">{body}</r>");
        if !xml
            .as_bytes()
            .windows(9)
            .any(|w| w.eq_ignore_ascii_case(b"<!doctype"))
            && !xml.contains("XMLSchema-instance")
        {
            let dom_res = parse_xml(
                &xml,
                1024 * 1024,
                DEFAULT_MAX_XML_NODES,
                DEFAULT_MAX_XML_DEPTH,
            );
            let de_res = deserialize_xml_bounded_strict_root::<IgnoredElement>(
                &xml,
                1024 * 1024,
                &["r"],
                "urn:root",
            );
            match (dom_res, de_res) {
                (Ok(doc), Ok((_, de_nodes, _))) => {
                    let dom_elems = doc.descendants().filter(Node::is_element).count();
                    assert_eq!(u32::try_from(dom_elems + 1).unwrap(), de_nodes);
                }
                (Err(_), Err(_)) => {}
                // C14N forbids relative namespaces; Namespaces 1.0 §2.2 only deprecates them.
                (Err(CryptoError::InvalidXml(msg)), Ok(_)) if msg == RELATIVE_NAMESPACE_ERROR => {}
                (dom, de) => panic!("dom={dom:?} vs xml_de={de:?} for {xml:?}"),
            }
        }

        let raw_attr = draw_attr_val(&tc);
        const TEXT_PARTS: &[&str] = &[
            "",
            "x",
            " ",
            "\t",
            "\r",
            "\n",
            "\r\n",
            "&amp;",
            "&lt;",
            "&gt;",
            "&quot;",
            "&apos;",
            "&#xD;",
            "&#xA;",
            "&#x9;",
            "<![CDATA[]]>",
            "<![CDATA[ab]]>",
            "<![CDATA[c\r\nd\re]]>",
            "<!--c-->",
            "<?p?>",
        ];
        let raw_text = tc
            .draw(gs::vecs(gs::sampled_from(TEXT_PARTS)).max_size(10))
            .concat();
        let attr_xml = format!(
            r#"<saml2:Attribute xmlns:saml2="{SAML_ASSERTION_NS}" Name="{raw_attr}"><saml2:AttributeValue>{raw_text}</saml2:AttributeValue></saml2:Attribute>"#
        );
        let attr_doc = parse_xml(
            &attr_xml,
            64 * 1024,
            DEFAULT_MAX_XML_NODES,
            DEFAULT_MAX_XML_DEPTH,
        )
        .unwrap();
        let de_attr: CoreAttribute = deserialize_xml(&attr_xml).unwrap();
        assert_eq!(
            Some(de_attr.name.as_str()),
            unprefixed_attr(attr_doc.root_element(), "Name")
        );
        assert_eq!(de_attr.values.len(), 1);
        let val_node = attr_doc
            .root_element()
            .children()
            .find(Node::is_element)
            .unwrap();
        let mut dom_text = String::new();
        for child in val_node.children() {
            if child.is_text() {
                dom_text.push_str(child.text().unwrap_or(""));
            }
        }
        assert_eq!(de_attr.values[0].value.as_deref(), Some(dom_text.as_str()));
    }

    #[hegel::test]
    fn dom_pending_text_coalescing_and_cr_entity(tc: TestCase) {
        const PLAIN: &[&str] = &["a", "bc", " ", "\r", "\n", "\r\n", "x\r\ny\rz", "é", "🎉"];
        const CDATA: &[&str] = &["", "hi", "p\r\nq\rr", "&amp;", "\r", "\n"];
        const REFS: &[(&str, char)] = &[
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
            ("&#xD;", '\r'),
            ("&#13;", '\r'),
            ("&#xA;", '\n'),
            ("&#x9;", '\t'),
            ("&#x20;", ' '),
            ("&#x26;", '&'),
            ("&#x1F600;", '\u{1F600}'),
        ];
        const SEPS: &[&str] = &["<!--c-->", "<?p?>", "<k/>"];

        #[derive(Debug, PartialEq, Eq)]
        enum Child {
            Text(String),
            Other,
        }

        let count = tc.draw(gs::integers::<usize>().min_value(0).max_value(16));
        let mut xml = String::from("<e>");
        let mut raw_plain = String::new();
        let mut cur_text = String::new();
        let mut expected = Vec::new();
        let flush_plain = |raw: &mut String, cur: &mut String| {
            if !raw.is_empty() {
                cur.push_str(&normalize_eol(raw));
                raw.clear();
            }
        };
        for _ in 0..count {
            match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(3)) {
                0 => {
                    let s = tc.draw(gs::sampled_from(PLAIN));
                    xml.push_str(s);
                    raw_plain.push_str(s);
                }
                1 => {
                    flush_plain(&mut raw_plain, &mut cur_text);
                    let s = tc.draw(gs::sampled_from(CDATA));
                    xml.push_str("<![CDATA[");
                    xml.push_str(s);
                    xml.push_str("]]>");
                    cur_text.push_str(&normalize_eol(s));
                }
                2 => {
                    flush_plain(&mut raw_plain, &mut cur_text);
                    let (raw, ch) = tc.draw(gs::sampled_from(REFS));
                    xml.push_str(raw);
                    cur_text.push(ch);
                }
                _ => {
                    flush_plain(&mut raw_plain, &mut cur_text);
                    if !cur_text.is_empty() {
                        expected.push(Child::Text(std::mem::take(&mut cur_text)));
                    }
                    xml.push_str(tc.draw(gs::sampled_from(SEPS)));
                    expected.push(Child::Other);
                }
            }
        }
        flush_plain(&mut raw_plain, &mut cur_text);
        if !cur_text.is_empty() {
            expected.push(Child::Text(cur_text));
        }
        xml.push_str("</e>");

        let doc = parse_xml(&xml, 64 * 1024, 1024, 16).unwrap();
        let mut prev_text = false;
        let actual: Vec<Child> = doc
            .root_element()
            .children()
            .map(|c| {
                if c.is_text() {
                    assert!(!prev_text, "adjacent uncoalesced text nodes in {xml:?}");
                    prev_text = true;
                    let t = c.text().unwrap();
                    assert!(!t.is_empty(), "empty text node in {xml:?}");
                    Child::Text(t.to_owned())
                } else {
                    prev_text = false;
                    Child::Other
                }
            })
            .collect();
        assert_eq!(actual, expected, "mismatch for {xml:?}");
    }

    #[hegel::test]
    fn dom_node_ranges_closing_ws_bom_and_tree_invariants(tc: TestCase) {
        let mut budget = 24;
        let root_spec = draw_elem_spec(&tc, 0, &mut budget);
        let bom = if tc.draw(gs::booleans()) {
            "\u{FEFF}"
        } else {
            ""
        };
        let pre = tc.draw(gs::sampled_from(&["", "<!--p-->", "<?pi v?>"][..]));
        let post = tc.draw(gs::sampled_from(&["", "<!--q-->", "<?pi2?>"][..]));
        let close_ws = tc.draw(gs::sampled_from(&["", " ", "\t", "  \r\n "][..]));

        let mut rendered = String::new();
        render_elem(
            &root_spec,
            &HashMap::new(),
            tc.draw(gs::booleans()),
            &mut rendered,
        );
        let spaced = inject_closing_tag_ws(&rendered, close_ws);
        let xml = format!("{bom}{pre}{spaced}{post}");

        let doc = parse_xml(&xml, 1024 * 1024, 10_000, 128).unwrap();
        assert_eq!(
            doc.input_text(),
            xml.strip_prefix('\u{FEFF}').unwrap_or(&xml)
        );
        assert!(doc.root().parent().is_none());
        let root_elems: Vec<_> = doc.root().children().filter(Node::is_element).collect();
        assert_eq!(root_elems, vec![doc.root_element()]);

        let mut visited = 0usize;
        let mut stack = vec![doc.root()];
        while let Some(node) = stack.pop() {
            visited += 1;
            let mut prev_elem_end = 0usize;
            for child in node.children() {
                assert_eq!(child.parent(), Some(node));
                if child.is_element() {
                    let r = child.range();
                    assert!(prev_elem_end <= r.start);
                    prev_elem_end = r.end;
                    if node.is_element() {
                        assert!(node.range().start < r.start && r.end < node.range().end);
                    }
                    let slice = &doc.input_text()[r];
                    let qname = child.qname();
                    assert!(
                        slice
                            .strip_prefix('<')
                            .and_then(|s| s.strip_prefix(qname))
                            .is_some()
                    );
                    assert!(slice.ends_with('>'));
                    if !slice.ends_with("/>") {
                        let close_start = slice.rfind("</").unwrap();
                        assert_eq!(
                            slice[close_start + 2..slice.len() - 1]
                                .trim_end_matches([' ', '\t', '\r', '\n']),
                            qname
                        );
                    }
                    let expected_qname = if child.prefix().is_empty() {
                        child.local_name().to_owned()
                    } else {
                        format!("{}:{}", child.prefix(), child.local_name())
                    };
                    assert_eq!(qname, expected_qname);
                } else {
                    assert_eq!(child.range(), 0..0);
                }
                stack.push(child);
            }
        }
        assert_eq!(visited, doc.descendants().count());
    }

    #[hegel::test]
    fn dom_pi_whitespace_preservation(tc: TestCase) {
        const TARGETS: &[&str] = &["pi", "t", "xml-stylesheet", "XMLx", "a_b-1"];
        const LEAD_WS: &[&str] = &[" ", "\t", "   ", " \t\r\n "];
        const DATA: &[&str] = &["", "v", "a b", "v  ", "v\t\n ", "x\r\ny ", "a=1 b='2'   "];

        let target = tc.draw(gs::sampled_from(TARGETS));
        let lead_ws = tc.draw(gs::sampled_from(LEAD_WS));
        let data = tc.draw(gs::sampled_from(DATA));

        let bare_xml = format!("<e><?{target}?></e>");
        let bare_doc = parse_xml(&bare_xml, 1024, 16, 8).unwrap();
        let bare_pi = bare_doc
            .root_element()
            .children()
            .next()
            .and_then(Node::pi)
            .unwrap();
        assert_eq!(bare_pi.target, target);
        assert_eq!(bare_pi.value, None);

        let xml = format!("<e><?{target}{lead_ws}{data}?></e>");
        let doc = parse_xml(&xml, 1024, 16, 8).unwrap();
        let pi = doc
            .root_element()
            .children()
            .next()
            .and_then(Node::pi)
            .unwrap();
        assert_eq!(pi.target, target);
        let expected_val = (!data.is_empty()).then_some(data);
        assert_eq!(pi.value, expected_val);

        let c14n = c14n_elem(
            &doc,
            doc.root_element(),
            C14nMode::Inclusive,
            false,
            "",
            false,
        );
        let expected_c14n = match expected_val {
            None => format!("<e><?{target}?></e>"),
            Some(v) => format!("<e><?{target} {}?></e>", normalize_eol(v)),
        };
        assert_eq!(c14n, expected_c14n);
    }
}
