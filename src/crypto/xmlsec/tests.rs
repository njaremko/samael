use super::*;

const RSA_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
const RSA_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/idp_cert.der");
const ALT_RSA_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/private.der");
const ALT_RSA_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/public.der");
const EC_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/ec_cert.der");
const EC_SIGNED_RESPONSE: &str =
    include_str!("../../../test_vectors/response_signed_by_idp_ecdsa.xml");
const DIGEST_SHA256: &str = AllowedDigestAlgorithm::Sha256.uri();

fn rsa_cert() -> CertificateDer {
    CertificateDer::from(RSA_CERT_DER.to_vec())
}

fn alt_rsa_cert() -> CertificateDer {
    CertificateDer::from(ALT_RSA_CERT_DER.to_vec())
}

fn ec_cert() -> CertificateDer {
    CertificateDer::from(EC_CERT_DER.to_vec())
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
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{c14n}"/><ds:SignatureMethod Algorithm="{sig_alg}"/><ds:Reference URI="{ref_uri}"><ds:Transforms>{transform_xml}</ds:Transforms><ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    )
}

fn standard_sig_template(ref_uri: &str) -> String {
    sig_template(
        ref_uri,
        TRANSFORM_EXCL_C14N,
        AllowedSignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DIGEST_SHA256,
    )
}

fn signed_response_xml() -> String {
    let sig = standard_sig_template("#resp1");
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{sig}<saml:Issuer>https://idp.example.com</saml:Issuer></samlp:Response>"#
    );
    XmlSec::sign_xml(xml, RSA_KEY_DER).unwrap()
}

#[test]
fn xmlsec_reports_enabled() {
    assert!(XmlSec::is_enabled());
}

#[test]
fn verifies_signed_root_and_signed_assertion_and_dual_signed_response() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    let resp = signed_response_xml();
    let verified = XmlSec::verify_and_extract_signed(&resp, &certs, &policy).unwrap();
    assert!(verified.root_was_signed);
    assert_eq!(verified.matched_cert_index, 0);
    assert_eq!(verified.root_local_name, "Response");
    assert_eq!(verified.root_namespace.as_deref(), Some(SAML_PROTOCOL_NS));
    assert!(!verified.has_encrypted_assertion);
    assert!(verified.xml.contains("resp1"));

    let assertion_sig = standard_sig_template("#assert1");
    let unsigned_resp_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Assertion ID="assert1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{assertion_sig}<saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion></samlp:Response>"#
    );
    let assertion_signed = XmlSec::sign_xml(unsigned_resp_template, ALT_RSA_KEY_DER).unwrap();
    let verified_assertion = XmlSec::verify_and_extract_signed(
        &assertion_signed,
        &[rsa_cert(), alt_rsa_cert()],
        &policy,
    )
    .unwrap();
    assert!(!verified_assertion.root_was_signed);
    assert_eq!(verified_assertion.matched_cert_index, 1);
    assert_eq!(verified_assertion.root_local_name, "Assertion");
    assert_eq!(
        verified_assertion.root_namespace.as_deref(),
        Some(SAML_ASSERTION_NS)
    );
    assert!(!verified_assertion.has_encrypted_assertion);
    assert!(verified_assertion.xml.contains("assert1"));
    assert!(!verified_assertion.xml.contains("samlp:Response"));

    // Insert an outer Response signature signed with a different key (`RSA_KEY_DER`, index 0)
    // and verify `matched_cert_index` reflects the primary (extracted root) signature.
    let resp_sig = standard_sig_template("#resp1");
    let dual_template = assertion_signed.replacen(
        "><saml:Assertion",
        &format!(">{resp_sig}<saml:Assertion"),
        1,
    );
    let dual_signed = XmlSec::sign_xml(dual_template, RSA_KEY_DER).unwrap();
    let verified_dual =
        XmlSec::verify_and_extract_signed(&dual_signed, &[alt_rsa_cert(), rsa_cert()], &policy)
            .unwrap();
    assert!(verified_dual.root_was_signed);
    assert_eq!(verified_dual.matched_cert_index, 1);
    assert_eq!(verified_dual.root_local_name, "Response");
    assert!(verified_dual.xml.contains("resp1"));
}

#[test]
fn detects_direct_child_encrypted_assertion_in_saml_namespace_only() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let sig = standard_sig_template("#resp1");

    let with_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{sig}<saml:EncryptedAssertion/></samlp:Response>"#
    );
    let signed_enc = XmlSec::sign_xml(with_enc, RSA_KEY_DER).unwrap();
    let verified = XmlSec::verify_and_extract_signed(&signed_enc, &certs, &policy).unwrap();
    assert!(verified.has_encrypted_assertion);

    let nested_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{sig}<Wrapper><saml:EncryptedAssertion/></Wrapper></samlp:Response>"#
    );
    let signed_nested = XmlSec::sign_xml(nested_enc, RSA_KEY_DER).unwrap();
    let verified_nested =
        XmlSec::verify_and_extract_signed(&signed_nested, &certs, &policy).unwrap();
    assert!(!verified_nested.has_encrypted_assertion);

    let wrong_ns_enc = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:other="urn:example:other" ID="resp1">{sig}<other:EncryptedAssertion/></samlp:Response>"#
    );
    let signed_wrong_ns = XmlSec::sign_xml(wrong_ns_enc, RSA_KEY_DER).unwrap();
    let verified_wrong_ns =
        XmlSec::verify_and_extract_signed(&signed_wrong_ns, &certs, &policy).unwrap();
    assert!(!verified_wrong_ns.has_encrypted_assertion);
}

#[test]
fn rejects_malformed_xml_interior_nul_and_enforces_utf8_encoding() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    // Malformed XML must be rejected instead of silently recovered.
    assert!(XmlSec::verify_and_extract_signed(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Unclosed></samlp:Response>"#,
        &certs,
        &policy,
    )
    .is_err());

    // Declared ISO-8859-1 is ignored in favor of UTF-8 so UTF-8 bytes are not mojibaked.
    let doc = parse_xml_strict(r#"<?xml version="1.0" encoding="ISO-8859-1"?><Root>café</Root>"#)
        .unwrap();
    let root = doc.get_root_element().unwrap();
    assert_eq!(root.get_content(), "café");

    // Interior NUL bytes are rejected in both verify and sign.
    assert!(XmlSec::verify_and_extract_signed("<Root>\0</Root>", &certs, &policy).is_err());
    assert!(XmlSec::sign_xml("<Root>\0</Root>", RSA_KEY_DER).is_err());

    // Invalid UTF-8 bytes are rejected in sign_xml.
    assert!(XmlSec::sign_xml(b"\xff\xfe<Root/>".as_slice(), RSA_KEY_DER).is_err());
}

#[test]
fn sign_xml_rejects_dtd_duplicate_id_external_uri_and_xslt() {
    let sig = standard_sig_template("#r1");

    let dtd = format!(
        r#"<!DOCTYPE foo><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{sig}</samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::sign_xml(dtd, RSA_KEY_DER),
        Err(CryptoError::DtdNotAllowed)
    ));

    let dup_id = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{sig}<Child ID="r1"/></samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::sign_xml(dup_id, RSA_KEY_DER),
        Err(CryptoError::DuplicateIdAttribute { .. })
    ));

    let ext_sig = standard_sig_template("file:///etc/passwd");
    let ext = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{ext_sig}</samlp:Response>"#
    );
    assert!(XmlSec::sign_xml(ext, RSA_KEY_DER).is_err());

    let xslt_sig = sig_template(
        "#r1",
        TRANSFORM_EXCL_C14N,
        AllowedSignatureAlgorithm::RsaSha256.uri(),
        &[
            TRANSFORM_ENVELOPED,
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
        ],
        DIGEST_SHA256,
    );
    let xslt = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="r1">{xslt_sig}</samlp:Response>"#
    );
    assert!(XmlSec::sign_xml(xslt, RSA_KEY_DER).is_err());
}

#[test]
fn rejects_xslt_xpath_inclusive_c14n_and_invalid_transform_sequences() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    let xslt_sig = sig_template(
        "#resp1",
        TRANSFORM_EXCL_C14N,
        AllowedSignatureAlgorithm::RsaSha256.uri(),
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
        XmlSec::verify_and_extract_signed(&xslt_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    let xpath_xml = include_str!("../../../test_vectors/xpath_transform.xml");
    assert!(matches!(
        XmlSec::verify_and_extract_signed(xpath_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    let incl_c14n_sig = sig_template(
        "#resp1",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        AllowedSignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N],
        DIGEST_SHA256,
    );
    let incl_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{incl_c14n_sig}</samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&incl_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    // Repeated, >2, reordered, and missing `enveloped-signature` transform sequences.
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
            AllowedSignatureAlgorithm::RsaSha256.uri(),
            bad_transforms,
            DIGEST_SHA256,
        );
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{sig}</samlp:Response>"#
        );
        assert!(
            matches!(
                XmlSec::verify_and_extract_signed(&xml, &certs, &policy),
                Err(CryptoError::TransformNotAllowed { .. })
            ),
            "expected TransformNotAllowed for {bad_transforms:?}"
        );
    }

    // Omitted `<ds:Transforms>` element is rejected.
    let no_transforms_xml = format!(
        r##"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#resp1"><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##,
        AllowedSignatureAlgorithm::RsaSha256.uri()
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&no_transforms_xml, &certs, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));

    // Single `enveloped-signature` (without optional trailing C14N) is accepted when signed.
    let single_tf_sig = sig_template(
        "#resp1",
        TRANSFORM_EXCL_C14N,
        AllowedSignatureAlgorithm::RsaSha256.uri(),
        &[TRANSFORM_ENVELOPED],
        DIGEST_SHA256,
    );
    let single_tf_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1">{single_tf_sig}</samlp:Response>"#
    );
    let signed_single = XmlSec::sign_xml(single_tf_xml, RSA_KEY_DER).unwrap();
    assert!(XmlSec::verify_and_extract_signed(&signed_single, &certs, &policy).is_ok());
}

#[test]
fn rejects_multiple_references_and_omitted_uri() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let rsa_alg = AllowedSignatureAlgorithm::RsaSha256.uri();

    // Multiple references on a child `<saml:Assertion>` signature inside a signed Response.
    let root_sig = standard_sig_template("#resp1");
    let two_ref_child_sig = format!(
        r##"<ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference URI="#a1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference><ds:Reference URI="#a1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    );
    let multi_ref_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="resp1">{root_sig}<saml:Assertion ID="a1">{two_ref_child_sig}</saml:Assertion></samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&multi_ref_xml, &certs, &policy),
        Err(CryptoError::TooManyReferences { actual: 2, max: 1 })
    ));

    // Omitted `URI` attribute on `<ds:Reference>` is rejected (not treated as `URI=""`).
    let missing_uri_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{rsa_alg}"/><ds:Reference><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&missing_uri_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));
}

#[test]
fn rejects_dtd_duplicate_id_xml_id_and_xpointer_and_ignores_namespaced_id() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];

    let dtd_xml = format!(
        r#"<!DOCTYPE foo [<!ENTITY x "y">]><samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="resp1"/>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&dtd_xml, &certs, &policy),
        Err(CryptoError::DtdNotAllowed)
    ));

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
        assert!(
            matches!(
                XmlSec::verify_and_extract_signed(&dup_xml, &certs, &policy),
                Err(CryptoError::DuplicateIdAttribute { .. })
            ),
            "expected DuplicateIdAttribute for {dup_xml}"
        );
    }

    let bad_id_xml =
        format!(r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="element(/1/2)"/>"#);
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&bad_id_xml, &certs, &policy),
        Err(CryptoError::InvalidIdAttribute { .. })
    ));

    // `xpointer_attack_signed.xml` puts `element(/1/3)` in `ID`, caught by NCName validation.
    let xpointer_xml = include_str!("../../../test_vectors/xpointer_attack_signed.xml");
    assert!(matches!(
        XmlSec::verify_and_extract_signed(xpointer_xml, &certs, &policy),
        Err(CryptoError::InvalidIdAttribute { .. })
    ));

    // Even with a valid NCName ID, `#xpointer(...)` references are rejected.
    let xpointer_sig = standard_sig_template("#xpointer(id('root'))");
    let xpointer_ref_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" ID="root">{xpointer_sig}</samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&xpointer_ref_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    // Namespaced `x:ID` is ignored (does not register or trigger duplicate ID).
    let sig = standard_sig_template("#nsonly");
    let ns_only_xml = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:x="urn:example:x" x:ID="nsonly">{sig}</samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&ns_only_xml, &certs, &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    let sig_resp = standard_sig_template("#resp1");
    let ns_shadow_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:x="urn:example:x" ID="resp1">{sig_resp}<Child x:ID="resp1"/></samlp:Response>"#
    );
    let ns_shadow_signed = XmlSec::sign_xml(ns_shadow_template, RSA_KEY_DER).unwrap();
    assert!(XmlSec::verify_and_extract_signed(&ns_shadow_signed, &certs, &policy).is_ok());
}

#[test]
fn enforces_bounds_and_enveloped_structure() {
    let policy = SignaturePolicy::default();
    let certs = [rsa_cert()];
    let resp = signed_response_xml();

    assert!(matches!(
        XmlSec::verify_and_extract_signed(&resp, &[], &policy),
        Err(CryptoError::EmptyCertificates)
    ));
    assert!(matches!(
        XmlSec::verify_and_extract_signed(
            &resp,
            &certs,
            &SignaturePolicy {
                max_xml_bytes: 10,
                ..policy.clone()
            },
        ),
        Err(CryptoError::InputTooLarge { .. })
    ));
    assert!(matches!(
        XmlSec::verify_and_extract_signed("<Root/>", &certs, &policy),
        Err(CryptoError::MissingSignature)
    ));
    assert!(matches!(
        XmlSec::verify_and_extract_signed(
            &resp,
            &certs,
            &SignaturePolicy {
                max_signatures: 0,
                ..policy.clone()
            },
        ),
        Err(CryptoError::TooManySignatures { .. })
    ));
    assert!(matches!(
        XmlSec::verify_and_extract_signed(
            &resp,
            &certs,
            &SignaturePolicy {
                max_references: 0,
                ..policy.clone()
            },
        ),
        Err(CryptoError::TooManyReferences { .. })
    ));

    // Signature referencing a child instead of its direct parent is rejected.
    let non_enveloped_sig = standard_sig_template("#a1");
    let non_enveloped = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="r1">{non_enveloped_sig}<saml:Assertion ID="a1"/></samlp:Response>"#
    );
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&non_enveloped, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Signed assertion wrapped inside an arbitrary element is rejected.
    let wrapped_sig = standard_sig_template("#a1");
    let wrapped_template = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="r1"><Wrapper><saml:Assertion ID="a1">{wrapped_sig}</saml:Assertion></Wrapper></samlp:Response>"#
    );
    let wrapped_signed = XmlSec::sign_xml(wrapped_template, RSA_KEY_DER).unwrap();
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&wrapped_signed, &certs, &policy),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn supports_rsa_and_ecdsa_certificate_rollover_in_either_order() {
    let rsa_xml = signed_response_xml();
    let default_policy = SignaturePolicy::default();
    let v1 = XmlSec::verify_and_extract_signed(&rsa_xml, &[ec_cert(), rsa_cert()], &default_policy)
        .unwrap();
    assert_eq!(v1.matched_cert_index, 1);
    let v0 = XmlSec::verify_and_extract_signed(&rsa_xml, &[rsa_cert(), ec_cert()], &default_policy)
        .unwrap();
    assert_eq!(v0.matched_cert_index, 0);

    let ec_policy = SignaturePolicy {
        digest_algorithms: vec![AllowedDigestAlgorithm::Sha1, AllowedDigestAlgorithm::Sha256],
        ..SignaturePolicy::default()
    };
    assert_eq!(
        XmlSec::verify_and_extract_signed(EC_SIGNED_RESPONSE, &[rsa_cert(), ec_cert()], &ec_policy)
            .unwrap()
            .matched_cert_index,
        1
    );
    assert_eq!(
        XmlSec::verify_and_extract_signed(EC_SIGNED_RESPONSE, &[ec_cert(), rsa_cert()], &ec_policy)
            .unwrap()
            .matched_cert_index,
        0
    );

    // Tampered signed body fails with `InvalidSignature` across multiple certs.
    let tampered = rsa_xml.replacen("idp.example.com", "evil.example.com", 1);
    assert!(matches!(
        XmlSec::verify_and_extract_signed(&tampered, &[ec_cert(), rsa_cert()], &default_policy),
        Err(CryptoError::InvalidSignature)
    ));

    // A single malformed certificate is skipped when another certificate verifies.
    let malformed = CertificateDer::from(vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        XmlSec::verify_and_extract_signed(
            &rsa_xml,
            &[malformed.clone(), rsa_cert()],
            &default_policy
        )
        .unwrap()
        .matched_cert_index,
        1
    );
    assert!(XmlSec::verify_and_extract_signed(&rsa_xml, &[malformed], &default_policy).is_err());
}
