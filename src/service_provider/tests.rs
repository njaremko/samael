use super::response::validate_in_response_to;
use super::{Error, ServiceProvider, ServiceProviderBuilder};
use crate::crypto::{
    CertificateDer, CryptoError, SignaturePolicy, DEFAULT_ALLOWED_DIGEST_ALGORITHMS,
    DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS,
};
use crate::metadata::{EntityDescriptor, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING};
use crate::schema::{Assertion, AuthnRequest, Response};
use crate::traits::{saml_root_element, SamlRootElement, ToXml};
use base64::{engine::general_purpose, Engine as _};
use flate2::read::DeflateDecoder;
use jiff::{SignedDuration, Timestamp};
use openssl::pkey::PKey;
use std::io::Read;

const TEST_CERT_PEM: &str = include_str!("../../test_vectors/cert.pem");
const TEST_SP_CERT_PEM: &str = include_str!("../../test_vectors/sp_cert.pem");
const TEST_PRIVATE_DER: &[u8] = include_bytes!("../../test_vectors/private.der");

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/acs";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";

fn strip_pem_headers(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>()
}

fn ts(s: &str) -> Timestamp {
    s.parse().expect("valid test timestamp")
}

fn test_cert_b64() -> String {
    strip_pem_headers(TEST_CERT_PEM)
}

fn test_cert_der() -> CertificateDer {
    general_purpose::STANDARD
        .decode(test_cert_b64())
        .unwrap()
        .into()
}

fn test_sp_cert_der() -> CertificateDer {
    general_purpose::STANDARD
        .decode(strip_pem_headers(TEST_SP_CERT_PEM))
        .unwrap()
        .into()
}

fn idp_metadata_with_cert(entity_id: &str, cert_b64: &str) -> EntityDescriptor {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{cert_b64}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
    .parse()
    .unwrap()
}

fn base_sp() -> ServiceProvider {
    ServiceProviderBuilder::default()
        .entity_id(SP_ENTITY_ID)
        .acs_url(SP_ACS_URL)
        .idp_metadata(idp_metadata_with_cert(IDP_ENTITY_ID, &test_cert_b64()))
        .build()
}

fn sample_assertion_xml(
    id: &str,
    issue_instant: &str,
    in_response_to: Option<&str>,
    conditions_xml: &str,
    authn_statement_xml: &str,
) -> String {
    let irt_attr = in_response_to
        .map(|v| format!(r#" InResponseTo="{v}""#))
        .unwrap_or_default();
    format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{id}" Version="2.0" IssueInstant="{issue_instant}">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}"{irt_attr}/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {conditions_xml}
  {authn_statement_xml}
</saml:Assertion>"#
    )
}

fn default_conditions_xml() -> String {
    format!(
        r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
    <saml:AudienceRestriction>
      <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
    </saml:AudienceRestriction>
  </saml:Conditions>"#
    )
}

fn default_authn_statement_xml() -> &'static str {
    r#"<saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z" SessionNotOnOrAfter="2025-03-04T22:00:00Z" SessionIndex="sess-1">
    <saml:AuthnContext>
      <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>
    </saml:AuthnContext>
  </saml:AuthnStatement>"#
}

fn sample_response_xml(
    id: &str,
    issue_instant: &str,
    destination: Option<&str>,
    in_response_to: Option<&str>,
    body_xml: &str,
) -> String {
    let dest_attr = destination
        .map(|v| format!(r#" Destination="{v}""#))
        .unwrap_or_default();
    let irt_attr = in_response_to
        .map(|v| format!(r#" InResponseTo="{v}""#))
        .unwrap_or_default();
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{issue_instant}"{dest_attr}{irt_attr}>
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  {body_xml}
</samlp:Response>"#
    )
}

fn static_assert_send_sync<T: std::error::Error + Send + Sync + 'static>() {}

#[test]
fn test_error_is_send_sync_static() {
    static_assert_send_sync::<Error>();
}

#[test]
fn test_default_sp_has_safe_defaults() {
    let sp = ServiceProvider::default();
    assert!(sp.entity_id.is_none());
    assert!(sp.metadata_url.is_none());
    assert!(sp.acs_url.is_none());
    assert!(sp.slo_url.is_none());
    assert!(!sp.allow_idp_initiated);
    assert!(!sp.allow_rsa_1_5);
    assert!(!sp.allow_unsigned_cbc);
    assert!(!sp.authn_requests_signed);
    assert!(sp.want_assertions_signed);
    assert_eq!(sp.max_issue_delay, SignedDuration::from_secs(90));
    assert_eq!(sp.max_clock_skew, SignedDuration::from_secs(180));
    assert_eq!(
        sp.signature_policy.signature_algorithms,
        DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS
    );
    assert_eq!(
        sp.signature_policy.digest_algorithms,
        DEFAULT_ALLOWED_DIGEST_ALGORITHMS
    );
    assert_eq!(sp.signature_policy, SignaturePolicy::default());
}

#[test]
fn test_error_display_does_not_leak_secrets() {
    let err = Error::AssertionInResponseToInvalid {
        received: Some("received-id".to_string()),
    };
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        "SAML Assertion 'InResponseTo' did not match any expected request ID"
    );
    assert!(!rendered.contains("received-id"));

    let resp_err = Error::ResponseInResponseToInvalid {
        received: Some("secret-pending-id".to_string()),
    };
    assert_eq!(
        resp_err.to_string(),
        "SAML Response 'InResponseTo' did not match any expected request ID"
    );

    let cert_err = Error::FailedToParseCert;
    assert!(!cert_err.to_string().contains("MIIC"));
}

#[test]
fn test_missing_idp_signing_certs_rejected() {
    let sp = ServiceProviderBuilder::default()
        .entity_id(SP_ENTITY_ID)
        .acs_url(SP_ACS_URL)
        .idp_metadata(EntityDescriptor {
            entity_id: Some(IDP_ENTITY_ID.to_string()),
            ..Default::default()
        })
        .build();

    let err = sp
        .parse_xml_response_at("<samlp:Response/>", None, ts("2025-03-04T21:05:00Z"))
        .expect_err("missing IdP signing certs must fail closed");
    assert!(matches!(err, Error::MissingIdpSigningCertificates));
}

#[test]
fn test_missing_sp_config_rejected() {
    let now = ts("2025-03-04T21:05:00Z");
    let idp = idp_metadata_with_cert(IDP_ENTITY_ID, &test_cert_b64());

    let no_acs = ServiceProviderBuilder::default()
        .entity_id(SP_ENTITY_ID)
        .idp_metadata(idp.clone())
        .build();
    assert!(matches!(
        no_acs.parse_xml_response_at("<samlp:Response/>", None, now),
        Err(Error::MissingAcsUrl)
    ));

    let no_audience = ServiceProviderBuilder::default()
        .acs_url(SP_ACS_URL)
        .idp_metadata(idp.clone())
        .build();
    assert!(matches!(
        no_audience.parse_xml_response_at("<samlp:Response/>", None, now),
        Err(Error::MissingSpAudience)
    ));

    let mut idp_no_entity = idp;
    idp_no_entity.entity_id = None;
    let no_idp_entity = ServiceProviderBuilder::default()
        .entity_id(SP_ENTITY_ID)
        .acs_url(SP_ACS_URL)
        .idp_metadata(idp_no_entity)
        .build();
    assert!(matches!(
        no_idp_entity.parse_xml_response_at("<samlp:Response/>", None, now),
        Err(Error::MissingIdpEntityId)
    ));
}

#[test]
fn test_negative_timing_config_rejected() {
    let now = ts("2025-03-04T21:05:00Z");
    let mut sp = base_sp();
    sp.max_issue_delay = SignedDuration::from_secs(-1);
    assert!(matches!(
        sp.parse_xml_response_at("<samlp:Response/>", None, now),
        Err(Error::InvalidConfiguration(_))
    ));

    let mut sp = base_sp();
    sp.max_clock_skew = SignedDuration::from_secs(-5);
    assert!(matches!(
        sp.parse_xml_response_at("<samlp:Response/>", None, now),
        Err(Error::InvalidConfiguration(_))
    ));
}

#[test]
fn test_expired_idp_metadata_rejected() {
    let mut sp = base_sp();
    sp.idp_metadata.valid_until = Some(ts("2025-03-04T21:05:00Z"));
    let err = sp
        .parse_xml_response_at("<samlp:Response/>", None, ts("2025-03-04T21:05:00Z"))
        .expect_err("metadata at exact validUntil must be rejected");
    assert!(matches!(err, Error::MetadataExpired { .. }));

    let mut sp_role = base_sp();
    sp_role.idp_metadata.idp_sso_descriptors.as_mut().unwrap()[0].valid_until =
        Some(ts("2025-03-04T21:00:00Z"));
    let err = sp_role
        .parse_xml_response_at("<samlp:Response/>", None, ts("2025-03-04T21:05:00Z"))
        .expect_err("expired matching IDPSSODescriptor must be rejected");
    assert!(matches!(err, Error::MetadataExpired { .. }));
}

#[test]
fn test_sibling_expired_idp_sso_descriptor_skipped() {
    let expired_cert = strip_pem_headers(TEST_SP_CERT_PEM);
    let valid_cert = test_cert_b64();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T21:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{expired_cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T22:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{valid_cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = ServiceProvider::builder()
        .entity_id(SP_ENTITY_ID)
        .acs_url(SP_ACS_URL)
        .idp_metadata(xml.parse::<EntityDescriptor>().unwrap())
        .build();

    let now = ts("2025-03-04T21:05:00Z");
    assert_eq!(sp.idp_signing_certs_at(now).unwrap(), vec![test_cert_der()]);

    let all_expired = ts("2025-03-04T22:00:00Z");
    assert!(matches!(
        sp.idp_signing_certs_at(all_expired),
        Err(Error::MetadataExpired { .. })
    ));
    assert!(matches!(
        sp.parse_xml_response_at("<samlp:Response/>", None, all_expired),
        Err(Error::MetadataExpired { .. })
    ));
}

#[test]
fn test_parse_base64_rejects_oversized_input() {
    let mut sp = base_sp();
    sp.signature_policy.max_xml_bytes = 16;
    let huge = "A".repeat(40);
    let err = sp
        .parse_base64_response_at(&huge, None, ts("2025-03-04T21:05:00Z"))
        .expect_err("oversized base64 payload must be rejected before decoding");
    assert!(matches!(
        err,
        Error::CryptoXmlError(CryptoError::InputTooLarge { .. })
    ));
}

#[test]
fn test_idp_signing_certs_rollover_and_protocol_filter() {
    let cert1 = test_cert_b64();
    let cert2 = strip_pem_headers(TEST_SP_CERT_PEM);
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert2}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor>
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert2}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = ServiceProviderBuilder::default()
        .idp_metadata(xml.parse::<EntityDescriptor>().unwrap())
        .build();

    let certs = sp.idp_signing_certs().unwrap();
    assert_eq!(certs, vec![test_cert_der(), test_sp_cert_der()]);
}

#[test]
fn test_binding_locations_delegate_to_metadata() {
    let sp = base_sp();
    assert_eq!(
        sp.sso_binding_location(HTTP_REDIRECT_BINDING).as_deref(),
        Some("https://idp.example.com/sso")
    );
    assert_eq!(
        sp.slo_binding_location(HTTP_REDIRECT_BINDING).as_deref(),
        Some("https://idp.example.com/slo")
    );
    assert!(sp.sso_binding_location(HTTP_POST_BINDING).is_none());
}

#[test]
fn test_sp_metadata_key_use_intermediates_and_optional_slo() {
    let leaf = test_cert_der();
    let intermediate = test_sp_cert_der();
    let sp = ServiceProviderBuilder::default()
        .entity_id(SP_ENTITY_ID)
        .acs_url(SP_ACS_URL)
        .certificate(leaf.clone())
        .intermediates(vec![intermediate.clone()])
        .authn_requests_signed(true)
        .want_assertions_signed(false)
        .metadata_valid_duration(SignedDuration::from_hours(12))
        .build();

    let now = ts("2025-03-04T00:00:00Z");
    let md = sp
        .metadata_at(now)
        .expect("metadata without slo_url succeeds");
    assert_eq!(md.entity_id.as_deref(), Some(SP_ENTITY_ID));
    assert_eq!(md.valid_until, Some(ts("2025-03-04T12:00:00Z")));

    let sso = &md.sp_sso_descriptors.as_ref().unwrap()[0];
    assert!(sso.single_logout_services.is_none());
    assert_eq!(sso.authn_requests_signed, Some(true));
    assert_eq!(sso.want_assertions_signed, Some(false));

    let keys = sso.key_descriptors.as_ref().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].key_use.as_deref(), Some("signing"));
    assert!(keys[0].encryption_methods.is_none());
    assert_eq!(keys[1].key_use.as_deref(), Some("encryption"));
    assert_eq!(keys[1].encryption_methods.as_ref().unwrap().len(), 8);

    let expected_certs = vec![
        general_purpose::STANDARD.encode(leaf.der_data()),
        general_purpose::STANDARD.encode(intermediate.der_data()),
    ];
    assert_eq!(
        keys[0].key_info.x509_data.as_ref().unwrap().certificates,
        expected_certs
    );
    assert_eq!(
        keys[1].key_info.x509_data.as_ref().unwrap().certificates,
        expected_certs
    );

    let xml = md.to_xml().unwrap();
    assert_eq!(xml.matches("<ds:X509Certificate>").count(), 4);
}

#[test]
fn test_make_authentication_request_id_entropy_and_issuer() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let req = sp
        .make_authentication_request_at("https://idp.example.com/sso", now)
        .unwrap();
    assert!(req.id.starts_with("id-"));
    let hex_part = req.id.strip_prefix("id-").unwrap();
    assert!(
        hex_part.len() >= 40 && hex_part.chars().all(|c| c.is_ascii_hexdigit()),
        "expected 160-bit (40 hex char) request ID, got {}",
        req.id
    );
    assert_eq!(req.issue_instant, now);
    assert_eq!(
        req.issuer.as_ref().and_then(|i| i.value.as_deref()),
        Some(SP_ENTITY_ID)
    );

    let no_issuer_sp = ServiceProviderBuilder::default()
        .acs_url(SP_ACS_URL)
        .build();
    let req_no_issuer = no_issuer_sp
        .make_authentication_request_at("https://idp.example.com/sso", now)
        .unwrap();
    assert!(req_no_issuer.issuer.is_none());
}

#[test]
fn test_authn_request_post_escapes_and_validates_scheme() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let mut req = sp
        .make_authentication_request_at("https://idp.example.com/sso?a=1&b=2", now)
        .unwrap();
    let html = req.post(r#"x" onclick="alert('1')" <&>"#).unwrap().unwrap();
    assert!(html.contains(r#"action="https://idp.example.com/sso?a=1&amp;b=2""#));
    assert!(
        html.contains(r#"value="x&quot; onclick=&quot;alert(&#x27;1&#x27;)&quot; &lt;&amp;&gt;""#)
    );
    assert!(!html.contains("onclick=\"alert"));

    let html_no_relay = req.post("").unwrap().unwrap();
    assert!(!html_no_relay.contains("RelayState"));

    req.destination = Some("javascript:alert(1)".to_string());
    assert!(matches!(
        req.post("state"),
        Err(Error::InvalidDestinationUrl(_))
    ));
}

#[test]
fn test_authn_request_redirect_strips_signature_and_encodes_rfc3986() {
    let mut req: AuthnRequest = include_str!("../../test_vectors/authn_request_sign_template.xml")
        .parse()
        .unwrap();
    assert!(req.signature.is_some());
    req.destination = Some("https://idp.example.com/sso?foo=bar".to_string());

    let url = req.redirect("hello world/test").unwrap().unwrap();
    let query = url.query().unwrap();
    assert!(query.starts_with("foo=bar&SAMLRequest="));
    assert!(query.contains("&RelayState=hello%20world%2Ftest"));
    assert!(!query.contains('+'));

    let saml_request = url
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let compressed = general_purpose::STANDARD.decode(saml_request).unwrap();
    let mut inflated = String::new();
    DeflateDecoder::new(compressed.as_slice())
        .read_to_string(&mut inflated)
        .unwrap();
    assert!(inflated.contains("AuthnRequest"));
    assert!(
        !inflated.contains("Signature"),
        "embedded signature must be stripped before HTTP-Redirect encoding"
    );

    req.destination = Some("javascript:alert(1)".to_string());
    assert!(matches!(
        req.redirect(""),
        Err(Error::InvalidDestinationUrl(_))
    ));
}

#[test]
fn test_authn_request_signed_redirect_works_without_xmlsec() {
    let rsa = openssl::rsa::Rsa::private_key_from_der(TEST_PRIVATE_DER).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let sp = base_sp();
    let req = sp
        .make_authentication_request_at("https://idp.example.com/sso", ts("2025-03-04T21:05:00Z"))
        .unwrap();
    let signed = req.signed_redirect("relay", &key).unwrap().unwrap();
    let query = signed.query().unwrap();
    assert!(query.contains("SAMLRequest="));
    assert!(query.contains("RelayState=relay"));
    assert!(query.contains("SigAlg="));
    assert!(query.contains("Signature="));
}

#[test]
fn test_conditions_audience_and_unknown_condition_rules() {
    let sp = base_sp();
    let config = sp.validated_config().unwrap();
    let now = ts("2025-03-04T21:05:00Z");

    // Missing Conditions -> rejected
    let missing_cond: Assertion = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        "",
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&missing_cond, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionMissingConditions)
    ));

    // Missing AudienceRestriction -> rejected
    let missing_aud: Assertion = sample_assertion_xml(
        "a2",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z"/>"#,
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&missing_aud, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionMissingAudienceRestriction)
    ));

    // Multiple AudienceRestriction: AND semantics (one matches, one excludes -> rejected)
    let multi_aud_fail: Assertion = sample_assertion_xml(
        "a3",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
  <saml:AudienceRestriction><saml:Audience>https://other.example.com</saml:Audience></saml:AudienceRestriction>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&multi_aud_fail, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionConditionAudienceRestrictionFailed { .. })
    ));

    // Multiple AudienceRestriction where both include our SP (with OR inside each) -> accepted
    let multi_aud_ok: Assertion = sample_assertion_xml(
        "a4",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction>
    <saml:Audience>https://other.example.com</saml:Audience>
    <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
  </saml:AudienceRestriction>
  <saml:AudienceRestriction>
    <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
  </saml:AudienceRestriction>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(sp
        .validate_assertion_at(&multi_aud_ok, &config, Some(&["req-1"]), None, now)
        .is_ok());

    // Unknown Condition -> rejected
    let unknown_cond: Assertion = sample_assertion_xml(
        "a5",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
  <saml:Condition xsi:type="example:CustomCondition"/>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&unknown_cond, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionUnsupportedCondition)
    ));
}

#[test]
fn test_in_response_to_and_signed_destination_and_status_rules() {
    assert!(!validate_in_response_to(Some(""), true, Some(&[""])));
    assert!(!validate_in_response_to(Some("req-1"), true, None));
    assert!(!validate_in_response_to(
        Some("req-1"),
        true,
        Some(&["req-2"])
    ));
    assert!(validate_in_response_to(
        Some("req-1"),
        true,
        Some(&["req-1"])
    ));
    assert!(validate_in_response_to(None, true, None));
    assert!(validate_in_response_to(None, true, Some(&[])));
    assert!(!validate_in_response_to(None, true, Some(&["req-1"])));
    assert!(!validate_in_response_to(None, false, None));

    let mut sp = base_sp();
    sp.allow_idp_initiated = true;
    let config = sp.validated_config().unwrap();
    let now = ts("2025-03-04T21:05:00Z");

    // allow_idp_initiated = true with present InResponseTo not in possible_request_ids -> rejected
    let assertion_xml = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("unsolicited-id"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_bad_irt: Response = sample_response_xml(
        "r1",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("unsolicited-id"),
        &assertion_xml,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(resp_bad_irt, true, &config, &[], None, now),
        Err(Error::ResponseInResponseToInvalid { .. })
    ));

    // Mismatched Response.in_response_to vs SubjectConfirmationData.in_response_to -> rejected
    let assertion_req2 = sample_assertion_xml(
        "a2",
        "2025-03-04T21:05:00Z",
        Some("req-2"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_mismatch: Response = sample_response_xml(
        "r2",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &assertion_req2,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_mismatch,
            true,
            &config,
            &[],
            Some(&["req-1", "req-2"]),
            now
        ),
        Err(Error::AssertionInResponseToInvalid { .. })
    ));

    // Signed Response omitting Destination -> rejected
    let assertion_none = sample_assertion_xml(
        "a3",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_no_dest: Response =
        sample_response_xml("r3", "2025-03-04T21:05:00Z", None, None, &assertion_none)
            .parse()
            .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(resp_no_dest, true, &config, &[], None, now),
        Err(Error::DestinationValidationError { .. })
    ));

    // Unsolicited (InResponseTo: None, possible_request_ids: None, allow_idp_initiated: true) -> accepted
    let resp_ok: Response = sample_response_xml(
        "r4",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    assert!(sp
        .validate_parsed_response_at(resp_ok, true, &config, &[], None, now)
        .is_ok());

    // Missing Status -> rejected
    let mut resp_no_status: Response = sample_response_xml(
        "r5",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_no_status.status = None;
    assert!(matches!(
        sp.validate_parsed_response_at(resp_no_status, true, &config, &[], None, now),
        Err(Error::ResponseMissingStatus)
    ));

    // Non-success StatusCode -> rejected
    let mut resp_bad_status: Response = sample_response_xml(
        "r6",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_bad_status.status.as_mut().unwrap().status_code.value =
        Some("urn:oasis:names:tc:SAML:2.0:status:Requester".to_string());
    assert!(matches!(
        sp.validate_parsed_response_at(resp_bad_status, true, &config, &[], None, now),
        Err(Error::ResponseBadStatusCode { .. })
    ));

    // Missing assertion -> rejected
    let mut resp_empty: Response = sample_response_xml(
        "r7",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_empty.assertion = None;
    assert!(matches!(
        sp.validate_parsed_response_at(resp_empty, true, &config, &[], None, now),
        Err(Error::ResponseMissingAssertion)
    ));

    // Invalid version and empty ID -> rejected
    let mut resp_bad_ver: Response = sample_response_xml(
        "r8",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_bad_ver.version = "1.1".to_string();
    assert!(matches!(
        sp.validate_parsed_response_at(resp_bad_ver, true, &config, &[], None, now),
        Err(Error::InvalidProtocolVersion { .. })
    ));

    let mut resp_no_id: Response = sample_response_xml(
        "r9",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_no_id.id = "   ".to_string();
    assert!(matches!(
        sp.validate_parsed_response_at(resp_no_id, true, &config, &[], None, now),
        Err(Error::MissingElementId)
    ));

    // Future Response IssueInstant -> rejected
    let mut resp_future: Response = sample_response_xml(
        "r10",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_future.issue_instant = ts("2025-03-04T21:10:00Z");
    assert!(matches!(
        sp.validate_parsed_response_at(resp_future, true, &config, &[], None, now),
        Err(Error::ResponseIssuedInFuture { .. })
    ));
}

#[test]
fn test_subject_confirmation_and_issuer_format_rules() {
    let sp = base_sp();
    let config = sp.validated_config().unwrap();
    let now = ts("2025-03-04T21:05:00Z");
    let valid_xml = sample_assertion_xml(
        "a-sc",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // Non-bearer method -> rejected
    let mut a_hok: Assertion = valid_xml.parse().unwrap();
    a_hok
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .method = Some("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".to_string());
    assert!(matches!(
        sp.validate_assertion_at(&a_hok, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionBearerSubjectConfirmationMissing)
    ));

    // Missing SubjectConfirmationData/@NotOnOrAfter -> rejected
    let mut a_no_exp: Assertion = valid_xml.parse().unwrap();
    a_no_exp
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_exp, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionSubjectConfirmationMissing)
    ));

    // Missing recipient -> rejected
    let mut a_no_recip: Assertion = valid_xml.parse().unwrap();
    a_no_recip
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .recipient = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_recip, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionRecipientMismatch { .. })
    ));

    // Invalid Issuer/@Format -> rejected
    let mut a_bad_fmt: Assertion = valid_xml.parse().unwrap();
    a_bad_fmt.issuer.format =
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string());
    assert!(matches!(
        sp.validate_assertion_at(&a_bad_fmt, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionInvalidIssuerFormat { .. })
    ));
}

#[test]
fn test_timestamp_boundaries_and_extremes() {
    let mut sp = base_sp();
    sp.max_clock_skew = SignedDuration::ZERO;
    sp.max_issue_delay = SignedDuration::from_secs(90);
    let config = sp.validated_config().unwrap();
    let now = ts("2025-03-04T21:05:00Z");

    let valid_xml = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // NotOnOrAfter == now -> rejected (Conditions)
    let mut a_eq: Assertion = valid_xml.parse().unwrap();
    a_eq.conditions.as_mut().unwrap().not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_eq, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionConditionExpired { .. })
    ));

    // NotOnOrAfter == now -> rejected (SubjectConfirmationData)
    let mut a_sc_eq: Assertion = valid_xml.parse().unwrap();
    a_sc_eq
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_sc_eq, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionSubjectConfirmationExpired { .. })
    ));

    // Future IssueInstant -> rejected
    let mut a_future: Assertion = valid_xml.parse().unwrap();
    a_future.issue_instant = ts("2025-03-04T21:05:01Z");
    assert!(matches!(
        sp.validate_assertion_at(&a_future, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionIssuedInFuture { .. })
    ));

    // Inverted [NotBefore, NotOnOrAfter] -> rejected
    let mut a_inv: Assertion = valid_xml.parse().unwrap();
    a_inv.conditions.as_mut().unwrap().not_before = Some(ts("2025-03-04T21:10:00Z"));
    a_inv.conditions.as_mut().unwrap().not_on_or_after = Some(ts("2025-03-04T21:00:00Z"));
    assert!(matches!(
        sp.validate_assertion_at(&a_inv, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionInvalidValidityWindow)
    ));

    // SubjectConfirmationData/@NotBefore present -> rejected (SAML2 Profiles §4.1.4.2)
    let mut a_sc_nb: Assertion = valid_xml.parse().unwrap();
    a_sc_nb
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_before = Some(ts("2025-03-04T21:00:00Z"));
    assert!(matches!(
        sp.validate_assertion_at(&a_sc_nb, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionInvalidValidityWindow)
    ));

    // Missing AuthnStatement -> rejected
    let mut a_no_authn: Assertion = valid_xml.parse().unwrap();
    a_no_authn.authn_statements = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_authn, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionMissingAuthnStatement)
    ));

    // Expired SessionNotOnOrAfter -> rejected
    let mut a_sess_exp: Assertion = valid_xml.parse().unwrap();
    a_sess_exp.authn_statements.as_mut().unwrap()[0].session_not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_sess_exp, &config, Some(&["req-1"]), None, now),
        Err(Error::AssertionSessionExpired { .. })
    ));

    // Extreme timestamps (Timestamp::MIN / Timestamp::MAX) -> no panic
    let mut sp_skew = base_sp();
    sp_skew.max_clock_skew = SignedDuration::from_secs(180);
    sp_skew.max_issue_delay = SignedDuration::from_secs(90);
    let skew_config = sp_skew.validated_config().unwrap();

    let mut a_max_window: Assertion = valid_xml.parse().unwrap();
    a_max_window.conditions.as_mut().unwrap().not_before = Some(Timestamp::MIN);
    a_max_window.conditions.as_mut().unwrap().not_on_or_after = Some(Timestamp::MAX);
    a_max_window
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .as_mut()
        .unwrap()[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = Some(Timestamp::MAX);
    assert!(sp_skew
        .validate_assertion_at(&a_max_window, &skew_config, Some(&["req-1"]), None, now)
        .is_ok());

    let mut a_max_issue: Assertion = valid_xml.parse().unwrap();
    a_max_issue.issue_instant = Timestamp::MAX;
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_max_issue, &skew_config, Some(&["req-1"]), None, now),
        Err(Error::AssertionIssuedInFuture { .. })
    ));

    let mut a_min_issue: Assertion = valid_xml.parse().unwrap();
    a_min_issue.issue_instant = Timestamp::MIN;
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_min_issue, &skew_config, Some(&["req-1"]), None, now),
        Err(Error::AssertionExpired { .. })
    ));

    // Symmetric clock skew around IssueInstant: past tolerance is max_issue_delay + max_clock_skew.
    let mut a_skew_past_ok: Assertion = valid_xml.parse().unwrap();
    a_skew_past_ok.issue_instant = ts("2025-03-04T21:00:30Z");
    assert!(sp_skew
        .validate_assertion_at(&a_skew_past_ok, &skew_config, Some(&["req-1"]), None, now)
        .is_ok());

    let mut a_skew_past_expired: Assertion = valid_xml.parse().unwrap();
    a_skew_past_expired.issue_instant = ts("2025-03-04T21:00:29Z");
    assert!(matches!(
        sp_skew.validate_assertion_at(
            &a_skew_past_expired,
            &skew_config,
            Some(&["req-1"]),
            None,
            now
        ),
        Err(Error::AssertionExpired { .. })
    ));

    let mut a_skew_future_ok: Assertion = valid_xml.parse().unwrap();
    a_skew_future_ok.issue_instant = ts("2025-03-04T21:08:00Z");
    assert!(sp_skew
        .validate_assertion_at(&a_skew_future_ok, &skew_config, Some(&["req-1"]), None, now)
        .is_ok());

    let mut a_skew_future_bad: Assertion = valid_xml.parse().unwrap();
    a_skew_future_bad.issue_instant = ts("2025-03-04T21:08:01Z");
    assert!(matches!(
        sp_skew.validate_assertion_at(
            &a_skew_future_bad,
            &skew_config,
            Some(&["req-1"]),
            None,
            now
        ),
        Err(Error::AssertionIssuedInFuture { .. })
    ));
}

#[test]
fn test_saml_root_element_classification() {
    assert_eq!(
        saml_root_element(
            r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#
        )
        .unwrap(),
        Some(SamlRootElement::ProtocolResponse)
    );
    assert_eq!(
        saml_root_element(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#
        )
        .unwrap(),
        Some(SamlRootElement::AuthnRequest)
    );
    assert_eq!(
        saml_root_element(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>"#
        )
        .unwrap(),
        Some(SamlRootElement::Assertion)
    );
    assert_eq!(
        saml_root_element(r#"<Response xmlns="urn:example:wrong"/>"#).unwrap(),
        Some(SamlRootElement::Unsupported)
    );
    assert_eq!(
        saml_root_element(r#"<evil:Assertion xmlns:evil="urn:example:evil"/>"#).unwrap(),
        Some(SamlRootElement::Unsupported)
    );
    assert_eq!(saml_root_element("   ").unwrap(), None);
}

#[cfg(not(feature = "xmlsec"))]
#[test]
fn test_parse_xml_response_fails_closed_without_xmlsec() {
    let sp = base_sp();
    let err = sp
        .parse_xml_response_at(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            None,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("without xmlsec, verification must fail closed");
    assert!(matches!(
        err,
        Error::FailedToValidateSignature(CryptoError::CryptoDisabled)
    ));
}

#[cfg(feature = "xmlsec")]
mod xmlsec_tests {
    use super::*;
    use crate::crypto::{
        AllowedDigestAlgorithm, AllowedSignatureAlgorithm, Crypto, CryptoProvider,
    };
    use openssl::rsa::Padding;
    use openssl::symm::{encrypt, encrypt_aead, Cipher};

    const SP_PRIVATE_PEM: &[u8] = include_bytes!("../../test_vectors/sp_private.pem");

    fn sp_private_key() -> PKey<openssl::pkey::Private> {
        PKey::private_key_from_pem(SP_PRIVATE_PEM).unwrap()
    }

    fn sha1_opt_in_policy() -> SignaturePolicy {
        let mut policy = SignaturePolicy::default();
        policy
            .signature_algorithms
            .push(AllowedSignatureAlgorithm::RsaSha1);
        policy.digest_algorithms.push(AllowedDigestAlgorithm::Sha1);
        policy
    }

    fn extract_first_certificate(xml: &str) -> String {
        let start = xml
            .find("<ds:X509Certificate>")
            .expect("response should contain a signing certificate");
        let start = start + "<ds:X509Certificate>".len();
        let end = xml[start..]
            .find("</ds:X509Certificate>")
            .expect("response should contain a closing certificate tag");
        xml[start..start + end].to_string()
    }

    fn signature_template(reference_id: &str) -> String {
        format!(
            r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{reference_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
        )
    }

    fn sign_after_first_issuer(xml: &str, reference_id: &str) -> String {
        let marker = "</saml:Issuer>";
        let idx = xml.find(marker).expect("XML must contain </saml:Issuer>") + marker.len();
        let mut with_sig = String::with_capacity(xml.len() + 600);
        with_sig.push_str(&xml[..idx]);
        with_sig.push_str(&signature_template(reference_id));
        with_sig.push_str(&xml[idx..]);
        Crypto::sign_xml(with_sig, TEST_PRIVATE_DER).expect("signing test XML should succeed")
    }

    fn wrap_encrypted_assertion(
        key_alg: &str,
        wrapped_key: &[u8],
        value_alg: &str,
        ciphertext_payload: &[u8],
    ) -> String {
        let ek_b64 = general_purpose::STANDARD.encode(wrapped_key);
        let ev_b64 = general_purpose::STANDARD.encode(ciphertext_payload);
        format!(
            r##"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{value_alg}"/><dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{key_alg}"/><xenc:CipherData><xenc:CipherValue>{ek_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></dsig:KeyInfo><xenc:CipherData><xenc:CipherValue>{ev_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>"##
        )
    }

    fn rsa_wrap_key(
        key: &PKey<openssl::pkey::Private>,
        sym_key: &[u8],
        padding: Padding,
    ) -> Vec<u8> {
        let rsa = key.rsa().unwrap();
        let mut out = vec![0u8; rsa.size() as usize];
        let len = rsa.public_encrypt(sym_key, &mut out, padding).unwrap();
        out.truncate(len);
        out
    }

    fn encrypt_cbc(cipher: Cipher, key_len: usize, plaintext: &str) -> (Vec<u8>, Vec<u8>) {
        let sym_key = vec![0x33u8; key_len];
        let iv = [0x11u8; 16];
        let ct = encrypt(cipher, &sym_key, Some(&iv), plaintext.as_bytes()).unwrap();
        let mut payload = Vec::with_capacity(iv.len() + ct.len());
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ct);
        (sym_key, payload)
    }

    fn encrypt_gcm(cipher: Cipher, key_len: usize, plaintext: &str) -> (Vec<u8>, Vec<u8>) {
        let sym_key = vec![0x44u8; key_len];
        let iv = [0x22u8; 12];
        let mut tag = [0u8; 16];
        let ct = encrypt_aead(
            cipher,
            &sym_key,
            Some(&iv),
            &[],
            plaintext.as_bytes(),
            &mut tag,
        )
        .unwrap();
        let mut payload = Vec::with_capacity(iv.len() + ct.len() + tag.len());
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&tag);
        (sym_key, payload)
    }

    fn create_signed_assertion_sp(acs_url: &str) -> ServiceProvider {
        let response_xml = include_str!("../../test_vectors/response_signed_assertion.xml");
        let cert = extract_first_certificate(response_xml);
        ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata_with_cert(
                "http://idp.example.com/metadata.php",
                &cert,
            ))
            .entity_id("http://sp.example.com/demo1/metadata.php")
            .acs_url(acs_url)
            .signature_policy(sha1_opt_in_policy())
            .build()
    }

    fn create_multi_signed_response_sp() -> ServiceProvider {
        ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata_with_cert(
                "https://some.idp.test/blah/",
                &test_cert_b64(),
            ))
            .entity_id("https://sp.example.com/zoo")
            .acs_url("https://api.dev.zoo.dev/auth/saml/00000000-00000000-00000000-00000000/login")
            .allow_idp_initiated(true)
            .build()
    }

    #[test]
    fn test_missing_private_key() {
        let response_xml = include_str!("../../test_vectors/response_encrypted.xml");
        let sp = ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata_with_cert("saml-mock", &test_cert_b64()))
            .entity_id("example")
            .acs_url("http://localhost:8080/saml/acs")
            .build();

        let err = sp
            .parse_xml_response_at(response_xml, Some(&["example"]), ts("2025-03-04T21:09:10Z"))
            .expect_err("missing private key must fail decryption");
        assert!(matches!(err, Error::MissingPrivateKeySP));
    }

    #[test]
    fn test_decrypt_assertion_direct() {
        let key = sp_private_key();
        let response: Response = include_str!("../../test_vectors/response_encrypted.xml")
            .parse()
            .unwrap();
        let decrypted = response
            .encrypted_assertion
            .unwrap()
            .decrypt(&key)
            .expect("direct decryption should succeed");
        assert_eq!(decrypted.issuer.value.as_deref(), Some("saml-mock"));
    }

    #[test]
    fn test_encrypt_then_sign_all_aes_modes() {
        let key = sp_private_key();
        let mut sp = base_sp();
        sp.key = Some(key.clone());
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-enc-1",
            "2025-03-04T21:05:00Z",
            Some("req-enc"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );

        let key_alg = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
        let cbc_cases = [
            (
                "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
                Cipher::aes_128_cbc(),
                16,
            ),
            (
                "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
                Cipher::aes_192_cbc(),
                24,
            ),
            (
                "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
                Cipher::aes_256_cbc(),
                32,
            ),
        ];
        for (uri, cipher, key_len) in cbc_cases {
            let (sym_key, payload) = encrypt_cbc(cipher, key_len, &assertion_xml);
            let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
            let enc = wrap_encrypted_assertion(key_alg, &wrapped, uri, &payload);
            let resp = sample_response_xml(
                "resp-cbc",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-enc"),
                &enc,
            );
            let signed = sign_after_first_issuer(&resp, "resp-cbc");
            let parsed = sp
                .parse_xml_response_at(&signed, Some(&["req-enc"]), now)
                .unwrap_or_else(|e| panic!("{uri} failed: {e}"));
            assert_eq!(parsed.id, "assert-enc-1");
        }

        let gcm_cases = [
            (
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
                Cipher::aes_128_gcm(),
                16,
            ),
            (
                "http://www.w3.org/2009/xmlenc11#aes192-gcm",
                Cipher::aes_192_gcm(),
                24,
            ),
            (
                "http://www.w3.org/2009/xmlenc11#aes256-gcm",
                Cipher::aes_256_gcm(),
                32,
            ),
        ];
        for (uri, cipher, key_len) in gcm_cases {
            let (sym_key, payload) = encrypt_gcm(cipher, key_len, &assertion_xml);
            let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
            let enc = wrap_encrypted_assertion(key_alg, &wrapped, uri, &payload);
            let resp = sample_response_xml(
                "resp-gcm",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-enc"),
                &enc,
            );
            let signed = sign_after_first_issuer(&resp, "resp-gcm");
            let parsed = sp
                .parse_xml_response_at(&signed, Some(&["req-enc"]), now)
                .unwrap_or_else(|e| panic!("{uri} failed: {e}"));
            assert_eq!(parsed.id, "assert-enc-1");
        }
    }

    #[test]
    fn test_sign_then_encrypt_accepted_and_unsigned_rejected() {
        let key = sp_private_key();
        let mut sp = base_sp();
        sp.key = Some(key.clone());
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-ste-1",
            "2025-03-04T21:05:00Z",
            Some("req-ste"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ste-1");

        let (sym_key, payload) = encrypt_gcm(Cipher::aes_128_gcm(), 16, &signed_assertion);
        let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
        let enc = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            &wrapped,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            &payload,
        );
        let unsigned_resp = sample_response_xml(
            "resp-ste",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-ste"),
            &enc,
        );
        let parsed = sp
            .parse_xml_response_at(&unsigned_resp, Some(&["req-ste"]), now)
            .expect("unsigned response wrapping signed encrypted assertion should succeed");
        assert_eq!(parsed.id, "assert-ste-1");

        // Unsigned response wrapping unsigned encrypted assertion (response_encrypted_valid.xml)
        // must fail with an opaque FailedToDecryptAssertion regardless of allow_unsigned_cbc.
        let mut sp_mock = ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata_with_cert("saml-mock", &test_cert_b64()))
            .entity_id("example")
            .acs_url("http://localhost:8080/saml/acs")
            .key(key)
            .build();
        let err = sp_mock
            .parse_xml_response_at(
                include_str!("../../test_vectors/response_encrypted_valid.xml"),
                Some(&["example"]),
                ts("2025-03-04T21:09:10Z"),
            )
            .expect_err("unsigned encrypted assertion in unsigned response must be rejected");
        assert!(matches!(err, Error::FailedToDecryptAssertion));

        sp_mock.allow_unsigned_cbc = true;
        let err = sp_mock
            .parse_xml_response_at(
                include_str!("../../test_vectors/response_encrypted_valid.xml"),
                Some(&["example"]),
                ts("2025-03-04T21:09:10Z"),
            )
            .expect_err("unsigned inner assertion must still be rejected opaquely");
        assert!(matches!(err, Error::FailedToDecryptAssertion));
    }

    #[test]
    fn test_rsa_padding_oracle_collapsed_on_unsigned_response() {
        let key = sp_private_key();
        let mut sp = base_sp();
        sp.key = Some(key.clone());
        let now = ts("2025-03-04T21:05:00Z");

        let key_alg = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
        let gcm_alg = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
        let unsupported_alg = "http://example.com/unsupported-cipher";

        let bogus_wrapped = vec![0xABu8; key.size()];
        let sym_key = vec![0x55u8; 16];
        let valid_wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);

        let (gcm_key, mut bad_gcm) = encrypt_gcm(Cipher::aes_128_gcm(), 16, "<saml:Assertion/>");
        *bad_gcm.last_mut().unwrap() ^= 0xff;
        let gcm_wrapped = rsa_wrap_key(&key, &gcm_key, Padding::PKCS1_OAEP);

        let (bad_xml_key, bad_xml_ct) = encrypt_gcm(Cipher::aes_128_gcm(), 16, "not xml <<<");
        let bad_xml_wrapped = rsa_wrap_key(&key, &bad_xml_key, Padding::PKCS1_OAEP);

        for (label, enc) in [
            (
                "bogus RSA ciphertext",
                wrap_encrypted_assertion(key_alg, &bogus_wrapped, gcm_alg, &[0u8; 32]),
            ),
            (
                "valid RSA padding + unsupported value method",
                wrap_encrypted_assertion(key_alg, &valid_wrapped, unsupported_alg, &[0u8; 32]),
            ),
            (
                "valid RSA padding + bad GCM tag",
                wrap_encrypted_assertion(key_alg, &gcm_wrapped, gcm_alg, &bad_gcm),
            ),
            (
                "valid RSA padding + malformed decrypted XML",
                wrap_encrypted_assertion(key_alg, &bad_xml_wrapped, gcm_alg, &bad_xml_ct),
            ),
        ] {
            let unsigned = sample_response_xml(
                "resp-oracle",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-oracle"),
                &enc,
            );
            let err = sp
                .parse_xml_response_at(&unsigned, Some(&["req-oracle"]), now)
                .expect_err(label);
            assert!(
                matches!(err, Error::FailedToDecryptAssertion),
                "expected opaque FailedToDecryptAssertion for {label}, got {err:?}"
            );
        }

        // On an authenticated (signed) outer Response, distinct errors are preserved.
        let enc_unsupported =
            wrap_encrypted_assertion(key_alg, &valid_wrapped, unsupported_alg, &[0u8; 32]);
        let signed = sign_after_first_issuer(
            &sample_response_xml(
                "resp-oracle-signed",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-oracle"),
                &enc_unsupported,
            ),
            "resp-oracle-signed",
        );
        let err = sp
            .parse_xml_response_at(&signed, Some(&["req-oracle"]), now)
            .expect_err("unsupported cipher on signed response must fail");
        assert!(matches!(
            err,
            Error::EncryptedAssertionValueMethodUnsupported { .. }
        ));
    }

    #[test]
    fn test_unsigned_cbc_rejected_by_default_and_allowed_when_enabled() {
        let key = sp_private_key();
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-ucbc",
            "2025-03-04T21:05:00Z",
            Some("req-ucbc"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ucbc");
        let (sym_key, payload) = encrypt_cbc(Cipher::aes_128_cbc(), 16, &signed_assertion);
        let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
        let enc = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            &wrapped,
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
            &payload,
        );
        let unsigned_resp = sample_response_xml(
            "resp-ucbc",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-ucbc"),
            &enc,
        );

        let sp_default = ServiceProvider::builder()
            .entity_id(SP_ENTITY_ID)
            .acs_url(SP_ACS_URL)
            .idp_metadata(idp_metadata_with_cert(IDP_ENTITY_ID, &test_cert_b64()))
            .key(key.clone())
            .build();
        assert!(matches!(
            sp_default.parse_xml_response_at(&unsigned_resp, Some(&["req-ucbc"]), now),
            Err(Error::FailedToDecryptAssertion)
        ));

        let sp_allow = ServiceProvider::builder()
            .entity_id(SP_ENTITY_ID)
            .acs_url(SP_ACS_URL)
            .idp_metadata(idp_metadata_with_cert(IDP_ENTITY_ID, &test_cert_b64()))
            .key(key)
            .allow_unsigned_cbc(true)
            .build();
        let parsed = sp_allow
            .parse_xml_response_at(&unsigned_resp, Some(&["req-ucbc"]), now)
            .expect("unsigned AES-CBC sign-then-encrypt should succeed when explicitly enabled");
        assert_eq!(parsed.id, "assert-ucbc");
    }

    #[test]
    fn test_encrypt_then_sign_with_inner_signature() {
        let key = sp_private_key();
        let sp = ServiceProvider::builder()
            .entity_id(SP_ENTITY_ID)
            .acs_url(SP_ACS_URL)
            .idp_metadata(idp_metadata_with_cert(IDP_ENTITY_ID, &test_cert_b64()))
            .key(key.clone())
            .build();
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-ets-sig",
            "2025-03-04T21:05:00Z",
            Some("req-ets"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ets-sig");

        let (sym_key, payload) = encrypt_gcm(Cipher::aes_128_gcm(), 16, &signed_assertion);
        let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
        let enc = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            &wrapped,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            &payload,
        );
        let signed_outer = sign_after_first_issuer(
            &sample_response_xml(
                "resp-ets-sig",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-ets"),
                &enc,
            ),
            "resp-ets-sig",
        );
        let parsed = sp
            .parse_xml_response_at(&signed_outer, Some(&["req-ets"]), now)
            .expect("encrypt-then-sign with valid inner signature should succeed");
        assert_eq!(parsed.id, "assert-ets-sig");

        // Flip a character inside the inner SignatureValue while keeping the outer signature valid.
        let open = "<ds:SignatureValue>";
        let close = "</ds:SignatureValue>";
        let start = signed_assertion.find(open).unwrap() + open.len();
        let end = start + signed_assertion[start..].find(close).unwrap();
        let flip_offset = signed_assertion[start..end]
            .bytes()
            .position(|b| b.is_ascii_alphanumeric())
            .unwrap();
        let flip_idx = start + flip_offset;
        let replacement = if signed_assertion.as_bytes()[flip_idx] == b'A' {
            "B"
        } else {
            "A"
        };
        let mut tampered_assertion = signed_assertion;
        tampered_assertion.replace_range(flip_idx..flip_idx + 1, replacement);

        let (tampered_key, tampered_payload) =
            encrypt_gcm(Cipher::aes_128_gcm(), 16, &tampered_assertion);
        let tampered_wrapped = rsa_wrap_key(&key, &tampered_key, Padding::PKCS1_OAEP);
        let tampered_enc = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            &tampered_wrapped,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            &tampered_payload,
        );
        let tampered_outer = sign_after_first_issuer(
            &sample_response_xml(
                "resp-ets-bad",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-ets"),
                &tampered_enc,
            ),
            "resp-ets-bad",
        );
        let err = sp
            .parse_xml_response_at(&tampered_outer, Some(&["req-ets"]), now)
            .expect_err("tampered inner signature must be rejected");
        assert!(matches!(
            err,
            Error::FailedToValidateSignature(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn test_malformed_unsigned_response_without_encrypted_assertion() {
        let sp = base_sp();
        let now = ts("2025-03-04T21:05:00Z");

        for xml in [
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>"#,
        ] {
            let err = sp
                .parse_xml_response_at(xml, None, now)
                .expect_err("malformed unsigned Response without EncryptedAssertion must fail");
            assert!(
                matches!(
                    err,
                    Error::FailedToValidateSignature(CryptoError::MissingSignature)
                ),
                "expected MissingSignature, got {err:?}"
            );
        }

        let err = sp
            .parse_xml_response_at(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>"#,
                None,
                now,
            )
            .expect_err("malformed unsigned Response with EncryptedAssertion must fail");
        assert!(matches!(err, Error::FailedToParseSamlResponse(_)));
    }

    #[test]
    fn test_do_not_accept_unsigned_response() {
        let sp = ServiceProvider::builder()
            .entity_id("http://sp.example.com/metadata")
            .acs_url("http://sp.example.com/acs")
            .idp_metadata(
                include_str!("../../test_vectors/idp_metadata.xml")
                    .parse()
                    .unwrap(),
            )
            .build();
        let err = sp
            .parse_xml_response_at(
                include_str!("../../test_vectors/response.xml"),
                None,
                ts("2014-07-17T01:02:00Z"),
            )
            .expect_err("unsigned response must be rejected");
        assert!(matches!(
            err,
            Error::FailedToValidateSignature(CryptoError::MissingSignature)
        ));
    }

    #[test]
    fn test_do_not_accept_signed_with_wrong_key() {
        let sp = ServiceProvider::builder()
            .entity_id("http://sp.example.com/metadata")
            .acs_url("http://sp.example.com/acs")
            .idp_metadata(
                include_str!("../../test_vectors/idp_metadata.xml")
                    .parse()
                    .unwrap(),
            )
            .signature_policy(sha1_opt_in_policy())
            .build();
        let err = sp
            .parse_xml_response_at(
                include_str!("../../test_vectors/response_signed_by_idp_2.xml"),
                None,
                ts("2014-07-17T01:02:00Z"),
            )
            .expect_err("response signed with wrong key must be rejected");
        assert!(matches!(
            err,
            Error::FailedToValidateSignature(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn test_tampered_and_short_ciphertext_rejected_without_panic() {
        let key = sp_private_key();
        let mut sp = base_sp();
        sp.key = Some(key.clone());
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-tamper",
            "2025-03-04T21:05:00Z",
            Some("req-t"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );

        let (sym_key, mut payload) = encrypt_gcm(Cipher::aes_128_gcm(), 16, &assertion_xml);
        let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1_OAEP);
        *payload.last_mut().unwrap() ^= 0xff;
        let enc_tampered = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            &wrapped,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            &payload,
        );
        let resp_tampered = sign_after_first_issuer(
            &sample_response_xml(
                "resp-tamper",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-t"),
                &enc_tampered,
            ),
            "resp-tamper",
        );
        assert!(matches!(
            sp.parse_xml_response_at(&resp_tampered, Some(&["req-t"]), now),
            Err(Error::FailedToDecryptAssertion)
        ));

        for alg in [
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
        ] {
            let enc_short = wrap_encrypted_assertion(
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                &wrapped,
                alg,
                b"short",
            );
            let resp_short = sign_after_first_issuer(
                &sample_response_xml(
                    "resp-short",
                    "2025-03-04T21:05:00Z",
                    Some(SP_ACS_URL),
                    Some("req-t"),
                    &enc_short,
                ),
                "resp-short",
            );
            assert!(matches!(
                sp.parse_xml_response_at(&resp_short, Some(&["req-t"]), now),
                Err(Error::FailedToDecryptAssertion)
            ));
        }
    }

    #[test]
    fn test_rsa_1_5_rejected_by_default_and_allowed_when_enabled() {
        let key = sp_private_key();
        let mut sp = base_sp();
        sp.key = Some(key.clone());
        let now = ts("2025-03-04T21:05:00Z");

        let assertion_xml = sample_assertion_xml(
            "assert-rsa15",
            "2025-03-04T21:05:00Z",
            Some("req-15"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let (sym_key, payload) = encrypt_gcm(Cipher::aes_128_gcm(), 16, &assertion_xml);
        let wrapped = rsa_wrap_key(&key, &sym_key, Padding::PKCS1);
        let enc = wrap_encrypted_assertion(
            "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
            &wrapped,
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            &payload,
        );
        let signed = sign_after_first_issuer(
            &sample_response_xml(
                "resp-rsa15",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-15"),
                &enc,
            ),
            "resp-rsa15",
        );

        assert!(matches!(
            sp.parse_xml_response_at(&signed, Some(&["req-15"]), now),
            Err(Error::EncryptedAssertionKeyMethodUnsupported { .. })
        ));

        sp.allow_rsa_1_5 = true;
        let parsed = sp
            .parse_xml_response_at(&signed, Some(&["req-15"]), now)
            .expect("rsa-1_5 should succeed when explicitly allowed");
        assert_eq!(parsed.id, "assert-rsa15");
    }

    #[test]
    fn test_signed_assertion_response_and_wrapper_mutation() {
        let sp = create_signed_assertion_sp("http://sp.example.com/demo1/index.php?acs");
        let response_xml = include_str!("../../test_vectors/response_signed_assertion.xml");
        let now = ts("2014-07-17T01:02:00Z");

        let assertion = sp
            .parse_xml_response_at(
                response_xml,
                Some(&["ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"]),
                now,
            )
            .expect("signed assertion should parse when SHA-1 is opted in");
        assert_eq!(
            assertion.issuer.value.as_deref(),
            Some("http://idp.example.com/metadata.php")
        );

        let mutated = response_xml
            .replace(
                r#"Destination="http://sp.example.com/demo1/index.php?acs""#,
                r#"Destination="http://sp.example.com/demo1/index.php?wrong""#,
            )
            .replacen(
                r#"InResponseTo="ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685""#,
                r#"InResponseTo="WRONG_REQUEST_ID""#,
                1,
            );
        let parsed_mutated = sp
            .parse_xml_response_at(
                &mutated,
                Some(&["ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"]),
                now,
            )
            .expect("parser must trust the signed assertion, not the unsigned wrapper");
        assert_eq!(parsed_mutated.id, assertion.id);

        // Mismatched request ID -> rejected
        assert!(matches!(
            sp.parse_xml_response_at(response_xml, Some(&["WRONG_REQUEST_ID"]), now),
            Err(Error::AssertionInResponseToInvalid { .. })
        ));

        // Mismatched recipient -> rejected
        let sp_wrong_acs =
            create_signed_assertion_sp("http://sp.example.com/demo1/index.php?wrong");
        assert!(matches!(
            sp_wrong_acs.parse_xml_response_at(
                response_xml,
                Some(&["ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"]),
                now,
            ),
            Err(Error::AssertionRecipientMismatch { .. })
        ));
    }

    #[test]
    fn test_bare_signed_assertion_rejected_by_response_parser() {
        let sp = base_sp();
        let assertion_xml = sample_assertion_xml(
            "bare-1",
            "2025-03-04T21:05:00Z",
            Some("req-1"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let signed_assertion = sign_after_first_issuer(&assertion_xml, "bare-1");
        let err = sp
            .parse_xml_response_at(
                &signed_assertion,
                Some(&["req-1"]),
                ts("2025-03-04T21:05:00Z"),
            )
            .expect_err("bare signed assertion must not be accepted as a Response");
        assert!(matches!(err, Error::FailedToParseSamlResponse(_)));
    }

    #[test]
    fn test_base64_response_with_whitespace_accepted() {
        let sp = base_sp();
        let now = ts("2025-03-04T21:05:00Z");
        let assertion_xml = sample_assertion_xml(
            "b64-a1",
            "2025-03-04T21:05:00Z",
            Some("req-b64"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let signed = sign_after_first_issuer(
            &sample_response_xml(
                "b64-r1",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-b64"),
                &assertion_xml,
            ),
            "b64-r1",
        );
        let encoded = general_purpose::STANDARD.encode(signed.as_bytes());
        let with_ws: String = encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n ");
        let parsed = sp
            .parse_base64_response_at(&with_ws, Some(&["req-b64"]), now)
            .expect("base64 response with MIME whitespace should succeed");
        assert_eq!(parsed.id, "b64-a1");
    }

    #[test]
    fn test_multi_signed_response_verifies_signature_and_enforces_audience() {
        let sp = create_multi_signed_response_sp();
        let response_xml = include_str!("../../test_vectors/multi_saml_response_signed_2.xml");
        let now = ts("2022-05-04T15:36:30Z");

        // multi_saml_response_signed_2.xml uses RSA-SHA256 + SHA-256 (passes verification),
        // and omits <AudienceRestriction>, which 0.1.0 rejects with AssertionMissingAudienceRestriction.
        let err = sp
            .parse_xml_response_at(response_xml, None, now)
            .expect_err("response without AudienceRestriction must be rejected");
        assert!(matches!(err, Error::AssertionMissingAudienceRestriction));
    }

    #[test]
    fn test_allowed_signature_algorithms_rejects_weak_algorithms() {
        let idp_metadata: EntityDescriptor = include_str!("../../test_vectors/idp_2_metadata.xml")
            .parse()
            .unwrap();
        let response_xml = include_str!("../../test_vectors/response_signed_by_idp_2.xml");
        let now = ts("2014-07-17T01:02:00Z");
        let req_ids = Some(&["ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"][..]);

        let mut sp = ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata)
            .metadata_url("http://test_accept_signed_with_correct_key.test")
            .acs_url("http://sp.example.com/demo1/index.php?acs")
            .build();

        let err = sp
            .parse_xml_response_at(response_xml, req_ids, now)
            .expect_err("RSA-SHA1 response must be rejected under default SignaturePolicy");
        assert!(matches!(
            err,
            Error::FailedToValidateSignature(CryptoError::SignatureAlgorithmNotAllowed { .. })
        ));

        sp.signature_policy = sha1_opt_in_policy();
        let parsed = sp
            .parse_xml_response_at(response_xml, req_ids, now)
            .expect("RSA-SHA1 response must succeed when RsaSha1 and Sha1 are explicitly allowed");
        assert_eq!(
            parsed.issuer.value.as_deref(),
            Some("https://fujifish.github.io/samling/samling.html")
        );
    }

    #[test]
    fn test_allowed_signature_algorithms_rejects_weak_digest_methods() {
        let idp_metadata: EntityDescriptor =
            include_str!("../../test_vectors/idp_ecdsa_metadata.xml")
                .parse()
                .unwrap();
        let response_xml = include_str!("../../test_vectors/response_signed_by_idp_ecdsa.xml");
        let now = ts("2014-07-17T01:02:00Z");
        let req_ids = Some(&["ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"][..]);

        let mut sp = ServiceProviderBuilder::default()
            .idp_metadata(idp_metadata)
            .metadata_url("http://test_accept_signed_with_correct_key.test")
            .acs_url("http://sp.example.com/demo1/index.php?acs")
            .build();

        let err = sp
            .parse_xml_response_at(response_xml, req_ids, now)
            .expect_err("ECDSA-SHA256 with SHA-1 digest must be rejected under default policy");
        assert!(matches!(
            err,
            Error::FailedToValidateSignature(CryptoError::DigestAlgorithmNotAllowed { .. })
        ));

        sp.signature_policy
            .digest_algorithms
            .push(AllowedDigestAlgorithm::Sha1);
        sp.parse_xml_response_at(response_xml, req_ids, now)
            .expect("ECDSA-SHA256 with SHA-1 digest should succeed when Sha1 digest is allowed");
    }

    #[test]
    fn test_xml_signature_attack_vectors_rejected() {
        let samling_cert =
            strip_pem_headers(include_str!("../../test_vectors/idp_2_metadata_public.pem"));
        let xpointer_cert =
            general_purpose::STANDARD.encode(include_bytes!("../../test_vectors/public.der"));
        let sp_samling = ServiceProvider::builder()
            .idp_metadata(idp_metadata_with_cert(
                "https://capriza.github.io/samling/samling.html",
                &samling_cert,
            ))
            .entity_id(SP_ENTITY_ID)
            .acs_url("ancestor")
            .allow_idp_initiated(true)
            .build();
        let sp_xpointer = ServiceProvider::builder()
            .idp_metadata(idp_metadata_with_cert(
                "https://idp.example.com",
                &xpointer_cert,
            ))
            .entity_id(SP_ENTITY_ID)
            .acs_url(SP_ACS_URL)
            .allow_idp_initiated(true)
            .build();
        let now = ts("2026-02-25T13:32:30Z");

        let object_err = sp_samling
            .parse_xml_response_at(
                include_str!("../../test_vectors/object_attack_response.xml"),
                None,
                now,
            )
            .unwrap_err();
        assert!(
            matches!(
                object_err,
                Error::FailedToValidateSignature(CryptoError::InvalidSignature)
            ),
            "expected InvalidSignature for object_attack_response.xml, got {object_err:?}"
        );

        let xpath_err = sp_samling
            .parse_xml_response_at(
                include_str!("../../test_vectors/xpath_transform.xml"),
                None,
                now,
            )
            .unwrap_err();
        assert!(
            matches!(
                xpath_err,
                Error::FailedToValidateSignature(CryptoError::TransformNotAllowed { .. })
            ),
            "expected TransformNotAllowed for xpath_transform.xml, got {xpath_err:?}"
        );

        let ancestor_err = sp_samling
            .parse_xml_response_at(
                include_str!("../../test_vectors/ancestor_attack_signed.xml"),
                None,
                now,
            )
            .unwrap_err();
        assert!(
            matches!(
                ancestor_err,
                Error::FailedToValidateSignature(CryptoError::InvalidSignature)
            ),
            "expected InvalidSignature for ancestor_attack_signed.xml, got {ancestor_err:?}"
        );

        let xpointer_err = sp_xpointer
            .parse_xml_response_at(
                include_str!("../../test_vectors/xpointer_attack_signed.xml"),
                None,
                now,
            )
            .unwrap_err();
        assert!(
            matches!(
                xpointer_err,
                Error::FailedToValidateSignature(CryptoError::InvalidIdAttribute { .. })
            ),
            "expected InvalidIdAttribute for xpointer_attack_signed.xml, got {xpointer_err:?}"
        );
    }
}
