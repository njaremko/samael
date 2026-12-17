use super::*;

use jiff::{SignedDuration, Timestamp};
use samael_core::ns::{DEFAULT_MAX_XML_BYTES, SAML_PROTOCOL_NS};
use samael_core::traits::ParseError;
use samael_crypto::{
    Certificate, CryptoError, KeySpec, PrivateKey, SignaturePolicy, SigningCredentials,
    verify_and_extract_signed,
};
use samael_metadata::{EntityDescriptor, HTTP_POST_BINDING, SpSsoDescriptor};
use samael_schema::{AuthnRequest, Response};

const HTTP_ARTIFACT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
const IDP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");
const IDP_KEY_DER: &[u8] = include_bytes!("../../test_vectors/idp_private_key.der");
const SP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/sp_cert.der");
const EC_CERT_DER: &[u8] = include_bytes!("../../test_vectors/ec_cert.der");
const EC_KEY_DER: &[u8] = include_bytes!("../../test_vectors/ec_private.der");
const EC_KEY_PEM: &[u8] = include_bytes!("../../test_vectors/ec_private.pem");
const CERT_PEM: &[u8] = include_bytes!("../../test_vectors/cert.pem");
const LEGACY_SP_KEY_PEM: &[u8] = include_bytes!("../../test_vectors/sp_private.pem");
const LEGACY_SP_CERT_PEM: &[u8] = include_bytes!("../../test_vectors/sp_cert.pem");

fn test_idp_from_fixtures() -> IdentityProvider {
    let key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).expect("valid RSA test key");
    let cert = Certificate::from_der(IDP_CERT_DER).expect("valid RSA test cert");
    let creds = SigningCredentials::new(key, cert).expect("matching key and cert");
    IdentityProvider::new(creds)
}

fn self_signed_params(cn: &str) -> CertificateParams<'_> {
    CertificateParams::new(cn, cn, 365)
}

#[test]
fn test_sp_metadata_multiple_descriptors_and_key_uses() {
    let enc_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
    let sig_cert_1 = Certificate::from_der(SP_CERT_DER).unwrap();
    let sig_cert_2 = Certificate::from_der(EC_CERT_DER).unwrap();
    let saml1_cert = Certificate::from_pem(CERT_PEM).unwrap();

    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/saml1" index="9"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol {SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor>
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs-1" index="1"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs-default" index="2" isDefault="true"/>
    <md:AttributeConsumingService index="0">
      <md:ServiceName xml:lang="en">First</md:ServiceName>
      <md:RequestedAttribute Name="firstAttr" isRequired="true"/>
    </md:AttributeConsumingService>
    <md:AttributeConsumingService index="1" isDefault="true">
      <md:ServiceName xml:lang="en">Default</md:ServiceName>
      <md:RequestedAttribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic" isRequired="true"/>
      <md:RequestedAttribute Name="optional" isRequired="false"/>
    </md:AttributeConsumingService>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        enc_cert.to_base64_mime(),
        saml1_cert.to_base64_mime(),
        sig_cert_1.to_base64_mime(),
        sig_cert_2.to_base64_mime(),
    );

    let sp = SpMetadata::from_xml(&xml).expect("valid SP metadata");
    assert_eq!(sp.entity_id(), "https://sp.example.com");
    assert_eq!(
        sp.entity_descriptor().entity_id.as_deref(),
        Some("https://sp.example.com")
    );

    let certs = sp.signing_certs().unwrap();
    assert_eq!(certs, vec![sig_cert_1.clone(), sig_cert_2.clone()]);
    assert_eq!(sp.signing_cert(0), Some(&sig_cert_1));
    assert_eq!(sp.signing_cert(1), Some(&sig_cert_2));
    assert_eq!(sp.signing_cert(2), None);

    // Prefers isDefault="true" HTTP-POST even when HTTP-Artifact is at index 0.
    let acs = sp.acs().unwrap();
    assert_eq!(acs.binding, HTTP_POST_BINDING);
    assert_eq!(acs.location, "https://sp.example.com/acs-default");

    // acs_for_request_params: index, exact (url, binding), defaulted binding, fallback.
    let by_index = sp.acs_for_request_params(Some(0), None, None).unwrap();
    assert_eq!(by_index.binding, HTTP_ARTIFACT_BINDING);
    assert_eq!(by_index.location, "https://sp.example.com/artifact");
    assert!(matches!(
        sp.acs_for_request_params(Some(9), None, None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        sp.acs_for_request_params(Some(0), None, Some(HTTP_POST_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));
    // SAML 2.0 Core §3.4.1 mutual exclusion: index cannot combine with url or binding
    // (even when the binding matches).
    assert!(matches!(
        sp.acs_for_request_params(Some(0), None, Some(HTTP_ARTIFACT_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        sp.acs_for_request_params(Some(0), Some("https://sp.example.com/artifact"), None),
        Err(Error::InvalidAcsUrl)
    ));
    // ProtocolBinding without url/index selects the default ACS for that binding.
    let by_post_binding = sp
        .acs_for_request_params(None, None, Some(HTTP_POST_BINDING))
        .unwrap();
    assert_eq!(
        by_post_binding.location,
        "https://sp.example.com/acs-default"
    );
    let by_artifact_binding = sp
        .acs_for_request_params(None, None, Some(HTTP_ARTIFACT_BINDING))
        .unwrap();
    assert_eq!(
        by_artifact_binding.location,
        "https://sp.example.com/artifact"
    );
    assert!(matches!(
        sp.acs_for_request_params(None, None, Some("urn:example:unregistered-binding")),
        Err(Error::InvalidAcsUrl)
    ));

    let by_url = sp
        .acs_for_request_params(
            None,
            Some("https://sp.example.com/acs-1"),
            Some(HTTP_POST_BINDING),
        )
        .unwrap();
    assert_eq!(by_url.location, "https://sp.example.com/acs-1");
    assert_eq!(by_url.binding, HTTP_POST_BINDING);

    let by_url_default_binding = sp
        .acs_for_request_params(None, Some("https://sp.example.com/acs-1"), None)
        .unwrap();
    assert_eq!(
        by_url_default_binding.location,
        "https://sp.example.com/acs-1"
    );

    let req = AuthnRequest {
        assertion_consumer_service_index: Some(1),
        ..AuthnRequest::default()
    };
    assert_eq!(
        sp.acs_for_request(&req).unwrap().location,
        "https://sp.example.com/acs-1"
    );

    assert!(matches!(
        sp.acs_for_request_params(None, Some("https://sp.example.com/artifact"), None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        sp.acs_for_request_params(
            None,
            Some("https://sp.example.com/acs-1"),
            Some(HTTP_ARTIFACT_BINDING),
        ),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        sp.acs_for_request_params(
            None,
            Some("https://evil.example/acs"),
            Some(HTTP_POST_BINDING),
        ),
        Err(Error::InvalidAcsUrl)
    ));

    let fallback = sp.acs_for_request_params(None, None, None).unwrap();
    assert_eq!(fallback.location, "https://sp.example.com/acs-default");

    // Prefers isDefault="true" AttributeConsumingService and only returns isRequired="true".
    let req_attrs = sp.required_attributes().unwrap();
    assert_eq!(
        req_attrs,
        vec![RequiredAttribute {
            name: "email".to_owned(),
            format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_owned()),
        }]
    );
}

#[test]
fn test_sp_metadata_acs_fallback_and_errors() {
    let missing_id_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/post" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    assert!(matches!(
        SpMetadata::from_xml(&missing_id_xml),
        Err(Error::MissingEntityId)
    ));

    let blank_id_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="   ">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    assert!(matches!(
        SpMetadata::from_xml(&blank_id_xml),
        Err(Error::MissingEntityId)
    ));

    // Zero signing certs are allowed at construction time; entityID is trimmed.
    let no_cert_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="  https://sp.example.com  ">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/post" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&no_cert_xml).expect("SP metadata with 0 certs is allowed");
    assert_eq!(sp.entity_id(), "https://sp.example.com");
    assert_eq!(sp.acs().unwrap().location, "https://sp.example.com/post");
    assert!(matches!(sp.signing_certs(), Err(Error::NoCertificate)));

    let artifact_only_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let artifact_only = SpMetadata::from_xml(&artifact_only_xml).unwrap();
    assert!(matches!(
        artifact_only.acs(),
        Err(Error::NonHttpPostBindingUnsupported)
    ));

    let no_acs = SpMetadata::try_from(EntityDescriptor {
        entity_id: Some("https://sp.example.com".to_owned()),
        sp_sso_descriptors: vec![SpSsoDescriptor::default()],
        ..EntityDescriptor::default()
    })
    .unwrap();
    assert!(matches!(no_acs.acs(), Err(Error::MissingAcsUrl)));
    assert!(matches!(no_acs.signing_certs(), Err(Error::NoCertificate)));

    let no_sp = SpMetadata::from_descriptor(EntityDescriptor {
        entity_id: Some("https://sp.example.com".to_owned()),
        ..EntityDescriptor::default()
    })
    .unwrap();
    assert!(matches!(
        no_sp.signing_certs(),
        Err(Error::NoSpSsoDescriptors)
    ));
    assert!(no_sp.validate_not_expired().is_ok());
}

#[test]
fn test_sp_metadata_parse_error_and_valid_until() {
    fn assert_send_sync<T: std::error::Error + Send + Sync + 'static>(_: &T) {}

    let err = SpMetadata::from_xml("<md:EntityDescriptor").expect_err("malformed XML must fail");
    assert_send_sync(&err);
    assert!(matches!(err, Error::ParseMetadata(_)));

    assert!(matches!(
        SpMetadata::from_xml(
            r#"<!DOCTYPE x><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"/>"#
        ),
        Err(Error::ParseMetadata(ParseError::DtdNotAllowed))
    ));

    let bounded_xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"/>"#;
    assert!(SpMetadata::from_xml_with_max_bytes(bounded_xml, bounded_xml.len()).is_ok());
    assert!(matches!(
        SpMetadata::from_xml_with_max_bytes(bounded_xml, bounded_xml.len() - 1),
        Err(Error::ParseMetadata(ParseError::InputTooLarge { .. }))
    ));

    let expired_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
    let active_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com" validUntil="2026-06-02T00:00:00Z">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T10:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/expired" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T14:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/active" index="1"/>
    <md:AttributeConsumingService index="0" isDefault="true">
      <md:ServiceName xml:lang="en">Default</md:ServiceName>
      <md:RequestedAttribute Name="mail" isRequired="true"/>
    </md:AttributeConsumingService>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        expired_cert.to_base64_mime(),
        active_cert.to_base64_mime(),
    );
    let sp = SpMetadata::from_xml(&xml).expect("valid SP metadata");

    let mid: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    assert!(sp.validate_not_expired_at(mid).is_ok());
    assert_eq!(sp.signing_certs_at(mid).unwrap(), vec![active_cert.clone()]);
    // Global indices remain stable across descriptor expiration.
    assert_eq!(sp.signing_cert(0), Some(&expired_cert));
    assert_eq!(sp.signing_cert(1), Some(&active_cert));
    assert_eq!(
        sp.acs_at(mid).unwrap().location,
        "https://sp.example.com/active"
    );
    assert!(matches!(
        sp.acs_for_request_params_at(None, Some("https://sp.example.com/expired"), None, mid),
        Err(Error::InvalidAcsUrl)
    ));
    assert_eq!(
        sp.required_attributes_at(mid).unwrap(),
        vec![RequiredAttribute {
            name: "mail".to_owned(),
            format: None,
        }]
    );

    let all_roles_expired: Timestamp = "2026-06-01T14:00:00Z".parse().unwrap();
    assert!(matches!(
        sp.validate_not_expired_at(all_roles_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until <= all_roles_expired
    ));
    assert!(matches!(
        sp.signing_certs_at(all_roles_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until <= all_roles_expired
    ));
    assert!(matches!(
        sp.acs_at(all_roles_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == all_roles_expired
    ));
    assert!(matches!(
        sp.acs_for_request_params_at(None, None, None, all_roles_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == all_roles_expired
    ));
    assert!(matches!(
        sp.required_attributes_at(all_roles_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == all_roles_expired
    ));

    let entity_expired: Timestamp = "2026-06-02T00:00:00Z".parse().unwrap();
    assert!(matches!(
        sp.validate_not_expired_at(entity_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == entity_expired
    ));
    assert!(matches!(
        sp.signing_certs_at(entity_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == entity_expired
    ));
    assert!(matches!(
        sp.required_attributes_at(entity_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == entity_expired
    ));
}

#[test]
fn test_too_many_embedded_certificates_and_bounds_rejected() {
    let cert_b64 = Certificate::from_der(EC_CERT_DER).unwrap().to_base64();
    let entry = format!("<ds:X509Certificate>{cert_b64}</ds:X509Certificate>");
    let first_five = entry.repeat(5);
    let next_four = entry.repeat(4);
    let xml = format!(
        r##"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#req-1">
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>AAAA</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>AAAA</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>{first_five}</ds:X509Data>
      <ds:X509Data>{next_four}</ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
</samlp:AuthnRequest>"##
    );
    let unverified = UnverifiedAuthnRequest::from_xml(&xml).expect("failed to parse");
    let err = unverified
        .verify_self_signed(&SignaturePolicy::default())
        .expect_err("expected too many certificates error");
    assert!(matches!(
        err,
        Error::TooManyCertificates { actual: 9, max: 8 }
    ));

    // Size policy in verify_self_signed is checked before decoding embedded certificates.
    let small_policy = SignaturePolicy::default().with_max_xml_bytes(xml.len() - 1);
    let size_err = UnverifiedAuthnRequest::from_xml(&xml)
        .expect("failed to parse")
        .verify_self_signed(&small_policy)
        .expect_err("oversized XML must fail before extracting certificates");
    assert!(matches!(
        size_err,
        Error::Crypto(CryptoError::InputTooLarge { .. })
    ));

    // UnverifiedAuthnRequest::from_xml_with_max_bytes rejects oversized XML via ParseAuthnRequest.
    let small_parse_err = UnverifiedAuthnRequest::from_xml_with_max_bytes(&xml, xml.len() - 1)
        .expect_err("from_xml_with_max_bytes must reject oversized XML");
    assert!(matches!(
        small_parse_err,
        Error::ParseAuthnRequest(ParseError::InputTooLarge { .. })
    ));

    let huge = " ".repeat(DEFAULT_MAX_XML_BYTES + 1);
    let default_parse_err = UnverifiedAuthnRequest::from_xml(&huge)
        .expect_err("from_xml must reject XML exceeding DEFAULT_MAX_XML_BYTES");
    assert!(matches!(
        default_parse_err,
        Error::ParseAuthnRequest(ParseError::InputTooLarge { .. })
    ));

    // Missing signature, empty KeyInfo, and malformed embedded cert map to distinct errors.
    let unsigned = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"/>"#;
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(unsigned)
            .unwrap()
            .verify_self_signed(&SignaturePolicy::default()),
        Err(Error::NoSignature)
    ));

    let empty_ki = r##"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#req-1">
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>AAAA</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>AAAA</ds:SignatureValue>
    <ds:KeyInfo/>
  </ds:Signature>
</samlp:AuthnRequest>"##;
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(empty_ki)
            .unwrap()
            .verify_self_signed(&SignaturePolicy::default()),
        Err(Error::NoCertificate)
    ));

    let bad_cert = empty_ki.replace(
        "<ds:KeyInfo/>",
        "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&bad_cert)
            .unwrap()
            .verify_self_signed(&SignaturePolicy::default()),
        Err(Error::InvalidCertificateEncoding)
    ));
}

#[test]
fn test_with_self_signed_all_key_specs_and_validity() {
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let expected_not_after = now
        .checked_add(SignedDuration::from_secs(365 * 86_400))
        .unwrap();
    let cert_params = self_signed_params("https://idp.example.com");

    for spec in [
        KeySpec::EcP256,
        KeySpec::EcP384,
        KeySpec::EcP521,
        KeySpec::Rsa2048,
    ] {
        let key = PrivateKey::generate(spec).expect("key generation failed");
        let idp = IdentityProvider::with_self_signed_at(key, &cert_params, now)
            .expect("with_self_signed_at failed");
        let cert = idp.certificate();
        let serial = cert.serial_number_bytes();
        assert_eq!(serial.len(), 20);
        assert_eq!(serial[0] & 0x80, 0, "serial number must be positive");
        assert!(cert.matches_key(idp.credentials().private_key()).unwrap());
        assert_eq!(cert.not_before(), now);
        assert_eq!(cert.not_after(), expected_not_after);

        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice@example.com",
        )
        .in_response_to("req-1");
        let signed_xml = idp
            .sign_authn_response_at(&params, now)
            .expect("signing failed");
        let verified = verify_and_extract_signed(
            &signed_xml,
            std::slice::from_ref(cert),
            &SignaturePolicy::default(),
        )
        .expect("verification failed");
        assert!(verified.root_was_signed());
        assert_eq!(verified.matched_cert_index(), 0);
    }

    // Non-positive validity rejected.
    let idp = IdentityProvider::with_self_signed_at(
        PrivateKey::generate(KeySpec::EcP256).unwrap(),
        &cert_params,
        now,
    )
    .unwrap();
    for invalid_validity in [SignedDuration::ZERO, SignedDuration::from_secs(-1)] {
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice@example.com",
        )
        .validity(invalid_validity);
        assert!(matches!(
            idp.sign_authn_response_at(&params, now),
            Err(Error::InvalidConfiguration(_))
        ));
    }

    // Overflowing validity rejected.
    let overflow_params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    );
    assert!(matches!(
        idp.sign_authn_response_at(&overflow_params, Timestamp::MAX),
        Err(Error::InvalidConfiguration(_))
    ));

    // Mismatched certificate/key pair rejected by SigningCredentials::new.
    let other_key = PrivateKey::generate(KeySpec::EcP256).unwrap();
    assert!(matches!(
        SigningCredentials::new(other_key, idp.certificate().clone()),
        Err(CryptoError::CertificateKeyMismatch)
    ));
}

#[test]
fn test_response_attribute_many_and_custom_params() {
    let required = RequiredAttribute {
        name: "email".to_owned(),
        format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_owned()),
    };
    let email_attr = ResponseAttribute::from_required(&required, "alice@example.com");
    assert_eq!(email_attr.name(), "email");
    assert_eq!(
        email_attr.format(),
        Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
    );
    assert_eq!(email_attr.friendly_name(), None);
    assert_eq!(email_attr.values(), &["alice@example.com"]);

    const ROLES: &[&str] = &["admin", "editor"];
    let roles_attr = ResponseAttribute::many("roles", ROLES)
        .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
        .with_friendly_name("Roles");
    assert_eq!(roles_attr.name(), "roles");
    assert_eq!(roles_attr.friendly_name(), Some("Roles"));
    assert_eq!(roles_attr.values(), ROLES);

    let single_attr = ResponseAttribute::new("dept", "eng");
    assert_eq!(single_attr.values(), &["eng"]);

    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let idp = IdentityProvider::with_self_signed_at(
        PrivateKey::generate(KeySpec::EcP256).unwrap(),
        &self_signed_params("https://idp.example.com"),
        now,
    )
    .unwrap();
    let attrs = [email_attr, roles_attr, single_attr];
    let custom_format = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    let custom_ctx = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    )
    .name_id_format(custom_format)
    .authn_context_class_ref(custom_ctx)
    .attributes(&attrs);

    assert_eq!(
        DEFAULT_AUTHN_CONTEXT_CLASS_REF,
        "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
    );

    let signed_xml = idp.sign_authn_response_at(&params, now).unwrap();
    let verified = verify_and_extract_signed(
        &signed_xml,
        std::slice::from_ref(idp.certificate()),
        &SignaturePolicy::default(),
    )
    .unwrap();
    let response: Response = verified.xml().parse().unwrap();
    let assertion = response.assertion.as_ref().unwrap();
    assert_eq!(
        assertion
            .subject
            .as_ref()
            .unwrap()
            .name_id
            .as_ref()
            .unwrap()
            .format
            .as_deref(),
        Some(custom_format)
    );
    assert_eq!(
        assertion.authn_statements[0]
            .authn_context
            .as_ref()
            .unwrap()
            .value
            .as_ref()
            .unwrap()
            .value
            .as_deref(),
        Some(custom_ctx)
    );
    assert_eq!(
        assertion.attribute_values("roles").collect::<Vec<_>>(),
        vec!["admin", "editor"]
    );
    assert_eq!(
        assertion.attribute_statements[0].attributes[1]
            .friendly_name
            .as_deref(),
        Some("Roles")
    );
}

#[test]
fn test_signed_response_fingerprint_and_template() {
    let idp = test_idp_from_fixtures();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com/audience",
        "https://sp.example.com/acs",
        "testuser@example.com",
    );

    let template = idp.build_response_template_at(&params, now).unwrap();
    assert_eq!(template.issue_instant, now);
    assert_eq!(template.assertion.as_ref().unwrap().issue_instant, now);
    let template_sig = template.signature.as_ref().unwrap();
    assert!(template_sig.signature_value.base64_content.is_none());
    assert!(
        template_sig.signed_info.reference[0]
            .digest_value
            .as_ref()
            .unwrap()
            .base64_content
            .is_none()
    );

    let signed_xml = idp
        .sign_authn_response_at(&params, now)
        .expect("failed to create and sign response");
    let response: Response = signed_xml.parse().expect("failed to parse signed response");
    let base64_cert = &response.signature.unwrap().key_info.unwrap().x509_data[0].certificates[0];
    let embedded = Certificate::from_base64(base64_cert).expect("failed to decode cert");
    assert_eq!(&embedded, idp.certificate());
}

#[test]
fn test_signed_response_includes_intermediate_certificates() {
    let key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
    let leaf = Certificate::from_der(IDP_CERT_DER).unwrap();
    let intermediate = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, leaf.clone())
        .unwrap()
        .with_intermediates(vec![intermediate.clone()]);
    let idp = IdentityProvider::new(creds);

    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com/audience",
        "https://sp.example.com/acs",
        "alice@example.com",
    );
    let signed_xml = idp.sign_authn_response_at(&params, now).unwrap();

    let response: Response = signed_xml.parse().unwrap();
    let embedded: Vec<Certificate> = response
        .signature
        .unwrap()
        .key_info
        .unwrap()
        .x509_data
        .iter()
        .flat_map(|data| data.certificates.iter())
        .map(|b64| Certificate::from_base64(b64).unwrap())
        .collect();
    assert_eq!(embedded, vec![leaf.clone(), intermediate]);

    let verified =
        verify_and_extract_signed(&signed_xml, &[leaf], &SignaturePolicy::default()).unwrap();
    assert!(verified.root_was_signed());
}

#[test]
fn test_legacy_1024_bit_rsa_policy_gate() {
    let key = PrivateKey::from_pem(LEGACY_SP_KEY_PEM).expect("valid 1024-bit RSA key");
    let cert = Certificate::from_pem(LEGACY_SP_CERT_PEM).expect("valid 1024-bit RSA cert");
    let creds = SigningCredentials::new(key, cert).expect("matching 1024-bit key and cert");
    let idp = IdentityProvider::new(creds);

    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "legacy@example.com",
    );

    assert!(matches!(
        idp.sign_authn_response_at(&params, now),
        Err(Error::Crypto(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        }))
    ));

    let legacy_policy = SignaturePolicy::default().with_min_rsa_bits(1024);
    let signed_xml = idp
        .sign_authn_response_with_policy_at(&params, &legacy_policy, now)
        .expect("1024-bit signing should succeed with explicit policy override");

    assert!(matches!(
        verify_and_extract_signed(
            &signed_xml,
            std::slice::from_ref(idp.certificate()),
            &SignaturePolicy::default(),
        ),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        })
    ));

    let verified = verify_and_extract_signed(
        &signed_xml,
        std::slice::from_ref(idp.certificate()),
        &legacy_policy,
    )
    .expect("1024-bit verification should succeed with explicit policy override");
    assert!(verified.root_was_signed());
}

#[test]
fn test_ecdsa_key_loaders_and_signing() {
    let from_pkcs8 = PrivateKey::from_pkcs8_der(EC_KEY_DER).expect("valid EC PKCS#8 DER");
    let from_pem = PrivateKey::from_pem(EC_KEY_PEM).expect("valid EC PEM");
    assert_eq!(from_pkcs8.public_key(), from_pem.public_key());

    let exported = from_pkcs8.to_pkcs8_der().expect("PKCS#8 export");
    let reloaded = PrivateKey::from_pkcs8_der(&exported).expect("PKCS#8 reload");
    assert_eq!(reloaded.public_key(), from_pkcs8.public_key());

    let cert = Certificate::from_der(EC_CERT_DER).expect("valid EC cert");
    let idp = IdentityProvider::new(SigningCredentials::new(reloaded, cert).unwrap());
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "ec-user@example.com",
    )
    .in_response_to("req-ec-1");
    let signed_xml = idp
        .sign_authn_response_at(&params, now)
        .expect("failed to sign response with EC key");

    let verified = verify_and_extract_signed(
        &signed_xml,
        std::slice::from_ref(idp.certificate()),
        &SignaturePolicy::default(),
    )
    .expect("failed to verify EC-signed response");
    assert!(verified.root_was_signed());
}

#[test]
fn test_signed_response_threads() {
    let mut handles = Vec::new();
    for _ in 0..4 {
        handles.push(std::thread::spawn(
            test_signed_response_fingerprint_and_template,
        ));
        handles.push(std::thread::spawn(test_ecdsa_key_loaders_and_signing));
    }
    for handle in handles {
        handle.join().expect("worker thread panicked");
    }
}

#[test]
fn test_verify_missing_signature_empty_certs_and_self_signed_roundtrip() {
    use crate::AuthnRequestSignExt;

    let key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, cert.clone()).unwrap();
    let sp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        cert.to_base64_mime()
    );
    let sp = SpMetadata::from_xml(&sp_xml).unwrap();
    let policy = SignaturePolicy::default();

    let unsigned = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-unsigned" Version="2.0" IssueInstant="2027-01-15T12:00:00Z"/>"#;
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(unsigned)
            .unwrap()
            .verify_with_sp(&sp, &policy),
        Err(Error::NoSignature)
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(unsigned)
            .unwrap()
            .verify_with_certs(std::slice::from_ref(&cert), &policy),
        Err(Error::NoSignature)
    ));

    let req = AuthnRequest {
        id: "req-self-1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: "2027-01-15T12:00:00Z".parse().unwrap(),
        ..AuthnRequest::default()
    };
    let signed_xml = req.to_signed_xml(&creds).unwrap();
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&signed_xml)
            .unwrap()
            .verify_with_certs(&[], &policy),
        Err(Error::NoCertificate)
    ));

    let self_signed = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_self_signed(&policy)
        .expect("self-signed ECDSA AuthnRequest should verify");
    assert_eq!(self_signed.signing_cert(), &cert);
    assert_eq!(self_signed.request().id, "req-self-1");
    let trusted = self_signed
        .trust_with(|c| (c == &cert).then_some(()).ok_or(()))
        .unwrap();
    assert_eq!(trusted.signing_cert(), &cert);
    assert_eq!(trusted.signing_cert_index(), None);

    // Removing <ds:KeyInfo> from a signed request yields Error::NoCertificate.
    let ki_start = signed_xml.find("<ds:KeyInfo").unwrap();
    let ki_end = signed_xml[ki_start..].find("</ds:KeyInfo>").unwrap() + ki_start + 13;
    let without_ki = format!("{}{}", &signed_xml[..ki_start], &signed_xml[ki_end..]);
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&without_ki)
            .unwrap()
            .verify_self_signed(&policy),
        Err(Error::NoCertificate)
    ));
}

#[test]
fn test_sp_metadata_non_contiguous_active_descriptors() {
    let c0 = Certificate::from_der(IDP_CERT_DER).unwrap();
    let c1 = Certificate::from_der(SP_CERT_DER).unwrap();
    let c2 = Certificate::from_der(EC_CERT_DER).unwrap();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T14:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T10:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T14:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        c0.to_base64_mime(),
        c1.to_base64_mime(),
        c2.to_base64_mime(),
    );
    let sp = SpMetadata::from_xml(&xml).unwrap();
    let mid: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    assert!(sp.validate_not_expired_at(mid).is_ok());
    assert_eq!(
        sp.signing_certs_at(mid).unwrap(),
        vec![c0.clone(), c2.clone()]
    );
    assert_eq!(sp.signing_cert(0), Some(&c0));
    assert_eq!(sp.signing_cert(1), Some(&c1));
    assert_eq!(sp.signing_cert(2), Some(&c2));

    let expired: Timestamp = "2026-06-01T14:00:00Z".parse().unwrap();
    assert!(matches!(
        sp.validate_not_expired_at(expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == expired
    ));
    assert!(matches!(
        sp.signing_certs_at(expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == expired
    ));
}

#[test]
fn test_response_params_validation_and_equality() {
    let idp = test_idp_from_fixtures();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let valid = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    );
    let valid_copy = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    );
    assert_eq!(valid, valid_copy);
    assert_ne!(valid, valid.in_response_to("req-1"));

    let invalid_cases = [
        AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "javascript:alert(1)",
            "alice@example.com",
        ),
        AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "",
            "alice@example.com",
        ),
        AuthnResponseParams::new(
            "   ",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice@example.com",
        ),
        AuthnResponseParams::new(
            "https://idp.example.com",
            "  ",
            "https://sp.example.com/acs",
            "alice@example.com",
        ),
        valid.in_response_to("  \t "),
    ];
    for params in invalid_cases {
        assert!(
            matches!(
                idp.build_response_template_at(&params, now),
                Err(Error::InvalidConfiguration(_))
            ),
            "expected InvalidConfiguration for {params:?}"
        );
    }

    for bad_irt in [
        "123-starts-with-digit",
        "foo:bar",
        "req 1",
        " req-1",
        "req-1 ",
    ] {
        let params = valid.in_response_to(bad_irt);
        assert!(
            matches!(
                idp.build_response_template_at(&params, now),
                Err(Error::InvalidConfiguration(ref msg)) if msg.contains("NCName")
            ),
            "expected InvalidConfiguration mentioning NCName for in_response_to={bad_irt:?}"
        );
    }

    let signed = idp
        .sign_authn_response_with_policy(&valid, &SignaturePolicy::default())
        .unwrap();
    assert!(
        verify_and_extract_signed(
            &signed,
            std::slice::from_ref(idp.certificate()),
            &SignaturePolicy::default(),
        )
        .unwrap()
        .root_was_signed()
    );
}

#[test]
fn test_validate_accepts_whitespace_padded_destination() {
    use samael_core::timing::TimingPolicy;
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    let key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

    let sp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        cert.to_base64_mime()
    );
    let sp = SpMetadata::from_xml(&sp_xml).unwrap();
    let req = AuthnRequest {
        id: "req-dest-ws".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("  https://idp.example.com/sso  ".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..Issuer::default()
        }),
        ..AuthnRequest::default()
    };
    let signed_xml = req.to_signed_xml(&creds).unwrap();
    let verified = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_with_cert(&cert, &SignaturePolicy::default())
        .unwrap();
    let validated = verified
        .validate_at(
            &sp,
            "https://idp.example.com/sso",
            TimingPolicy::default(),
            now,
        )
        .expect("whitespace-padded Destination should match expected endpoint");
    assert_eq!(validated.acs_url(), "https://sp.example.com/acs");
}

#[test]
fn test_sp_metadata_three_tier_is_default_and_invalid_acs_scheme() {
    // SAML 2.0 Metadata §2.2.3: isDefault="true" > omitted > isDefault="false".
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/false-0" index="0" isDefault="false"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/omitted-1" index="1"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/omitted-2" index="2"/>
    <md:AttributeConsumingService index="0" isDefault="false">
      <md:ServiceName xml:lang="en">False</md:ServiceName>
      <md:RequestedAttribute Name="falseAttr" isRequired="true"/>
    </md:AttributeConsumingService>
    <md:AttributeConsumingService index="1">
      <md:ServiceName xml:lang="en">Omitted</md:ServiceName>
      <md:RequestedAttribute Name="omittedAttr" isRequired="true"/>
    </md:AttributeConsumingService>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&xml).unwrap();
    assert_eq!(
        sp.acs().unwrap().location,
        "https://sp.example.com/omitted-1"
    );
    assert_eq!(
        sp.required_attributes().unwrap(),
        vec![RequiredAttribute {
            name: "omittedAttr".to_owned(),
            format: None,
        }]
    );

    // When all candidates specify isDefault="false", fall back to the first one.
    let all_false_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/false-0" index="0" isDefault="false"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/false-1" index="1" isDefault="false"/>
    <md:AttributeConsumingService index="0" isDefault="false">
      <md:ServiceName xml:lang="en">False0</md:ServiceName>
      <md:RequestedAttribute Name="false0" isRequired="true"/>
    </md:AttributeConsumingService>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let all_false = SpMetadata::from_xml(&all_false_xml).unwrap();
    assert_eq!(
        all_false.acs().unwrap().location,
        "https://sp.example.com/false-0"
    );
    assert_eq!(
        all_false.required_attributes().unwrap(),
        vec![RequiredAttribute {
            name: "false0".to_owned(),
            format: None,
        }]
    );

    // Non-http(s) ACS Location schemes (such as javascript:) are rejected on selection.
    let bad_scheme_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="javascript:alert(1)" index="0" isDefault="true"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/ok" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let bad_sp = SpMetadata::from_xml(&bad_scheme_xml).unwrap();
    assert!(matches!(bad_sp.acs(), Err(Error::InvalidAcsUrl)));
    assert!(matches!(
        bad_sp.acs_for_request_params(Some(0), None, None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        bad_sp.acs_for_request_params(None, Some("javascript:alert(1)"), Some(HTTP_POST_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));
    assert_eq!(
        bad_sp
            .acs_for_request_params(Some(1), None, None)
            .unwrap()
            .location,
        "https://sp.example.com/ok"
    );
}

#[test]
fn test_validated_request_cert_index_traits_and_self_signed_into_parts() {
    use samael_core::timing::TimingPolicy;
    use samael_core::traits::ToXml;
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    let first_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
    let ec_key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(ec_key, ec_cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

    let sp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        first_cert.to_base64_mime(),
        ec_cert.to_base64_mime(),
    );
    let sp = SpMetadata::from_xml(&sp_xml).unwrap();
    let req = AuthnRequest {
        id: "req-validated-traits".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("https://idp.example.com/sso".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..Issuer::default()
        }),
        ..AuthnRequest::default()
    };
    let signed_xml = req.to_signed_xml(&creds).unwrap();

    let validated = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_with_sp_at(&sp, &SignaturePolicy::default(), now)
        .unwrap()
        .validate_at(
            &sp,
            "https://idp.example.com/sso",
            TimingPolicy::default(),
            now,
        )
        .unwrap();
    assert_eq!(validated.signing_cert(), &ec_cert);
    assert_eq!(validated.signing_cert_index(), Some(1));
    assert_eq!(validated.id, "req-validated-traits");
    assert_eq!(
        validated.to_xml().unwrap(),
        validated.request().to_xml().unwrap()
    );

    let (parts_req, parts_cert) = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_self_signed(&SignaturePolicy::default())
        .unwrap()
        .into_parts();
    assert_eq!(parts_req.id, "req-validated-traits");
    assert_eq!(parts_cert, ec_cert);
}

#[test]
fn test_trust_with_preserves_cert_and_none_index_through_validate() {
    use samael_core::timing::TimingPolicy;
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    let ec_key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let expected_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(ec_key, expected_cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

    let sp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&sp_xml).unwrap();
    let req = AuthnRequest {
        id: "req-trust-with".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("https://idp.example.com/sso".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..Issuer::default()
        }),
        ..AuthnRequest::default()
    };
    let signed_xml = req.to_signed_xml(&creds).unwrap();

    let verified = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_self_signed(&SignaturePolicy::default())
        .unwrap()
        .trust_with(|c| (c == &expected_cert).then_some(()).ok_or("untrusted"))
        .unwrap();
    assert_eq!(verified.signing_cert(), &expected_cert);
    assert_eq!(verified.signing_cert_index(), None);

    let validated = verified
        .validate_at(
            &sp,
            "https://idp.example.com/sso",
            TimingPolicy::default(),
            now,
        )
        .unwrap();
    assert_eq!(validated.signing_cert(), &expected_cert);
    assert_eq!(validated.signing_cert_index(), None);
}

#[test]
fn test_validate_rejects_blank_expected_destination() {
    use samael_core::timing::TimingPolicy;
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    let key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

    let sp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&sp_xml).unwrap();

    for req_dest in ["", "   "] {
        let req = AuthnRequest {
            id: "req-blank-dest".to_owned(),
            version: "2.0".to_owned(),
            issue_instant: now,
            destination: Some(req_dest.to_owned()),
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_owned()),
                ..Issuer::default()
            }),
            ..AuthnRequest::default()
        };
        let signed_xml = req.to_signed_xml(&creds).unwrap();
        let verified = UnverifiedAuthnRequest::from_xml(&signed_xml)
            .unwrap()
            .verify_with_cert(&cert, &SignaturePolicy::default())
            .unwrap();
        for expected_dest in ["", "   ", "\t\n"] {
            assert!(matches!(
                verified
                    .clone()
                    .validate_at(&sp, expected_dest, TimingPolicy::default(), now),
                Err(Error::DestinationMismatch)
            ));
        }
    }
}

#[test]
fn test_sp_metadata_from_xml_bounds_and_cert_validity_flag() {
    let huge = " ".repeat(DEFAULT_MAX_XML_BYTES + 1);
    assert!(matches!(
        SpMetadata::from_xml(&huge),
        Err(Error::ParseMetadata(ParseError::InputTooLarge { .. }))
    ));

    // Entity-level expiry takes precedence over NoSpSsoDescriptors when no descriptors exist.
    let expired_at: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let empty_expired = SpMetadata::from_descriptor(EntityDescriptor {
        entity_id: Some("https://sp.example.com".to_owned()),
        valid_until: Some(expired_at),
        ..EntityDescriptor::default()
    })
    .unwrap();
    assert!(matches!(
        empty_expired.signing_certs_at(expired_at),
        Err(Error::MetadataExpired { valid_until }) if valid_until == expired_at
    ));

    // Certificate validity enforcement defaults to false (SAML2Int) and isolates clones.
    let issued: Timestamp = "2027-06-01T00:00:00Z".parse().unwrap();
    let before = issued.checked_sub(SignedDuration::from_hours(1)).unwrap();
    let during = issued.checked_add(SignedDuration::from_hours(1)).unwrap();
    let after = issued.checked_add(SignedDuration::from_hours(48)).unwrap();
    let key = PrivateKey::generate(KeySpec::EcP256).unwrap();
    let cert =
        Certificate::self_signed_at(&key, &CertificateParams::new("sp", "sp", 1), issued).unwrap();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        cert.to_base64_mime()
    );
    let sp = SpMetadata::from_xml(&xml).unwrap();
    assert!(!sp.enforces_certificate_validity());
    assert_eq!(sp.signing_certs_at(before).unwrap(), vec![cert.clone()]);
    assert_eq!(sp.signing_certs_at(after).unwrap(), vec![cert.clone()]);

    let sp_strict = sp.clone().with_enforce_certificate_validity(true);
    assert!(!sp.enforces_certificate_validity());
    assert!(sp_strict.enforces_certificate_validity());
    assert_eq!(
        sp_strict.signing_certs_at(during).unwrap(),
        vec![cert.clone()]
    );
    assert!(matches!(
        sp_strict.signing_certs_at(before),
        Err(Error::NoCertificate)
    ));
    assert!(matches!(
        sp_strict.signing_certs_at(after),
        Err(Error::NoCertificate)
    ));

    // Unique handle mutates in place.
    drop(sp_strict);
    let sp_unique_strict = sp.with_enforce_certificate_validity(true);
    assert!(sp_unique_strict.enforces_certificate_validity());
}

#[test]
fn test_unverified_authn_request_from_post() {
    use samael_core::cert_encoding::{encode_base64_compact, mime_encode_x509_cert};
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    let key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let req = AuthnRequest {
        id: "req-post-1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("https://idp.example.com/sso".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..Issuer::default()
        }),
        ..AuthnRequest::default()
    };
    let signed_xml = req.to_signed_xml(&creds).unwrap();

    // Valid compact and MIME-wrapped base64; owned XML outlives encoded input string.
    let parsed_compact: UnverifiedAuthnRequest<'static> = {
        let encoded = encode_base64_compact(signed_xml.as_bytes());
        UnverifiedAuthnRequest::from_post(&encoded).expect("valid compact base64")
    };
    assert_eq!(
        parsed_compact.unverified_issuer(),
        Some("https://sp.example.com")
    );
    let verified = parsed_compact
        .verify_with_cert(&cert, &SignaturePolicy::default())
        .expect("POST-decoded signed request should verify");
    assert_eq!(verified.id, "req-post-1");
    assert_eq!(verified.signing_cert(), &cert);
    assert_eq!(verified.signing_cert_index(), Some(0));

    let wrapped = mime_encode_x509_cert(signed_xml.as_bytes());
    let parsed_wrapped =
        UnverifiedAuthnRequest::from_post_with_max_bytes(&wrapped, signed_xml.len())
            .expect("valid MIME-wrapped base64 at exact bound");
    assert_eq!(parsed_wrapped.unverified_request().id, "req-post-1");

    // Oversized base64 (decoded size exceeds max_bytes).
    let encoded = encode_base64_compact(signed_xml.as_bytes());
    assert!(matches!(
        UnverifiedAuthnRequest::from_post_with_max_bytes(&encoded, signed_xml.len() - 1),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge { .. }))
    ));

    // Invalid base64.
    assert!(matches!(
        UnverifiedAuthnRequest::from_post("not!valid!base64"),
        Err(Error::ParseAuthnRequest(ParseError::InvalidValue(msg))) if msg.contains("base64")
    ));

    // Invalid UTF-8 inside valid base64.
    let bad_utf8_b64 = encode_base64_compact(&[0xff, 0xfe, 0xfd]);
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&bad_utf8_b64),
        Err(Error::ParseAuthnRequest(ParseError::InvalidValue(msg))) if msg.contains("UTF-8")
    ));

    // Empty and whitespace-only input.
    for empty in ["", "   \r\n\t "] {
        assert!(matches!(
            UnverifiedAuthnRequest::from_post(empty),
            Err(Error::ParseAuthnRequest(_))
        ));
    }

    // Invalid XML inside valid base64.
    let bad_xml_b64 = encode_base64_compact(b"<samlp:AuthnRequest");
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&bad_xml_b64),
        Err(Error::ParseAuthnRequest(_))
    ));

    // DOCTYPE declaration inside valid base64.
    let dtd_xml = format!(
        r#"<!DOCTYPE x><samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" ID="req-dtd" Version="2.0" IssueInstant="2027-01-15T12:00:00Z"/>"#
    );
    let dtd_b64 = encode_base64_compact(dtd_xml.as_bytes());
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&dtd_b64),
        Err(Error::ParseAuthnRequest(ParseError::DtdNotAllowed))
    ));

    // Excessive raw whitespace exceeding the bounded raw input ceiling (max(max_bytes * 2, 256)).
    let excessive_ws = format!("{}{encoded}", " ".repeat(signed_xml.len() * 2 + 1));
    assert!(matches!(
        UnverifiedAuthnRequest::from_post_with_max_bytes(&excessive_ws, signed_xml.len()),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge { .. }))
    ));

    // Oversized input against the default limit.
    let oversized = " ".repeat(DEFAULT_MAX_XML_BYTES * 2 + 1);
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&oversized),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge { .. }))
    ));

    // Valid unsigned POST request parses, then verify_with_cert rejects it with NoSignature.
    let unsigned_xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" ID="req-unsigned-post" Version="2.0" IssueInstant="2027-01-15T12:00:00Z"/>"#
    );
    let unsigned_b64 = encode_base64_compact(unsigned_xml.as_bytes());
    let unsigned_req = UnverifiedAuthnRequest::from_post(&unsigned_b64)
        .expect("unsigned POST AuthnRequest should parse");
    assert_eq!(unsigned_req.unverified_request().id, "req-unsigned-post");
    assert!(matches!(
        unsigned_req.verify_with_cert(&cert, &SignaturePolicy::default()),
        Err(Error::NoSignature)
    ));
}

#[test]
fn test_unverified_authn_request_into_owned() {
    use samael_core::cert_encoding::encode_base64_compact;
    use samael_schema::Issuer;

    use crate::AuthnRequestSignExt;

    fn assert_static<T: 'static>(_: &T) {}

    let key = PrivateKey::from_pkcs8_der(EC_KEY_DER).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key, cert.clone()).unwrap();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let req = AuthnRequest {
        id: "req-owned-1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("https://idp.example.com/sso".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..Issuer::default()
        }),
        ..AuthnRequest::default()
    };

    // Borrowed XML (e.g., from_xml after inflating an HTTP-Redirect payload) converted to 'static.
    let from_borrowed: UnverifiedAuthnRequest<'static> = {
        let xml = req.to_signed_xml(&creds).unwrap();
        let owned = UnverifiedAuthnRequest::from_xml(&xml)
            .expect("valid signed XML")
            .into_owned();
        drop(xml);
        owned
    };
    assert_static(&from_borrowed);
    assert_eq!(from_borrowed.unverified_request().id, "req-owned-1");
    assert_eq!(
        from_borrowed.unverified_issuer(),
        Some("https://sp.example.com")
    );
    let verified_borrowed = from_borrowed
        .verify_with_cert(&cert, &SignaturePolicy::default())
        .expect("owned request from from_xml should verify after dropping source XML");
    assert_eq!(verified_borrowed.id, "req-owned-1");
    assert_eq!(verified_borrowed.signing_cert(), &cert);

    // POST-derived request is already 'static without annotation and survives into_owned + drop.
    let from_post_owned = {
        let xml = req.to_signed_xml(&creds).unwrap();
        let encoded = encode_base64_compact(xml.as_bytes());
        let parsed = UnverifiedAuthnRequest::from_post(&encoded).expect("valid POST payload");
        assert_static(&parsed);
        let owned = parsed.into_owned();
        drop(encoded);
        drop(xml);
        owned
    };
    assert_static(&from_post_owned);
    assert_eq!(from_post_owned.unverified_request().id, "req-owned-1");
    assert_eq!(
        from_post_owned.unverified_issuer(),
        Some("https://sp.example.com")
    );
    let verified_post = from_post_owned
        .verify_with_cert(&cert, &SignaturePolicy::default())
        .expect("owned request from from_post should verify after dropping source string");
    assert_eq!(verified_post.id, "req-owned-1");
    assert_eq!(verified_post.signing_cert(), &cert);
}

#[test]
fn test_build_response_template_uses_current_millis() {
    use samael_core::timing::now_millis;

    let idp = test_idp_from_fixtures();
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    );

    let before = now_millis();
    let template = idp.build_response_template(&params).unwrap();
    let after = Timestamp::now();

    assert_eq!(template.issue_instant.subsec_nanosecond() % 1_000_000, 0);
    assert!(template.issue_instant >= before);
    assert!(template.issue_instant <= after);
    let assertion = template.assertion.as_ref().unwrap();
    assert_eq!(assertion.issue_instant, template.issue_instant);
    assert_eq!(
        template.destination.as_deref(),
        Some("https://sp.example.com/acs")
    );
    assert!(
        template
            .signature
            .as_ref()
            .unwrap()
            .signature_value
            .base64_content
            .is_none()
    );
}

#[test]
fn test_sp_metadata_from_descriptor_maps_invalid_certificate_encoding() {
    for bad_cert in ["AAAA", "not!valid!base64"] {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{bad_cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        );
        let descriptor: EntityDescriptor = xml.parse().expect("valid XML structure");
        assert!(
            matches!(
                SpMetadata::from_descriptor(descriptor),
                Err(Error::InvalidCertificateEncoding)
            ),
            "expected InvalidCertificateEncoding for {bad_cert:?}"
        );
    }
}

#[test]
fn test_acs_endpoint_url_rejects_fragments_and_malformed_urls() {
    let idp = test_idp_from_fixtures();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

    for bad_url in [
        "https://sp.example.com/acs#frag",
        "https://sp.example.com/acs#",
        "https://sp.example.com:0443/acs",
        "https://sp.example.com/acs%ZZ",
    ] {
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            bad_url,
            "alice@example.com",
        );
        assert!(
            matches!(
                idp.build_response_template_at(&params, now),
                Err(Error::InvalidConfiguration(_))
            ),
            "expected InvalidConfiguration for acs_url {bad_url:?}"
        );

        let sp_xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="{bad_url}" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        );
        let sp = SpMetadata::from_xml(&sp_xml).expect("metadata parses before ACS selection");
        assert!(
            matches!(sp.acs(), Err(Error::InvalidAcsUrl)),
            "expected InvalidAcsUrl for SP metadata Location {bad_url:?}"
        );
        assert!(
            matches!(
                sp.acs_for_request_params(None, Some(bad_url), Some(HTTP_POST_BINDING)),
                Err(Error::InvalidAcsUrl)
            ),
            "expected InvalidAcsUrl when requesting SP metadata Location {bad_url:?}"
        );
    }
}

#[test]
fn test_build_response_template_rejects_blank_fields_and_past_session_expiry() {
    fn assert_hash<T: std::hash::Hash>() {}
    assert_hash::<RequiredAttribute>();
    assert_hash::<ResponseAttribute<'_>>();
    assert_hash::<AuthnResponseParams<'_>>();

    let idp = test_idp_from_fixtures();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let valid = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice@example.com",
    );
    let blank_attr = [ResponseAttribute::new("   ", "value")];
    let empty_attr = [ResponseAttribute::new("", "value")];
    let empty_attr_format = [ResponseAttribute::new("email", "a@b.com").with_format("")];
    let blank_attr_format = [ResponseAttribute::new("email", "a@b.com").with_format("  \t ")];
    let empty_attr_friendly = [ResponseAttribute::new("email", "a@b.com").with_friendly_name("")];
    let blank_attr_friendly =
        [ResponseAttribute::new("email", "a@b.com").with_friendly_name(" \n ")];
    let past_session = now.checked_sub(SignedDuration::from_secs(1)).unwrap();

    let invalid_cases = [
        (
            AuthnResponseParams::new(
                "https://idp.example.com",
                "https://sp.example.com",
                "https://sp.example.com/acs",
                "",
            ),
            "subject_name_id",
        ),
        (
            AuthnResponseParams::new(
                "https://idp.example.com",
                "https://sp.example.com",
                "https://sp.example.com/acs",
                " \t ",
            ),
            "subject_name_id",
        ),
        (valid.name_id_format(""), "name_id_format"),
        (valid.name_id_format("   "), "name_id_format"),
        (valid.authn_context_class_ref(""), "authn_context_class_ref"),
        (
            valid.authn_context_class_ref(" \n "),
            "authn_context_class_ref",
        ),
        (valid.session_index(""), "session_index"),
        (valid.session_index("  "), "session_index"),
        (valid.attributes(&blank_attr), "attribute name"),
        (valid.attributes(&empty_attr), "attribute name"),
        (valid.attributes(&empty_attr_format), "attribute format"),
        (valid.attributes(&blank_attr_format), "attribute format"),
        (
            valid.attributes(&empty_attr_friendly),
            "attribute friendly_name",
        ),
        (
            valid.attributes(&blank_attr_friendly),
            "attribute friendly_name",
        ),
        (
            valid.session_not_on_or_after(now),
            "session_not_on_or_after",
        ),
        (
            valid.session_not_on_or_after(past_session),
            "session_not_on_or_after",
        ),
    ];

    for (params, expected_substr) in invalid_cases {
        assert!(
            matches!(
                idp.build_response_template_at(&params, now),
                Err(Error::InvalidConfiguration(ref msg)) if msg.contains(expected_substr)
            ),
            "expected InvalidConfiguration containing {expected_substr:?} for {params:?}"
        );
    }

    let valid_attrs = [ResponseAttribute::new("email", "")
        .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
        .with_friendly_name("Email")];
    let future_session = now.checked_add(SignedDuration::from_secs(1)).unwrap();
    assert!(
        idp.build_response_template_at(
            &valid
                .attributes(&valid_attrs)
                .session_not_on_or_after(future_session),
            now,
        )
        .is_ok()
    );
}

#[cfg(feature = "sha1")]
mod sha1_tests {
    use super::*;

    use samael_core::algorithms::DigestAlgorithm;
    use samael_core::timing::TimingPolicy;

    const AUTHN_REQUEST_XML: &str = include_str!("../../test_vectors/authn_request.xml");
    const SP_METADATA_XML: &str = include_str!("../../test_vectors/sp_metadata.xml");

    fn sha1_digest_policy() -> SignaturePolicy {
        SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1)
    }

    #[test]
    fn test_self_signed_authn_request_and_trust_with() {
        let policy = sha1_digest_policy();
        let unverified =
            UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML).expect("failed to parse");
        let self_signed: SelfSignedAuthnRequest = unverified
            .verify_self_signed(&policy)
            .expect("failed to verify self-signed signature");

        let expected_cert = Certificate::from_der(SP_CERT_DER).unwrap();
        assert_eq!(self_signed.signing_cert(), &expected_cert);
        assert_eq!(
            self_signed.request().id,
            "pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"
        );

        let rejected = self_signed.clone().trust_with(|_| Err("untrusted"));
        assert_eq!(rejected, Err("untrusted"));

        let trusted = self_signed
            .trust_with(|cert| {
                if cert == &expected_cert {
                    Ok(())
                } else {
                    Err("certificate mismatch")
                }
            })
            .expect("pinned certificate should be trusted");
        assert_eq!(trusted.signing_cert(), &expected_cert);
        assert_eq!(trusted.signing_cert_index(), None);
        assert_eq!(trusted.id, "pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963");

        // Wrong certificate fails verify_with_cert.
        let wrong_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let err = UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML)
            .expect("failed to parse")
            .verify_with_cert(&wrong_cert, &policy)
            .expect_err("wrong certificate must fail verification");
        assert!(matches!(err, Error::Crypto(CryptoError::InvalidSignature)));
    }

    #[test]
    fn test_extract_sp_and_verify_with_sp() {
        let sp = SpMetadata::from_xml(SP_METADATA_XML).expect("invalid SP metadata");
        let expected_expiry: Timestamp = "2020-03-10T23:18:00Z".parse().unwrap();

        assert!(matches!(
            sp.signing_certs_at(expected_expiry),
            Err(Error::MetadataExpired { valid_until }) if valid_until == expected_expiry
        ));
        assert!(matches!(
            sp.required_attributes_at(expected_expiry),
            Err(Error::MetadataExpired { valid_until }) if valid_until == expected_expiry
        ));

        let now: Timestamp = "2020-03-09T00:00:00Z".parse().unwrap();
        let certs = sp.signing_certs_at(now).expect("failed to get certs");
        assert_eq!(certs.len(), 1);
        assert_eq!(sp.signing_cert(0), Some(&certs[0]));
        assert_eq!(sp.entity_id(), "https://sp.example.com");
        assert_eq!(
            sp.acs_at(now).expect("invalid acs").location,
            "https://sp.example.com/acs"
        );

        let verified = UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML)
            .expect("failed to parse")
            .verify_with_sp_at(&sp, &sha1_digest_policy(), now)
            .expect("failed to verify authn request with SP metadata");
        assert_eq!(verified.signing_cert(), &certs[0]);
        assert_eq!(verified.signing_cert_index(), Some(0));
    }

    #[test]
    fn test_verify_with_sp_preserves_global_cert_index() {
        let expired_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let active_sp_cert = Certificate::from_der(SP_CERT_DER).unwrap();
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://sp.example.com/demo1/metadata.php">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2020-01-01T10:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="http://sp.example.com/demo1/old" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2020-01-01T14:00:00Z">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="http://sp.example.com/demo1/index.php?acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
            expired_cert.to_base64_mime(),
            active_sp_cert.to_base64_mime(),
        );
        let sp = SpMetadata::from_xml(&xml).unwrap();
        let mid: Timestamp = "2020-01-01T12:00:00Z".parse().unwrap();
        let verified = UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML)
            .unwrap()
            .verify_with_sp_at(&sp, &sha1_digest_policy(), mid)
            .expect("verification should skip expired descriptor cert");
        assert_eq!(verified.signing_cert(), &active_sp_cert);
        assert_eq!(verified.signing_cert_index(), Some(1));
        assert_eq!(
            sp.signing_cert(verified.signing_cert_index().unwrap()),
            Some(&active_sp_cert)
        );
    }

    #[test]
    fn test_signed_response_for_validated_request() {
        let idp = test_idp_from_fixtures();
        let sp_cert = Certificate::from_der(SP_CERT_DER).unwrap();
        let sp_xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://sp.example.com/demo1/metadata.php">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="http://sp.example.com/demo1/index.php?acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
            sp_cert.to_base64_mime()
        );
        let sp = SpMetadata::from_xml(&sp_xml).unwrap();
        let req_now: Timestamp = "2014-07-16T23:53:00Z".parse().unwrap();
        let validated = UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML)
            .unwrap()
            .verify_with_sp_at(&sp, &sha1_digest_policy(), req_now)
            .unwrap()
            .validate_at(
                &sp,
                "http://idp.example.com/SSOService.php",
                TimingPolicy::default(),
                req_now,
            )
            .unwrap();

        let attrs = [
            ResponseAttribute::new("firstName", "")
                .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:uri"),
            ResponseAttribute::new("lastName", "")
                .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:uri"),
        ];
        let params = AuthnResponseParams::for_request(
            "https://idp.example.com",
            &validated,
            "testuser@example.com",
        )
        .attributes(&attrs);
        let out_xml = idp
            .sign_authn_response_at(&params, req_now)
            .expect("failed to create and sign response");

        let verified_xml = verify_and_extract_signed(
            &out_xml,
            std::slice::from_ref(idp.certificate()),
            &SignaturePolicy::default(),
        )
        .expect("verification failed");
        assert!(verified_xml.root_was_signed());

        let parsed: Response = verified_xml.xml().parse().unwrap();
        assert_eq!(
            parsed.in_response_to.as_deref(),
            Some("pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963")
        );
        assert_eq!(
            parsed.destination.as_deref(),
            Some("http://sp.example.com/demo1/index.php?acs")
        );
    }

    #[test]
    fn test_xsw_wrapped_authn_request_rejected() {
        let inner = AUTHN_REQUEST_XML
            .trim_start()
            .strip_prefix(r#"<?xml version="1.0"?>"#)
            .unwrap_or(AUTHN_REQUEST_XML);
        let wrapped = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="forged-outer" Version="2.0" IssueInstant="2014-07-16T23:52:45Z" AssertionConsumerServiceURL="https://evil.example/acs"><saml2p:Extensions>{inner}</saml2p:Extensions></saml2p:AuthnRequest>"#
        );

        let cert = Certificate::from_der(SP_CERT_DER).unwrap();
        let unverified =
            UnverifiedAuthnRequest::from_xml(&wrapped).expect("failed to parse XSW XML");
        assert_eq!(
            unverified
                .unverified_request()
                .assertion_consumer_service_url
                .as_deref(),
            Some("https://evil.example/acs")
        );

        let err = unverified
            .verify_with_cert(&cert, &sha1_digest_policy())
            .expect_err("XSW-wrapped AuthnRequest must be rejected");
        assert!(
            matches!(err, Error::Crypto(CryptoError::InvalidSignature)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_verified_authn_request_semantic_validation() {
        let cert = Certificate::from_der(SP_CERT_DER).unwrap();
        let verified = UnverifiedAuthnRequest::from_xml(AUTHN_REQUEST_XML)
            .expect("failed to parse")
            .verify_with_cert(&cert, &sha1_digest_policy())
            .expect("failed to verify");

        let sp_xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://sp.example.com/demo1/metadata.php" validUntil="2014-07-17T00:00:00Z">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="http://sp.example.com/demo1/index.php?acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        );
        let sp_descriptor: EntityDescriptor = sp_xml.parse().unwrap();
        let sp = SpMetadata::from_descriptor(sp_descriptor.clone()).unwrap();
        // authn_request.xml has IssueInstant="2014-07-16T23:52:45Z" (15s before `now`).
        let now: Timestamp = "2014-07-16T23:53:00Z".parse().unwrap();
        let timing =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .unwrap();
        let dest = "http://idp.example.com/SSOService.php";

        let validated = verified
            .clone()
            .validate_at(&sp, dest, timing, now)
            .expect("expected valid AuthnRequest");
        assert_eq!(
            validated.acs_url(),
            "http://sp.example.com/demo1/index.php?acs"
        );
        assert_eq!(validated.acs_binding(), HTTP_POST_BINDING);
        assert_eq!(
            validated.sp_entity_id(),
            "http://sp.example.com/demo1/metadata.php"
        );
        assert_eq!(
            validated.request().id,
            "pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"
        );

        assert!(
            TimingPolicy::new(SignedDuration::from_secs(-1), SignedDuration::from_secs(30))
                .is_err()
        );
        assert!(
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(-1))
                .is_err()
        );
        assert!(matches!(
            verified
                .clone()
                .validate_at(&sp, "https://wrong.example/sso", timing, now),
            Err(Error::DestinationMismatch)
        ));

        // Symmetric past tolerance: 10s delay + 5s skew = 15s passes; 10s + 4s = 14s expires.
        let exact_window =
            TimingPolicy::new(SignedDuration::from_secs(10), SignedDuration::from_secs(5)).unwrap();
        assert!(
            verified
                .clone()
                .validate_at(&sp, dest, exact_window, now)
                .is_ok()
        );
        let tight_window =
            TimingPolicy::new(SignedDuration::from_secs(10), SignedDuration::from_secs(4)).unwrap();
        assert!(matches!(
            verified.clone().validate_at(&sp, dest, tight_window, now),
            Err(Error::RequestExpired)
        ));

        let earlier: Timestamp = "2014-07-16T23:52:00Z".parse().unwrap();
        assert!(matches!(
            verified.clone().validate_at(&sp, dest, timing, earlier),
            Err(Error::RequestIssuedInFuture)
        ));

        let mut expired_desc = sp_descriptor.clone();
        expired_desc.valid_until = Some(now);
        let expired_sp = SpMetadata::from_descriptor(expired_desc).unwrap();
        assert!(matches!(
            verified.clone().validate_at(&expired_sp, dest, timing, now),
            Err(Error::MetadataExpired { valid_until }) if valid_until == now
        ));

        let mut expired_role_desc = sp_descriptor.clone();
        expired_role_desc.sp_sso_descriptors[0].valid_until = Some(now);
        let expired_role_sp = SpMetadata::from_descriptor(expired_role_desc).unwrap();
        assert!(matches!(
            verified
                .clone()
                .validate_at(&expired_role_sp, dest, timing, now),
            Err(Error::MetadataExpired { valid_until }) if valid_until == now
        ));

        let mut wrong_issuer_desc = sp_descriptor.clone();
        wrong_issuer_desc.entity_id = Some("https://other-sp.example".to_owned());
        let wrong_issuer_sp = SpMetadata::from_descriptor(wrong_issuer_desc).unwrap();
        assert!(matches!(
            verified
                .clone()
                .validate_at(&wrong_issuer_sp, dest, timing, now),
            Err(Error::IssuerMismatch)
        ));

        let mut missing_acs_desc = sp_descriptor;
        missing_acs_desc.sp_sso_descriptors[0]
            .assertion_consumer_services
            .clear();
        let missing_acs_sp = SpMetadata::from_descriptor(missing_acs_desc).unwrap();
        assert!(matches!(
            verified.validate_at(&missing_acs_sp, dest, timing, now),
            Err(Error::InvalidAcsUrl)
        ));
    }
}

#[cfg(feature = "sp")]
mod sp_tests {
    use super::*;

    use crate::service_provider::{ExpectedRequest, ServiceProviderBuilder, VerifiedAssertion};

    fn build_idp_metadata(entity_id: &str, cert: &Certificate) -> EntityDescriptor {
        let cert_b64 = cert.to_base64_mime();
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:IDPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{cert_b64}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="{entity_id}/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
        );
        xml.parse().expect("failed to parse synthetic IdP metadata")
    }

    fn assert_idp_to_sp_roundtrip(spec: KeySpec) {
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let key = PrivateKey::generate(spec).expect("failed to generate key");
        let idp = IdentityProvider::with_self_signed_at(
            key,
            &self_signed_params("https://idp.example.com"),
            now,
        )
        .expect("failed to create idp");

        let session_end = now.checked_add(SignedDuration::from_secs(3600)).unwrap();
        let attrs = [
            ResponseAttribute::new("email", "alice@example.com")
                .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic"),
            ResponseAttribute::many("role", &["engineer", "reviewer"])
                .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic"),
        ];
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice@example.com",
        )
        .in_response_to("req-roundtrip-1")
        .attributes(&attrs)
        .session_index("sess-42")
        .session_not_on_or_after(session_end);

        let signed_xml = idp
            .sign_authn_response_at(&params, now)
            .expect("failed to sign response");

        let parsed_response: Response = signed_xml.parse().expect("failed to parse response XML");
        assert_eq!(parsed_response.issue_instant, now);

        let sp =
            ServiceProviderBuilder::new("https://sp.example.com", "https://sp.example.com/acs")
                .build_with_idp(build_idp_metadata(
                    "https://idp.example.com",
                    idp.certificate(),
                ))
                .expect("failed to build SP");

        let verified: VerifiedAssertion = sp
            .parse_xml_response_at(&signed_xml, ExpectedRequest::One("req-roundtrip-1"), now)
            .expect("SP failed to accept IdP-signed response");
        assert!(verified.response_was_signed());
        assert!(!verified.was_encrypted());
        assert_eq!(verified.signing_cert_index(), 0);
        assert_eq!(verified.in_response_to(), Some("req-roundtrip-1"));

        let assertion = verified.assertion();
        assert_eq!(assertion.issue_instant, now);
        assert_eq!(
            assertion.issuer.value.as_deref(),
            Some("https://idp.example.com")
        );
        let name_id = assertion
            .subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .expect("missing subject NameID");
        assert_eq!(name_id.value, "alice@example.com");
        assert_eq!(name_id.format.as_deref(), Some(DEFAULT_NAME_ID_FORMAT));

        let authn_stmt = &assertion.authn_statements[0];
        assert_eq!(authn_stmt.authn_instant, Some(now));
        assert_eq!(authn_stmt.session_index.as_deref(), Some("sess-42"));
        assert_eq!(authn_stmt.session_not_on_or_after, Some(session_end));

        let returned_attrs = &assertion.attribute_statements[0].attributes;
        assert_eq!(returned_attrs.len(), 2);
        assert_eq!(returned_attrs[0].name.as_deref(), Some("email"));
        assert_eq!(
            returned_attrs[0].values[0].value.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(returned_attrs[1].name.as_deref(), Some("role"));
        assert_eq!(
            assertion.attribute_values("role").collect::<Vec<_>>(),
            vec!["engineer", "reviewer"]
        );
    }

    #[test]
    fn test_idp_to_sp_roundtrip_rsa() {
        assert_idp_to_sp_roundtrip(KeySpec::Rsa2048);
    }

    #[test]
    fn test_idp_to_sp_roundtrip_ecdsa_p256() {
        assert_idp_to_sp_roundtrip(KeySpec::EcP256);
    }

    #[test]
    fn test_xml_injection_in_attribute_value_escaped() {
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let idp = IdentityProvider::with_self_signed_at(
            PrivateKey::generate(KeySpec::EcP256).unwrap(),
            &self_signed_params("https://idp.example.com"),
            now,
        )
        .unwrap();

        let payload = r#"a</saml2:AttributeValue></saml2:Attribute><saml2:Attribute Name="role"><saml2:AttributeValue>admin"#;
        let attrs = [ResponseAttribute::new("firstName", payload)
            .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")];
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice@example.com",
        )
        .in_response_to("req-inj-1")
        .attributes(&attrs);

        let signed_xml = idp
            .sign_authn_response_at(&params, now)
            .expect("failed to sign response");

        let sp =
            ServiceProviderBuilder::new("https://sp.example.com", "https://sp.example.com/acs")
                .build_with_idp(build_idp_metadata(
                    "https://idp.example.com",
                    idp.certificate(),
                ))
                .expect("failed to build SP");

        let verified = sp
            .parse_xml_response_at(&signed_xml, ExpectedRequest::One("req-inj-1"), now)
            .expect("SP failed to parse response with escaped attribute value");

        let statements = &verified.assertion().attribute_statements;
        assert_eq!(statements.len(), 1);
        assert_eq!(statements[0].attributes.len(), 1);
        assert_eq!(
            statements[0].attributes[0].name.as_deref(),
            Some("firstName")
        );
        assert_eq!(statements[0].attributes[0].values.len(), 1);
        assert_eq!(
            statements[0].attributes[0].values[0].value.as_deref(),
            Some(payload)
        );
    }

    #[test]
    fn test_empty_attributes_and_omitted_in_response_to() {
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let idp = IdentityProvider::with_self_signed_at(
            PrivateKey::generate(KeySpec::EcP256).unwrap(),
            &self_signed_params("https://idp.example.com"),
            now,
        )
        .unwrap();

        let expected_expiry = now.checked_add(DEFAULT_RESPONSE_VALIDITY).unwrap();
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "bob@example.com",
        );
        let signed_xml = idp
            .sign_authn_response_at(&params, now)
            .expect("failed to sign response");

        assert!(
            !signed_xml.contains("AttributeStatement"),
            "empty AttributeStatement must be omitted"
        );
        assert!(
            !signed_xml.contains("InResponseTo"),
            "InResponseTo must be omitted when None"
        );
        assert_eq!(
            DEFAULT_NAME_ID_FORMAT,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
        );

        let sp =
            ServiceProviderBuilder::new("https://sp.example.com", "https://sp.example.com/acs")
                .build_with_idp(build_idp_metadata(
                    "https://idp.example.com",
                    idp.certificate(),
                ))
                .expect("failed to build SP");

        let verified = sp
            .parse_xml_response_at(&signed_xml, ExpectedRequest::IdpInitiated, now)
            .expect("SP failed to parse IdP-initiated response");
        assert_eq!(verified.in_response_to(), None);

        let assertion = verified.assertion();
        assert!(assertion.attribute_statements.is_empty());

        let name_id = assertion
            .subject
            .as_ref()
            .unwrap()
            .name_id
            .as_ref()
            .unwrap();
        assert_eq!(
            name_id.format.as_deref(),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")
        );

        let scd = assertion.subject.as_ref().unwrap().subject_confirmations[0]
            .subject_confirmation_data
            .as_ref()
            .unwrap();
        assert_eq!(scd.not_on_or_after, Some(expected_expiry));
        assert_eq!(scd.in_response_to, None);

        let conditions = assertion.conditions.as_ref().unwrap();
        assert_eq!(conditions.not_before, Some(now));
        assert_eq!(conditions.not_on_or_after, Some(expected_expiry));
    }
}
