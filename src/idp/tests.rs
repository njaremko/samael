use super::*;

use jiff::{SignedDuration, Timestamp};
use samael_core::ns::{
    DEFAULT_MAX_XML_BYTES, NAMEID_FORMAT_ENCRYPTED, NAMEID_FORMAT_ENTITY, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, SAML_PROTOCOL_NS,
};
use samael_core::timing::now_millis;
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
    CertificateParams::new(cn, 365)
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
    assert_eq!(sp.entity_descriptor().entity_id, "https://sp.example.com");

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
            friendly_name: None,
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
        Err(Error::ParseMetadata(ParseError::Xml(_)))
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
        entity_id: "https://sp.example.com".to_owned(),
        sp_sso_descriptors: vec![SpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            ..SpSsoDescriptor::default()
        }],
        ..EntityDescriptor::default()
    })
    .unwrap();
    assert!(matches!(no_acs.acs(), Err(Error::MissingAcsUrl)));
    assert!(matches!(no_acs.signing_certs(), Err(Error::NoCertificate)));

    for sp_sso_descriptors in [
        vec![],
        vec![SpSsoDescriptor::default()],
        vec![SpSsoDescriptor {
            protocol_support_enumeration: Some("urn:oasis:names:tc:SAML:1.1:protocol".to_owned()),
            ..SpSsoDescriptor::default()
        }],
    ] {
        let descriptor = EntityDescriptor {
            entity_id: "https://sp.example.com".to_owned(),
            sp_sso_descriptors,
            ..EntityDescriptor::default()
        };
        assert!(matches!(
            SpMetadata::from_descriptor(descriptor),
            Err(Error::NoSpSsoDescriptors)
        ));
    }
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

    let bounded_xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
      <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
    </md:EntityDescriptor>"#;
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
            friendly_name: None,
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
    assert_eq!(
        err.to_string(),
        "contains 9 X.509 certificates, exceeding maximum 8"
    );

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
        Err(Error::InvalidCertificateEncoding(_))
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
        friendly_name: None,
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
            .authn_context_class_ref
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
        template_sig.signed_info.references[0]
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
    assert_eq!(idp.signature_policy(), &SignaturePolicy::default());
    let idp = idp.with_signature_policy(legacy_policy.clone());
    assert_eq!(idp.signature_policy(), &legacy_policy);
    let signed_xml = idp
        .sign_authn_response_at(&params, now)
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
        .trust_with(|req, c| {
            (req.id == "req-self-1" && c == &cert)
                .then_some(())
                .ok_or(())
        })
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

    let signed = idp.sign_authn_response(&valid).unwrap();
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
            friendly_name: None,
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
            friendly_name: None,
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
    assert_eq!(validated.signing_cert(), Some(&ec_cert));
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
        .trust_with(|req, c| {
            (req.issuer_value() == Some(sp.entity_id()) && c == &expected_cert)
                .then_some(())
                .ok_or("untrusted")
        })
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
    assert_eq!(validated.signing_cert(), Some(&expected_cert));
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

    // Descriptor presence is checked before time-dependent metadata access.
    let expired_at: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let empty_expired = SpMetadata::from_descriptor(EntityDescriptor {
        entity_id: "https://sp.example.com".to_owned(),
        valid_until: Some(expired_at),
        ..EntityDescriptor::default()
    });
    assert!(matches!(empty_expired, Err(Error::NoSpSsoDescriptors)));

    // Certificate validity enforcement defaults to false (SAML2Int) and isolates clones.
    let issued: Timestamp = "2027-06-01T00:00:00Z".parse().unwrap();
    let before = issued.checked_sub(SignedDuration::from_hours(1)).unwrap();
    let during = issued.checked_add(SignedDuration::from_hours(1)).unwrap();
    let after = issued.checked_add(SignedDuration::from_hours(48)).unwrap();
    let key = PrivateKey::generate(KeySpec::EcP256).unwrap();
    let cert = Certificate::self_signed_at(&key, &CertificateParams::new("sp", 1), issued).unwrap();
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

    let sp_strict = sp.clone().with_certificate_validity_enforced(true);
    assert!(!sp.enforces_certificate_validity());
    assert!(sp_strict.enforces_certificate_validity());
    assert!(std::ptr::eq(
        sp.entity_descriptor(),
        sp_strict.entity_descriptor()
    ));
    assert!(std::ptr::eq(
        sp.signing_cert(0).unwrap(),
        sp_strict.signing_cert(0).unwrap()
    ));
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
    let sp_unique_strict = sp.with_certificate_validity_enforced(true);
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
    assert_eq!(verified.signing_cert_index(), None);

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
        let err = SpMetadata::from_descriptor(descriptor).unwrap_err();
        assert!(
            matches!(err, Error::InvalidCertificateEncoding(_)),
            "expected InvalidCertificateEncoding for {bad_cert:?}"
        );
        assert!(
            err.to_string().starts_with("Invalid X.509 certificate: "),
            "unexpected InvalidCertificateEncoding display: {err}"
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

        let rejected = self_signed.clone().trust_with(|_, _| Err("untrusted"));
        assert_eq!(rejected, Err("untrusted"));

        let trusted = self_signed
            .trust_with(|_, cert| {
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
        .name_id_format("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        .authn_context_class_ref(
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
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
        wrong_issuer_desc.entity_id = "https://other-sp.example".to_owned();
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
        assert_eq!(returned_attrs[0].name, "email");
        assert_eq!(
            returned_attrs[0].values[0].value.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(returned_attrs[1].name, "role");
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
        assert_eq!(statements[0].attributes[0].name, "firstName");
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

fn encode_redirect_param(bytes: &[u8]) -> String {
    use std::io::Write as _;
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    let compressed = encoder.finish().unwrap();
    let b64 = samael_core::cert_encoding::encode_base64_compact(&compressed);
    samael_core::url::rfc3986_percent_encode(&b64)
}

fn sample_redirect_authn_request_xml(now: Timestamp) -> String {
    format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_redirect_1" Version="2.0" IssueInstant="{now}" Destination="https://idp.example.com/sso" AssertionConsumerServiceURL="https://sp.example.com/acs" ProtocolBinding="{HTTP_POST_BINDING}"><saml2:Issuer>https://sp.example.com</saml2:Issuer></saml2p:AuthnRequest>"#
    )
}

fn sp_metadata_with_certs(certs: &[&Certificate]) -> SpMetadata {
    let key_descriptors: String = certs
        .iter()
        .map(|cert| {
            format!(
                r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                cert.to_base64()
            )
        })
        .collect();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"><md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">{key_descriptors}<md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"#
    );
    SpMetadata::from_xml(&xml).expect("valid SP metadata")
}

#[test]
fn test_unverified_from_xml_and_post_enforce_root_element_and_namespace() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let wrong_root = format!(
        r#"<saml2p:LogoutRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="_lo1" Version="2.0" IssueInstant="{now}"/>"#
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&wrong_root),
        Err(Error::ParseAuthnRequest(_))
    ));
    let wrong_root_b64 = samael_core::cert_encoding::encode_base64_compact(wrong_root.as_bytes());
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&wrong_root_b64),
        Err(Error::ParseAuthnRequest(_))
    ));

    let empty_ns =
        format!(r#"<AuthnRequest xmlns="" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#);
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&empty_ns),
        Err(Error::ParseAuthnRequest(_))
    ));

    let wrong_ns = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:example:wrong" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&wrong_ns),
        Err(Error::ParseAuthnRequest(_))
    ));
}

#[test]
fn test_redirect_url_and_query_round_trip_and_relay_state() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let other_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
    // Put an unrelated cert at index 0 so we verify signing_cert_index() preserves index 1.
    let sp = sp_metadata_with_certs(&[&other_cert, &ec_cert]);
    let policy = SignaturePolicy::default();
    let timing = samael_core::timing::TimingPolicy::default();
    let dest = "https://idp.example.com/sso";

    let xml = sample_redirect_authn_request_xml(now);
    let encoded_req = encode_redirect_param(xml.as_bytes());
    let unsigned_with_relay =
        format!("{dest}?SAMLRequest={encoded_req}&RelayState=next%2Fpage#frag");
    let signed_with_relay = samael_crypto::sign_url(&unsigned_with_relay, &ec_key).unwrap();

    let unverified = UnverifiedAuthnRequest::from_redirect_url(&signed_with_relay).unwrap();
    assert!(unverified.is_redirect());
    assert_eq!(
        unverified.unverified_issuer(),
        Some("https://sp.example.com")
    );
    assert_eq!(unverified.unverified_raw_relay_state(), Some("next%2Fpage"));
    let verified = unverified.verify_with_sp_at(&sp, &policy, now).unwrap();
    assert!(verified.is_redirect());
    assert_eq!(verified.signing_cert(), &ec_cert);
    assert_eq!(verified.signing_cert_index(), Some(1));
    assert_eq!(verified.raw_relay_state(), Some("next%2Fpage"));
    let validated = verified.validate_at(&sp, dest, timing, now).unwrap();
    assert!(validated.is_redirect());
    assert_eq!(validated.raw_relay_state(), Some("next%2Fpage"));
    assert_eq!(validated.signing_cert_index(), Some(1));
    let params = AuthnResponseParams::for_request("https://idp.example.com", &validated, "alice");
    assert_eq!(params.issuer, "https://idp.example.com");
    assert_eq!(params.audience, "https://sp.example.com");
    assert_eq!(params.acs_url, "https://sp.example.com/acs");
    assert_eq!(params.in_response_to, Some("_req_redirect_1"));

    // Raw query (without leading `?` or `#fragment`) + into_owned after dropping source.
    let owned = {
        let (_, query, _) = samael_core::url::split_uri_query_fragment(&signed_with_relay);
        let q = query.unwrap().to_owned();
        UnverifiedAuthnRequest::from_redirect_query(&q)
            .unwrap()
            .into_owned()
    };
    let verified_q = owned
        .verify_with_certs(&[other_cert, ec_cert.clone()], &policy)
        .unwrap();
    assert_eq!(verified_q.signing_cert(), &ec_cert);
    assert_eq!(verified_q.signing_cert_index(), None);
    assert_eq!(verified_q.raw_relay_state(), Some("next%2Fpage"));

    // Without RelayState.
    let unsigned_no_relay = format!("{dest}?SAMLRequest={encoded_req}");
    let signed_no_relay = samael_crypto::sign_url(&unsigned_no_relay, &ec_key).unwrap();
    let unverified_no_relay = UnverifiedAuthnRequest::from_redirect_url(&signed_no_relay).unwrap();
    assert_eq!(unverified_no_relay.unverified_raw_relay_state(), None);
    let validated_no_relay = unverified_no_relay
        .verify_with_sp_at(&sp, &policy, now)
        .unwrap()
        .validate_at(&sp, dest, timing, now)
        .unwrap();
    assert_eq!(validated_no_relay.raw_relay_state(), None);

    // Only unsigned redirects lack a signature. Neither kind embeds KeyInfo.
    let err_unsigned = UnverifiedAuthnRequest::from_redirect_url(&unsigned_no_relay)
        .unwrap()
        .verify_with_sp_at(&sp, &policy, now);
    assert!(matches!(err_unsigned, Err(Error::NoSignature)));

    let err_self = UnverifiedAuthnRequest::from_redirect_url(&signed_no_relay)
        .unwrap()
        .verify_self_signed(&policy);
    assert!(matches!(
        err_self,
        Err(Error::SelfSignedVerificationRequiresXml)
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&unsigned_no_relay)
            .unwrap()
            .verify_self_signed(&policy),
        Err(Error::NoSignature)
    ));

    // Empty certs returns NoCertificate.
    let err_no_cert = UnverifiedAuthnRequest::from_redirect_url(&signed_no_relay)
        .unwrap()
        .verify_with_certs(&[], &policy);
    assert!(matches!(err_no_cert, Err(Error::NoCertificate)));
}

#[test]
fn test_redirect_security_rejections() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let dest = "https://idp.example.com/sso";

    // DEFLATE zip bomb rejected at max_bytes + 1.
    let bomb_plain = vec![b'A'; 4096];
    let bomb_param = encode_redirect_param(&bomb_plain);
    assert!(bomb_param.len() < 128);
    let bomb_url = format!("{dest}?SAMLRequest={bomb_param}");
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(&bomb_url, 128),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge {
            actual: 129,
            max: 128
        }))
    ));

    // Compressed payload valid at parse max_bytes, rejected when verify policy.max_xml_bytes is smaller.
    let xml = sample_redirect_authn_request_xml(now);
    let encoded_req = encode_redirect_param(xml.as_bytes());
    let signed =
        samael_crypto::sign_url(&format!("{dest}?SAMLRequest={encoded_req}"), &ec_key).unwrap();
    let tight_policy = SignaturePolicy::default().with_max_xml_bytes(xml.len() - 1);
    let err_tight = UnverifiedAuthnRequest::from_redirect_url(&signed)
        .unwrap()
        .verify_with_cert(&ec_cert, &tight_policy);
    assert!(matches!(
        err_tight,
        Err(Error::Crypto(CryptoError::InputTooLarge { actual, max }))
            if actual == xml.len() && max == xml.len() - 1
    ));

    // Raw `+` and `%20` in an otherwise valid SAMLRequest are rejected.
    for sep in ["+", "%20"] {
        let with_ws = format!("{dest}?SAMLRequest={sep}{encoded_req}");
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_url(&with_ws),
                Err(Error::ParseAuthnRequest(ParseError::InvalidValue(ref msg)))
                    if msg.contains("unexpected whitespace")
            ),
            "expected unexpected whitespace error for {sep}"
        );
    }

    // Embedded <ds:Signature> rejected per SAML Bindings §3.4.4.1 (use a real signed
    // AuthnRequest so deserialization reaches the `request.signature.is_some()` check).
    let ec_creds = SigningCredentials::new(ec_key.clone(), ec_cert.clone()).unwrap();
    let embedded_sig_xml = crate::AuthnRequestSignExt::to_signed_xml(
        &AuthnRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES).unwrap(),
        &ec_creds,
    )
    .unwrap();
    let embedded_url = format!(
        "{dest}?SAMLRequest={}",
        encode_redirect_param(embedded_sig_xml.as_bytes())
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&embedded_url),
        Err(Error::ParseAuthnRequest(ParseError::InvalidValue(msg)))
            if msg.contains("embedded Signature")
    ));

    // Tampered RelayState fails signature verification with RedirectVerification(InvalidSignature).
    let signed_rs = samael_crypto::sign_url(
        &format!("{dest}?SAMLRequest={encoded_req}&RelayState=orig"),
        &ec_key,
    )
    .unwrap();
    let tampered_rs = signed_rs.replacen("RelayState=orig", "RelayState=evil", 1);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&tampered_rs)
            .unwrap()
            .verify_with_cert(&ec_cert, &SignaturePolicy::default()),
        Err(Error::RedirectVerification(
            samael_crypto::UrlVerifierError::InvalidSignature
        ))
    ));

    // Wrong root element and un-namespaced root element rejected.
    let logout_xml = format!(
        r#"<saml2p:LogoutRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="_l1" Version="2.0" IssueInstant="{now}"/>"#
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={}",
            encode_redirect_param(logout_xml.as_bytes())
        )),
        Err(Error::ParseAuthnRequest(_))
    ));
    let no_ns_xml = format!(r#"<AuthnRequest ID="_r1" Version="2.0" IssueInstant="{now}"/>"#);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={}",
            encode_redirect_param(no_ns_xml.as_bytes())
        )),
        Err(Error::ParseAuthnRequest(_))
    ));
    let unbound_ns_xml =
        format!(r#"<p:AuthnRequest ID="_r1" Version="2.0" IssueInstant="{now}"/>"#);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={}",
            encode_redirect_param(unbound_ns_xml.as_bytes())
        )),
        Err(Error::ParseAuthnRequest(_))
    ));

    // HPP, semicolon, encoded key, case-variant key, leading `?` and `#` on raw query.
    for bad_query in [
        format!("SAMLRequest={encoded_req}&SAMLRequest={encoded_req}"),
        format!("SAMLRequest={encoded_req};foo=bar"),
        format!("%53AMLRequest={encoded_req}"),
        format!("samlrequest={encoded_req}"),
        format!("?SAMLRequest={encoded_req}"),
        format!("SAMLRequest={encoded_req}#frag"),
    ] {
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_query(&bad_query),
                Err(Error::RedirectVerification(_))
            ),
            "expected RedirectVerification for `{bad_query}`"
        );
    }

    // Corrupt DEFLATE bytes rejected.
    let corrupt_b64 = samael_core::url::rfc3986_percent_encode(
        &samael_core::cert_encoding::encode_base64_compact(&[0xff, 0xff, 0x00, 0x12]),
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest={corrupt_b64}")),
        Err(Error::ParseAuthnRequest(ParseError::InvalidValue(_)))
    ));

    // Invalid base64 / invalid percent escape rejected.
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query("SAMLRequest=%ZZ"),
        Err(Error::RedirectVerification(_))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query("SAMLRequest=!!!notb64"),
        Err(Error::ParseAuthnRequest(_))
    ));
}

#[test]
fn test_redirect_edge_cases_and_bounds() {
    use samael_crypto::UrlVerifierError;

    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let sp = sp_metadata_with_certs(&[&ec_cert]);
    let policy = SignaturePolicy::default();
    let timing = samael_core::timing::TimingPolicy::default();
    let dest = "https://idp.example.com/sso";

    let xml = sample_redirect_authn_request_xml(now);
    let encoded_req = encode_redirect_param(xml.as_bytes());
    let signed =
        samael_crypto::sign_url(&format!("{dest}?SAMLRequest={encoded_req}"), &ec_key).unwrap();

    // `??foo=1&SAMLRequest=...` signed by `sign_url` round-trips; unsigned returns `NoSignature`.
    let dest_double_q = "https://idp.example.com/sso??foo=1";
    let xml_double_q = xml.replacen(dest, dest_double_q, 1);
    let req_double_q = encode_redirect_param(xml_double_q.as_bytes());
    let unsigned_double_q = format!("{dest_double_q}&SAMLRequest={req_double_q}");
    let signed_double_q = samael_crypto::sign_url(&unsigned_double_q, &ec_key).unwrap();
    let validated_dq = UnverifiedAuthnRequest::from_redirect_url(&signed_double_q)
        .unwrap()
        .verify_with_sp_at(&sp, &policy, now)
        .unwrap()
        .validate_at(&sp, dest_double_q, timing, now)
        .unwrap();
    assert!(validated_dq.is_redirect());
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&unsigned_double_q)
            .unwrap()
            .verify_with_sp_at(&sp, &policy, now),
        Err(Error::NoSignature)
    ));

    // Empty `RelayState=` -> `Some("")` across stages; stripping `&RelayState=` breaks signature.
    let signed_empty_rs = samael_crypto::sign_url(
        &format!("{dest}?SAMLRequest={encoded_req}&RelayState="),
        &ec_key,
    )
    .unwrap();
    let u_empty = UnverifiedAuthnRequest::from_redirect_url(&signed_empty_rs).unwrap();
    assert!(u_empty.is_redirect());
    assert_eq!(u_empty.unverified_raw_relay_state(), Some(""));
    let v_empty = u_empty.verify_with_sp_at(&sp, &policy, now).unwrap();
    assert!(v_empty.is_redirect());
    assert_eq!(v_empty.raw_relay_state(), Some(""));
    let val_empty = v_empty.validate_at(&sp, dest, timing, now).unwrap();
    assert!(val_empty.is_redirect());
    assert_eq!(val_empty.raw_relay_state(), Some(""));

    let stripped_rs = signed_empty_rs.replacen("&RelayState=", "", 1);
    assert_ne!(stripped_rs, signed_empty_rs);
    let u_stripped = UnverifiedAuthnRequest::from_redirect_url(&stripped_rs).unwrap();
    assert_eq!(u_stripped.unverified_raw_relay_state(), None);
    assert!(matches!(
        u_stripped.verify_with_sp_at(&sp, &policy, now),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidSignature
        ))
    ));

    // XML and POST requests report `is_redirect() == false` and `raw_relay_state() == None`.
    let ec_creds = SigningCredentials::new(ec_key.clone(), ec_cert.clone()).unwrap();
    let signed_xml = crate::AuthnRequestSignExt::to_signed_xml(
        &AuthnRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES).unwrap(),
        &ec_creds,
    )
    .unwrap();
    let signed_xml_b64 = samael_core::cert_encoding::encode_base64_compact(signed_xml.as_bytes());
    for (label, req) in [
        (
            "xml",
            UnverifiedAuthnRequest::from_xml(&signed_xml)
                .unwrap()
                .into_owned(),
        ),
        (
            "post",
            UnverifiedAuthnRequest::from_post(&signed_xml_b64).unwrap(),
        ),
    ] {
        assert!(!req.is_redirect(), "{label} unverified");
        assert_eq!(req.unverified_raw_relay_state(), None, "{label}");
        let v = req.verify_with_sp_at(&sp, &policy, now).unwrap();
        assert!(!v.is_redirect(), "{label} verified");
        assert_eq!(v.raw_relay_state(), None, "{label}");
        let val = v.validate_at(&sp, dest, timing, now).unwrap();
        assert!(!val.is_redirect(), "{label} validated");
        assert_eq!(val.raw_relay_state(), None, "{label}");
    }

    // `SigAlg`-only -> MissingParameter("Signature"); `Signature`-only -> MissingParameter("SigAlg").
    let (_, signed_query, _) = samael_core::url::split_uri_query_fragment(&signed);
    let signed_query = signed_query.unwrap();
    let sig_alg_part = signed_query
        .split('&')
        .find(|p| p.starts_with("SigAlg="))
        .unwrap();
    let sig_part = signed_query
        .split('&')
        .find(|p| p.starts_with("Signature="))
        .unwrap();
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={encoded_req}&{sig_alg_part}"
        ))
        .unwrap()
        .verify_with_cert(&ec_cert, &policy),
        Err(Error::RedirectVerification(
            UrlVerifierError::MissingParameter("Signature")
        ))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={encoded_req}&{sig_part}"
        ))
        .unwrap()
        .verify_with_cert(&ec_cert, &policy),
        Err(Error::RedirectVerification(
            UrlVerifierError::MissingParameter("SigAlg")
        ))
    ));

    // Non-NCName `ID` on signed redirect rejected with `InvalidRequestId`.
    for bad_id in ["123", "bad id", " _req1 "] {
        let bad_xml = xml.replacen("_req_redirect_1", bad_id, 1);
        let bad_signed = samael_crypto::sign_url(
            &format!(
                "{dest}?SAMLRequest={}",
                encode_redirect_param(bad_xml.as_bytes())
            ),
            &ec_key,
        )
        .unwrap();
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_url(&bad_signed)
                    .unwrap()
                    .verify_with_cert(&ec_cert, &policy),
                Err(Error::InvalidRequestId)
            ),
            "expected InvalidRequestId for {bad_id:?}"
        );
    }

    // `policy.max_xml_nodes` and `policy.max_xml_depth` enforced on redirect verification.
    let node_policy = SignaturePolicy::default().with_max_xml_nodes(1);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed)
            .unwrap()
            .verify_with_cert(&ec_cert, &node_policy),
        Err(Error::Crypto(CryptoError::TooManyXmlNodes { max: 1 }))
    ));
    let depth_policy = SignaturePolicy::default().with_max_xml_depth(1);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed)
            .unwrap()
            .verify_with_cert(&ec_cert, &depth_policy),
        Err(Error::Crypto(CryptoError::XmlDepthExceeded { max: 1 }))
    ));

    // Trailing bytes appended after raw-DEFLATE stream rejected.
    let mut trailing = {
        use std::io::Write as _;
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(xml.as_bytes()).unwrap();
        enc.finish().unwrap()
    };
    trailing.push(0x00);
    let trailing_param = samael_core::url::rfc3986_percent_encode(
        &samael_core::cert_encoding::encode_base64_compact(&trailing),
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest={trailing_param}")),
        Err(Error::ParseAuthnRequest(ParseError::InvalidValue(ref msg)))
            if msg.contains("trailing data")
    ));

    // Unbound descendant prefix and unbound attribute prefix rejected.
    for unbound_xml in [
        format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="_r1" Version="2.0" IssueInstant="{now}"><bogus:Issuer>https://sp.example.com</bogus:Issuer></saml2p:AuthnRequest>"#
        ),
        format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" bogus:a="1" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#
        ),
    ] {
        assert!(matches!(
            UnverifiedAuthnRequest::from_redirect_query(&format!(
                "SAMLRequest={}",
                encode_redirect_param(unbound_xml.as_bytes())
            )),
            Err(Error::ParseAuthnRequest(_))
        ));
    }

    // Exact `max_bytes == xml.len()` vs `xml.len() - 1`, `max_bytes == 0`, `policy.max_xml_bytes == xml.len()`,
    // and `raw_payload + raw_relay_state > max_bytes`.
    let pad = " ".repeat(512);
    let padded_xml = xml.replacen(" Version=", &format!("{pad} Version="), 1);
    let padded_param = encode_redirect_param(padded_xml.as_bytes());
    assert!(padded_param.len() < padded_xml.len());
    let padded_query = format!("SAMLRequest={padded_param}");
    let padded_url = format!("{dest}?{padded_query}");
    let padded_signed = samael_crypto::sign_url(&padded_url, &ec_key).unwrap();
    assert!(
        UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(&padded_url, padded_xml.len())
            .is_ok()
    );
    assert!(
        UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(&padded_query, padded_xml.len())
            .is_ok()
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(&padded_url, padded_xml.len() - 1),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge { actual, max }))
            if actual == padded_xml.len() && max == padded_xml.len() - 1
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(
            &padded_query,
            padded_xml.len() - 1,
        ),
        Err(Error::ParseAuthnRequest(ParseError::InputTooLarge { actual, max }))
            if actual == padded_xml.len() && max == padded_xml.len() - 1
    ));
    let exact_policy = SignaturePolicy::default().with_max_xml_bytes(padded_xml.len());
    assert!(
        UnverifiedAuthnRequest::from_redirect_url(&padded_signed)
            .unwrap()
            .verify_with_cert(&ec_cert, &exact_policy)
            .is_ok()
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(&padded_url, 0),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(&padded_query, 0),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));
    let relay_overflow = "r".repeat(padded_xml.len() - padded_param.len() + 1);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(
            &format!("{padded_query}&RelayState={relay_overflow}"),
            padded_xml.len(),
        ),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));

    // Empty `SAMLRequest=`, URL with no `?query`, conflicting `SAMLRequest` + `SAMLResponse`.
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query("SAMLRequest="),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(dest),
        Err(Error::RedirectVerification(
            UrlVerifierError::MissingParameter("SAMLRequest")
        ))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={encoded_req}&SAMLResponse={encoded_req}"
        )),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));

    // Percent-encoded ASCII whitespace -> `ParseAuthnRequest`; literal control/whitespace -> `RedirectVerification`.
    for pct in ["%09", "%0A", "%0D", "%0C"] {
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_query(&format!(
                    "SAMLRequest={pct}{encoded_req}"
                )),
                Err(Error::ParseAuthnRequest(ParseError::InvalidValue(ref msg)))
                    if msg.contains("unexpected whitespace")
            ),
            "expected unexpected whitespace error for {pct}"
        );
    }
    for lit in ['\x0c', '\t', '\n', '\r'] {
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest=abc{lit}def=")),
                Err(Error::RedirectVerification(_))
            ),
            "expected RedirectVerification for {lit:?}"
        );
    }

    // Wrong signing key and disallowed algorithm on redirect.
    let p256_signer = PrivateKey::generate(KeySpec::EcP256).unwrap();
    let p256_other = PrivateKey::generate(KeySpec::EcP256).unwrap();
    let p256_other_cert =
        Certificate::self_signed_at(&p256_other, &self_signed_params("other"), now).unwrap();
    let signed_p256 =
        samael_crypto::sign_url(&format!("{dest}?SAMLRequest={encoded_req}"), &p256_signer)
            .unwrap();
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed_p256)
            .unwrap()
            .verify_with_cert(&p256_other_cert, &policy),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidSignature
        ))
    ));
    let no_algs_policy = SignaturePolicy::default().with_signature_algorithms(Vec::new());
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed)
            .unwrap()
            .verify_with_cert(&ec_cert, &no_algs_policy),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidSignatureAlgorithm(_)
        ))
    ));

    // Invalid UTF-8 in inflated DEFLATE rejected.
    let invalid_utf8_param = encode_redirect_param(&[0xff, 0xfe]);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest={invalid_utf8_param}")),
        Err(Error::ParseAuthnRequest(_))
    ));

    // All bindings require a SAML protocol namespace on the root element.
    let no_ns_xml = format!(r#"<AuthnRequest ID="_r1" Version="2.0" IssueInstant="{now}"/>"#);
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&no_ns_xml),
        Err(Error::ParseAuthnRequest(_))
    ));
    let no_ns_b64 = samael_core::cert_encoding::encode_base64_compact(no_ns_xml.as_bytes());
    assert!(matches!(
        UnverifiedAuthnRequest::from_post(&no_ns_b64),
        Err(Error::ParseAuthnRequest(_))
    ));
    let no_ns_param = encode_redirect_param(no_ns_xml.as_bytes());
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest={no_ns_param}")),
        Err(Error::ParseAuthnRequest(_))
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&format!("{dest}?SAMLRequest={no_ns_param}")),
        Err(Error::ParseAuthnRequest(_))
    ));
    let empty_ns_xml =
        format!(r#"<AuthnRequest xmlns="" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={}",
            encode_redirect_param(empty_ns_xml.as_bytes())
        )),
        Err(Error::ParseAuthnRequest(_))
    ));
    let wrong_ns_xml = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:example:wrong" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_query(&format!(
            "SAMLRequest={}",
            encode_redirect_param(wrong_ns_xml.as_bytes())
        )),
        Err(Error::ParseAuthnRequest(_))
    ));
    let default_ns_xml = format!(
        r#"<AuthnRequest xmlns="{SAML_PROTOCOL_NS}" ID="_r1" Version="2.0" IssueInstant="{now}"/>"#
    );
    let default_ns_param = encode_redirect_param(default_ns_xml.as_bytes());
    assert!(
        UnverifiedAuthnRequest::from_redirect_query(&format!("SAMLRequest={default_ns_param}"))
            .is_ok()
    );
    assert!(
        UnverifiedAuthnRequest::from_redirect_url(&format!("/sso?SAMLRequest={default_ns_param}"))
            .is_ok()
    );

    // Expired cert at index 0 + active cert at index 1 with validity enforcement preserves index 1.
    let expired_start: Timestamp = "2020-01-01T00:00:00Z".parse().unwrap();
    let expired_cert = Certificate::self_signed_at(
        &ec_key,
        &CertificateParams::new("expired-sp", 30),
        expired_start,
    )
    .unwrap();
    let active_start: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let active_cert = Certificate::self_signed_at(
        &ec_key,
        &CertificateParams::new("active-sp", 365),
        active_start,
    )
    .unwrap();
    let sp_enforced = sp_metadata_with_certs(&[&expired_cert, &active_cert])
        .with_certificate_validity_enforced(true);
    let verified_idx = UnverifiedAuthnRequest::from_redirect_url(&signed)
        .unwrap()
        .verify_with_sp_at(&sp_enforced, &policy, now)
        .unwrap();
    assert_eq!(verified_idx.signing_cert_index(), Some(1));
    assert_eq!(verified_idx.signing_cert(), &active_cert);
}

#[cfg(feature = "sp")]
#[test]
fn test_sp_signed_redirect_into_idp_typestate() {
    use crate::service_provider::AuthnRequestBindingExt as _;

    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let sp_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let sp_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let sp_meta = sp_metadata_with_certs(&[&sp_cert]);
    let dest = "https://idp.example.com/sso";

    let req = AuthnRequest {
        id: "_sp_req_1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some(dest.to_owned()),
        assertion_consumer_service_url: Some("https://sp.example.com/acs".to_owned()),
        protocol_binding: Some(HTTP_POST_BINDING.to_owned()),
        issuer: Some(samael_schema::Issuer {
            value: Some("https://sp.example.com".to_owned()),
            ..samael_schema::Issuer::default()
        }),
        ..AuthnRequest::default()
    };
    let signed_url = req.signed_redirect("a/b?c=1", &sp_key).unwrap();
    let validated = UnverifiedAuthnRequest::from_redirect_url(&signed_url)
        .unwrap()
        .verify_with_sp_at(&sp_meta, &SignaturePolicy::default(), now)
        .unwrap()
        .validate_at(
            &sp_meta,
            dest,
            samael_core::timing::TimingPolicy::default(),
            now,
        )
        .unwrap();
    assert_eq!(validated.id, "_sp_req_1");
    assert_eq!(validated.raw_relay_state(), Some("a%2Fb%3Fc%3D1"));
    assert!(validated.is_redirect());

    let dest_double_q = "https://idp.example.com/sso??foo=1";
    let req_dq = AuthnRequest {
        destination: Some(dest_double_q.to_owned()),
        ..req
    };
    let signed_dq_url = req_dq.signed_redirect("r", &sp_key).unwrap();
    let validated_dq = UnverifiedAuthnRequest::from_redirect_url(&signed_dq_url)
        .unwrap()
        .verify_with_sp_at(&sp_meta, &SignaturePolicy::default(), now)
        .unwrap()
        .validate_at(
            &sp_meta,
            dest_double_q,
            samael_core::timing::TimingPolicy::default(),
            now,
        )
        .unwrap();
    assert_eq!(validated_dq.id, "_sp_req_1");
    assert_eq!(validated_dq.raw_relay_state(), Some("r"));
    assert!(validated_dq.is_redirect());
}

#[test]
fn test_r13_redirect_limits_ed25519_has_signature_cert_cap_and_hash() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use samael_crypto::UrlVerifierError;

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let policy = SignaturePolicy::default();
    let dest = "https://idp.example.com/sso";
    let xml = sample_redirect_authn_request_xml(now);
    let encoded_req = encode_redirect_param(xml.as_bytes());
    let unsigned_url = format!("{dest}?SAMLRequest={encoded_req}");
    let signed_url = samael_crypto::sign_url(&unsigned_url, &ec_key).unwrap();

    // Verify-time raw_payload + raw_relay_state > policy.max_xml_bytes while xml_len <= max_xml_bytes.
    // Use escaped octets to exceed the raw byte budget without exceeding 80 decoded bytes.
    let raw_len = xml.len().saturating_sub(encoded_req.len()) + 1;
    let relay = "%2F".repeat(raw_len / 3) + &"r".repeat(raw_len % 3);
    assert!(encoded_req.len() + relay.len() > xml.len());
    let signed_with_relay = samael_crypto::sign_url(
        &format!("{dest}?SAMLRequest={encoded_req}&RelayState={relay}"),
        &ec_key,
    )
    .unwrap();
    let policy_exact_xml = SignaturePolicy::default().with_max_xml_bytes(xml.len());
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed_with_relay)
            .unwrap()
            .verify_with_cert(&ec_cert, &policy_exact_xml),
        Err(Error::RedirectVerification(
            UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));

    // Ed25519-only SpMetadata: unsigned -> NoSignature, signed -> UnsupportedKeyAlgorithm.
    const ED25519_CERT_B64: &str = "MIHaMIGNoAMCAQICAQEwBQYDK2VwMBcxFTATBgNVBAMMDGVkMjU1MTktdGVzdDAeFw0yNTAxMDEwMDAwMDBaFw00OTEyMzEyMzU5NTlaMBcxFTATBgNVBAMMDGVkMjU1MTktdGVzdDAqMAUGAytlcAMhAEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCMAUGAytlcANBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let ed_cert = Certificate::from_base64(ED25519_CERT_B64).unwrap();
    let ed_sp = sp_metadata_with_certs(&[&ed_cert]);
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&unsigned_url)
            .unwrap()
            .verify_with_sp_at(&ed_sp, &policy, now),
        Err(Error::NoSignature)
    ));
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed_url)
            .unwrap()
            .verify_with_sp_at(&ed_sp, &policy, now),
        Err(Error::RedirectVerification(UrlVerifierError::Crypto(
            CryptoError::UnsupportedKeyAlgorithm { ref oid }
        ))) if oid == "1.3.101.112"
    ));

    // has_signature() and into_unverified_request().
    let unsigned_xml_req = UnverifiedAuthnRequest::from_xml(&xml).unwrap();
    assert!(!unsigned_xml_req.has_signature());
    assert_eq!(
        unsigned_xml_req.into_unverified_request().id,
        "_req_redirect_1"
    );

    let signed_xml = crate::AuthnRequestSignExt::to_signed_xml(
        &AuthnRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES).unwrap(),
        &SigningCredentials::new(ec_key, ec_cert.clone()).unwrap(),
    )
    .unwrap();
    assert!(
        UnverifiedAuthnRequest::from_xml(&signed_xml)
            .unwrap()
            .has_signature()
    );

    assert!(
        !UnverifiedAuthnRequest::from_redirect_url(&unsigned_url)
            .unwrap()
            .has_signature()
    );
    assert!(
        UnverifiedAuthnRequest::from_redirect_url(&format!(
            "{unsigned_url}&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha256"
        ))
        .unwrap()
        .has_signature()
    );
    assert!(
        UnverifiedAuthnRequest::from_redirect_url(&format!("{unsigned_url}&Signature=AAAA"))
            .unwrap()
            .has_signature()
    );
    assert!(
        UnverifiedAuthnRequest::from_redirect_url(&signed_url)
            .unwrap()
            .has_signature()
    );

    // SpMetadata::from_descriptor rejects > 128 signing certs and deduplicates within a descriptor.
    let ec_b64 = ec_cert.to_base64();
    let too_many_certs: String = (0..129)
        .map(|_| format!("<ds:X509Certificate>{ec_b64}</ds:X509Certificate>"))
        .collect();
    let too_many_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"><md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>{too_many_certs}</ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:SPSSODescriptor></md:EntityDescriptor>"#
    );
    let too_many_desc: EntityDescriptor = too_many_xml.parse().unwrap();
    assert!(matches!(
        SpMetadata::from_descriptor(too_many_desc),
        Err(Error::TooManyCertificates {
            actual: 129,
            max: 128
        })
    ));

    let dedup_128 = sp_metadata_with_certs(&vec![&ec_cert; 128]);
    assert_eq!(dedup_128.signing_certs().unwrap(), vec![ec_cert.clone()]);

    let other_cert = Certificate::from_der(SP_CERT_DER).unwrap();
    let dedup_sp = sp_metadata_with_certs(&[&ec_cert, &other_cert, &ec_cert]);
    assert_eq!(
        dedup_sp.signing_certs().unwrap(),
        vec![ec_cert.clone(), other_cert]
    );

    // Hash on SelfSignedAuthnRequest, VerifiedAuthnRequest, and ValidatedAuthnRequest.
    let sp = sp_metadata_with_certs(&[&ec_cert]);
    let self_signed = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_self_signed(&policy)
        .unwrap();
    assert_eq!(hash_of(&self_signed), hash_of(&self_signed.clone()));

    let verified = UnverifiedAuthnRequest::from_xml(&signed_xml)
        .unwrap()
        .verify_with_sp_at(&sp, &policy, now)
        .unwrap();
    assert_eq!(hash_of(&verified), hash_of(&verified.clone()));

    let validated = verified
        .validate_at(&sp, dest, samael_core::timing::TimingPolicy::default(), now)
        .unwrap();
    assert_eq!(hash_of(&validated), hash_of(&validated.clone()));
}

#[test]
fn test_response_builder_xml_ws_only_and_cert_cap_const() {
    assert_eq!(crate::MAX_METADATA_SIGNING_CERTS, 128);

    let idp = test_idp_from_fixtures();
    let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
    let nbsp_attrs = [ResponseAttribute::new("\u{00A0}", "v").with_friendly_name("\u{00A0}")];
    let nbsp_params = AuthnResponseParams::new(
        "\u{00A0}",
        "\u{00A0}",
        "https://sp.example.com/acs",
        "\u{00A0}",
    )
    .session_index("\u{00A0}")
    .attributes(&nbsp_attrs);
    let nbsp_resp = idp.build_response_template_at(&nbsp_params, now).unwrap();
    let nbsp_attr = &nbsp_resp.assertion.unwrap().attribute_statements[0].attributes[0];
    assert_eq!(nbsp_attr.name, "\u{00A0}");
    assert_eq!(nbsp_attr.friendly_name.as_deref(), Some("\u{00A0}"));

    for nbsp_fmt in ["\u{00A0}", "urn:example:\u{00A0}"] {
        let attrs = [ResponseAttribute::new("a", "v").with_format(nbsp_fmt)];
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice",
        )
        .attributes(&attrs);
        let err = idp.build_response_template_at(&params, now).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidConfiguration(ref msg)
                if msg.contains("absolute URI") && msg.contains(nbsp_fmt)
        ));
    }

    let nbsp_irt = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice",
    )
    .in_response_to("\u{00A0}");
    let irt_err = idp.build_response_template_at(&nbsp_irt, now).unwrap_err();
    assert!(matches!(
        irt_err,
        Error::InvalidConfiguration(ref msg) if msg.contains("NCName")
    ));

    let blank_issuer = AuthnResponseParams::new(
        " \t\r\n",
        "https://sp.example.com",
        "https://sp.example.com/acs",
        "alice",
    );
    assert!(matches!(
        idp.build_response_template_at(&blank_issuer, now),
        Err(Error::InvalidConfiguration(_))
    ));

    for bad_attr in [
        ResponseAttribute::new(" \t\r\n", "v"),
        ResponseAttribute::new("a", "v").with_format(" \t"),
        ResponseAttribute::new("a", "v").with_friendly_name("\r\n"),
    ] {
        let attrs = [bad_attr];
        let params = AuthnResponseParams::new(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice",
        )
        .attributes(&attrs);
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::InvalidConfiguration(_))
        ));
    }
}

const DESTINATION: &str = "https://idp.example.com/sso";
const ISSUER: &str = "https://idp.example.com";

#[test]
fn response_signing_modes_verify_the_selected_elements() {
    let now = now_millis();
    let idp = test_idp_from_fixtures();
    let sp = sp_metadata_with_certs(&[]);
    let params = AuthnResponseParams::for_sp(ISSUER, &sp, "alice").unwrap();
    assert_eq!(params.issuer, ISSUER);
    assert_eq!(params.subject_name_id, "alice");
    assert_eq!(params.signing, ResponseSigning::Response);
    assert_eq!(params.signing, ResponseSigning::default());
    assert_eq!(params.in_response_to, None);
    assert_eq!(params.audience, sp.entity_id());
    assert_eq!(params.acs_url, "https://sp.example.com/acs");
    assert!(!sp.wants_assertions_signed().unwrap());
    assert!(!sp.authn_requests_signed().unwrap());

    for (mode, outer, inner) in [
        (ResponseSigning::Response, true, false),
        (ResponseSigning::Assertion, false, true),
        (ResponseSigning::ResponseAndAssertion, true, true),
    ] {
        let params = params.signing(mode);
        let template = idp.build_response_template_at(&params, now).unwrap();
        let assertion = template.assertion.as_ref().unwrap();
        assert_eq!(template.signature.is_some(), outer);
        assert_eq!(assertion.signature.is_some(), inner);
        for signature in template.signature.iter().chain(&assertion.signature) {
            assert!(signature.signature_value.base64_content.is_none());
            assert!(
                signature.signed_info.references[0]
                    .digest_value
                    .as_ref()
                    .unwrap()
                    .base64_content
                    .is_none()
            );
        }
        let xml = idp
            .sign_authn_response_at_with_rng(&params, now, &mut SystemRng)
            .unwrap();
        let verified = verify_and_extract_signed(
            &xml,
            std::slice::from_ref(idp.certificate()),
            idp.signature_policy(),
        )
        .unwrap();
        assert_eq!(verified.root_was_signed(), outer, "{mode:?}");
        assert_eq!(verified.has_signed_direct_assertion(), inner, "{mode:?}");
    }
}

#[test]
fn response_accepts_an_authentication_just_before_the_system_clock_sample() {
    let idp = test_idp_from_fixtures();
    let params = AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", "alice");
    let params = params.authn_instant(Timestamp::now());
    let response = idp.build_response_template(&params).unwrap();
    let assertion = response.assertion.unwrap();
    assert_eq!(
        assertion.authn_statements[0].authn_instant,
        params.authn_instant.map(|t| t.min(response.issue_instant))
    );
    idp.sign_authn_response(&params.authn_instant(Timestamp::now()))
        .unwrap();
}

#[test]
fn system_clock_normalizes_only_authentication_in_the_current_millisecond() {
    let raw_now: Timestamp = "2026-06-01T12:00:00.123600Z".parse().unwrap();
    let issue: Timestamp = "2026-06-01T12:00:00.123Z".parse().unwrap();
    let same_ms: Timestamp = "2026-06-01T12:00:00.123400Z".parse().unwrap();
    let earlier: Timestamp = "2026-06-01T12:00:00.122999Z".parse().unwrap();
    let future: Timestamp = "2026-06-01T12:00:00.123601Z".parse().unwrap();
    let params = AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", "alice");
    for (authn, expected) in [(earlier, earlier), (same_ms, issue), (raw_now, issue)] {
        let (normalized, issued) = params.authn_instant(authn).at_system_time(raw_now).unwrap();
        assert_eq!(issued, issue);
        assert_eq!(normalized.authn_instant, Some(expected));
    }
    assert!(matches!(
        params.authn_instant(future).at_system_time(raw_now),
        Err(Error::AuthnInstantInFuture)
    ));
    let idp = test_idp_from_fixtures();
    assert!(matches!(
        idp.build_response_template_at(&params.authn_instant(same_ms), issue),
        Err(Error::AuthnInstantInFuture)
    ));
}

#[test]
fn response_authn_instant_can_precede_but_not_follow_issue_instant() {
    let now: Timestamp = "2026-06-01T12:00:00.123456Z".parse().unwrap();
    let earlier = now.checked_sub(SignedDuration::from_hours(1)).unwrap();
    let idp = test_idp_from_fixtures();
    let params = AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", "alice");
    for (params, expected) in [
        (params, now),
        (params.authn_instant(now), now),
        (params.authn_instant(earlier), earlier),
    ] {
        let response = idp.build_response_template_at(&params, now).unwrap();
        let assertion = response.assertion.unwrap();
        assert_eq!(response.issue_instant, now);
        assert_eq!(assertion.issue_instant, now);
        assert_eq!(assertion.conditions.unwrap().not_before, Some(now));
        assert_eq!(assertion.authn_statements[0].authn_instant, Some(expected));
    }
    let future = now.checked_add(SignedDuration::from_nanos(1)).unwrap();
    assert!(matches!(
        idp.sign_authn_response_at(&params.authn_instant(future), now),
        Err(Error::AuthnInstantInFuture)
    ));
}

#[test]
fn active_sp_signing_preferences_apply_at_request_and_idp_initiated_selection_time() {
    let now: Timestamp = "2020-06-01T12:00:00Z".parse().unwrap();
    let expiry = now.checked_add(SignedDuration::from_secs(1)).unwrap();
    let end = expiry.checked_add(SignedDuration::from_secs(1)).unwrap();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com" validUntil="{end}">
      <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" WantAssertionsSigned="false">
        <md:AssertionConsumerService Binding=" {HTTP_POST_BINDING} " Location=" https://sp.example.com/acs " index="65535"/>
      </md:SPSSODescriptor>
      <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" WantAssertionsSigned="true" AuthnRequestsSigned="true" validUntil="{expiry}"/>
      <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol" WantAssertionsSigned="true" AuthnRequestsSigned="true"/>
    </md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&xml).unwrap();
    assert!(sp.wants_assertions_signed_at(now).unwrap());
    assert!(sp.authn_requests_signed_at(now).unwrap());
    assert!(!sp.wants_assertions_signed_at(expiry).unwrap());
    assert!(!sp.authn_requests_signed_at(expiry).unwrap());
    assert_eq!(
        sp.acs_for_request_params_at(
            None,
            Some("\nhttps://sp.example.com/acs\t"),
            Some(&format!(" {HTTP_POST_BINDING}\r")),
            now
        )
        .unwrap()
        .index,
        u16::MAX
    );
    let params = AuthnResponseParams::for_sp_at(ISSUER, &sp, "alice", now).unwrap();
    assert_eq!(params.issuer, ISSUER);
    assert_eq!(params.subject_name_id, "alice");
    assert_eq!(params.signing, ResponseSigning::ResponseAndAssertion);
    assert_eq!(params.acs_url, "https://sp.example.com/acs");
    let idp = test_idp_from_fixtures();
    let response = idp.build_response_template_at(&params, now).unwrap();
    assert!(response.signature.is_some());
    assert!(response.assertion.unwrap().signature.is_some());
    assert_eq!(
        AuthnResponseParams::for_sp_at(ISSUER, &sp, "alice", expiry)
            .unwrap()
            .signing,
        ResponseSigning::Response
    );
    assert!(matches!(
        AuthnResponseParams::for_sp_at(ISSUER, &sp, "alice", end),
        Err(Error::MetadataExpired { .. })
    ));
    assert!(matches!(
        sp.authn_requests_signed_at(end),
        Err(Error::MetadataExpired { .. })
    ));
    assert!(matches!(
        sp.wants_assertions_signed_at(end),
        Err(Error::MetadataExpired { .. })
    ));

    let request_xml = sample_redirect_authn_request_xml(now);
    let request = UnverifiedAuthnRequest::from_xml(&request_xml).unwrap();
    let signed =
        crate::AuthnRequestSignExt::to_signed_xml(request.unverified_request(), idp.credentials())
            .unwrap();
    assert!(matches!(
        request.clone().validate_unsigned_at(&sp, DESTINATION, now),
        Err(Error::UnsignedRequestNotAllowed)
    ));
    assert!(
        request
            .validate_unsigned_at(&sp, DESTINATION, expiry)
            .is_ok()
    );
    let validated = UnverifiedAuthnRequest::from_xml(&signed)
        .unwrap()
        .verify_with_cert(idp.certificate(), idp.signature_policy())
        .unwrap()
        .validate_at(
            &sp,
            DESTINATION,
            samael_core::timing::TimingPolicy::default(),
            now,
        )
        .unwrap();
    assert!(validated.is_signed());
    assert_eq!(validated.signing_cert_index(), None);
    assert_eq!(validated.acs_url(), params.acs_url);
    assert_eq!(validated.acs_binding(), HTTP_POST_BINDING);
    let params = AuthnResponseParams::for_request(ISSUER, &validated, "alice");
    assert_eq!(params.signing, ResponseSigning::ResponseAndAssertion);
    let response = idp
        .build_response_template_at(&params.signing(ResponseSigning::Response), now)
        .unwrap();
    assert!(response.signature.is_some());
    assert!(response.assertion.unwrap().signature.is_none());
}

#[test]
fn requested_attributes_use_only_the_selected_active_service() {
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:sp">
      <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2020-01-01T00:00:00Z">
        <md:AttributeConsumingService index="65535" isDefault="true">
          <md:RequestedAttribute Name="expired" isRequired="true"/>
        </md:AttributeConsumingService>
      </md:SPSSODescriptor>
      <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
        <md:AttributeConsumingService index="65535">
          <md:RequestedAttribute Name="mail" FriendlyName="Email" NameFormat="urn:basic" isRequired="true"/>
          <md:RequestedAttribute Name="optional"/>
        </md:AttributeConsumingService>
        <md:AttributeConsumingService index="3" isDefault="true">
          <md:RequestedAttribute Name="uid" isRequired="true"/>
        </md:AttributeConsumingService>
      </md:SPSSODescriptor>
    </md:EntityDescriptor>"#
    );
    let sp = SpMetadata::from_xml(&xml).unwrap();
    let now = "2020-01-01T00:00:00Z".parse().unwrap();
    let mut request = AuthnRequest::default();
    assert_eq!(
        sp.attribute_consuming_service(None).unwrap().unwrap().index,
        3
    );
    assert_eq!(
        sp.required_attributes_for_request(&request).unwrap(),
        sp.required_attributes().unwrap()
    );
    assert_eq!(
        sp.required_attributes_for_request_at(&request, now)
            .unwrap()[0]
            .name,
        "uid"
    );
    request.attribute_consuming_service_index = Some(u16::MAX);
    assert_eq!(
        sp.attribute_consuming_service_at(Some(u16::MAX), now)
            .unwrap()
            .unwrap()
            .index,
        u16::MAX
    );
    let attrs = sp
        .required_attributes_for_request_at(&request, now)
        .unwrap();
    assert_eq!(attrs.len(), 1);
    let attr = ResponseAttribute::from_required(&attrs[0], "alice@example.com");
    assert_eq!(attr.name(), "mail");
    assert_eq!(attr.format(), Some("urn:basic"));
    assert_eq!(attr.friendly_name(), Some("Email"));
    request.attribute_consuming_service_index = Some(4);
    assert_eq!(sp.attribute_consuming_service(Some(4)).unwrap(), None);
    assert!(
        sp.required_attributes_for_request(&request)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unsigned_post_and_redirect_validate_without_a_certificate_or_destination() {
    let now = now_millis();
    let sp = sp_metadata_with_certs(&[]);
    let xml = sample_redirect_authn_request_xml(now);
    let with_dest = UnverifiedAuthnRequest::from_xml(&xml).unwrap();
    let validated = with_dest
        .clone()
        .validate_unsigned(&sp, DESTINATION)
        .unwrap();
    assert!(!validated.is_redirect());
    assert!(!validated.is_signed());
    assert_eq!(validated.signing_cert(), None);
    assert_eq!(validated.signing_cert_index(), None);
    assert_eq!(validated.request_id(), "_req_redirect_1");
    assert!(!validated.force_authn());
    assert!(!validated.is_passive());
    assert_eq!(validated.name_id_policy(), None);
    assert_eq!(validated.requested_authn_context(), None);
    assert_eq!(validated.acs_url(), "https://sp.example.com/acs");
    assert!(matches!(
        with_dest.validate_unsigned_at(&sp, "https://idp.example.com/other", now),
        Err(Error::DestinationMismatch)
    ));
    let omitted = xml.replace(&format!(r#" Destination="{DESTINATION}""#), "");
    let encoded = samael_core::cert_encoding::encode_base64_compact(omitted.as_bytes());
    let post = UnverifiedAuthnRequest::from_post(&encoded).unwrap();
    let validated_post = post.validate_unsigned_at(&sp, DESTINATION, now).unwrap();
    assert_eq!(validated_post.destination, None);
    assert_eq!(validated_post.raw_relay_state(), None);
    let payload = encode_redirect_param(omitted.as_bytes());
    let query = format!("SAMLRequest={payload}&RelayState=next%2Fpage");
    let redirect = UnverifiedAuthnRequest::from_redirect_query(&query).unwrap();
    let validated = redirect
        .validate_unsigned_at(&sp, DESTINATION, now)
        .unwrap();
    assert!(!validated.is_signed());
    assert!(validated.is_redirect());
    assert_eq!(validated.raw_relay_state(), Some("next%2Fpage"));
    assert_eq!(validated.sp_entity_id(), sp.entity_id());
    assert_eq!(validated.into_request(), validated_post.into_request());
    for partial in ["SigAlg=ignored", "Signature=ignored"] {
        let query = format!("{query}&{partial}");
        let request = UnverifiedAuthnRequest::from_redirect_query(&query).unwrap();
        assert!(matches!(
            request.validate_unsigned_at(&sp, DESTINATION, now),
            Err(Error::SignatureVerificationRequired)
        ));
    }
}

#[test]
fn unsigned_requests_honor_custom_issue_delay_and_skew() {
    use samael_core::timing::TimingPolicy;

    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let sp = sp_metadata_with_certs(&[]);
    let timing =
        TimingPolicy::new(SignedDuration::from_secs(10), SignedDuration::from_secs(2)).unwrap();
    let validate = |offset| {
        let issued = now.checked_add(SignedDuration::from_secs(offset)).unwrap();
        let xml = sample_redirect_authn_request_xml(issued);
        UnverifiedAuthnRequest::from_xml(&xml)
            .unwrap()
            .validate_unsigned_with_timing_at(&sp, DESTINATION, timing, now)
    };
    assert!(matches!(validate(-13), Err(Error::RequestExpired)));
    assert!(!validate(-12).unwrap().is_signed());
    assert!(!validate(2).unwrap().is_signed());
    assert!(matches!(validate(3), Err(Error::RequestIssuedInFuture)));
}

#[test]
fn unsigned_requests_enforce_semantics_and_reject_invalid_entity_issuers_and_subjects() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let sp = sp_metadata_with_certs(&[]);
    let xml = sample_redirect_authn_request_xml(now);
    let validate = |input: &str| {
        UnverifiedAuthnRequest::from_xml(input)
            .unwrap()
            .validate_unsigned_at(&sp, DESTINATION, now)
    };
    for qualifier in ["NameQualifier", "SPNameQualifier", "SPProvidedID"] {
        for format in [
            String::new(),
            format!(r#" Format="{}""#, samael_core::ns::NAMEID_FORMAT_ENTITY),
        ] {
            let qualified = xml.replace(
                "<saml2:Issuer>",
                &format!(r#"<saml2:Issuer{format} {qualifier}="bad">"#),
            );
            assert!(
                matches!(validate(&qualified), Err(Error::InvalidIssuerQualifier)),
                "{qualified}"
            );
        }
    }
    let with_confirmation = xml.replace("</saml2p:AuthnRequest>", r#"<saml2:Subject><saml2:SubjectConfirmation Method="urn:test"/></saml2:Subject></saml2p:AuthnRequest>"#);
    assert!(matches!(
        validate(&with_confirmation),
        Err(Error::UnexpectedSubjectConfirmation)
    ));
    assert!(matches!(
        validate(&xml.replace("Version=\"2.0\"", "Version=\"1.0\"")),
        Err(Error::InvalidProtocolVersion(_))
    ));
    assert!(matches!(
        validate(&xml.replace("https://sp.example.com</", "urn:other</")),
        Err(Error::IssuerMismatch)
    ));
    assert!(matches!(
        validate(&xml.replace("https://sp.example.com/acs", "https://sp.example.com/other")),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        validate(&sample_redirect_authn_request_xml(Timestamp::UNIX_EPOCH)),
        Err(Error::RequestExpired)
    ));
    for invalid in ["", "1id", "not valid", "foo:bar"] {
        let invalid_xml = xml.replace("_req_redirect_1", invalid);
        assert!(matches!(
            validate(&invalid_xml),
            Err(Error::InvalidRequestId)
        ));
        let query = format!(
            "SAMLRequest={}",
            encode_redirect_param(invalid_xml.as_bytes())
        );
        assert!(matches!(
            UnverifiedAuthnRequest::from_redirect_query(&query)
                .unwrap()
                .validate_unsigned_at(&sp, DESTINATION, now),
            Err(Error::InvalidRequestId)
        ));
    }
}

#[test]
fn single_step_verification_rejects_unsigned_input_and_prevents_sp_substitution() {
    use crate::AuthnRequestSignExt;
    use samael_core::timing::TimingPolicy;
    let now = now_millis();
    let creds = SigningCredentials::new(
        PrivateKey::from_pem(EC_KEY_PEM).unwrap(),
        Certificate::from_der(EC_CERT_DER).unwrap(),
    )
    .unwrap();
    let sp = sp_metadata_with_certs(&[creds.certificate()]);
    let xml = sample_redirect_authn_request_xml(now);
    let unsigned = UnverifiedAuthnRequest::from_xml(&xml).unwrap();
    let signed = unsigned.unverified_request().to_signed_xml(&creds).unwrap();
    assert!(matches!(
        unsigned.verify_and_validate_at(&sp, DESTINATION, now),
        Err(Error::NoSignature)
    ));
    let encoded = samael_core::cert_encoding::encode_base64_compact(signed.as_bytes());
    let post = || UnverifiedAuthnRequest::from_post(&encoded).unwrap();
    let policy = SignaturePolicy::default();
    let validated = post().verify_and_validate(&sp, DESTINATION).unwrap();
    assert_eq!(
        post()
            .verify_and_validate_at(&sp, DESTINATION, now)
            .unwrap(),
        validated
    );
    assert_eq!(
        post()
            .verify_and_validate_with_policy_at(&sp, DESTINATION, &policy, now)
            .unwrap(),
        validated
    );
    assert!(validated.is_signed());
    assert_eq!(validated.signing_cert_index(), Some(0));
    assert_eq!(validated.signing_cert(), sp.signing_cert(0));
    assert!(matches!(
        post().validate_unsigned(&sp, DESTINATION),
        Err(Error::SignatureVerificationRequired)
    ));
    let too_small = SignaturePolicy::default().with_max_xml_bytes(signed.len() - 1);
    assert!(matches!(
        post().verify_and_validate_with_policy_at(&sp, DESTINATION, &too_small, now),
        Err(Error::Crypto(CryptoError::InputTooLarge { .. }))
    ));
    let invalid_xml = signed.replacen("_req_redirect_1", "1bad", 1);
    let invalid = UnverifiedAuthnRequest::from_post(
        &samael_core::cert_encoding::encode_base64_compact(invalid_xml.as_bytes()),
    )
    .unwrap();
    assert!(matches!(
        invalid
            .clone()
            .verify_and_validate_at(&sp, DESTINATION, now),
        Err(Error::InvalidRequestId)
    ));
    assert!(matches!(
        invalid.verify_self_signed(&policy),
        Err(Error::InvalidRequestId)
    ));

    // The issuer matches the validation SP, but the signer was trusted for another entity.
    let mut other = sp.entity_descriptor().clone();
    other.entity_id = "urn:other".to_owned();
    let other_sp = SpMetadata::from_descriptor(other).unwrap();
    let verified = post().verify_with_sp_at(&other_sp, &policy, now).unwrap();
    assert!(matches!(
        verified.validate_at(&sp, DESTINATION, TimingPolicy::default(), now),
        Err(Error::VerifiedSpMismatch)
    ));

    for (xml, expected_ok) in [
        (xml.clone(), true),
        (
            xml.replace(&format!(r#" Destination="{DESTINATION}""#), ""),
            false,
        ),
    ] {
        let url = format!(
            "{DESTINATION}?SAMLRequest={}",
            encode_redirect_param(xml.as_bytes())
        );
        let signed = samael_crypto::sign_url(&url, creds.private_key()).unwrap();
        let request = UnverifiedAuthnRequest::from_redirect_url(&signed).unwrap();
        assert!(matches!(
            request.clone().validate_unsigned_at(&sp, DESTINATION, now),
            Err(Error::SignatureVerificationRequired)
        ));
        let result = request.verify_and_validate_at(&sp, DESTINATION, now);
        if expected_ok {
            let validated = result.unwrap();
            assert!(validated.is_signed() && validated.is_redirect());
            assert_eq!(validated.signing_cert_index(), Some(0));
        } else {
            assert!(matches!(result, Err(Error::DestinationMismatch)));
        }
    }
}

#[test]
fn redirect_saml_encoding_requires_strictly_decoded_deflate_uri() {
    let xml = sample_redirect_authn_request_xml(now_millis());
    let payload = encode_redirect_param(xml.as_bytes());
    let uri = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE";
    let encoded = samael_core::url::rfc3986_percent_encode(uri);
    for value in [uri, encoded.as_str()] {
        let query = format!("SAMLRequest={payload}&SAMLEncoding={value}");
        assert!(UnverifiedAuthnRequest::from_redirect_query(&query).is_ok());
    }
    for value in [
        "",
        "DEFLATE",
        "urn:other",
        "%ZZ",
        "%FF",
        &format!("{encoded}%20"),
    ] {
        let query = format!("SAMLRequest={payload}&SAMLEncoding={value}");
        assert!(
            matches!(
                UnverifiedAuthnRequest::from_redirect_query(&query),
                Err(Error::RedirectVerification(_))
            ),
            "{value}"
        );
    }
}

#[test]
fn metadata_and_response_limit_trimmed_entity_ids_by_character() {
    let idp = test_idp_from_fixtures();
    let sp = sp_metadata_with_certs(&[]);
    let mut descriptor = sp.entity_descriptor().clone();
    let trimmed_at_limit = "é".repeat(1024);
    let at_limit = format!(" \t{trimmed_at_limit}\r\n");
    let over_limit = "é".repeat(1025);
    descriptor.entity_id.clone_from(&at_limit);
    let sp = SpMetadata::from_descriptor(descriptor.clone()).unwrap();
    assert_eq!(sp.entity_id().chars().count(), 1024);
    descriptor.entity_id.clone_from(&over_limit);
    assert!(matches!(
        SpMetadata::from_descriptor(descriptor),
        Err(Error::EntityIdTooLong {
            actual: 1025,
            max: 1024
        })
    ));

    let padded_format = format!(" \t{DEFAULT_NAME_ID_FORMAT}\r\n ");
    let padded_class = format!(" \t{DEFAULT_AUTHN_CONTEXT_CLASS_REF}\r\n ");
    let build = |issuer: &str, audience: &str| {
        let params =
            AuthnResponseParams::new(issuer, audience, "https://sp.example.com/acs", "alice")
                .name_id_format(&padded_format)
                .authn_context_class_ref(&padded_class);
        idp.build_response_template_at(&params, Timestamp::UNIX_EPOCH)
    };
    let response = build(&at_limit, &at_limit).unwrap();
    assert_eq!(
        response.issuer.as_ref().unwrap().value.as_deref(),
        Some(trimmed_at_limit.as_str())
    );
    let assertion = response.assertion.as_ref().unwrap();
    assert_eq!(
        assertion.issuer.value.as_deref(),
        Some(trimmed_at_limit.as_str())
    );
    assert_eq!(
        assertion.conditions.as_ref().unwrap().audience_restrictions[0].audiences,
        vec![trimmed_at_limit]
    );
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
        Some(DEFAULT_NAME_ID_FORMAT)
    );
    assert_eq!(
        assertion.authn_statements[0]
            .authn_context
            .as_ref()
            .unwrap()
            .authn_context_class_ref
            .as_deref(),
        Some(DEFAULT_AUTHN_CONTEXT_CLASS_REF)
    );
    for result in [build(&over_limit, &at_limit), build(&at_limit, &over_limit)] {
        assert!(matches!(
            result,
            Err(Error::EntityIdTooLong {
                actual: 1025,
                max: 1024
            })
        ));
    }
}

#[test]
fn response_limits_only_persistent_and_transient_name_ids_by_character() {
    let idp = test_idp_from_fixtures();
    let build = |name: &str, format: &str| {
        let params = AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", name)
            .name_id_format(format);
        idp.build_response_template_at(&params, Timestamp::UNIX_EPOCH)
    };
    for format in [NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT] {
        let padded_format = format!("\t{format} ");
        for valid_name in ["é".repeat(256), format!(" {} ", "é".repeat(254))] {
            let response = build(&valid_name, &padded_format).unwrap();
            let name_id = response
                .assertion
                .unwrap()
                .subject
                .unwrap()
                .name_id
                .unwrap();
            assert_eq!(name_id.value, valid_name);
            assert_eq!(name_id.format.as_deref(), Some(format));
        }
        for invalid_name in [
            "é".repeat(257),
            format!(" {}", "é".repeat(256)),
            format!(" {}\r\n", "é".repeat(256)),
        ] {
            assert!(matches!(
                build(&invalid_name, &padded_format),
                Err(Error::InvalidConfiguration(_))
            ));
        }
    }

    let padded_entity_format = format!("\t{NAMEID_FORMAT_ENTITY} ");
    for valid_entity in ["é".repeat(1024), format!(" {} ", "é".repeat(1022))] {
        let response = build(&valid_entity, &padded_entity_format).unwrap();
        let name_id = response
            .assertion
            .unwrap()
            .subject
            .unwrap()
            .name_id
            .unwrap();
        assert_eq!(name_id.value, valid_entity);
        assert_eq!(name_id.format.as_deref(), Some(NAMEID_FORMAT_ENTITY));
    }
    for over_entity in ["é".repeat(1025), format!(" {}", "é".repeat(1024))] {
        assert!(matches!(
            build(&over_entity, &padded_entity_format),
            Err(Error::EntityIdTooLong {
                actual: 1025,
                max: 1024
            })
        ));
    }

    for format in [
        DEFAULT_NAME_ID_FORMAT,
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    ] {
        build(&"é".repeat(300), format).unwrap();
        build(&"é".repeat(1025), format).unwrap();
    }
    assert!(matches!(
        build("alice", &format!(" {NAMEID_FORMAT_ENCRYPTED}\r\n")),
        Err(Error::InvalidConfiguration(_))
    ));

    // Custom absolute URIs are retained (trimmed), while relative URI references are rejected.
    let custom_params =
        AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", "alice")
            .name_id_format(" \turn:example:custom-format\r\n ")
            .authn_context_class_ref(" \turn:example:custom-class\r\n ");
    let custom_resp = idp
        .build_response_template_at(&custom_params, Timestamp::UNIX_EPOCH)
        .unwrap();
    let custom_assertion = custom_resp.assertion.unwrap();
    assert_eq!(
        custom_assertion
            .subject
            .unwrap()
            .name_id
            .unwrap()
            .format
            .as_deref(),
        Some("urn:example:custom-format")
    );
    assert_eq!(
        custom_assertion.authn_statements[0]
            .authn_context
            .as_ref()
            .unwrap()
            .authn_context_class_ref
            .as_deref(),
        Some("urn:example:custom-class")
    );

    for bad_format in ["persistent", "  persistent  ", "/relative/format"] {
        assert!(matches!(
            build("alice", bad_format),
            Err(Error::InvalidConfiguration(_))
        ));
    }
    for bad_class in ["password", "  password  ", "/relative/class"] {
        let params =
            AuthnResponseParams::new(ISSUER, "urn:sp", "https://sp.example.com/acs", "alice")
                .authn_context_class_ref(bad_class);
        assert!(matches!(
            idp.build_response_template_at(&params, Timestamp::UNIX_EPOCH),
            Err(Error::InvalidConfiguration(_))
        ));
    }
}

#[test]
fn response_fulfills_name_id_policy_and_exact_class_refs() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let idp = test_idp_from_fixtures();
    let sp = sp_metadata_with_certs(&[]);
    let request = sample_redirect_authn_request_xml(now).replace(
        " Version=",
        r#" ForceAuthn="true" IsPassive="true" Version="#,
    );
    let validate = |constraints: &str| {
        let xml = request.replace(
            "</saml2p:AuthnRequest>",
            &format!("{constraints}</saml2p:AuthnRequest>"),
        );
        UnverifiedAuthnRequest::from_xml(&xml)
            .unwrap()
            .validate_unsigned_at(&sp, DESTINATION, now)
            .unwrap()
    };
    let email = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    for comparison in ["", r#" Comparison="exact""#] {
        let validated = validate(&format!(
            r#"
            <saml2p:NameIDPolicy Format="{email}"/>
            <saml2p:RequestedAuthnContext{comparison}>
              <saml2:AuthnContextClassRef>urn:class:a</saml2:AuthnContextClassRef>
              <saml2:AuthnContextClassRef>urn:class:b</saml2:AuthnContextClassRef>
            </saml2p:RequestedAuthnContext>"#
        ));
        assert!(validated.force_authn());
        assert!(validated.is_passive());
        assert_eq!(
            validated.name_id_policy().unwrap().format.as_deref(),
            Some(email)
        );
        assert_eq!(validated.requested_authn_context().unwrap().refs().len(), 2);
        let params = AuthnResponseParams::for_request(ISSUER, &validated, "alice@example.com");
        assert_eq!(params.signing, ResponseSigning::Response);
        assert!(matches!(
            idp.build_response_template_at(&params.authn_context_class_ref("urn:class:a"), now),
            Err(Error::NameIdFormatMismatch)
        ));
        let params = params.name_id_format(email);
        assert!(matches!(
            idp.sign_authn_response_at(&params, now),
            Err(Error::AuthnContextMismatch)
        ));
        for class in ["urn:class:a", "urn:class:b"] {
            let response = idp
                .build_response_template_at(&params.authn_context_class_ref(class), now)
                .unwrap();
            let assertion = response.assertion.unwrap();
            assert_eq!(
                assertion.authn_statements[0]
                    .authn_context
                    .as_ref()
                    .unwrap()
                    .authn_context_class_ref
                    .as_deref(),
                Some(class)
            );
            assert_eq!(
                assertion
                    .subject
                    .unwrap()
                    .name_id
                    .unwrap()
                    .format
                    .as_deref(),
                Some(email)
            );
        }
    }

    for comparison in ["", r#" Comparison="exact""#] {
        let validated = validate(&format!(
            r#"<saml2p:RequestedAuthnContext{comparison}>
              <saml2:AuthnContextDeclRef>urn:decl:a</saml2:AuthnContextDeclRef>
            </saml2p:RequestedAuthnContext>"#
        ));
        let params = AuthnResponseParams::for_request(ISSUER, &validated, "alice")
            .authn_context_class_ref("urn:decl:a");
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::AuthnContextMismatch)
        ));
    }

    for policy in [
        format!(r#"<saml2p:NameIDPolicy Format=" {NAMEID_FORMAT_ENCRYPTED} "/>"#),
        r#"<saml2p:NameIDPolicy SPNameQualifier="urn:affiliation"/>"#.to_owned(),
        r#"<saml2p:NameIDPolicy SPNameQualifier=""/>"#.to_owned(),
        r#"<saml2p:NameIDPolicy SPNameQualifier="   "/>"#.to_owned(),
        format!(r#"<saml2p:NameIDPolicy Format="{DEFAULT_NAME_ID_FORMAT}" SPNameQualifier=" "/>"#),
    ] {
        let validated = validate(&policy);
        let params = AuthnResponseParams::for_request(ISSUER, &validated, "alice");
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::NameIdPolicyMismatch)
        ));
    }

    // Non-exact comparisons need the caller's own policy.
    let validated = validate(&format!(
        r#"<saml2p:NameIDPolicy Format="{DEFAULT_NAME_ID_FORMAT}"/>
        <saml2p:RequestedAuthnContext Comparison="minimum">
          <saml2:AuthnContextClassRef>urn:class:a</saml2:AuthnContextClassRef>
        </saml2p:RequestedAuthnContext>"#
    ));
    let params = AuthnResponseParams::for_request(ISSUER, &validated, "alice@example.com")
        .name_id_format(email);
    idp.build_response_template_at(&params, now).unwrap();
}

#[test]
fn test_for_request_enforces_subject_strong_matching() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let idp = test_idp_from_fixtures();
    let sp = sp_metadata_with_certs(&[]);
    let base_request = sample_redirect_authn_request_xml(now);
    let validate = |body: &str| {
        let xml = base_request.replace(
            "</saml2p:AuthnRequest>",
            &format!("{body}</saml2p:AuthnRequest>"),
        );
        UnverifiedAuthnRequest::from_xml(&xml)
            .unwrap()
            .validate_unsigned_at(&sp, DESTINATION, now)
            .unwrap()
    };
    let email = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    let persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    // Matching value + explicit format (including XML whitespace around requested Format) passes.
    let validated = validate(&format!(
        r#"<saml2:Subject><saml2:NameID Format=" {email} ">alice@example.com</saml2:NameID></saml2:Subject>"#
    ));
    let ok_params = AuthnResponseParams::for_request(ISSUER, &validated, "alice@example.com")
        .name_id_format(email);
    idp.build_response_template_at(&ok_params, now).unwrap();

    // Wrong format (default unspecified or another URI) fails with SubjectMismatch.
    let wrong_default_fmt =
        AuthnResponseParams::for_request(ISSUER, &validated, "alice@example.com");
    assert!(matches!(
        idp.build_response_template_at(&wrong_default_fmt, now),
        Err(Error::SubjectMismatch)
    ));
    let wrong_other_fmt = AuthnResponseParams::for_request(ISSUER, &validated, "alice@example.com")
        .name_id_format(persistent);
    assert!(matches!(
        idp.build_response_template_at(&wrong_other_fmt, now),
        Err(Error::SubjectMismatch)
    ));

    // Wrong value (including whitespace differences on xs:string) fails with SubjectMismatch.
    for wrong_val in ["bob@example.com", " alice@example.com "] {
        let params =
            AuthnResponseParams::for_request(ISSUER, &validated, wrong_val).name_id_format(email);
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::SubjectMismatch)
        ));
    }

    // Omitted NameID Format defaults to unspecified.
    let omitted_fmt =
        validate(r#"<saml2:Subject><saml2:NameID>alice</saml2:NameID></saml2:Subject>"#);
    let omitted_ok = AuthnResponseParams::for_request(ISSUER, &omitted_fmt, "alice");
    idp.build_response_template_at(&omitted_ok, now).unwrap();
    let omitted_wrong_fmt =
        AuthnResponseParams::for_request(ISSUER, &omitted_fmt, "alice").name_id_format(email);
    assert!(matches!(
        idp.build_response_template_at(&omitted_wrong_fmt, now),
        Err(Error::SubjectMismatch)
    ));

    // Requested NameQualifier, SPNameQualifier, or SPProvidedID fails with SubjectMismatch.
    for qual_attr in [
        r#"NameQualifier="https://idp.example.com""#,
        r#"SPNameQualifier="https://sp.example.com""#,
        r#"SPProvidedID="sp-123""#,
    ] {
        let qualified = validate(&format!(
            r#"<saml2:Subject><saml2:NameID Format="{email}" {qual_attr}>alice@example.com</saml2:NameID></saml2:Subject>"#
        ));
        let params = AuthnResponseParams::for_request(ISSUER, &qualified, "alice@example.com")
            .name_id_format(email);
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::SubjectMismatch)
        ));
    }

    // <Subject> without plaintext <NameID> (e.g. <EncryptedID> or empty) fails closed.
    for no_name_id in [
        r#"<saml2:Subject><saml2:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml2:EncryptedID></saml2:Subject>"#.to_owned(),
        format!(
            r#"<saml2:Subject><saml2:EncryptedID/></saml2:Subject><saml2p:NameIDPolicy Format="{persistent}"/>"#
        ),
        r#"<saml2:Subject/>"#.to_owned(),
    ] {
        let validated = validate(&no_name_id);
        let params = AuthnResponseParams::for_request(ISSUER, &validated, "opaque-id")
            .name_id_format(persistent);
        assert!(matches!(
            idp.build_response_template_at(&params, now),
            Err(Error::SubjectMismatch)
        ));
    }

    // NameIDPolicy requesting the SAME format (or unspecified) still enforces strong matching.
    for same_or_unspec_policy in [email, DEFAULT_NAME_ID_FORMAT] {
        let validated = validate(&format!(
            r#"<saml2:Subject><saml2:NameID Format="{email}">alice@example.com</saml2:NameID></saml2:Subject>
            <saml2p:NameIDPolicy Format="{same_or_unspec_policy}"/>"#
        ));
        let wrong_val = AuthnResponseParams::for_request(ISSUER, &validated, "bob@example.com")
            .name_id_format(email);
        assert!(matches!(
            idp.build_response_template_at(&wrong_val, now),
            Err(Error::SubjectMismatch)
        ));
    }

    // NameIDPolicy requesting a DIFFERENT non-unspecified format permits the new format & value
    // (Core §3.4.1.4 + E75), while still enforcing NameIdFormatMismatch if response format differs.
    let different_policy = validate(&format!(
        r#"<saml2:Subject><saml2:NameID Format="{email}">alice@example.com</saml2:NameID></saml2:Subject>
        <saml2p:NameIDPolicy Format="{persistent}"/>"#
    ));
    let mismatch_policy =
        AuthnResponseParams::for_request(ISSUER, &different_policy, "alice@example.com")
            .name_id_format(email);
    assert!(matches!(
        idp.build_response_template_at(&mismatch_policy, now),
        Err(Error::NameIdFormatMismatch)
    ));
    let changed_ok = AuthnResponseParams::for_request(ISSUER, &different_policy, "opaque-12345")
        .name_id_format(persistent);
    let built = idp.build_response_template_at(&changed_ok, now).unwrap();
    let emitted_nid = built.assertion.unwrap().subject.unwrap().name_id.unwrap();
    assert_eq!(emitted_nid.value, "opaque-12345");
    assert_eq!(emitted_nid.format.as_deref(), Some(persistent));
}

#[test]
fn test_response_attribute_format_validation_and_basic_xml_name() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let idp = test_idp_from_fixtures();
    let basic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
    let uri_fmt = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
    let build_with = |attrs: &[ResponseAttribute<'_>]| {
        let params = AuthnResponseParams::new(
            ISSUER,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice",
        )
        .attributes(attrs);
        idp.build_response_template_at(&params, now)
    };

    // Relative and malformed URIs are rejected.
    for bad_fmt in [
        "basic",
        "  basic  ",
        "/relative/format",
        "urn:example:%ZZ",
        "urn:example:%2",
        "urn:",
        "urn:example:a b",
    ] {
        let attrs = [ResponseAttribute::new("email", "a@b.com").with_format(bad_fmt)];
        assert!(matches!(
            build_with(&attrs),
            Err(Error::InvalidConfiguration(ref msg)) if msg.contains("absolute URI")
        ));
    }

    // Padded absolute URI is trimmed on emit.
    let padded_uri = format!("  {uri_fmt}\n ");
    let padded_attrs = [ResponseAttribute::new("first name", "Alice").with_format(&padded_uri)];
    let built = build_with(&padded_attrs).unwrap();
    let emitted = &built.assertion.unwrap().attribute_statements[0].attributes[0];
    assert_eq!(emitted.name, "first name");
    assert_eq!(emitted.name_format.as_deref(), Some(uri_fmt));

    // Valid xs:Name values (including "a:b") succeed with attrname-format:basic (even padded).
    let padded_basic = format!(" {basic} ");
    for valid_name in ["email", "a:b", "_uid"] {
        let attrs = [ResponseAttribute::new(valid_name, "v").with_format(&padded_basic)];
        let built = build_with(&attrs).unwrap();
        let emitted = &built.assertion.unwrap().attribute_statements[0].attributes[0];
        assert_eq!(emitted.name, valid_name);
        assert_eq!(emitted.name_format.as_deref(), Some(basic));
    }

    // Invalid xs:Name values fail with attrname-format:basic (including padded format URI).
    for invalid_name in ["first name", "1role", "-bad"] {
        for fmt in [
            basic,
            "  urn:oasis:names:tc:SAML:2.0:attrname-format:basic\t",
        ] {
            let attrs = [ResponseAttribute::new(invalid_name, "v").with_format(fmt)];
            assert!(matches!(
                build_with(&attrs),
                Err(Error::InvalidConfiguration(ref msg)) if msg.contains("XML Name")
            ));
        }
    }

    // Non-XML-Name attribute names remain allowed with omitted format or uri format.
    for non_xml_name in ["first name", "1role"] {
        let omitted = [ResponseAttribute::new(non_xml_name, "v")];
        build_with(&omitted).unwrap();
        let with_uri = [ResponseAttribute::new(non_xml_name, "v").with_format(uri_fmt)];
        build_with(&with_uri).unwrap();
    }
}

#[test]
fn test_response_builder_rejects_malformed_name_id_format_and_authn_context_uris() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let idp = test_idp_from_fixtures();
    let malformed = [
        "urn:example:%ZZ",
        "urn:example:%2",
        "urn:",
        "urn:example:a b",
        " \turn:example:%ZZ\r\n ",
    ];

    for bad_uri in malformed {
        let bad_name_id = AuthnResponseParams::new(
            ISSUER,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice",
        )
        .name_id_format(bad_uri);
        assert!(matches!(
            idp.build_response_template_at(&bad_name_id, now),
            Err(Error::InvalidConfiguration(ref msg)) if msg.contains("absolute URI")
        ));

        let bad_authn_ctx = AuthnResponseParams::new(
            ISSUER,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            "alice",
        )
        .authn_context_class_ref(bad_uri);
        assert!(matches!(
            idp.build_response_template_at(&bad_authn_ctx, now),
            Err(Error::InvalidConfiguration(ref msg)) if msg.contains("absolute URI")
        ));
    }
}

#[test]
fn test_for_request_cross_format_qualified_subject_mismatch() {
    let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let idp = test_idp_from_fixtures();
    let sp = sp_metadata_with_certs(&[]);
    let base_request = sample_redirect_authn_request_xml(now);
    let email = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    let persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    for qual_attr in [
        r#"NameQualifier="https://idp.example.com""#,
        r#"SPNameQualifier="https://sp.example.com""#,
        r#"SPProvidedID="sp-123""#,
    ] {
        for subject_name_id_xml in [
            format!(
                r#"<saml2:NameID Format="{email}" {qual_attr}>alice@example.com</saml2:NameID>"#
            ),
            format!(r#"<saml2:NameID {qual_attr}>alice</saml2:NameID>"#),
        ] {
            let xml = base_request.replace(
                "</saml2p:AuthnRequest>",
                &format!(
                    r#"<saml2:Subject>{subject_name_id_xml}</saml2:Subject>
                    <saml2p:NameIDPolicy Format="{persistent}"/></saml2p:AuthnRequest>"#
                ),
            );
            let validated = UnverifiedAuthnRequest::from_xml(&xml)
                .unwrap()
                .validate_unsigned_at(&sp, DESTINATION, now)
                .unwrap();
            let params = AuthnResponseParams::for_request(ISSUER, &validated, "opaque-12345")
                .name_id_format(persistent);
            assert!(matches!(
                idp.build_response_template_at(&params, now),
                Err(Error::SubjectMismatch)
            ));
        }
    }
}
