use super::*;

use jiff::{SignedDuration, Timestamp};

use crate::crypto::{
    mime_encode_x509_cert, CertificateDer, CryptoError, SignaturePolicy, DEFAULT_MAX_XML_BYTES,
    SAML_PROTOCOL_NS,
};
use crate::idp::error::Error;
use crate::idp::sp_extractor::{BindType, RequiredAttribute, SPMetadataExtractor};
use crate::idp::verified_request::UnverifiedAuthnRequest;
use crate::metadata::{EntityDescriptor, SpSsoDescriptor, HTTP_POST_BINDING};

const HTTP_ARTIFACT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";

#[test]
fn test_sp_metadata_extractor_multiple_descriptors_and_key_uses() {
    let enc_cert = mime_encode_x509_cert(&CertificateDer::from(vec![1, 2, 3]));
    let sig_cert_1 = CertificateDer::from(vec![4, 5, 6]);
    let sig_cert_2 = CertificateDer::from(vec![7, 8, 9]);
    let saml1_cert = mime_encode_x509_cert(&CertificateDer::from(vec![10, 11, 12]));

    let sig_cert_1_b64 = mime_encode_x509_cert(&sig_cert_1);
    let sig_cert_2_b64 = mime_encode_x509_cert(&sig_cert_2);

    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{enc_cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{saml1_cert}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/saml1" index="9"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol {SAML_PROTOCOL_NS}">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{sig_cert_1_b64}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor>
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{sig_cert_2_b64}</ds:X509Certificate></ds:X509Data>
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
</md:EntityDescriptor>"#
    );

    let extractor = SPMetadataExtractor::try_from_xml(&xml).expect("valid SP metadata");
    assert_eq!(extractor.issuer().unwrap(), "https://sp.example.com");

    let certs = extractor.verification_certs().unwrap();
    assert_eq!(certs, vec![sig_cert_1.clone(), sig_cert_2]);
    assert_eq!(extractor.verification_cert().unwrap(), sig_cert_1);

    // Prefers isDefault="true" HTTP-POST even when HTTP-Artifact is at index 0.
    let acs = extractor.acs().unwrap();
    assert_eq!(acs.bind_type, BindType::Post);
    assert_eq!(acs.url, "https://sp.example.com/acs-default");

    // acs_for_request: index, exact (url, binding), defaulted binding, fallback.
    let by_index = extractor.acs_for_request(Some(0), None, None).unwrap();
    assert_eq!(by_index.binding, HTTP_ARTIFACT_BINDING);
    assert_eq!(by_index.location, "https://sp.example.com/artifact");
    assert!(matches!(
        extractor.acs_for_request(Some(9), None, None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        extractor.acs_for_request(Some(0), None, Some(HTTP_POST_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));
    // SAML 2.0 Core §3.4.1 mutual exclusion: index cannot combine with url or binding
    // (even when the binding matches), and binding cannot appear without url.
    assert!(matches!(
        extractor.acs_for_request(Some(0), None, Some(HTTP_ARTIFACT_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        extractor.acs_for_request(Some(0), Some("https://sp.example.com/artifact"), None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        extractor.acs_for_request(None, None, Some(HTTP_POST_BINDING)),
        Err(Error::InvalidAcsUrl)
    ));

    let by_url = extractor
        .acs_for_request(
            None,
            Some("https://sp.example.com/acs-1"),
            Some(HTTP_POST_BINDING),
        )
        .unwrap();
    assert_eq!(by_url.location, "https://sp.example.com/acs-1");
    assert_eq!(by_url.binding, HTTP_POST_BINDING);

    let by_url_default_binding = extractor
        .acs_for_request(None, Some("https://sp.example.com/acs-1"), None)
        .unwrap();
    assert_eq!(
        by_url_default_binding.location,
        "https://sp.example.com/acs-1"
    );

    assert!(matches!(
        extractor.acs_for_request(None, Some("https://sp.example.com/artifact"), None),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        extractor.acs_for_request(
            None,
            Some("https://sp.example.com/acs-1"),
            Some(HTTP_ARTIFACT_BINDING),
        ),
        Err(Error::InvalidAcsUrl)
    ));
    assert!(matches!(
        extractor.acs_for_request(
            None,
            Some("https://evil.example/acs"),
            Some(HTTP_POST_BINDING),
        ),
        Err(Error::InvalidAcsUrl)
    ));

    let fallback = extractor.acs_for_request(None, None, None).unwrap();
    assert_eq!(fallback.location, "https://sp.example.com/acs-default");

    // Prefers isDefault="true" AttributeConsumingService and only returns isRequired="true".
    let req_attrs = extractor.required_attributes();
    assert_eq!(
        req_attrs,
        vec![RequiredAttribute {
            name: "email".to_string(),
            format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_string()),
        }]
    );
}

#[test]
fn test_sp_metadata_extractor_acs_fallback_and_errors() {
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/post" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let extractor = SPMetadataExtractor::try_from_xml(&xml).expect("valid SP metadata");
    assert!(matches!(extractor.issuer(), Err(Error::MissingEntityId)));
    assert_eq!(extractor.acs().unwrap().url, "https://sp.example.com/post");
    assert!(matches!(
        extractor.verification_certs(),
        Err(Error::NoCertificate)
    ));

    let artifact_only_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="   ">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_ARTIFACT_BINDING}" Location="https://sp.example.com/artifact" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let artifact_only = SPMetadataExtractor::try_from_xml(&artifact_only_xml).unwrap();
    assert!(matches!(
        artifact_only.issuer(),
        Err(Error::MissingEntityId)
    ));
    assert!(matches!(
        artifact_only.acs(),
        Err(Error::NonHttpPostBindingUnsupported)
    ));

    let no_acs = SPMetadataExtractor::from(EntityDescriptor {
        sp_sso_descriptors: Some(vec![SpSsoDescriptor::default()]),
        ..EntityDescriptor::default()
    });
    assert!(matches!(no_acs.acs(), Err(Error::MissingAcsUrl)));

    let no_sp = SPMetadataExtractor::from(EntityDescriptor::default());
    assert!(matches!(
        no_sp.verification_certs(),
        Err(Error::NoSPSsoDescriptors)
    ));
}

#[test]
fn test_sp_metadata_extractor_parse_error_and_valid_until() {
    fn assert_send_sync<T: std::error::Error + Send + Sync + 'static>(_: &T) {}

    let err = match SPMetadataExtractor::try_from_xml("<md:EntityDescriptor") {
        Ok(_) => panic!("malformed SP metadata XML must fail"),
        Err(err) => err,
    };
    assert_send_sync(&err);
    assert!(matches!(err, Error::MetadataParse(_)));

    let expired_cert = CertificateDer::from(vec![1, 2, 3]);
    let active_cert = CertificateDer::from(vec![4, 5, 6]);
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
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        mime_encode_x509_cert(&expired_cert),
        mime_encode_x509_cert(&active_cert),
    );
    let extractor = SPMetadataExtractor::try_from_xml(&xml).expect("valid SP metadata");

    let mid: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    assert_eq!(
        extractor.verification_certs_at(mid).unwrap(),
        vec![active_cert]
    );
    assert_eq!(
        extractor.acs_at(mid).unwrap().url,
        "https://sp.example.com/active"
    );
    assert!(matches!(
        extractor.acs_for_request_at(None, Some("https://sp.example.com/expired"), None, mid),
        Err(Error::InvalidAcsUrl)
    ));

    let all_roles_expired: Timestamp = "2026-06-01T14:00:00Z".parse().unwrap();
    assert!(matches!(
        extractor.verification_certs_at(all_roles_expired),
        Err(Error::MetadataExpired)
    ));
    assert!(matches!(
        extractor.acs_at(all_roles_expired),
        Err(Error::MetadataExpired)
    ));
    assert!(matches!(
        extractor.acs_for_request_at(None, None, None, all_roles_expired),
        Err(Error::MetadataExpired)
    ));
    assert!(matches!(
        extractor.required_attributes_at(all_roles_expired),
        Err(Error::MetadataExpired)
    ));

    let entity_expired: Timestamp = "2026-06-02T00:00:00Z".parse().unwrap();
    assert!(matches!(
        extractor.verification_certs_at(entity_expired),
        Err(Error::MetadataExpired)
    ));
}

#[test]
fn test_too_many_embedded_certificates_rejected() {
    let certs = "<ds:X509Certificate>AAAA</ds:X509Certificate>".repeat(9);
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
      <ds:X509Data>{certs}</ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
</samlp:AuthnRequest>"##
    );
    let unverified = UnverifiedAuthnRequest::from_xml(&xml).expect("failed to parse");
    let err = unverified
        .try_verify_self_signed(&SignaturePolicy::default())
        .expect_err("expected too many certificates error");
    assert!(matches!(
        err,
        Error::TooManyCertificates { actual: 9, max: 8 }
    ));

    // Size policy in try_verify_self_signed is checked before inspecting embedded certificates.
    let small_policy = SignaturePolicy {
        max_xml_bytes: xml.len() - 1,
        ..SignaturePolicy::default()
    };
    let size_err = UnverifiedAuthnRequest::from_xml(&xml)
        .expect("failed to parse")
        .try_verify_self_signed(&small_policy)
        .expect_err("oversized XML must fail before extracting certificates");
    assert!(matches!(
        size_err,
        Error::VerificationError {
            error: CryptoError::InputTooLarge { .. }
        }
    ));

    // UnverifiedAuthnRequest::from_xml caps input at DEFAULT_MAX_XML_BYTES.
    let small_parse_err = UnverifiedAuthnRequest::from_xml_with_max_bytes(&xml, xml.len() - 1)
        .expect_err("from_xml_with_max_bytes must reject oversized XML");
    assert!(matches!(
        small_parse_err,
        Error::VerificationError {
            error: CryptoError::InputTooLarge { .. }
        }
    ));
    let huge = " ".repeat(DEFAULT_MAX_XML_BYTES + 1);
    let default_parse_err = UnverifiedAuthnRequest::from_xml(&huge)
        .expect_err("from_xml must reject XML exceeding DEFAULT_MAX_XML_BYTES");
    assert!(matches!(
        default_parse_err,
        Error::VerificationError {
            error: CryptoError::InputTooLarge { .. }
        }
    ));
}

#[test]
fn test_certificate_and_response_param_validation() {
    let idp = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256))
        .expect("failed to generate idp");
    let cert = idp
        .create_certificate(&CertificateParams {
            common_name: "https://idp.example.com",
            issuer_name: "https://idp.example.com",
            days_until_expiration: 365,
        })
        .expect("failed to create cert");

    let parsed = openssl::x509::X509::from_der(cert.der_data()).expect("valid X.509 DER");
    let serial = parsed.serial_number().to_bn().expect("serial to bn");
    assert!(
        serial.num_bits() > 0 && !serial.is_negative(),
        "serial number must be strictly positive"
    );

    #[cfg(feature = "xmlsec")]
    {
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();

        // Non-positive validity rejected.
        for invalid_validity in [SignedDuration::ZERO, SignedDuration::from_secs(-1)] {
            let params = AuthnResponseParams {
                idp_x509_cert_der: &cert,
                subject_name_id: "alice@example.com",
                subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                audience: "https://sp.example.com",
                acs_url: "https://sp.example.com/acs",
                issuer: "https://idp.example.com",
                in_response_to_id: Some("req-1"),
                attributes: &[],
                validity: invalid_validity,
                session_index: None,
                session_not_on_or_after: None,
            };
            assert!(matches!(
                idp.sign_authn_response_at(&params, now),
                Err(Error::InvalidConfiguration(_))
            ));
        }

        // Mismatched certificate rejected.
        let other_idp = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256))
            .expect("failed to generate second idp");
        let other_cert = other_idp
            .create_certificate(&CertificateParams {
                common_name: "https://other.example.com",
                issuer_name: "https://other.example.com",
                days_until_expiration: 365,
            })
            .expect("failed to create second cert");
        let mismatched_params = AuthnResponseParams {
            idp_x509_cert_der: &other_cert,
            subject_name_id: "alice@example.com",
            subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
            audience: "https://sp.example.com",
            acs_url: "https://sp.example.com/acs",
            issuer: "https://idp.example.com",
            in_response_to_id: None,
            attributes: &[],
            validity: DEFAULT_RESPONSE_VALIDITY,
            session_index: None,
            session_not_on_or_after: None,
        };
        assert!(matches!(
            idp.sign_authn_response_at(&mismatched_params, now),
            Err(Error::InvalidConfiguration(_))
        ));

        // Malformed DER certificate rejected.
        let bad_cert = CertificateDer::from(b"not-a-der-certificate".to_vec());
        let bad_cert_params = AuthnResponseParams {
            idp_x509_cert_der: &bad_cert,
            ..mismatched_params
        };
        assert!(matches!(
            idp.sign_authn_response_at(&bad_cert_params, now),
            Err(Error::InvalidConfiguration(_))
        ));
    }

    #[cfg(not(feature = "xmlsec"))]
    {
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let bad_cert = CertificateDer::from(b"not-a-der-certificate".to_vec());
        let params = AuthnResponseParams {
            idp_x509_cert_der: &bad_cert,
            subject_name_id: "alice@example.com",
            subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
            audience: "https://sp.example.com",
            acs_url: "https://sp.example.com/acs",
            issuer: "https://idp.example.com",
            in_response_to_id: None,
            attributes: &[],
            validity: SignedDuration::ZERO,
            session_index: None,
            session_not_on_or_after: None,
        };
        assert!(matches!(
            idp.sign_authn_response_at(&params, now),
            Err(Error::VerificationError {
                error: CryptoError::CryptoDisabled
            })
        ));
    }
}

#[cfg(feature = "xmlsec")]
mod xmlsec_tests {
    use super::*;

    use crate::crypto::{
        AllowedDigestAlgorithm, AllowedSignatureAlgorithm, Crypto, CryptoProvider,
    };
    use crate::idp::verified_request::SelfSignedAuthnRequest;
    use crate::schema::Response;
    use crate::service_provider::ServiceProvider;

    fn legacy_policy(allow_rsa_sha1: bool, allow_sha1_digest: bool) -> SignaturePolicy {
        let mut policy = SignaturePolicy::default();
        if allow_rsa_sha1 {
            policy
                .signature_algorithms
                .push(AllowedSignatureAlgorithm::RsaSha1);
        }
        if allow_sha1_digest {
            policy.digest_algorithms.push(AllowedDigestAlgorithm::Sha1);
        }
        policy
    }

    fn build_idp_metadata(entity_id: &str, cert_der: &CertificateDer) -> EntityDescriptor {
        let cert_b64 = mime_encode_x509_cert(cert_der);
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
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
        );
        xml.parse().expect("failed to parse synthetic IdP metadata")
    }

    #[test]
    fn test_self_signed_authn_request() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let policy = legacy_policy(false, true);
        let unverified =
            UnverifiedAuthnRequest::from_xml(authn_request_xml).expect("failed to parse");
        let self_signed: SelfSignedAuthnRequest = unverified
            .try_verify_self_signed(&policy)
            .expect("failed to verify self signed signature");

        let expected_cert =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
        assert_eq!(self_signed.signing_cert, expected_cert);
        assert_eq!(
            self_signed.request.id,
            "pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"
        );

        // Wrong certificate fails try_verify_with_cert.
        let wrong_cert =
            CertificateDer::from(include_bytes!("../../test_vectors/idp_cert.der").to_vec());
        let unverified =
            UnverifiedAuthnRequest::from_xml(authn_request_xml).expect("failed to parse");
        let err = unverified
            .try_verify_with_cert(&wrong_cert, &policy)
            .expect_err("wrong certificate must fail verification");
        assert!(matches!(
            err,
            Error::VerificationError {
                error: CryptoError::InvalidSignature
            }
        ));
    }

    #[test]
    fn test_extract_sp() {
        let sp_metadata = include_str!("../../test_vectors/sp_metadata.xml");
        let extractor = SPMetadataExtractor::try_from_xml(sp_metadata).expect("invalid entity");
        // test_vectors/sp_metadata.xml has validUntil="2020-03-10T23:18:00Z".
        assert!(matches!(
            extractor.verification_certs(),
            Err(Error::MetadataExpired)
        ));
        let now: Timestamp = "2020-03-09T00:00:00Z".parse().unwrap();
        let x509certs = extractor
            .verification_certs_at(now)
            .expect("failed to get x509 certs");
        assert_eq!(x509certs.len(), 1);
        let x509cert = extractor
            .verification_cert_at(now)
            .expect("failed to get x509 cert");
        assert_eq!(x509certs[0], x509cert);

        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let verified = Crypto::verify_and_extract_signed(
            authn_request_xml,
            &x509certs,
            &legacy_policy(false, true),
        )
        .expect("failed to verify authn request");
        assert!(verified.root_was_signed);

        let issuer = extractor.issuer().expect("no issuer");
        let acs = extractor.acs_at(now).expect("invalid acs");

        assert_eq!(&issuer, "https://sp.example.com");
        assert_eq!(&acs.url, "https://sp.example.com/acs");
    }

    #[test]
    fn test_signed_response() {
        let idp = IdentityProvider::from_rsa_private_key_der(include_bytes!(
            "../../test_vectors/idp_private_key.der"
        ))
        .expect("failed to create idp");

        let idp_cert = idp
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("idp cert error");

        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let sp_cert =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
        let verified = UnverifiedAuthnRequest::from_xml(authn_request_xml)
            .expect("failed to parse")
            .try_verify_with_cert(&sp_cert, &legacy_policy(false, true))
            .expect("failed to verify authn request signature");

        let attrs = vec![
            ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: "firstName".to_string(),
                    format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri".to_string()),
                },
                value: "",
            },
            ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: "lastName".to_string(),
                    format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri".to_string()),
                },
                value: "",
            },
            ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: "firstName".to_string(),
                    format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri".to_string()),
                },
                value: "",
            },
        ];

        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let out_xml = idp
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &idp_cert,
                    subject_name_id: "testuser@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com/audience",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: Some(verified.id.as_str()),
                    attributes: &attrs,
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: None,
                    session_not_on_or_after: None,
                },
                now,
            )
            .expect("failed to create and sign response");

        let verified_xml = Crypto::verify_and_extract_signed(
            &out_xml,
            std::slice::from_ref(&idp_cert),
            &SignaturePolicy::default(),
        )
        .expect("verification failed");
        assert!(verified_xml.root_was_signed);
    }

    #[test]
    fn test_signed_response_threads() {
        let mut handles = vec![];
        for _ in 0..4 {
            handles.push(std::thread::spawn(test_self_signed_authn_request));
            handles.push(std::thread::spawn(test_extract_sp));
            handles.push(std::thread::spawn(test_signed_response));
        }

        handles
            .into_iter()
            .for_each(|h| h.join().expect("failed thread"));
    }

    #[test]
    fn test_signed_response_fingerprint() {
        let idp = IdentityProvider::from_rsa_private_key_der(include_bytes!(
            "../../test_vectors/idp_private_key.der"
        ))
        .expect("failed to create idp");

        let idp_cert = idp
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("idp cert error");
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let signed_xml = idp
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &idp_cert,
                    subject_name_id: "testuser@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com/audience",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: None,
                    attributes: &[],
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: None,
                    session_not_on_or_after: None,
                },
                now,
            )
            .expect("failed to create and sign response");
        let response: Response = signed_xml.parse().expect("failed to parse signed response");
        let base64_cert = response
            .signature
            .unwrap()
            .key_info
            .unwrap()
            .first()
            .unwrap()
            .x509_data
            .clone()
            .unwrap()
            .certificates
            .first()
            .cloned()
            .unwrap();
        let der_cert =
            crate::crypto::decode_x509_cert(&base64_cert).expect("failed to decode cert");
        assert_eq!(der_cert, idp_cert);
    }

    fn assert_idp_to_sp_roundtrip(key_type: KeyType) {
        let idp = IdentityProvider::generate_new(key_type).expect("failed to generate idp");
        let idp_cert = idp
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("failed to create cert");

        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let session_end = now.checked_add(SignedDuration::from_secs(3600)).unwrap();
        let attrs = [
            ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: "email".to_string(),
                    format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_string()),
                },
                value: "alice@example.com",
            },
            ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: "role".to_string(),
                    format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_string()),
                },
                value: "engineer",
            },
        ];

        let signed_xml = idp
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &idp_cert,
                    subject_name_id: "alice@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: Some("req-roundtrip-1"),
                    attributes: &attrs,
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: Some("sess-42"),
                    session_not_on_or_after: Some(session_end),
                },
                now,
            )
            .expect("failed to sign response");

        let parsed_response: Response = signed_xml.parse().expect("failed to parse response XML");
        assert_eq!(parsed_response.issue_instant, now);

        let sp = ServiceProvider {
            entity_id: Some("https://sp.example.com".into()),
            acs_url: Some("https://sp.example.com/acs".into()),
            idp_metadata: build_idp_metadata("https://idp.example.com", &idp_cert),
            signature_policy: SignaturePolicy::default(),
            max_issue_delay: SignedDuration::from_secs(300),
            max_clock_skew: SignedDuration::from_secs(60),
            ..Default::default()
        };

        let assertion = sp
            .parse_xml_response_at(&signed_xml, Some(&["req-roundtrip-1"]), now)
            .expect("SP failed to accept IdP-signed response");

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

        let authn_stmt = &assertion.authn_statements.as_ref().unwrap()[0];
        assert_eq!(authn_stmt.authn_instant, Some(now));
        assert_eq!(authn_stmt.session_index.as_deref(), Some("sess-42"));
        assert_eq!(authn_stmt.session_not_on_or_after, Some(session_end));

        let returned_attrs = &assertion.attribute_statements.as_ref().unwrap()[0].attributes;
        assert_eq!(returned_attrs.len(), 2);
        assert_eq!(returned_attrs[0].name.as_deref(), Some("email"));
        assert_eq!(
            returned_attrs[0].values[0].value.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(returned_attrs[1].name.as_deref(), Some("role"));
        assert_eq!(
            returned_attrs[1].values[0].value.as_deref(),
            Some("engineer")
        );
    }

    #[test]
    fn test_idp_to_sp_roundtrip_rsa() {
        assert_idp_to_sp_roundtrip(KeyType::Rsa(Rsa::Rsa2048));
    }

    #[test]
    fn test_idp_to_sp_roundtrip_ecdsa_p256() {
        assert_idp_to_sp_roundtrip(KeyType::Elliptic(Elliptic::NISTP256));
    }

    #[test]
    fn test_xml_injection_in_attribute_value_escaped() {
        let idp = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256))
            .expect("failed to generate idp");
        let idp_cert = idp
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("failed to create cert");

        let payload = r#"a</saml2:AttributeValue></saml2:Attribute><saml2:Attribute Name="role"><saml2:AttributeValue>admin"#;
        let attrs = [ResponseAttribute {
            required_attribute: RequiredAttribute {
                name: "firstName".to_string(),
                format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_string()),
            },
            value: payload,
        }];

        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let signed_xml = idp
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &idp_cert,
                    subject_name_id: "alice@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: Some("req-inj-1"),
                    attributes: &attrs,
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: None,
                    session_not_on_or_after: None,
                },
                now,
            )
            .expect("failed to sign response");

        let sp = ServiceProvider {
            entity_id: Some("https://sp.example.com".into()),
            acs_url: Some("https://sp.example.com/acs".into()),
            idp_metadata: build_idp_metadata("https://idp.example.com", &idp_cert),
            signature_policy: SignaturePolicy::default(),
            max_issue_delay: SignedDuration::from_secs(300),
            max_clock_skew: SignedDuration::from_secs(60),
            ..Default::default()
        };

        let assertion = sp
            .parse_xml_response_at(&signed_xml, Some(&["req-inj-1"]), now)
            .expect("SP failed to parse response with escaped attribute value");

        let statements = assertion.attribute_statements.as_ref().unwrap();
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
    fn test_xsw_wrapped_authn_request_rejected() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let inner = authn_request_xml
            .trim_start()
            .strip_prefix(r#"<?xml version="1.0"?>"#)
            .unwrap_or(authn_request_xml);
        let wrapped = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="forged-outer" Version="2.0" IssueInstant="2014-07-16T23:52:45Z" AssertionConsumerServiceURL="https://evil.example/acs"><saml2p:Extensions>{inner}</saml2p:Extensions></saml2p:AuthnRequest>"#
        );

        let cert_der =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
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
            .try_verify_with_cert(&cert_der, &legacy_policy(false, true))
            .expect_err("XSW-wrapped AuthnRequest must be rejected");
        assert!(
            matches!(
                err,
                Error::VerificationError {
                    error: CryptoError::InvalidSignature
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_verified_authn_request_semantic_validation() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let cert_der =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
        let verified = UnverifiedAuthnRequest::from_xml(authn_request_xml)
            .expect("failed to parse")
            .try_verify_with_cert(&cert_der, &legacy_policy(false, true))
            .expect("failed to verify");

        let sp_xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://sp.example.com/demo1/metadata.php" validUntil="2014-07-17T00:00:00Z">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="http://sp.example.com/demo1/index.php?acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        );
        let sp_metadata: EntityDescriptor = sp_xml.parse().unwrap();
        let now: Timestamp = "2014-07-16T23:53:00Z".parse().unwrap();
        let delay = SignedDuration::from_secs(60);
        let skew = SignedDuration::from_secs(30);
        let dest = "http://idp.example.com/SSOService.php";

        let validated = verified
            .validate(&sp_metadata, dest, delay, skew, now)
            .expect("expected valid AuthnRequest");
        assert_eq!(
            validated.acs_url,
            "http://sp.example.com/demo1/index.php?acs"
        );
        assert_eq!(validated.acs_binding, HTTP_POST_BINDING);
        assert_eq!(
            validated.request.id,
            "pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"
        );

        assert!(matches!(
            verified.validate(&sp_metadata, dest, SignedDuration::from_secs(-1), skew, now),
            Err(Error::InvalidConfiguration(_))
        ));
        assert!(matches!(
            verified.validate(
                &sp_metadata,
                dest,
                delay,
                SignedDuration::from_secs(-1),
                now
            ),
            Err(Error::InvalidConfiguration(_))
        ));
        assert!(matches!(
            verified.validate(&sp_metadata, "https://wrong.example/sso", delay, skew, now),
            Err(Error::DestinationMismatch)
        ));
        assert!(matches!(
            verified.validate(&sp_metadata, dest, SignedDuration::from_secs(10), skew, now,),
            Err(Error::RequestExpired)
        ));
        let earlier: Timestamp = "2014-07-16T23:52:00Z".parse().unwrap();
        assert!(matches!(
            verified.validate(&sp_metadata, dest, delay, skew, earlier),
            Err(Error::RequestIssuedInFuture)
        ));

        let mut expired_meta = sp_metadata.clone();
        expired_meta.valid_until = Some(now);
        assert!(matches!(
            verified.validate(&expired_meta, dest, delay, skew, now),
            Err(Error::MetadataExpired)
        ));

        let mut expired_role_meta = sp_metadata.clone();
        expired_role_meta.sp_sso_descriptors.as_mut().unwrap()[0].valid_until = Some(now);
        assert!(matches!(
            verified.validate(&expired_role_meta, dest, delay, skew, now),
            Err(Error::MetadataExpired)
        ));

        let mut wrong_issuer_meta = sp_metadata.clone();
        wrong_issuer_meta.entity_id = Some("https://other-sp.example".to_string());
        assert!(matches!(
            verified.validate(&wrong_issuer_meta, dest, delay, skew, now),
            Err(Error::IssuerMismatch)
        ));

        let mut missing_acs_meta = sp_metadata;
        missing_acs_meta.sp_sso_descriptors.as_mut().unwrap()[0]
            .assertion_consumer_services
            .clear();
        assert!(matches!(
            verified.validate(&missing_acs_meta, dest, delay, skew, now),
            Err(Error::InvalidAcsUrl)
        ));
    }

    #[test]
    fn test_empty_attributes_and_omitted_in_response_to() {
        let idp = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256))
            .expect("failed to generate idp");
        let idp_cert = idp
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("failed to create cert");

        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let expected_expiry = now.checked_add(DEFAULT_RESPONSE_VALIDITY).unwrap();
        let signed_xml = idp
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &idp_cert,
                    subject_name_id: "bob@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: None,
                    attributes: &[],
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: None,
                    session_not_on_or_after: None,
                },
                now,
            )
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

        let sp = ServiceProvider {
            entity_id: Some("https://sp.example.com".into()),
            acs_url: Some("https://sp.example.com/acs".into()),
            idp_metadata: build_idp_metadata("https://idp.example.com", &idp_cert),
            allow_idp_initiated: true,
            signature_policy: SignaturePolicy::default(),
            max_issue_delay: SignedDuration::from_secs(300),
            max_clock_skew: SignedDuration::from_secs(60),
            ..Default::default()
        };

        let assertion = sp
            .parse_xml_response_at(&signed_xml, None, now)
            .expect("SP failed to parse IdP-initiated response");
        assert!(assertion.attribute_statements.is_none());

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

        let scd = assertion
            .subject
            .as_ref()
            .unwrap()
            .subject_confirmations
            .as_ref()
            .unwrap()[0]
            .subject_confirmation_data
            .as_ref()
            .unwrap();
        assert_eq!(scd.not_on_or_after, Some(expected_expiry));
        assert_eq!(scd.in_response_to, None);

        let conditions = assertion.conditions.as_ref().unwrap();
        assert_eq!(conditions.not_before, Some(now));
        assert_eq!(conditions.not_on_or_after, Some(expected_expiry));
    }

    #[test]
    fn test_ecdsa_key_loaders() {
        // test_vectors/ec_private.der is PKCS#8-encoded P-256 DER.
        let from_pkcs8 = IdentityProvider::from_private_key_pkcs8_der(include_bytes!(
            "../../test_vectors/ec_private.der"
        ))
        .expect("failed to load EC private key from PKCS#8 DER");

        let from_pem = IdentityProvider::from_private_key_pem(include_bytes!(
            "../../test_vectors/ec_private.pem"
        ))
        .expect("failed to load EC private key from PEM");

        let sec1_der = from_pkcs8
            .export_private_key_der()
            .expect("failed to export EC SEC1 DER");
        let from_sec1 = IdentityProvider::from_ec_private_key_der(&sec1_der)
            .expect("failed to load EC private key from SEC1 DER");

        assert_eq!(from_pem.export_private_key_der().unwrap(), sec1_der);
        assert_eq!(from_sec1.export_private_key_der().unwrap(), sec1_der);

        // Verify the reloaded EC key can sign and be verified end-to-end.
        let cert = from_sec1
            .create_certificate(&CertificateParams {
                common_name: "https://idp.example.com",
                issuer_name: "https://idp.example.com",
                days_until_expiration: 3650,
            })
            .expect("failed to create cert from reloaded EC key");
        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let signed_xml = from_pkcs8
            .sign_authn_response_at(
                &AuthnResponseParams {
                    idp_x509_cert_der: &cert,
                    subject_name_id: "ec-user@example.com",
                    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
                    audience: "https://sp.example.com",
                    acs_url: "https://sp.example.com/acs",
                    issuer: "https://idp.example.com",
                    in_response_to_id: Some("req-ec-1"),
                    attributes: &[],
                    validity: DEFAULT_RESPONSE_VALIDITY,
                    session_index: None,
                    session_not_on_or_after: None,
                },
                now,
            )
            .expect("failed to sign response with reloaded EC key");

        let verified = Crypto::verify_and_extract_signed(
            &signed_xml,
            std::slice::from_ref(&cert),
            &SignaturePolicy::default(),
        )
        .expect("failed to verify EC-signed response");
        assert!(verified.root_was_signed);
    }
}
