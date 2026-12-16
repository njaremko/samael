use crate::crypto::{CertificateDer, Crypto, CryptoError, CryptoProvider, SAML_PROTOCOL_NS};
use crate::schema::{Conditions, Issuer, NameIdPolicy, RequestedAuthnContext, Subject};
use crate::signature::Signature;
use crate::traits::{deserialize_xml, format_timestamp, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;
use std::str::FromStr;
use thiserror::Error;

const NAME: &str = "saml2p:AuthnRequest";
const SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnRequest {
    #[serde(rename = "@ID")]
    pub id: String,
    #[serde(rename = "@Version")]
    pub version: String,
    #[serde(rename = "@IssueInstant")]
    pub issue_instant: Timestamp,
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    #[serde(rename = "@Consent")]
    pub consent: Option<String>,
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    #[serde(rename = "Subject")]
    pub subject: Option<Subject>,
    #[serde(rename = "NameIDPolicy")]
    pub name_id_policy: Option<NameIdPolicy>,
    #[serde(rename = "Conditions")]
    pub conditions: Option<Conditions>,
    #[serde(rename = "RequestedAuthnContext")]
    pub requested_authn_context: Option<RequestedAuthnContext>,
    #[serde(rename = "@ForceAuthn")]
    pub force_authn: Option<bool>,
    #[serde(rename = "@IsPassive")]
    pub is_passive: Option<bool>,
    #[serde(rename = "@AssertionConsumerServiceIndex")]
    pub assertion_consumer_service_index: Option<usize>,
    #[serde(rename = "@AssertionConsumerServiceURL")]
    pub assertion_consumer_service_url: Option<String>,
    #[serde(rename = "@ProtocolBinding")]
    pub protocol_binding: Option<String>,
    #[serde(rename = "@AttributeConsumingServiceIndex")]
    pub attribute_consuming_service_index: Option<usize>,
    #[serde(rename = "@ProviderName")]
    pub provider_name: Option<String>,
}

impl Default for AuthnRequest {
    fn default() -> Self {
        AuthnRequest {
            id: String::new(),
            version: "2.0".to_string(),
            issue_instant: Timestamp::UNIX_EPOCH,
            destination: None,
            consent: None,
            issuer: None,
            signature: None,
            subject: None,
            name_id_policy: None,
            conditions: None,
            requested_authn_context: None,
            force_authn: None,
            is_passive: None,
            assertion_consumer_service_index: None,
            assertion_consumer_service_url: None,
            protocol_binding: None,
            attribute_consuming_service_index: None,
            provider_name: None,
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("Failed to deserialize AuthnRequest: {source:?}")]
    ParseError {
        #[from]
        source: quick_xml::DeError,
    },

    #[error("Failed to serialize AuthnRequest: {0}")]
    XmlWrite(#[from] XmlWriteError),

    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

impl FromStr for AuthnRequest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(deserialize_xml(s)?)
    }
}

impl AuthnRequest {
    pub fn subject_name_id(&self) -> Option<&str> {
        self.subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .map(|n| n.value.as_str())
    }

    pub fn issued_at(&self) -> &Timestamp {
        &self.issue_instant
    }

    pub fn issuer_value(&self) -> Option<&str> {
        self.issuer.as_ref().and_then(|iss| iss.value.as_deref())
    }

    pub fn add_key_info(&mut self, public_cert_der: &CertificateDer) -> &mut Self {
        if let Some(ref mut signature) = self.signature {
            signature.add_key_info(public_cert_der);
        }
        self
    }

    pub fn to_signed_xml(&self, private_key_der: &[u8]) -> Result<String, Error> {
        let xml = self.to_xml()?;
        Ok(Crypto::sign_xml(xml, private_key_der)?)
    }
}

impl ToXml for AuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        root.push_attribute(("ID", self.id.as_str()));
        root.push_attribute(("Version", self.version.as_str()));
        root.push_attribute((
            "IssueInstant",
            format_timestamp(self.issue_instant).as_str(),
        ));

        if let Some(destination) = &self.destination {
            root.push_attribute(("Destination", destination.as_str()));
        }
        if let Some(consent) = &self.consent {
            root.push_attribute(("Consent", consent.as_str()));
        }
        if let Some(force_authn) = self.force_authn {
            root.push_attribute(("ForceAuthn", if force_authn { "true" } else { "false" }));
        }
        if let Some(is_passive) = self.is_passive {
            root.push_attribute(("IsPassive", if is_passive { "true" } else { "false" }));
        }
        if let Some(protocol_binding) = &self.protocol_binding {
            root.push_attribute(("ProtocolBinding", protocol_binding.as_str()));
        }
        if let Some(assertion_consumer_service_index) = self.assertion_consumer_service_index {
            root.push_attribute((
                "AssertionConsumerServiceIndex",
                assertion_consumer_service_index.to_string().as_str(),
            ));
        }
        if let Some(assertion_consumer_service_url) = &self.assertion_consumer_service_url {
            root.push_attribute((
                "AssertionConsumerServiceURL",
                assertion_consumer_service_url.as_str(),
            ));
        }
        if let Some(attribute_consuming_service_index) = self.attribute_consuming_service_index {
            root.push_attribute((
                "AttributeConsumingServiceIndex",
                attribute_consuming_service_index.to_string().as_str(),
            ));
        }
        if let Some(provider_name) = &self.provider_name {
            root.push_attribute(("ProviderName", provider_name.as_str()));
        }
        writer.write_event(Event::Start(root))?;

        if let Some(issuer) = &self.issuer {
            issuer.write_xml(writer)?;
        }
        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        if let Some(subject) = &self.subject {
            subject.write_xml(writer)?;
        }
        if let Some(name_id_policy) = &self.name_id_policy {
            name_id_policy.write_xml(writer)?;
        }
        if let Some(conditions) = &self.conditions {
            conditions.write_xml(writer)?;
        }
        if let Some(requested_authn_context) = &self.requested_authn_context {
            requested_authn_context.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::schema::SubjectNameID;

    #[test]
    fn test_default_is_deterministic_and_v2() {
        let req = AuthnRequest::default();
        assert_eq!(req.version, "2.0");
        assert_eq!(*req.issued_at(), Timestamp::UNIX_EPOCH);
        assert_eq!(req.subject_name_id(), None);
        assert_eq!(req.issuer_value(), None);

        let xml = req.to_xml().expect("failed to serialize AuthnRequest");
        assert!(!xml.starts_with("<?xml"));
        assert!(xml.contains(r#"Version="2.0""#));
        assert!(xml.contains(r#"IssueInstant="1970-01-01T00:00:00Z""#));
    }

    #[test]
    fn test_borrowing_accessors() {
        let req = AuthnRequest {
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_string()),
                ..Default::default()
            }),
            subject: Some(Subject {
                name_id: Some(SubjectNameID {
                    format: None,
                    value: "alice@example.com".to_string(),
                }),
                subject_confirmations: None,
            }),
            ..Default::default()
        };

        assert_eq!(req.issuer_value(), Some("https://sp.example.com"));
        assert_eq!(req.subject_name_id(), Some("alice@example.com"));
    }

    #[test]
    fn test_authn_request_with_conditions_has_bound_namespaces() {
        use crate::schema::{
            AudienceRestriction, AuthnContextClassRef, AuthnContextComparison, OneTimeUse,
        };

        let req = AuthnRequest {
            id: "_req1".to_string(),
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_string()),
                ..Default::default()
            }),
            subject: Some(Subject {
                name_id: Some(SubjectNameID {
                    format: None,
                    value: "alice@example.com".to_string(),
                }),
                subject_confirmations: None,
            }),
            name_id_policy: Some(NameIdPolicy {
                allow_create: Some(true),
                ..Default::default()
            }),
            conditions: Some(Conditions {
                audience_restrictions: Some(vec![AudienceRestriction {
                    audience: vec!["https://idp.example.com".to_string()],
                }]),
                one_time_use: Some(OneTimeUse {}),
                ..Default::default()
            }),
            requested_authn_context: Some(RequestedAuthnContext {
                authn_context_class_refs: Some(vec![AuthnContextClassRef {
                    value: Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_string()),
                }]),
                authn_context_decl_refs: None,
                comparison: Some(AuthnContextComparison::Exact),
            }),
            ..Default::default()
        };

        let xml = req.to_xml().expect("failed to serialize AuthnRequest");
        crate::traits::assert_strict_namespaces(&xml);
        let reparsed: AuthnRequest = xml.parse().expect("failed to re-parse AuthnRequest");
        assert_eq!(reparsed, req);

        assert!("<!DOCTYPE x><saml2p:AuthnRequest/>"
            .parse::<AuthnRequest>()
            .is_err());
    }

    #[cfg(not(feature = "xmlsec"))]
    #[test]
    fn test_to_signed_xml_returns_crypto_disabled() {
        let req = AuthnRequest::default();
        let err = req
            .to_signed_xml(&[])
            .expect_err("expected CryptoDisabled when xmlsec is disabled");
        assert!(matches!(err, Error::Crypto(CryptoError::CryptoDisabled)));
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::crypto::UrlVerifier;
    #[cfg(feature = "xmlsec")]
    use crate::crypto::{AllowedDigestAlgorithm, SignaturePolicy};

    #[cfg(feature = "xmlsec")]
    #[test]
    pub fn test_signed_authn() -> Result<(), Box<dyn std::error::Error>> {
        let private_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/private.der"
        ));

        let public_cert: CertificateDer = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/public.der"
        ))
        .to_vec()
        .into();

        let authn_request_sign_template = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/authn_request_sign_template.xml"
        ));

        let signed_authn_request = authn_request_sign_template
            .parse::<AuthnRequest>()?
            .add_key_info(&public_cert)
            .to_signed_xml(private_key)?;

        // The legacy test template uses SHA-1 for DigestMethod.
        let policy = SignaturePolicy {
            digest_algorithms: vec![AllowedDigestAlgorithm::Sha1, AllowedDigestAlgorithm::Sha256],
            ..SignaturePolicy::default()
        };
        let verified =
            Crypto::verify_and_extract_signed(&signed_authn_request, &[public_cert], &policy)?;
        assert!(verified.root_was_signed);

        Ok(())
    }

    #[test]
    pub fn test_redirect_signature() -> Result<(), Box<dyn std::error::Error>> {
        let private_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/private.der"
        ));

        let public_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/public_key.pem"
        ));

        let authn_request_sign_template = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/authn_request_sign_template.xml"
        ));

        let private_key = openssl::rsa::Rsa::private_key_from_der(private_key).unwrap();
        let private_key = openssl::pkey::PKey::from_rsa(private_key).unwrap();

        let signed_authn_redirect_url = authn_request_sign_template
            .parse::<AuthnRequest>()?
            .signed_redirect("", &private_key)?
            .unwrap();

        let url_verifier = UrlVerifier::from_rsa_pem(public_key)?;
        assert!(url_verifier.verify_signed_request_url(&signed_authn_redirect_url)?);

        Ok(())
    }

    #[test]
    pub fn test_redirect_signature_with_relaystate() -> Result<(), Box<dyn std::error::Error>> {
        let private_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/private.der"
        ));

        let public_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/public_key.der"
        ));

        let authn_request_sign_template = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/authn_request_sign_template.xml"
        ));

        let private_key = openssl::rsa::Rsa::private_key_from_der(private_key).unwrap();
        let private_key = openssl::pkey::PKey::from_rsa(private_key).unwrap();

        let signed_authn_redirect_url = authn_request_sign_template
            .parse::<AuthnRequest>()?
            .signed_redirect("some_relay_state_here", &private_key)?
            .unwrap();

        let url_verifier = UrlVerifier::from_rsa_der(public_key)?;
        assert!(url_verifier.verify_signed_request_url(&signed_authn_redirect_url)?);

        Ok(())
    }

    #[test]
    pub fn test_redirect_signature_with_relaystate_using_x509_cert(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let private_key = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/private.der"
        ));

        let public_cert = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/idp_2_metadata_public.pem"
        ));

        let authn_request_sign_template = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/authn_request_sign_template.xml"
        ));

        let private_key = openssl::rsa::Rsa::private_key_from_der(private_key).unwrap();
        let private_key = openssl::pkey::PKey::from_rsa(private_key).unwrap();

        let signed_authn_redirect_url = authn_request_sign_template
            .parse::<AuthnRequest>()?
            .signed_redirect("some_relay_state_here", &private_key)?
            .unwrap();

        let url_verifier = UrlVerifier::from_x509_cert_pem(public_cert)?;
        assert!(url_verifier.verify_signed_request_url(&signed_authn_redirect_url)?);

        Ok(())
    }
}
