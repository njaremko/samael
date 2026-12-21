use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_parse;
use samael_core::ns::SAML_PROTOCOL_NS;
use samael_core::signature::Signature;
use samael_core::traits::{
    ToXml, ToXmlDocument, XmlWriteError, XmlWriter, is_valid_ncname, push_opt_attr,
    push_opt_bool_attr, push_timestamp_attr, push_xml_attr, write_opt,
};
use serde::Deserialize;

use crate::{Conditions, Issuer, NameIdPolicy, RequestedAuthnContext, Subject};

const NAME: &str = "saml2p:AuthnRequest";
const SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

/// SAML 2.0 `<saml2p:AuthnRequest>` protocol message requesting principal authentication.
///
/// # Serialization guards
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if:
///
/// - [`Self::id`] is not a valid XML `NCName`.
/// - [`Self::assertion_consumer_service_index`] is set together with
///   [`Self::assertion_consumer_service_url`] or [`Self::protocol_binding`]
///   (these attributes are mutually exclusive).
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnRequest {
    /// Unique XML identifier for this request (`ID`).
    #[serde(rename = "@ID")]
    pub id: String,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    #[serde(rename = "@Version")]
    pub version: String,
    /// UTC timestamp when the request was issued (`IssueInstant`).
    #[serde(
        rename = "@IssueInstant",
        deserialize_with = "samael_core::timing::deserialize_saml_timestamp"
    )]
    pub issue_instant: Timestamp,
    /// URI indicating the intended recipient address of this request (`Destination`).
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    #[serde(rename = "@Consent")]
    pub consent: Option<String>,
    /// Entity that generated this request (`<saml2:Issuer>`).
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the request (`<ds:Signature>`).
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    /// Optional requested subject for the resulting assertion (`<saml2:Subject>`).
    #[serde(rename = "Subject")]
    pub subject: Option<Subject>,
    /// Constraints on the subject `<saml2:NameID>` returned in the response (`<saml2p:NameIDPolicy>`).
    #[serde(rename = "NameIDPolicy")]
    pub name_id_policy: Option<NameIdPolicy>,
    /// Requested validity conditions for the resulting assertion (`<saml2:Conditions>`).
    #[serde(rename = "Conditions")]
    pub conditions: Option<Conditions>,
    /// Authentication context requirements for the identity provider (`<saml2p:RequestedAuthnContext>`).
    #[serde(rename = "RequestedAuthnContext")]
    pub requested_authn_context: Option<RequestedAuthnContext>,
    /// Whether the identity provider must actively re-authenticate the presenter (`ForceAuthn`).
    #[serde(rename = "@ForceAuthn")]
    pub force_authn: Option<bool>,
    /// Whether the identity provider must refrain from visibly interacting with the user (`IsPassive`).
    #[serde(rename = "@IsPassive")]
    pub is_passive: Option<bool>,
    /// Metadata index selecting the requester's assertion consumer service (`AssertionConsumerServiceIndex`).
    #[serde(rename = "@AssertionConsumerServiceIndex")]
    pub assertion_consumer_service_index: Option<u16>,
    /// Explicit endpoint URL where the assertion should be returned (`AssertionConsumerServiceURL`).
    #[serde(rename = "@AssertionConsumerServiceURL")]
    pub assertion_consumer_service_url: Option<String>,
    /// SAML binding URI requested for returning the protocol response (`ProtocolBinding`).
    #[serde(rename = "@ProtocolBinding")]
    pub protocol_binding: Option<String>,
    /// Metadata index selecting the requester's attribute consuming service (`AttributeConsumingServiceIndex`).
    #[serde(rename = "@AttributeConsumingServiceIndex")]
    pub attribute_consuming_service_index: Option<u16>,
    /// Human-readable name of the requesting service provider (`ProviderName`).
    #[serde(rename = "@ProviderName")]
    pub provider_name: Option<String>,
}

impl Default for AuthnRequest {
    fn default() -> Self {
        AuthnRequest {
            id: String::new(),
            version: "2.0".to_owned(),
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

impl_xml_parse!(
    AuthnRequest,
    "an `<AuthnRequest>`",
    ["AuthnRequest"],
    SAML_PROTOCOL_NS
);

impl AuthnRequest {
    /// Returns the requested subject's `<saml2:NameID>` text value, if present.
    #[must_use]
    pub fn subject_name_id(&self) -> Option<&str> {
        self.subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .map(|n| n.value.as_str())
    }

    /// Returns the `<saml2:Issuer>` text value, if present.
    #[must_use]
    pub fn issuer_value(&self) -> Option<&str> {
        self.issuer.as_ref().and_then(|iss| iss.value.as_deref())
    }

    /// Appends a DER-encoded X.509 certificate to this request's `<ds:Signature>`
    /// `<ds:KeyInfo>`, creating `<ds:KeyInfo>` if absent.
    ///
    /// Does nothing if [`Self::signature`] is `None`; a `<ds:Signature>` must already
    /// exist on the request.
    pub fn add_key_info(&mut self, cert_der: &[u8]) -> &mut Self {
        if let Some(signature) = &mut self.signature {
            signature.add_key_info(cert_der);
        }
        self
    }

    /// Writes this request (without an XML declaration), substituting `signature` for
    /// [`Self::signature`] so callers can inject a temporary signature template or omit
    /// an existing signature without cloning the request.
    #[doc(hidden)]
    pub fn write_xml_with_signature<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        signature: Option<&Signature>,
    ) -> Result<(), XmlWriteError> {
        if !is_valid_ncname(&self.id) {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnRequest ID must be a valid XML NCName",
            ));
        }
        if self.assertion_consumer_service_index.is_some()
            && (self.assertion_consumer_service_url.is_some() || self.protocol_binding.is_some())
        {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnRequest AssertionConsumerServiceIndex is mutually exclusive with AssertionConsumerServiceURL and ProtocolBinding",
            ));
        }

        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        push_xml_attr(&mut root, "ID", &self.id);
        push_xml_attr(&mut root, "Version", &self.version);
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant)?;

        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());
        push_opt_bool_attr(&mut root, "ForceAuthn", self.force_authn);
        push_opt_bool_attr(&mut root, "IsPassive", self.is_passive);
        push_opt_attr(
            &mut root,
            "ProtocolBinding",
            self.protocol_binding.as_deref(),
        );
        if let Some(assertion_consumer_service_index) = self.assertion_consumer_service_index {
            root.push_attribute((
                "AssertionConsumerServiceIndex",
                assertion_consumer_service_index.to_string().as_str(),
            ));
        }
        push_opt_attr(
            &mut root,
            "AssertionConsumerServiceURL",
            self.assertion_consumer_service_url.as_deref(),
        );
        if let Some(attribute_consuming_service_index) = self.attribute_consuming_service_index {
            root.push_attribute((
                "AttributeConsumingServiceIndex",
                attribute_consuming_service_index.to_string().as_str(),
            ));
        }
        push_opt_attr(&mut root, "ProviderName", self.provider_name.as_deref());
        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, signature)?;
        write_opt(writer, self.subject.as_ref())?;
        write_opt(writer, self.name_id_policy.as_ref())?;
        write_opt(writer, self.conditions.as_ref())?;
        write_opt(writer, self.requested_authn_context.as_ref())?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }

    /// Serializes this `AuthnRequest` to XML using `signature` in place of `self.signature`
    /// without cloning `self`.
    #[doc(hidden)]
    pub fn to_xml_with_signature(
        &self,
        signature: Option<&Signature>,
        include_decl: bool,
    ) -> Result<String, XmlWriteError> {
        struct WithSignature<'a>(&'a AuthnRequest, Option<&'a Signature>);

        impl ToXml for WithSignature<'_> {
            fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
                self.0.write_xml_with_signature(writer, self.1)
            }

            fn xml_size_hint(&self) -> usize {
                if self.1.is_some() { 4096 } else { 512 }
            }
        }

        impl ToXmlDocument for WithSignature<'_> {}

        let wrapped = WithSignature(self, signature);
        if include_decl {
            wrapped.to_xml_document()
        } else {
            wrapped.to_xml()
        }
    }
}

impl ToXml for AuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.write_xml_with_signature(writer, self.signature.as_ref())
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 512 }
    }
}

impl ToXmlDocument for AuthnRequest {}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};
    use samael_core::traits::{ParseError, assert_strict_namespaces};

    use crate::{AudienceRestriction, AuthnContextComparison, NameId, OneTimeUse};

    #[test]
    fn test_default_is_deterministic_and_v2() {
        let mut req = AuthnRequest::default();
        assert_eq!(req.version, "2.0");
        assert_eq!(req.issue_instant, Timestamp::UNIX_EPOCH);
        assert_eq!(req.subject_name_id(), None);
        assert_eq!(req.issuer_value(), None);

        let mut buf = Vec::new();
        assert!(matches!(
            req.write_xml(&mut XmlWriter::new(&mut buf)),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnRequest ID must be a valid XML NCName"
            ))
        ));
        assert!(buf.is_empty());

        req.id = "_default".to_owned();
        let xml = req.to_xml().expect("failed to serialize AuthnRequest");
        assert!(!xml.starts_with("<?xml"));
        assert!(xml.contains(r#"ID="_default""#));
        assert!(xml.contains(r#"Version="2.0""#));
        assert!(xml.contains(r#"IssueInstant="1970-01-01T00:00:00Z""#));
    }

    #[test]
    fn test_borrowing_accessors() {
        let req = AuthnRequest {
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_owned()),
                ..Default::default()
            }),
            subject: Some(Subject {
                name_id: Some(NameId::new("alice@example.com")),
                subject_confirmations: Vec::new(),
            }),
            ..Default::default()
        };

        assert_eq!(req.issuer_value(), Some("https://sp.example.com"));
        assert_eq!(req.subject_name_id(), Some("alice@example.com"));
    }

    #[test]
    fn test_authn_request_with_conditions_has_bound_namespaces() {
        let req = AuthnRequest {
            id: "_req1".to_owned(),
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_owned()),
                ..Default::default()
            }),
            subject: Some(Subject {
                name_id: Some(NameId::new("alice@example.com")),
                subject_confirmations: Vec::new(),
            }),
            name_id_policy: Some(NameIdPolicy {
                allow_create: Some(true),
                ..Default::default()
            }),
            conditions: Some(Conditions {
                audience_restrictions: vec![AudienceRestriction {
                    audiences: vec!["https://idp.example.com".to_owned()],
                }],
                one_time_use: Some(OneTimeUse {}),
                ..Default::default()
            }),
            requested_authn_context: Some(
                RequestedAuthnContext::class_ref("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")
                    .expect("non-blank class ref")
                    .with_comparison(AuthnContextComparison::Exact),
            ),
            ..Default::default()
        };

        let xml = req.to_xml().expect("failed to serialize AuthnRequest");
        assert_strict_namespaces(&xml);
        let reparsed: AuthnRequest = xml.parse().expect("failed to re-parse AuthnRequest");
        assert_eq!(reparsed, req);

        assert!(matches!(
            "<!DOCTYPE x><saml2p:AuthnRequest/>".parse::<AuthnRequest>(),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(AuthnRequest::from_xml_with_max_bytes(&xml, xml.len()).is_ok());
        assert!(matches!(
            AuthnRequest::from_xml_with_max_bytes(&xml, xml.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn test_write_xml_with_signature_and_add_key_info() {
        let mut req = AuthnRequest {
            id: "id-req-1".to_owned(),
            ..Default::default()
        };
        req.add_key_info(b"ignored-without-sig");
        assert!(req.signature.is_none());

        let sig = Signature::template(
            "id-req-1",
            b"cert-one",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );

        let mut buf = Vec::new();
        req.write_xml_with_signature(&mut XmlWriter::new(&mut buf), Some(&sig))
            .expect("write_xml_with_signature should succeed");
        let injected = String::from_utf8(buf).unwrap();
        assert_eq!(
            req.to_xml_with_signature(Some(&sig), false).unwrap(),
            injected
        );
        assert!(!injected.starts_with("<?xml"));
        assert_strict_namespaces(&injected);
        let parsed: AuthnRequest = injected.parse().unwrap();
        assert_eq!(parsed.signature.as_ref(), Some(&sig));
        assert!(req.signature.is_none());

        let doc = req.to_xml_with_signature(Some(&sig), true).unwrap();
        assert_eq!(
            doc,
            format!(r#"<?xml version="1.0" encoding="UTF-8"?>{injected}"#)
        );
        assert_eq!(doc.parse::<AuthnRequest>().unwrap().signature, Some(sig));

        req.signature = parsed.signature;
        req.add_key_info(b"cert-two");
        let certs = &req
            .signature
            .as_ref()
            .unwrap()
            .key_info
            .as_ref()
            .unwrap()
            .x509_data[0]
            .certificates;
        assert_eq!(certs.len(), 2);

        let mut stripped_buf = Vec::new();
        req.write_xml_with_signature(&mut XmlWriter::new(&mut stripped_buf), None)
            .expect("write_xml_with_signature without signature should succeed");
        let stripped = String::from_utf8(stripped_buf).unwrap();
        assert_eq!(req.to_xml_with_signature(None, false).unwrap(), stripped);
        assert!(
            stripped
                .parse::<AuthnRequest>()
                .unwrap()
                .signature
                .is_none()
        );
    }

    #[test]
    fn test_authn_request_xml_size_hint_and_strict_timestamp() {
        let mut req = AuthnRequest::default();
        assert_eq!(req.xml_size_hint(), 512);
        req.signature = Some(Signature::template(
            "_1",
            b"cert",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        ));
        assert_eq!(req.xml_size_hint(), 4096);

        assert!(matches!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00+00:00"/>"#
                .parse::<AuthnRequest>(),
            Err(ParseError::Xml(_))
        ));
    }

    #[test]
    fn test_authn_request_u16_indexes_mutual_exclusion_and_to_xml_document() {
        let indexed = AuthnRequest {
            id: "_idx".to_owned(),
            assertion_consumer_service_index: Some(u16::MAX),
            attribute_consuming_service_index: Some(42),
            ..Default::default()
        };
        let doc = indexed
            .to_xml_document()
            .expect("indexed AuthnRequest should serialize as XML document");
        assert!(doc.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert_strict_namespaces(&doc);
        assert_eq!(AuthnRequest::from_xml(&doc).unwrap(), indexed);

        // Values exceeding xs:unsignedShort (u16::MAX) fail deserialization.
        assert!(matches!(
            AuthnRequest::from_xml(
                r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_o" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" AssertionConsumerServiceIndex="65536"/>"#
            ),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            AuthnRequest::from_xml(
                r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_o" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" AttributeConsumingServiceIndex="65536"/>"#
            ),
            Err(ParseError::InvalidValue(_))
        ));

        // AssertionConsumerServiceIndex is mutually exclusive with URL and ProtocolBinding.
        for invalid in [
            AuthnRequest {
                id: "_m1".to_owned(),
                assertion_consumer_service_index: Some(0),
                assertion_consumer_service_url: Some("https://sp.example.com/acs".to_owned()),
                ..Default::default()
            },
            AuthnRequest {
                id: "_m2".to_owned(),
                assertion_consumer_service_index: Some(1),
                protocol_binding: Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".to_owned()),
                ..Default::default()
            },
            AuthnRequest {
                id: "_m3".to_owned(),
                assertion_consumer_service_index: Some(2),
                assertion_consumer_service_url: Some("https://sp.example.com/acs".to_owned()),
                protocol_binding: Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".to_owned()),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                invalid.to_xml(),
                Err(XmlWriteError::UnsupportedContent(
                    "AuthnRequest AssertionConsumerServiceIndex is mutually exclusive with AssertionConsumerServiceURL and ProtocolBinding"
                ))
            ));
        }

        // Disallowed XML 1.0 characters are rejected by XmlWriter::write_event.
        let bad_char = AuthnRequest {
            id: "_bad_char".to_owned(),
            provider_name: Some("bad\0provider".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            bad_char.to_xml(),
            Err(XmlWriteError::InvalidChar('\0'))
        ));
    }

    #[test]
    fn test_authn_request_id_ncname_write_guard() {
        let non_ncname_xml = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="123" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#
        );
        let mut parsed: AuthnRequest = non_ncname_xml
            .parse()
            .expect("non-NCName AuthnRequest ID should parse tolerantly");
        assert_eq!(parsed.id, "123");

        for bad_id in ["", "123", "a:b", "a b", "-bad"] {
            parsed.id = bad_id.to_owned();
            let mut buf = Vec::new();
            assert!(
                matches!(
                    parsed.write_xml_with_signature(&mut XmlWriter::new(&mut buf), None),
                    Err(XmlWriteError::UnsupportedContent(
                        "AuthnRequest ID must be a valid XML NCName"
                    ))
                ),
                "expected NCName rejection for AuthnRequest ID {bad_id:?}"
            );
            assert!(buf.is_empty());
        }

        parsed.id = "_123".to_owned();
        let xml = parsed
            .to_xml()
            .expect("valid NCName AuthnRequest should serialize");
        assert_strict_namespaces(&xml);
        assert_eq!(AuthnRequest::from_xml(&xml).unwrap(), parsed);
    }
}
