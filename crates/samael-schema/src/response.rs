use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::ns::SAML_PROTOCOL_NS;
use samael_core::signature::Signature;
use samael_core::traits::{
    ToXml, ToXmlDocument, XmlWriteError, XmlWriter, is_valid_ncname, push_opt_attr,
    push_timestamp_attr, push_xml_attr, write_opt,
};
use samael_core::{impl_xml_parse, impl_xml_struct_deserialize};

use crate::{Assertion, EncryptedAssertion, Issuer, Status};

const NAME: &str = "saml2p:Response";
const SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

/// SAML 2.0 `<saml2p:Response>` protocol message carrying a status and an optional assertion.
///
/// This AST represents at most one plaintext `<saml2:Assertion>` ([`Self::assertion`]) and at most
/// one `<saml2:EncryptedAssertion>` ([`Self::encrypted_assertion`]); `ServiceProvider` rejects
/// responses containing both. [`ToXml`] requires `id` (and `in_response_to`, when `Some`) to be
/// valid XML NCNames, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Response {
    /// Unique XML identifier for this response (`ID`).
    pub id: String,
    /// Identifier of the SAML request to which this response corresponds (`InResponseTo`).
    pub in_response_to: Option<String>,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    pub version: String,
    /// UTC timestamp when the response was issued (`IssueInstant`).
    pub issue_instant: Timestamp,
    /// URI indicating the intended recipient address of this response (`Destination`).
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    pub consent: Option<String>,
    /// Entity that generated this response (`<saml2:Issuer>`).
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the response (`<ds:Signature>`).
    pub signature: Option<Signature>,
    /// Processing status reported for the corresponding request (`<saml2p:Status>`, required by SAML 2.0 Core §3.2.2).
    pub status: Status,
    /// Encrypted assertion carried by this response (`<saml2:EncryptedAssertion>`).
    pub encrypted_assertion: Option<EncryptedAssertion>,
    /// Plaintext assertion carried by this response (`<saml2:Assertion>`).
    pub assertion: Option<Assertion>,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            id: String::new(),
            in_response_to: None,
            version: "2.0".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            destination: None,
            consent: None,
            issuer: None,
            signature: None,
            status: Status::default(),
            encrypted_assertion: None,
            assertion: None,
        }
    }
}

impl_xml_struct_deserialize! {
    for Response ("a Response attribute or child element", "a SAML2 Response element") {
        req {
            "@ID" => id,
            "@Version" => version,
            "@IssueInstant" => issue_instant [timestamp],
            "Status" => status,
        }
        opt {
            "@InResponseTo" => in_response_to,
            "@Destination" => destination,
            "@Consent" => consent,
            "Issuer" => issuer,
            "Signature" => signature,
            "EncryptedAssertion" => encrypted_assertion,
            "Assertion" => assertion,
        }
    }
}

impl_xml_parse!(Response, "a `<Response>`", ["Response"], SAML_PROTOCOL_NS);

impl ToXml for Response {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if !is_valid_ncname(&self.id) {
            return Err(XmlWriteError::UnsupportedContent(
                "Response ID must be a valid XML NCName",
            ));
        }
        if self
            .in_response_to
            .as_deref()
            .is_some_and(|irt| !is_valid_ncname(irt))
        {
            return Err(XmlWriteError::UnsupportedContent(
                "Response InResponseTo must be a valid XML NCName",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        push_xml_attr(&mut root, "ID", &self.id);
        push_opt_attr(&mut root, "InResponseTo", self.in_response_to.as_deref());
        push_xml_attr(&mut root, "Version", &self.version);
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant)?;
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());

        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        self.status.write_xml(writer)?;
        write_opt(writer, self.assertion.as_ref())?;
        write_opt(writer, self.encrypted_assertion.as_ref())?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        4096
    }
}

impl ToXmlDocument for Response {}

#[cfg(test)]
mod test {
    use samael_core::ns::SAML_PROTOCOL_NS;
    use samael_core::traits::{
        ParseError, ToXml, ToXmlDocument, XmlWriteError, XmlWriter, assert_strict_namespaces,
    };

    use super::Response;

    #[test]
    fn test_deserialize_serialize_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response.xml",
        ));
        let expected_response: Response =
            response_xml.parse().expect("failed to parse response.xml");
        assert_eq!(
            expected_response.id,
            "_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6"
        );
        assert_eq!(expected_response.version, "2.0");
        assert_eq!(
            expected_response
                .issuer
                .as_ref()
                .and_then(|i| i.value.as_deref()),
            Some("http://idp.example.com/metadata.php")
        );
        let assertion = expected_response
            .assertion
            .as_ref()
            .expect("Assertion missing");
        let first_attr_val = &assertion.attribute_statements[0].attributes[0].values[0];
        assert_eq!(first_attr_val.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(first_attr_val.value.as_deref(), Some("test"));

        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        assert_strict_namespaces(&serialized_response);
        assert!(
            expected_response
                .to_xml_document()
                .expect("failed to convert response to xml document")
                .starts_with("<?xml")
        );
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
        assert!(Response::from_xml_with_max_bytes(response_xml, response_xml.len()).is_ok());
        assert!(matches!(
            Response::from_xml_with_max_bytes(response_xml, response_xml.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn test_deserialize_serialize_response_with_signed_assertion() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_signed_assertion.xml",
        ));
        let expected_response: Response = response_xml
            .parse()
            .expect("failed to parse response_signed_assertion.xml");
        assert!(
            expected_response
                .assertion
                .as_ref()
                .and_then(|a| a.signature.as_ref())
                .is_some()
        );
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_deserialize_serialize_signed_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_signed.xml",
        ));
        let expected_response: Response = response_xml
            .parse()
            .expect("failed to parse response_signed.xml");
        assert!(expected_response.signature.is_some());
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_deserialize_serialize_response_encrypted_assertion() {
        let expected_response: Response = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_encrypted.xml",
        ))
        .parse()
        .expect("failed to parse response_encrypted.xml");
        assert!(expected_response.encrypted_assertion.is_some());
        assert!(expected_response.assertion.is_none());
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_response_requires_status() {
        let missing_status = r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#;
        assert!(matches!(
            Response::from_xml(missing_status),
            Err(ParseError::Xml(ref msg)) if msg.contains("missing field `Status`")
        ));
    }

    #[test]
    fn test_response_id_ncname_write_guard() {
        let non_ncname_xml = format!(
            r#"<saml2p:Response xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="123" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:Response>"#
        );
        let mut parsed: Response = non_ncname_xml
            .parse()
            .expect("non-NCName Response ID should parse tolerantly");
        assert_eq!(parsed.id, "123");

        for bad_id in ["", "123", "a:b", "a b", "-bad"] {
            parsed.id = bad_id.to_owned();
            let mut buf = Vec::new();
            assert!(
                matches!(
                    parsed.write_xml(&mut XmlWriter::new(&mut buf)),
                    Err(XmlWriteError::UnsupportedContent(
                        "Response ID must be a valid XML NCName"
                    ))
                ),
                "expected NCName rejection for Response ID {bad_id:?}"
            );
            assert!(buf.is_empty());
        }

        parsed.id = "_123".to_owned();
        let xml = parsed
            .to_xml()
            .expect("valid NCName Response should serialize");
        assert_strict_namespaces(&xml);
        assert_eq!(Response::from_xml(&xml).unwrap(), parsed);
    }

    #[test]
    fn test_default_response() {
        let mut resp = Response::default();
        assert_eq!(resp.version, "2.0");
        assert_eq!(resp.issue_instant, jiff::Timestamp::UNIX_EPOCH);
        assert_eq!(resp.status, crate::Status::default());
        assert!(matches!(
            resp.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "Response ID must be a valid XML NCName"
            ))
        ));

        resp.id = "_default".to_owned();
        let xml = resp
            .to_xml()
            .expect("default Response with ID should serialize");
        assert_strict_namespaces(&xml);
        assert_eq!(Response::from_xml(&xml).unwrap(), resp);
    }
}
