use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_parse;
use samael_core::ns::SAML_PROTOCOL_NS;
use samael_core::signature::Signature;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, push_timestamp_attr, write_opt,
};
use serde::Deserialize;

use crate::{Assertion, EncryptedAssertion, Issuer, Status};

const NAME: &str = "saml2p:Response";
const SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

/// SAML 2.0 `<saml2p:Response>` protocol message carrying a status and an optional assertion.
///
/// Only a single `<saml2:Assertion>` or `<saml2:EncryptedAssertion>` is supported per `Response`.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Response {
    /// Unique XML identifier for this response (`ID`).
    #[serde(rename = "@ID")]
    pub id: String,
    /// Identifier of the SAML request to which this response corresponds (`InResponseTo`).
    #[serde(rename = "@InResponseTo")]
    pub in_response_to: Option<String>,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    #[serde(rename = "@Version")]
    pub version: String,
    /// UTC timestamp when the response was issued (`IssueInstant`).
    #[serde(
        rename = "@IssueInstant",
        deserialize_with = "samael_core::timing::deserialize_saml_timestamp"
    )]
    pub issue_instant: Timestamp,
    /// URI indicating the intended recipient address of this response (`Destination`).
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    #[serde(rename = "@Consent")]
    pub consent: Option<String>,
    /// Entity that generated this response (`<saml2:Issuer>`).
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the response (`<ds:Signature>`).
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    /// Processing status reported for the corresponding request (`<saml2p:Status>`).
    #[serde(rename = "Status")]
    pub status: Option<Status>,
    /// Encrypted assertion carried by this response (`<saml2:EncryptedAssertion>`).
    #[serde(rename = "EncryptedAssertion")]
    pub encrypted_assertion: Option<EncryptedAssertion>,
    /// Plaintext assertion carried by this response (`<saml2:Assertion>`).
    #[serde(rename = "Assertion")]
    pub assertion: Option<Assertion>,
}

impl_xml_parse!(Response, "a `<Response>`", ["Response"], SAML_PROTOCOL_NS);

impl ToXml for Response {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        root.push_attribute(("ID", self.id.as_str()));
        push_opt_attr(&mut root, "InResponseTo", self.in_response_to.as_deref());
        root.push_attribute(("Version", self.version.as_str()));
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant);
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;

        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        write_opt(writer, self.status.as_ref())?;
        write_opt(writer, self.assertion.as_ref())?;
        write_opt(writer, self.encrypted_assertion.as_ref())?;

        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        4096
    }
}

#[cfg(test)]
mod test {
    use samael_core::traits::{ParseError, ToXml, assert_strict_namespaces};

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
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_encrypted.xml",
        ));
        let expected_response: Response = response_xml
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
}
