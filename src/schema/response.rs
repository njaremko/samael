use crate::crypto::SAML_PROTOCOL_NS;
use crate::schema::{Assertion, EncryptedAssertion, Issuer, Status};
use crate::signature::Signature;
use crate::traits::{deserialize_xml, format_timestamp, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;
use std::str::FromStr;

const NAME: &str = "saml2p:Response";
const SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Response {
    #[serde(rename = "@ID")]
    pub id: String,
    #[serde(rename = "@InResponseTo")]
    pub in_response_to: Option<String>,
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
    #[serde(rename = "Status")]
    pub status: Option<Status>,
    #[serde(rename = "EncryptedAssertion")]
    pub encrypted_assertion: Option<EncryptedAssertion>,
    #[serde(rename = "Assertion")]
    pub assertion: Option<Assertion>,
}

impl FromStr for Response {
    type Err = quick_xml::DeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        deserialize_xml(s)
    }
}

impl ToXml for Response {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        root.push_attribute(("ID", self.id.as_str()));
        if let Some(resp_to) = &self.in_response_to {
            root.push_attribute(("InResponseTo", resp_to.as_str()));
        }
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

        writer.write_event(Event::Start(root))?;

        if let Some(issuer) = &self.issuer {
            issuer.write_xml(writer)?;
        }
        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        if let Some(status) = &self.status {
            status.write_xml(writer)?;
        }

        if let Some(assertion) = &self.assertion {
            assertion.write_xml(writer)?;
        }

        if let Some(encrypted_assertion) = &self.encrypted_assertion {
            encrypted_assertion.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::Response;
    use crate::traits::ToXml;

    #[test]
    fn test_deserialize_serialize_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response.xml",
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
        let first_attr_val =
            &assertion.attribute_statements.as_ref().unwrap()[0].attributes[0].values[0];
        assert_eq!(first_attr_val.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(first_attr_val.value.as_deref(), Some("test"));

        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        crate::traits::assert_strict_namespaces(&serialized_response);
        assert!(expected_response
            .to_xml_document()
            .expect("failed to convert response to xml document")
            .starts_with("<?xml"));
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_deserialize_serialize_response_with_signed_assertion() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response_signed_assertion.xml",
        ));
        let expected_response: Response = response_xml
            .parse()
            .expect("failed to parse response_signed_assertion.xml");
        assert!(expected_response
            .assertion
            .as_ref()
            .and_then(|a| a.signature.as_ref())
            .is_some());
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        crate::traits::assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_deserialize_serialize_signed_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response_signed.xml",
        ));
        let expected_response: Response = response_xml
            .parse()
            .expect("failed to parse response_signed.xml");
        assert!(expected_response.signature.is_some());
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        crate::traits::assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_deserialize_serialize_response_encrypted_assertion() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response_encrypted.xml",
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
        crate::traits::assert_strict_namespaces(&serialized_response);
        let actual_response: Response = serialized_response
            .parse()
            .expect("failed to re-parse response");

        assert_eq!(expected_response, actual_response);
    }
}
