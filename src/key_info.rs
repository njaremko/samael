use crate::crypto::XML_DSIG_NS;
use crate::schema::EncryptedKey;
use crate::traits::{write_text_element, ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "ds:KeyInfo";
const SCHEMA: &str = "xmlns:ds";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct KeyInfo {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "X509Data")]
    pub x509_data: Option<X509Data>,
}

impl ToXml for KeyInfo {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute((SCHEMA, XML_DSIG_NS));
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        writer.write_event(Event::Start(root))?;

        if let Some(x509_data) = &self.x509_data {
            x509_data.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const X509_DATA_NAME: &str = "ds:X509Data";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct X509Data {
    #[serde(rename = "X509Certificate", default)]
    pub certificates: Vec<String>,
}

impl ToXml for X509Data {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(X509_DATA_NAME)))?;

        for certificate in &self.certificates {
            write_text_element(writer, "ds:X509Certificate", certificate)?;
        }

        writer.write_event(Event::End(BytesEnd::new(X509_DATA_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedKeyInfo {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(default, rename = "@xmlns:ds", alias = "@xmlns:dsig")]
    pub ds: Option<String>,
    #[serde(rename = "EncryptedKey")]
    pub encrypted_key: Option<EncryptedKey>,
    #[serde(rename = "RetrievalMethod")]
    pub retrieval_method: Option<RetrievalMethod>,
}

const RETRIEVAL_METHOD_NAME: &str = "ds:RetrievalMethod";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RetrievalMethod {
    #[serde(rename = "@URI")]
    pub uri: String,
}

impl ToXml for RetrievalMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(RETRIEVAL_METHOD_NAME);
        root.push_attribute(("URI", self.uri.as_str()));
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(RETRIEVAL_METHOD_NAME)))?;
        Ok(())
    }
}

impl ToXml for EncryptedKeyInfo {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        root.push_attribute((SCHEMA, self.ds.as_deref().unwrap_or(XML_DSIG_NS)));

        writer.write_event(Event::Start(root))?;
        if let Some(encrypted_key) = &self.encrypted_key {
            encrypted_key.write_xml(writer)?;
        }
        if let Some(retrieval_method) = &self.retrieval_method {
            retrieval_method.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_key_info_emits_xmlns_and_escapes_certificate() {
        let ki = KeyInfo {
            id: Some("k1".to_string()),
            x509_data: Some(X509Data {
                certificates: vec!["CERT<>&\"'".to_string()],
            }),
        };

        let xml = ki.to_xml().expect("failed to serialize KeyInfo");
        assert!(xml.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert!(xml.contains("CERT&lt;&gt;&amp;"));

        let reparsed: KeyInfo = quick_xml::de::from_str(&xml).expect("failed to re-parse KeyInfo");
        assert_eq!(reparsed, ki);
    }

    #[test]
    fn test_encrypted_key_info_inherited_and_explicit_namespaces() {
        let inherited = r##"<ds:KeyInfo><ds:RetrievalMethod URI="#key1"/></ds:KeyInfo>"##;
        let parsed: EncryptedKeyInfo =
            quick_xml::de::from_str(inherited).expect("failed to parse inherited KeyInfo");
        assert_eq!(parsed.ds, None);
        assert_eq!(
            parsed.retrieval_method.as_ref().map(|r| r.uri.as_str()),
            Some("#key1")
        );

        let serialized = parsed
            .to_xml()
            .expect("failed to serialize EncryptedKeyInfo");
        assert!(serialized.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));

        let reparsed: EncryptedKeyInfo =
            quick_xml::de::from_str(&serialized).expect("failed to re-parse EncryptedKeyInfo");
        assert_eq!(reparsed.ds.as_deref(), Some(XML_DSIG_NS));
        assert_eq!(reparsed.retrieval_method, parsed.retrieval_method);

        let dsig = r##"<dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><dsig:RetrievalMethod URI="#key2"/></dsig:KeyInfo>"##;
        let parsed_dsig: EncryptedKeyInfo =
            quick_xml::de::from_str(dsig).expect("failed to parse dsig KeyInfo");
        assert_eq!(parsed_dsig.ds.as_deref(), Some(XML_DSIG_NS));
    }
}
