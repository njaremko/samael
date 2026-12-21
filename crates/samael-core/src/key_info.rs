//! XMLDSig `KeyInfo` and `X509Data` AST types.

use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};

use crate::impl_xml_struct_deserialize;
use crate::ns::XML_DSIG_NS;
use crate::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, write_all, write_text_elements,
};

const NAME: &str = "ds:KeyInfo";
const SCHEMA: &str = "xmlns:ds";

/// XMLDSig `<ds:KeyInfo>` element carrying keying material such as X.509 certificates.
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if `x509_data` is empty
/// or any [`X509Data`] entry has an empty certificate list.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct KeyInfo {
    /// Optional XML `Id` attribute identifying this `<ds:KeyInfo>` element.
    pub id: Option<String>,
    /// Child `<ds:X509Data>` elements.
    pub x509_data: Vec<X509Data>,
}

impl_xml_struct_deserialize! {
    for KeyInfo ("a KeyInfo attribute or child element", "an XMLDSig KeyInfo element") {
        opt {
            "@Id" => id,
        }
        vec {
            "X509Data" => x509_data,
        }
    }
}

impl ToXml for KeyInfo {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.x509_data.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "ds:KeyInfo requires at least one ds:X509Data",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute((SCHEMA, XML_DSIG_NS));
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        writer.write_event(Event::Start(root))?;
        write_all(writer, &self.x509_data)?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        self.x509_data
            .len()
            .saturating_mul(1536)
            .clamp(64, 1024 * 1024)
    }
}

const X509_DATA_NAME: &str = "ds:X509Data";

/// XMLDSig `<ds:X509Data>` element containing base64-encoded X.509 certificates.
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if `certificates` is empty.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct X509Data {
    /// Child `<ds:X509Certificate>` text contents (base64-encoded DER certificates).
    pub certificates: Vec<String>,
}

impl_xml_struct_deserialize! {
    for X509Data ("an X509Data child element", "an XMLDSig X509Data element") {
        vec {
            "X509Certificate" => certificates,
        }
    }
}

impl ToXml for X509Data {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.certificates.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "ds:X509Data requires at least one ds:X509Certificate",
            ));
        }
        writer.write_event(Event::Start(BytesStart::new(X509_DATA_NAME)))?;
        write_text_elements(writer, "ds:X509Certificate", &self.certificates)?;
        writer.write_event(Event::End(BytesEnd::new(X509_DATA_NAME)))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::traits::{assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_key_info_emits_xmlns_and_escapes_certificate() {
        let ki = KeyInfo {
            id: Some("k1".to_owned()),
            x509_data: vec![X509Data {
                certificates: vec!["CERT<>&\"'".to_owned()],
            }],
        };

        let xml = ki.to_xml().expect("failed to serialize KeyInfo");
        assert!(xml.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert!(xml.contains("CERT&lt;&gt;&amp;"));
        assert_strict_namespaces(&xml);

        let reparsed: KeyInfo = deserialize_xml(&xml).expect("failed to re-parse KeyInfo");
        assert_eq!(reparsed, ki);
    }

    #[test]
    fn test_key_info_supports_multiple_and_interleaved_x509_data() {
        let xml = r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:X509Data>
                <ds:X509SubjectName>CN=first</ds:X509SubjectName>
                <ds:X509Certificate>CERT1</ds:X509Certificate>
            </ds:X509Data>
            <ds:KeyName>ignored</ds:KeyName>
            <ds:X509Data>
                <ds:X509Certificate>CERT2</ds:X509Certificate>
                <ds:X509SubjectName>CN=second</ds:X509SubjectName>
                <ds:X509Certificate>CERT3</ds:X509Certificate>
            </ds:X509Data>
        </ds:KeyInfo>"#;
        let parsed: KeyInfo = deserialize_xml(xml).unwrap();
        assert_eq!(parsed.x509_data.len(), 2);
        assert_eq!(parsed.x509_data[0].certificates, vec!["CERT1"]);
        assert_eq!(parsed.x509_data[1].certificates, vec!["CERT2", "CERT3"]);

        let serialized = parsed.to_xml().unwrap();
        assert_eq!(serialized.matches("<ds:X509Data>").count(), 2);
        let reparsed: KeyInfo = deserialize_xml(&serialized).unwrap();
        assert_eq!(reparsed, parsed);

        let empty: KeyInfo =
            deserialize_xml(r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#)
                .unwrap();
        assert!(empty.x509_data.is_empty());
        assert!(matches!(
            empty.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
        let empty_x509: X509Data =
            deserialize_xml(r#"<ds:X509Data xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#)
                .unwrap();
        assert!(empty_x509.certificates.is_empty());
        assert!(matches!(
            empty_x509.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
    }

    #[test]
    fn test_key_info_xml_size_hint() {
        assert_eq!(KeyInfo::default().xml_size_hint(), 64);
        assert_eq!(
            KeyInfo {
                id: None,
                x509_data: vec![X509Data::default()],
            }
            .xml_size_hint(),
            1536
        );
        assert_eq!(
            KeyInfo {
                id: None,
                x509_data: vec![X509Data::default(); 682],
            }
            .xml_size_hint(),
            1_047_552
        );
        assert_eq!(
            KeyInfo {
                id: None,
                x509_data: vec![X509Data::default(); 683],
            }
            .xml_size_hint(),
            1_048_576
        );
    }
}
