use crate::crypto::SAML_ASSERTION_NS;
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const ATTRIBUTE_VALUE_NAME: &str = "saml2:AttributeValue";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeValue {
    #[serde(rename = "@type")]
    pub attribute_type: Option<String>,
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl AttributeValue {
    fn schema() -> &'static [(&'static str, &'static str)] {
        &[
            ("xmlns:saml2", SAML_ASSERTION_NS),
            ("xmlns:xs", "http://www.w3.org/2001/XMLSchema"),
            ("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"),
        ]
    }
}

impl ToXml for AttributeValue {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_VALUE_NAME);

        for &attr in AttributeValue::schema() {
            root.push_attribute(attr);
        }

        if let Some(typ) = &self.attribute_type {
            root.push_attribute(("xsi:type", typ.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(value) = &self.value {
            writer.write_event(Event::Text(BytesText::new(value)))?;
        }

        writer.write_event(Event::End(BytesEnd::new(ATTRIBUTE_VALUE_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Attribute {
    #[serde(rename = "@FriendlyName")]
    pub friendly_name: Option<String>,
    #[serde(rename = "@Name")]
    pub name: Option<String>,
    #[serde(rename = "@NameFormat")]
    pub name_format: Option<String>,
    #[serde(rename = "AttributeValue", default)]
    pub values: Vec<AttributeValue>,
}

impl Attribute {
    fn name() -> &'static str {
        "saml2:Attribute"
    }
}

impl ToXml for Attribute {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(Attribute::name());
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        if let Some(name) = &self.name {
            root.push_attribute(("Name", name.as_str()));
        }

        if let Some(format) = &self.name_format {
            root.push_attribute(("NameFormat", format.as_str()));
        }

        if let Some(name) = &self.friendly_name {
            root.push_attribute(("FriendlyName", name.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        for val in &self.values {
            val.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(Attribute::name())))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_attribute_value_round_trip_and_escaping() {
        let attr = Attribute {
            friendly_name: Some(r#"A & "B""#.to_string()),
            name: Some("attr<1>".to_string()),
            name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_string()),
            values: vec![
                AttributeValue {
                    attribute_type: Some("xs:string".to_string()),
                    value: Some(r#"<script>&"'</script>"#.to_string()),
                },
                AttributeValue {
                    attribute_type: None,
                    value: None,
                },
            ],
        };

        let xml = attr.to_xml().expect("failed to serialize Attribute");
        assert!(xml.contains(r#"xsi:type="xs:string""#));
        assert!(!xml.contains("<script>"));
        assert!(xml.contains("&lt;script&gt;"));

        let reparsed: Attribute =
            quick_xml::de::from_str(&xml).expect("failed to re-parse Attribute");
        assert_eq!(reparsed, attr);
    }

    #[test]
    fn test_attribute_and_value_declare_saml2_namespace() {
        let val = AttributeValue {
            attribute_type: Some("xs:string".to_string()),
            value: Some("hello".to_string()),
        };
        let val_xml = val.to_xml().expect("failed to serialize AttributeValue");
        assert!(val_xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        crate::traits::assert_strict_namespaces(&val_xml);

        let attr = Attribute {
            friendly_name: None,
            name: Some("mail".to_string()),
            name_format: None,
            values: vec![val],
        };
        let attr_xml = attr.to_xml().expect("failed to serialize Attribute");
        assert!(attr_xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        crate::traits::assert_strict_namespaces(&attr_xml);
    }

    #[test]
    fn test_attribute_value_deserializes_xsi_type() {
        let xml = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">hello</saml:AttributeValue>"#;
        let parsed: AttributeValue =
            quick_xml::de::from_str(xml).expect("failed to parse AttributeValue");
        assert_eq!(parsed.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(parsed.value.as_deref(), Some("hello"));
    }
}
