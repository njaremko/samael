//! SAML 2.0 `Attribute` and `AttributeValue` AST types.

use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use serde::Deserialize;

use crate::impl_xml_struct_deserialize;
use crate::ns::{SAML_ASSERTION_NS, XML_XS_NS, XML_XSI_NS};
use crate::traits::{ToXml, XmlWriteError, XmlWriter, push_opt_attr, write_all};

const ATTRIBUTE_VALUE_NAME: &str = "saml2:AttributeValue";
const ATTRIBUTE_VALUE_SCHEMA: &[(&str, &str)] = &[
    ("xmlns:saml2", SAML_ASSERTION_NS),
    ("xmlns:xs", XML_XS_NS),
    ("xmlns:xsi", XML_XSI_NS),
];

/// SAML 2.0 `<saml2:AttributeValue>` element; only simple text values are supported
/// (structured child elements fail deserialization). `xsi:nil="true"` (or `"1"`) rejects
/// any non-empty text or child elements, and an empty `<AttributeValue xsi:nil="true"/>`
/// yields `value: None`.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeValue {
    /// Optional XML Schema type annotation (`xsi:type`, e.g. `xs:string`).
    #[serde(rename = "@xsi:type")]
    pub attribute_type: Option<String>,
    /// Text content of the attribute value, or `None` when empty, XML-whitespace-only, or nil.
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl ToXml for AttributeValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut root = BytesStart::new(ATTRIBUTE_VALUE_NAME);

        for &attr in ATTRIBUTE_VALUE_SCHEMA {
            root.push_attribute(attr);
        }

        if let Some(typ) = &self.attribute_type {
            if typ.starts_with("xsd:") {
                root.push_attribute(("xmlns:xsd", XML_XS_NS));
            }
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

/// SAML 2.0 `<saml2:Attribute>` element carrying a named set of values.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Attribute {
    /// Optional human-readable `FriendlyName` attribute.
    pub friendly_name: Option<String>,
    /// Attribute `Name` identifier (required by SAML 2.0 Core §2.7.3.1 when serialized).
    pub name: Option<String>,
    /// Optional `NameFormat` URI classifying the syntax of the `name` field.
    pub name_format: Option<String>,
    /// Child `<saml2:AttributeValue>` entries (may be empty).
    pub values: Vec<AttributeValue>,
}

impl_xml_struct_deserialize! {
    for Attribute ("an Attribute attribute or child element", "a SAML2 Attribute element") {
        opt {
            "@FriendlyName" => friendly_name,
            "@Name" => name,
            "@NameFormat" => name_format,
        }
        vec {
            "AttributeValue" => values,
        }
    }
}

const ATTRIBUTE_NAME: &str = "saml2:Attribute";

impl ToXml for Attribute {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));
        push_opt_attr(&mut root, "Name", self.name.as_deref());
        push_opt_attr(&mut root, "NameFormat", self.name_format.as_deref());
        push_opt_attr(&mut root, "FriendlyName", self.friendly_name.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;
        write_all(writer, &self.values)?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(ATTRIBUTE_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::traits::{assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_attribute_value_round_trip_and_escaping() {
        let attr = Attribute {
            friendly_name: Some(r#"A & "B""#.to_owned()),
            name: Some("attr<1>".to_owned()),
            name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_owned()),
            values: vec![
                AttributeValue {
                    attribute_type: Some("xs:string".to_owned()),
                    value: Some(r#"<script>&"'</script>"#.to_owned()),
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

        let reparsed: Attribute = deserialize_xml(&xml).expect("failed to re-parse Attribute");
        assert_eq!(reparsed, attr);
    }

    #[test]
    fn test_attribute_and_value_declare_saml2_namespace() {
        let val = AttributeValue {
            attribute_type: Some("xs:string".to_owned()),
            value: Some("hello".to_owned()),
        };
        let val_xml = val.to_xml().expect("failed to serialize AttributeValue");
        assert!(val_xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert_strict_namespaces(&val_xml);

        let attr = Attribute {
            friendly_name: None,
            name: Some("mail".to_owned()),
            name_format: None,
            values: vec![val],
        };
        let attr_xml = attr.to_xml().expect("failed to serialize Attribute");
        assert!(attr_xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert_strict_namespaces(&attr_xml);
    }

    #[test]
    fn test_attribute_value_deserializes_xsi_type() {
        let xml = r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">hello</saml:AttributeValue>"#;
        let parsed: AttributeValue = deserialize_xml(xml).expect("failed to parse AttributeValue");
        assert_eq!(parsed.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(parsed.value.as_deref(), Some("hello"));

        let unprefixed: AttributeValue =
            deserialize_xml(r#"<saml:AttributeValue type="xs:string">plain</saml:AttributeValue>"#)
                .expect("unprefixed type should be ignored");
        assert_eq!(unprefixed.attribute_type, None);
        assert_eq!(unprefixed.value.as_deref(), Some("plain"));

        let both: AttributeValue = deserialize_xml(
            r#"<saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" type="spoof" xsi:type="xs:integer">42</saml:AttributeValue>"#,
        )
        .expect("unprefixed type and xsi:type together should succeed");
        assert_eq!(both.attribute_type.as_deref(), Some("xs:integer"));
        assert_eq!(both.value.as_deref(), Some("42"));

        let xsd_val = AttributeValue {
            attribute_type: Some("xsd:string".to_owned()),
            value: Some("world".to_owned()),
        };
        let xsd_xml = xsd_val.to_xml().expect("failed to serialize xsd value");
        assert!(xsd_xml.contains(r#"xmlns:xsd="http://www.w3.org/2001/XMLSchema""#));
        assert!(xsd_xml.contains(r#"xsi:type="xsd:string""#));
        assert_strict_namespaces(&xsd_xml);
    }

    #[test]
    fn test_attribute_interleaved_values() {
        let xml = r#"<saml2:Attribute xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:ext" Name="role">
            <saml2:AttributeValue>a</saml2:AttributeValue>
            <ext:Ignored/>
            <saml2:AttributeValue>b</saml2:AttributeValue>
        </saml2:Attribute>"#;
        let parsed: Attribute = deserialize_xml(xml).unwrap();
        assert_eq!(parsed.values.len(), 2);
        assert_eq!(parsed.values[0].value.as_deref(), Some("a"));
        assert_eq!(parsed.values[1].value.as_deref(), Some("b"));
    }
}
