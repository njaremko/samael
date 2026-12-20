//! SAML 2.0 `Attribute` and `AttributeValue` AST types.

use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

use crate::impl_xml_struct_deserialize;
use crate::ns::{SAML_ASSERTION_NS, XML_NAMESPACE, XML_XS_NS, XML_XSI_NS, XMLNS_NAMESPACE};
use crate::traits::{
    ToXml, XmlWriteError, XmlWriter, find_disallowed_xml_char, is_valid_ncname, push_opt_attr,
    push_xml_attr, set_unique_field, trim_xml_ws, write_all, write_xml_text,
};

const ATTRIBUTE_VALUE_NAME: &str = "saml2:AttributeValue";
const ATTRIBUTE_VALUE_SCHEMA: &[(&str, &str)] = &[
    ("xmlns:saml2", SAML_ASSERTION_NS),
    ("xmlns:xs", XML_XS_NS),
    ("xmlns:xsi", XML_XSI_NS),
];

/// SAML 2.0 `<saml2:AttributeValue>` element; only simple text values are supported
/// (structured child elements fail deserialization).
///
/// Per SAML 2.0 Core §2.7.3.1.1, explicit null (`xsi:nil="true"` or `"1"`) is distinguished
/// from an empty string value (`<saml2:AttributeValue/>`): `value: None` represents an
/// explicit XML `xsi:nil="true"` null value (and serializes with `xsi:nil="true"`), while
/// `value: Some(String::new())` represents an empty text value. Non-empty text or child
/// elements inside an `xsi:nil="true"` element fail deserialization.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeValue {
    /// Optional XML Schema type annotation (`xsi:type`, e.g. `xs:string`).
    ///
    /// During deserialization, QNames resolving to `xs`, `xsi`, `saml2`, or `xml` are
    /// canonicalized to `<prefix>:<local>`, while QNames bound to custom namespaces are
    /// preserved in Clark notation (`{namespace-uri}LocalName`) so serialization can re-emit
    /// their namespace declaration losslessly.
    pub attribute_type: Option<String>,
    /// Text content of the attribute value (`Some("")` for empty), or `None` for explicit `xsi:nil="true"`.
    pub value: Option<String>,
}

impl<'de> Deserialize<'de> for AttributeValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        enum Field {
            AttributeType,
            Nil,
            Value,
            Ignore,
        }

        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: de::Deserializer<'de>,
            {
                struct FieldVisitor;
                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an AttributeValue attribute or text value")
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(match v {
                            "@xsi:type" => Field::AttributeType,
                            "@xsi:nil" => Field::Nil,
                            "$value" => Field::Value,
                            _ => Field::Ignore,
                        })
                    }
                }
                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct AttributeValueVisitor;
        impl<'de> Visitor<'de> for AttributeValueVisitor {
            type Value = AttributeValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 AttributeValue element")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut attribute_type: Option<String> = None;
                let mut is_nil = false;
                let mut text: Option<String> = None;
                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::AttributeType => {
                            set_unique_field(&mut attribute_type, &mut map, "@xsi:type")?;
                        }
                        Field::Nil => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                            is_nil = true;
                        }
                        Field::Value => {
                            set_unique_field(&mut text, &mut map, "$value")?;
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let value = if is_nil {
                    None
                } else {
                    Some(text.unwrap_or_default())
                };
                Ok(AttributeValue {
                    attribute_type,
                    value,
                })
            }
        }

        const FIELDS: &[&str] = &["@xsi:type", "@xsi:nil", "$value"];
        deserializer.deserialize_struct("AttributeValue", FIELDS, AttributeValueVisitor)
    }
}

impl ToXml for AttributeValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_VALUE_NAME);

        for &attr in ATTRIBUTE_VALUE_SCHEMA {
            root.push_attribute(attr);
        }

        if let Some(typ) = &self.attribute_type {
            if let Some(ch) = find_disallowed_xml_char(typ) {
                return Err(XmlWriteError::InvalidChar(ch));
            }
            let trimmed = trim_xml_ws(typ);
            if let Some(rest) = trimmed.strip_prefix('{') {
                let Some((uri, local)) = rest.rsplit_once('}') else {
                    return Err(XmlWriteError::UnsupportedContent(
                        "AttributeValue xsi:type must be a valid XML QName",
                    ));
                };
                if uri.is_empty() || !is_valid_ncname(local) || uri == XMLNS_NAMESPACE {
                    return Err(XmlWriteError::UnsupportedContent(
                        "AttributeValue xsi:type must have a valid namespace URI and local NCName",
                    ));
                }
                match uri {
                    XML_XS_NS => push_xml_attr(&mut root, "xsi:type", &format!("xs:{local}")),
                    XML_XSI_NS => push_xml_attr(&mut root, "xsi:type", &format!("xsi:{local}")),
                    SAML_ASSERTION_NS => {
                        push_xml_attr(&mut root, "xsi:type", &format!("saml2:{local}"));
                    }
                    XML_NAMESPACE => push_xml_attr(&mut root, "xsi:type", &format!("xml:{local}")),
                    _ => {
                        push_xml_attr(&mut root, "xmlns:t", uri);
                        push_xml_attr(&mut root, "xsi:type", &format!("t:{local}"));
                    }
                }
            } else if let Some((prefix, local)) = trimmed.split_once(':') {
                if !is_valid_ncname(prefix)
                    || !is_valid_ncname(local)
                    || !matches!(prefix, "xs" | "xsd" | "xsi" | "saml2" | "xml")
                {
                    return Err(XmlWriteError::UnsupportedContent(
                        "AttributeValue xsi:type must use a declared namespace prefix (xs, xsd, xsi, saml2, xml) or {namespace-uri}LocalName",
                    ));
                }
                if prefix == "xsd" {
                    root.push_attribute(("xmlns:xsd", XML_XS_NS));
                }
                push_xml_attr(&mut root, "xsi:type", trimmed);
            } else if is_valid_ncname(trimmed) {
                push_xml_attr(&mut root, "xsi:type", trimmed);
            } else {
                return Err(XmlWriteError::UnsupportedContent(
                    "AttributeValue xsi:type must be a valid XML QName",
                ));
            }
        }

        match &self.value {
            None => {
                root.push_attribute(("xsi:nil", "true"));
                writer.write_event(Event::Empty(root))
            }
            Some(value) if value.is_empty() => writer.write_event(Event::Empty(root)),
            Some(value) => {
                writer.write_event(Event::Start(root))?;
                write_xml_text(writer, value)?;
                writer.write_event(Event::End(BytesEnd::new(ATTRIBUTE_VALUE_NAME)))
            }
        }
    }
}

/// SAML 2.0 `<saml2:Attribute>` element carrying a named set of values.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Attribute {
    /// Optional human-readable `FriendlyName` attribute.
    pub friendly_name: Option<String>,
    /// Attribute `Name` identifier (required by SAML 2.0 Core §2.7.3.1).
    pub name: String,
    /// Optional `NameFormat` URI classifying the syntax of the `name` field.
    pub name_format: Option<String>,
    /// Child `<saml2:AttributeValue>` entries (may be empty).
    pub values: Vec<AttributeValue>,
}

impl_xml_struct_deserialize! {
    for Attribute ("an Attribute attribute or child element", "a SAML2 Attribute element") {
        req {
            "@Name" => name,
        }
        opt {
            "@FriendlyName" => friendly_name,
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
        push_xml_attr(&mut root, "Name", self.name.as_str());
        push_opt_attr(&mut root, "NameFormat", self.name_format.as_deref());
        push_opt_attr(&mut root, "FriendlyName", self.friendly_name.as_deref());

        writer.write_event(Event::Start(root))?;
        write_all(writer, &self.values)?;
        writer.write_event(Event::End(BytesEnd::new(ATTRIBUTE_NAME)))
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
            name: "attr<1>".to_owned(),
            name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_owned()),
            values: vec![
                AttributeValue {
                    attribute_type: Some("xs:string".to_owned()),
                    value: Some(r#"<script>&"'</script>"#.to_owned()),
                },
                AttributeValue {
                    attribute_type: Some("xs:string".to_owned()),
                    value: Some(String::new()),
                },
                AttributeValue {
                    attribute_type: Some("xs:string".to_owned()),
                    value: Some("   ".to_owned()),
                },
                AttributeValue {
                    attribute_type: None,
                    value: None,
                },
            ],
        };

        let xml = attr.to_xml().expect("failed to serialize Attribute");
        assert!(xml.contains(r#"xsi:type="xs:string""#));
        assert!(xml.contains(r#"xsi:nil="true""#));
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
            name: "mail".to_owned(),
            name_format: None,
            values: vec![val],
        };
        let attr_xml = attr.to_xml().expect("failed to serialize Attribute");
        assert!(attr_xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert_strict_namespaces(&attr_xml);
    }

    #[test]
    fn test_attribute_value_deserializes_xsi_type() {
        let xml = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">hello</saml:AttributeValue>"#;
        let parsed: AttributeValue = deserialize_xml(xml).expect("failed to parse AttributeValue");
        assert_eq!(parsed.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(parsed.value.as_deref(), Some("hello"));

        let custom_xs = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="http://www.w3.org/2001/XMLSchema" xsi:type="t:string">canonical</saml:AttributeValue>"#;
        let canonical: AttributeValue =
            deserialize_xml(custom_xs).expect("custom XMLSchema prefix should resolve");
        assert_eq!(canonical.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(canonical.value.as_deref(), Some("canonical"));
        assert_strict_namespaces(&canonical.to_xml().unwrap());

        let unprefixed: AttributeValue = deserialize_xml(
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" type="xs:string">plain</saml:AttributeValue>"#,
        )
        .expect("unprefixed type should be ignored");
        assert_eq!(unprefixed.attribute_type, None);
        assert_eq!(unprefixed.value.as_deref(), Some("plain"));

        let both: AttributeValue = deserialize_xml(
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" type="spoof" xsi:type="xs:integer">42</saml:AttributeValue>"#,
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
        let xsd_reparsed: AttributeValue = deserialize_xml(&xsd_xml).unwrap();
        assert_eq!(xsd_reparsed.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(xsd_reparsed.value.as_deref(), Some("world"));

        // Custom namespace xsi:type preserves its namespace binding in Clark notation and round-trips.
        let custom_ns_xml = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="urn:example:types" xsi:type="  t:Employee  ">alice</saml:AttributeValue>"#;
        let custom_ns: AttributeValue = deserialize_xml(custom_ns_xml).unwrap();
        assert_eq!(
            custom_ns.attribute_type.as_deref(),
            Some("{urn:example:types}Employee")
        );
        let custom_rt_xml = custom_ns.to_xml().unwrap();
        assert!(custom_rt_xml.contains(r#"xmlns:t="urn:example:types""#));
        assert!(custom_rt_xml.contains(r#"xsi:type="t:Employee""#));
        assert_strict_namespaces(&custom_rt_xml);
        assert_eq!(
            deserialize_xml::<AttributeValue>(&custom_rt_xml).unwrap(),
            custom_ns
        );

        // Rebound xs prefix to a non-XS namespace is not conflated with XMLSchema.
        let rebound_xs_xml = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="urn:example:not-xs" xsi:type="xs:Custom">v</saml:AttributeValue>"#;
        let rebound_xs: AttributeValue = deserialize_xml(rebound_xs_xml).unwrap();
        assert_eq!(
            rebound_xs.attribute_type.as_deref(),
            Some("{urn:example:not-xs}Custom")
        );
        let rebound_rt_xml = rebound_xs.to_xml().unwrap();
        assert_strict_namespaces(&rebound_rt_xml);
        assert_eq!(
            deserialize_xml::<AttributeValue>(&rebound_rt_xml).unwrap(),
            rebound_xs
        );

        // Whitespace around xs:* trims uniformly; malformed QNames are not rewritten to xs:*.
        let spaced_xs_xml = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="  xs:string  ">v</saml:AttributeValue>"#;
        assert_eq!(
            deserialize_xml::<AttributeValue>(spaced_xs_xml)
                .unwrap()
                .attribute_type
                .as_deref(),
            Some("xs:string")
        );
        for malformed in [
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="http://www.w3.org/2001/XMLSchema" xsi:type="t:foo:bar">v</saml:AttributeValue>"#,
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="http://www.w3.org/2001/XMLSchema" xsi:type="t:">v</saml:AttributeValue>"#,
            r#"<AttributeValue xmlns="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="foo bar">v</AttributeValue>"#,
        ] {
            let parsed: AttributeValue = deserialize_xml(malformed).unwrap();
            assert!(!parsed.attribute_type.as_deref().unwrap().starts_with("xs:"));
            assert!(matches!(
                parsed.to_xml(),
                Err(XmlWriteError::UnsupportedContent(_))
            ));
        }

        // Wire `xsi:type` starting with `{` is not an XML QName and must not collide with
        // internal `{uri}LocalName` Clark notation.
        for clark_wire in [
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="{urn:example:types}Employee">v</saml:AttributeValue>"#,
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type=" {http://www.w3.org/2001/XMLSchema}string ">v</saml:AttributeValue>"#,
        ] {
            assert!(matches!(
                deserialize_xml::<AttributeValue>(clark_wire),
                Err(crate::traits::ParseError::InvalidValue(_))
            ));
        }

        // Undeclared custom prefix on write fails explicitly instead of emitting unresolved QName.
        let undeclared = AttributeValue {
            attribute_type: Some("custom:Employee".to_owned()),
            value: Some("v".to_owned()),
        };
        assert!(matches!(
            undeclared.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));

        // Literal CR in text and TAB/LF/CR in attribute values round-trip losslessly.
        let ws_attr = Attribute {
            friendly_name: Some("a\tb\nc\rd".to_owned()),
            name: "n\t1\r\n".to_owned(),
            name_format: None,
            values: vec![AttributeValue {
                attribute_type: Some("xs:string".to_owned()),
                value: Some("a\rb\r\nc".to_owned()),
            }],
        };
        let ws_xml = ws_attr.to_xml().unwrap();
        assert_eq!(deserialize_xml::<Attribute>(&ws_xml).unwrap(), ws_attr);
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
