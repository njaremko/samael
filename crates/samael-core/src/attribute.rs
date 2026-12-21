//! SAML 2.0 `Attribute` and `AttributeValue` AST types.

use std::borrow::Cow;
use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

use crate::impl_xml_struct_deserialize;
use crate::ns::{
    ATTRNAME_FORMAT_BASIC, SAML_ASSERTION_NS, XML_NAMESPACE, XML_XS_NS, XML_XSI_NS, XMLNS_NAMESPACE,
};
use crate::traits::{
    ToXml, XmlWriteError, XmlWriter, find_disallowed_xml_char, is_valid_ncname, is_valid_xml_name,
    push_opt_attr, push_xml_attr, set_unique_field, trim_xml_ws, write_all, write_xml_text,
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
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if `attribute_type` (or `value` when
/// `attribute_type` is `xs:QName`/`xsd:QName`) is not a valid XML QName or uses a prefix other
/// than `xs`, `xsd`, `xsi`, `saml2`, or `xml`; represent custom-namespace QNames in Clark notation
/// (`{namespace-uri}LocalName`). Because deserialization preserves unbound custom prefixes on
/// `xsi:type` verbatim, such parsed values cannot be re-serialized unless converted to Clark
/// notation.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeValue {
    /// Optional XML Schema type annotation (`xsi:type`, e.g. `xs:string`).
    ///
    /// During deserialization, QNames resolving to `xs`, `xsi`, `saml2`, or `xml` are
    /// canonicalized to `<prefix>:<local>`, while QNames bound to custom namespaces are
    /// preserved in Clark notation (`{namespace-uri}LocalName`) so serialization can re-emit
    /// their namespace declaration losslessly. Unbound prefixes on `xsi:type` are preserved
    /// as written because Exclusive C14N strips namespace declarations that are not visibly
    /// utilized in element or attribute names (such as `xmlns:xs` on `xsi:type="xs:string"` or
    /// `xsi:type="xs:QName"`).
    pub attribute_type: Option<String>,
    /// Text content (`Some("")` for empty), or `None` for explicit `xsi:nil="true"`.
    ///
    /// For `xsi:type="xs:QName"` (or `xsd:QName`), deserialization resolves text like
    /// [`Self::attribute_type`]: `xs:`, `xsi:`, `saml2:`, or `xml:` for known namespaces and
    /// `{namespace-uri}LocalName` for custom ones, rejecting unbound nonempty prefixes.
    /// Serialization re-emits the namespace binding losslessly.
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

enum QNameField {
    Type,
    Value,
}

fn wire_qname<'a>(
    root: &mut BytesStart<'_>,
    raw: &'a str,
    field: QNameField,
) -> Result<Cow<'a, str>, XmlWriteError> {
    if let Some(ch) = find_disallowed_xml_char(raw) {
        return Err(XmlWriteError::InvalidChar(ch));
    }
    let invalid = |type_error| {
        XmlWriteError::UnsupportedContent(match field {
            QNameField::Type => type_error,
            QNameField::Value => {
                "AttributeValue with xsi:type=\"xs:QName\" must use a valid XML QName \
                 with a declared prefix or {namespace-uri}LocalName"
            }
        })
    };
    let trimmed = trim_xml_ws(raw);
    if let Some(rest) = trimmed.strip_prefix('{') {
        let Some((uri, local)) = rest.rsplit_once('}') else {
            return Err(invalid("AttributeValue xsi:type must be a valid XML QName"));
        };
        if uri.is_empty() || !is_valid_ncname(local) || uri == XMLNS_NAMESPACE {
            return Err(invalid(
                "AttributeValue xsi:type must have a valid namespace URI and local NCName",
            ));
        }
        let prefix = match uri {
            XML_XS_NS => "xs",
            XML_XSI_NS => "xsi",
            SAML_ASSERTION_NS => "saml2",
            XML_NAMESPACE => "xml",
            _ => {
                let (declaration, prefix) = match field {
                    QNameField::Type => ("xmlns:t", "t"),
                    QNameField::Value => ("xmlns:v", "v"),
                };
                push_xml_attr(root, declaration, uri);
                prefix
            }
        };
        return Ok(Cow::Owned(format!("{prefix}:{local}")));
    }
    if let Some((prefix, local)) = trimmed.split_once(':') {
        if !is_valid_ncname(prefix)
            || !is_valid_ncname(local)
            || !matches!(prefix, "xs" | "xsd" | "xsi" | "saml2" | "xml")
        {
            return Err(invalid(
                "AttributeValue xsi:type must use a declared namespace prefix \
                 (xs, xsd, xsi, saml2, xml) or {namespace-uri}LocalName",
            ));
        }
    } else if !is_valid_ncname(trimmed) {
        return Err(invalid("AttributeValue xsi:type must be a valid XML QName"));
    }
    Ok(Cow::Borrowed(trimmed))
}

impl ToXml for AttributeValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_VALUE_NAME);
        for &attr in ATTRIBUTE_VALUE_SCHEMA {
            root.push_attribute(attr);
        }

        let mut is_xs_qname = false;
        let mut xsd_declared = false;
        if let Some(typ) = &self.attribute_type {
            let typ = wire_qname(&mut root, typ, QNameField::Type)?;
            is_xs_qname = matches!(typ.as_ref(), "xs:QName" | "xsd:QName");
            if typ.starts_with("xsd:") {
                root.push_attribute(("xmlns:xsd", XML_XS_NS));
                xsd_declared = true;
            }
            push_xml_attr(&mut root, "xsi:type", &typ);
        }

        let Some(value) = &self.value else {
            root.push_attribute(("xsi:nil", "true"));
            return writer.write_event(Event::Empty(root));
        };
        let value = if is_xs_qname {
            let name = wire_qname(&mut root, value, QNameField::Value)?;
            if !xsd_declared && name.starts_with("xsd:") {
                root.push_attribute(("xmlns:xsd", XML_XS_NS));
            }
            name
        } else {
            Cow::Borrowed(value.as_str())
        };
        if value.is_empty() {
            return writer.write_event(Event::Empty(root));
        }
        writer.write_event(Event::Start(root))?;
        write_xml_text(writer, &value)?;
        writer.write_event(Event::End(BytesEnd::new(ATTRIBUTE_VALUE_NAME)))
    }
}

/// SAML 2.0 `<saml2:Attribute>` element carrying a named set of values.
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when `name_format` is the SAML 2.0
/// basic format (`urn:oasis:names:tc:SAML:2.0:attrname-format:basic`) and `name` is not a valid
/// XML `Name`.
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
        if self.name_format.as_deref().map(trim_xml_ws) == Some(ATTRNAME_FORMAT_BASIC)
            && !is_valid_xml_name(&self.name)
        {
            return Err(XmlWriteError::UnsupportedContent(
                "basic-format Attribute Name must be a valid XML Name",
            ));
        }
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
    use crate::traits::{ParseError, assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_attribute_value_round_trip_and_escaping() {
        let attr = Attribute {
            friendly_name: Some(r#"A & "B's""#.to_owned()),
            name: "attr<1>".to_owned(),
            name_format: None,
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
        assert!(xml.contains(r#"FriendlyName="A &amp; &quot;B's&quot;""#));
        assert!(!xml.contains("<script>"));
        assert!(xml.contains("&lt;script&gt;"));

        let reparsed: Attribute = deserialize_xml(&xml).expect("failed to re-parse Attribute");
        assert_eq!(reparsed, attr);
    }

    #[test]
    fn basic_attribute_requires_xml_name_before_writing() {
        let padded = format!(" \t{ATTRNAME_FORMAT_BASIC}\r\n");
        for format in [ATTRNAME_FORMAT_BASIC, &padded] {
            for name in ["1bad", "attr<1>"] {
                let attr = Attribute {
                    name: name.to_owned(),
                    name_format: Some(format.to_owned()),
                    ..Attribute::default()
                };
                let mut bytes = Vec::new();
                assert!(matches!(
                    attr.to_writer(&mut bytes),
                    Err(XmlWriteError::UnsupportedContent(
                        "basic-format Attribute Name must be a valid XML Name"
                    ))
                ));
                assert!(bytes.is_empty());
            }
        }
        for (name, format) in [
            ("mail", Some(ATTRNAME_FORMAT_BASIC)),
            ("a:b", Some(ATTRNAME_FORMAT_BASIC)),
            ("attr<1>", None),
            ("attr<1>", Some("urn:example:custom")),
        ] {
            let attr = Attribute {
                name: name.to_owned(),
                name_format: format.map(str::to_owned),
                ..Attribute::default()
            };
            let xml = attr.to_xml().unwrap();
            assert_eq!(deserialize_xml::<Attribute>(&xml).unwrap(), attr);
        }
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
        let xml = r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string">hello</saml:AttributeValue>"#;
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
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" type="spoof" xsi:type="xs:integer">42</saml:AttributeValue>"#,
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
    fn attribute_value_rejects_unbound_qname_text_and_tolerates_c14n_xsi_type() {
        let xml = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xmlns:xs="{XML_XS_NS}"
                xsi:type="xs:QName">xsd:Employee</AttributeValue>"#
        );
        assert!(matches!(
            deserialize_xml::<AttributeValue>(&xml),
            Err(ParseError::InvalidValue(msg))
                if msg == "unbound namespace prefix in AttributeValue QName"
        ));
        // Exclusive C14N strips `xmlns:xs` when `xs` only appears inside `xsi:type="xs:string"`.
        let c14n_xml = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:type="xs:string">alice</AttributeValue>"#
        );
        let parsed: AttributeValue = deserialize_xml(&c14n_xml).unwrap();
        assert_eq!(parsed.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(parsed.value.as_deref(), Some("alice"));
        // Exclusive C14N strips `xmlns:xs` from signed `xs:QName` attributes too; unprefixed text,
        // `xsi:nil="true"`, and text prefixes still in scope all parse and round-trip losslessly.
        let c14n_qname_unprefixed = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:type="xs:QName">Employee</AttributeValue>"#
        );
        let parsed_unprefixed: AttributeValue = deserialize_xml(&c14n_qname_unprefixed).unwrap();
        assert_eq!(
            parsed_unprefixed.attribute_type.as_deref(),
            Some("xs:QName")
        );
        assert_eq!(parsed_unprefixed.value.as_deref(), Some("Employee"));
        assert_eq!(
            deserialize_xml::<AttributeValue>(&parsed_unprefixed.to_xml().unwrap()).unwrap(),
            parsed_unprefixed
        );

        let c14n_qname_nil = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:type="xs:QName" xsi:nil="true"/>"#
        );
        let parsed_nil: AttributeValue = deserialize_xml(&c14n_qname_nil).unwrap();
        assert_eq!(parsed_nil.attribute_type.as_deref(), Some("xs:QName"));
        assert_eq!(parsed_nil.value, None);
        assert_eq!(
            deserialize_xml::<AttributeValue>(&parsed_nil.to_xml().unwrap()).unwrap(),
            parsed_nil
        );

        // Unbound `xsi:type="xs:QName"` / `xsd:QName` resolves text in scope so `xsd:Role` bound
        // to `urn:staff` keeps its custom namespace rather than being rebound to XML Schema,
        // while unbound text prefixes fail closed.
        for (decl, typ, text) in [
            (r#"xmlns:xsd="urn:staff""#, "xs:QName", "xsd:Role"),
            (r#"xmlns:xs="urn:staff""#, "xsd:QName", "xs:Role"),
        ] {
            let xml = format!(
                r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" {decl} xsi:type="{typ}">{text}</AttributeValue>"#
            );
            let parsed: AttributeValue = deserialize_xml(&xml).unwrap();
            assert_eq!(parsed.attribute_type.as_deref(), Some(typ));
            assert_eq!(parsed.value.as_deref(), Some("{urn:staff}Role"));
            let wire = parsed.to_xml().unwrap();
            assert!(wire.contains(r#"xmlns:v="urn:staff""#));
            assert!(wire.contains(">v:Role<"));
            assert_strict_namespaces(&wire);
            let reparsed: AttributeValue = deserialize_xml(&wire).unwrap();
            assert_eq!(reparsed.attribute_type.as_deref(), Some("xs:QName"));
            assert_eq!(reparsed.value.as_deref(), Some("{urn:staff}Role"));
        }
        let unbound_both = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:type="xs:QName">xsd:Role</AttributeValue>"#
        );
        assert!(matches!(
            deserialize_xml::<AttributeValue>(&unbound_both),
            Err(ParseError::InvalidValue(msg))
                if msg == "unbound namespace prefix in AttributeValue QName"
        ));
        // When `xsd` is explicitly bound to a custom namespace, `xsi:type="xsd:QName"` resolves
        // to Clark notation rather than XML Schema QName and preserves text verbatim.
        let custom_qname_type = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xmlns:xsd="urn:staff" xsi:type="xsd:QName">xsd:Role</AttributeValue>"#
        );
        let parsed_custom: AttributeValue = deserialize_xml(&custom_qname_type).unwrap();
        assert_eq!(
            parsed_custom.attribute_type.as_deref(),
            Some("{urn:staff}QName")
        );
        assert_eq!(parsed_custom.value.as_deref(), Some("xsd:Role"));
        assert_eq!(
            deserialize_xml::<AttributeValue>(&parsed_custom.to_xml().unwrap()).unwrap(),
            parsed_custom
        );
    }

    #[test]
    fn only_attribute_value_resolves_xsi_type() {
        let xml = format!(
            r#"<Attribute Name="role" xmlns:xsi="{XML_XSI_NS}" xsi:type="example:Custom">
                <AttributeValue xsi:type=" Employee ">alice</AttributeValue>
            </Attribute>"#
        );
        let attr: Attribute = deserialize_xml(&xml).unwrap();
        assert_eq!(attr.values[0].attribute_type.as_deref(), Some("Employee"));
    }

    #[test]
    fn qname_namespace_apostrophes_round_trip_without_expansion() {
        let uri = format!("https://example.org/{}", "'".repeat(350));
        let xml = format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xmlns:xs="{XML_XS_NS}"
                xmlns:t="{uri}" xsi:type="xs:QName">t:Employee</AttributeValue>"#
        );
        let value: AttributeValue = deserialize_xml(&xml).unwrap();
        let wire = value.to_xml().unwrap();
        assert!(!wire.contains("&apos;"));
        assert!(wire.contains(&uri));
        assert_eq!(deserialize_xml::<AttributeValue>(&wire).unwrap(), value);
    }

    #[test]
    fn qname_text_uses_attribute_value_namespace_scope() {
        let xml = format!(
            r#"<s:Attribute xmlns:s="{SAML_ASSERTION_NS}" xmlns:i="{XML_XSI_NS}"
                xmlns:schema="{XML_XS_NS}" xmlns:t="urn:outer" Name="role">
                <s:AttributeValue i:type="schema:QName" xmlns:t="urn:inner">
                    t:Employee
                </s:AttributeValue>
                <s:AttributeValue i:type="schema:QName" xmlns:t="urn:a&amp;b">
                    t&#58;Em<![CDATA[ployee]]>
                </s:AttributeValue>
                <s:AttributeValue i:type="schema:QName">t:Employee</s:AttributeValue>
                <s:AttributeValue i:type="schema:QName" xmlns="urn:default">
                    Employee
                </s:AttributeValue>
                <s:AttributeValue i:type="QName" xmlns="{XML_XS_NS}">string</s:AttributeValue>
                <s:AttributeValue i:type="schema:string"> t:Employee </s:AttributeValue>
            </s:Attribute>"#
        );
        let attr: Attribute = deserialize_xml(&xml).unwrap();
        assert_eq!(
            attr.values
                .iter()
                .map(|v| v.value.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("{urn:inner}Employee"),
                Some("{urn:a&b}Employee"),
                Some("{urn:outer}Employee"),
                Some("{urn:default}Employee"),
                Some("xs:string"),
                Some(" t:Employee "),
            ]
        );
        let wire = attr.to_xml().unwrap();
        assert!(wire.contains(r#"xmlns:v="urn:a&amp;b">v:Employee<"#));
        assert_strict_namespaces(&wire);
        assert_eq!(deserialize_xml::<Attribute>(&wire).unwrap(), attr);
    }

    #[test]
    fn qname_text_serializes_declared_names_and_nil() {
        for typ in [
            "xs:QName",
            "xsd:QName",
            "{http://www.w3.org/2001/XMLSchema}QName",
        ] {
            for (value, wire) in [
                (format!("{{{XML_XS_NS}}}string"), "xs:string"),
                (format!("{{{XML_XSI_NS}}}type"), "xsi:type"),
                (format!("{{{SAML_ASSERTION_NS}}}NameID"), "saml2:NameID"),
                (format!("{{{XML_NAMESPACE}}}lang"), "xml:lang"),
                (" xsd:string ".to_owned(), "xsd:string"),
                (" Employee ".to_owned(), "Employee"),
            ] {
                let xml = AttributeValue {
                    attribute_type: Some(typ.to_owned()),
                    value: Some(value),
                }
                .to_xml()
                .unwrap();
                assert!(xml.contains(&format!(">{wire}</saml2:AttributeValue>")));
                let needs_xsd = typ == "xsd:QName" || wire == "xsd:string";
                assert_eq!(xml.matches("xmlns:xsd=").count(), usize::from(needs_xsd));
                let parsed: AttributeValue = deserialize_xml(&xml).unwrap();
                assert_eq!(parsed.attribute_type.as_deref(), Some("xs:QName"));
                assert_eq!(parsed.value.unwrap(), wire.replace("xsd:", "xs:"));
            }
        }
        let nil = AttributeValue {
            attribute_type: Some("xs:QName".to_owned()),
            value: None,
        };
        let xml = nil.to_xml().unwrap();
        assert!(xml.ends_with(r#"xsi:nil="true"/>"#));
        assert_eq!(deserialize_xml::<AttributeValue>(&xml).unwrap(), nil);
    }

    #[test]
    fn qname_text_rejects_wire_clark_notation_and_preserves_nil_error() {
        for (nil, expected) in [
            ("false", "invalid XML QName in AttributeValue"),
            ("true", "element with xsi:nil=\"true\" must be empty"),
        ] {
            let xml = format!(
                r#"<AttributeValue xmlns:i="{XML_XSI_NS}" xmlns:xs="{XML_XS_NS}"
                    i:type="xs:QName" i:nil="{nil}"> &#123;urn:t}}Role</AttributeValue>"#
            );
            assert!(matches!(
                deserialize_xml::<AttributeValue>(&xml),
                Err(ParseError::InvalidValue(msg)) if msg == expected
            ));
        }
    }

    #[test]
    fn qname_text_rejects_invalid_values_on_write() {
        let mut attr = AttributeValue {
            attribute_type: Some("xs:QName".to_owned()),
            value: None,
        };
        for invalid in [
            "",
            " \t",
            "t:Employee",
            "1bad",
            "xs:",
            "xs:a:b",
            ":name",
            "{urn:missing",
            "{}name",
            "{urn:test}1bad",
            "{http://www.w3.org/2000/xmlns/}name",
        ] {
            attr.value = Some(invalid.to_owned());
            assert!(
                matches!(
                    attr.to_xml(),
                    Err(XmlWriteError::UnsupportedContent(
                        "AttributeValue with xsi:type=\"xs:QName\" must use a valid XML QName \
                         with a declared prefix or {namespace-uri}LocalName"
                    ))
                ),
                "{invalid:?}"
            );
        }
        attr.value = Some("{urn:test\0}name".to_owned());
        assert!(matches!(
            attr.to_xml(),
            Err(XmlWriteError::InvalidChar('\0'))
        ));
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
