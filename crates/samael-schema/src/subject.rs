use std::fmt;
use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::ns::SAML_ASSERTION_NS;
use samael_core::timing::set_unique_saml_timestamp;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, is_valid_ncname, push_opt_attr, push_opt_timestamp_attr,
    push_xml_attr, set_unique_field, write_all, write_opt, write_xml_text,
};
use samael_core::{define_field_enum, impl_xml_struct_deserialize};
use serde::{Deserialize, Deserializer, de};

use crate::{MixedText, NameId};

const NAME: &str = "saml2:Subject";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);

/// Maximum number of `<saml2:SubjectConfirmation>` elements accepted per [`Subject`].
pub const MAX_SUBJECT_CONFIRMATIONS: usize = 32;

/// SAML 2.0 `<saml2:Subject>` element.
///
/// `<EncryptedID>` is unsupported and ignored during deserialization. [`ToXml`] requires either
/// `name_id` or at least one `subject_confirmations` entry, returning
/// [`XmlWriteError::UnsupportedContent`] when both are empty.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Subject {
    /// Principal identifier represented by `<saml2:NameID>`.
    pub name_id: Option<NameId>,
    /// `<saml2:SubjectConfirmation>` entries describing how to confirm the attesting entity
    /// (capped at [`MAX_SUBJECT_CONFIRMATIONS`] during deserialization).
    pub subject_confirmations: Vec<SubjectConfirmation>,
}

impl_xml_struct_deserialize! {
    for Subject ("a Subject child element", "a SAML2 Subject element") {
        opt {
            "NameID" => name_id,
        }
        vec {
            "SubjectConfirmation" => subject_confirmations [max = MAX_SUBJECT_CONFIRMATIONS],
        }
    }
}

impl ToXml for Subject {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.name_id.is_none() && self.subject_confirmations.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "Subject requires a NameID or at least one SubjectConfirmation",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.name_id.as_ref())?;
        write_all(writer, &self.subject_confirmations)?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }
}

const SUBJECT_CONFIRMATION_NAME: &str = "saml2:SubjectConfirmation";

/// SAML 2.0 `<saml2:SubjectConfirmation>` element specifying a subject confirmation method.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectConfirmation {
    /// URI identifying the protocol-specific confirmation method (`Method`, required by SAML 2.0 Core §2.4.1.1).
    #[serde(rename = "@Method")]
    pub method: String,
    /// Optional `<saml2:NameID>` identifying the entity expected to satisfy confirmation.
    #[serde(rename = "NameID")]
    pub name_id: Option<NameId>,
    /// Additional confirmation constraints carried in `<saml2:SubjectConfirmationData>`.
    #[serde(rename = "SubjectConfirmationData")]
    pub subject_confirmation_data: Option<SubjectConfirmationData>,
}

impl ToXml for SubjectConfirmation {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SUBJECT_CONFIRMATION_NAME);
        push_xml_attr(&mut root, "Method", &self.method);
        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.name_id.as_ref())?;
        write_opt(writer, self.subject_confirmation_data.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(SUBJECT_CONFIRMATION_NAME)))
    }
}

const SUBJECT_CONFIRMATION_DATA_NAME: &str = "saml2:SubjectConfirmationData";

/// SAML 2.0 `<saml2:SubjectConfirmationData>` element constraining subject confirmation.
///
/// [`ToXml`] requires `in_response_to`, when `Some`, to be a valid XML NCName, returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectConfirmationData {
    /// Earliest UTC instant at which the subject can be confirmed (`NotBefore`).
    pub not_before: Option<Timestamp>,
    /// UTC instant at or after which the subject can no longer be confirmed (`NotOnOrAfter`).
    pub not_on_or_after: Option<Timestamp>,
    /// URI specifying where the assertion may be presented for confirmation (`Recipient`).
    pub recipient: Option<String>,
    /// Identifier of the SAML request that elicited this confirmation (`InResponseTo`).
    pub in_response_to: Option<String>,
    /// Network address from which an attesting entity may present the assertion (`Address`).
    pub address: Option<String>,
    /// Plain text content when no child elements are present inside `<saml2:SubjectConfirmationData>`.
    pub content: Option<String>,
}

impl<'de> Deserialize<'de> for SubjectConfirmationData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "@NotBefore",
            "@NotOnOrAfter",
            "@Recipient",
            "@InResponseTo",
            "@Address",
            "$text",
        ];

        define_field_enum! {
            enum Field("a SubjectConfirmationData attribute, text, or child element") {
                variants {
                    NotBefore,
                    NotOnOrAfter,
                    Recipient,
                    InResponseTo,
                    Address,
                    Text,
                    ChildElement,
                    Ignore,
                }
                match {
                    "@NotBefore" => Field::NotBefore,
                    "@NotOnOrAfter" => Field::NotOnOrAfter,
                    "@Recipient" => Field::Recipient,
                    "@InResponseTo" => Field::InResponseTo,
                    "@Address" => Field::Address,
                    "$text" => Field::Text,
                    other if other.starts_with('@') => Field::Ignore,
                    _ => Field::ChildElement,
                }
            }
        }

        struct SubjectConfirmationDataVisitor;

        impl<'de> de::Visitor<'de> for SubjectConfirmationDataVisitor {
            type Value = SubjectConfirmationData;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 SubjectConfirmationData element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut not_before: Option<Timestamp> = None;
                let mut not_on_or_after: Option<Timestamp> = None;
                let mut recipient: Option<String> = None;
                let mut in_response_to: Option<String> = None;
                let mut address: Option<String> = None;
                let mut content = MixedText::default();

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::NotBefore => {
                            set_unique_saml_timestamp(&mut not_before, &mut map, "@NotBefore")?;
                        }
                        Field::NotOnOrAfter => {
                            set_unique_saml_timestamp(
                                &mut not_on_or_after,
                                &mut map,
                                "@NotOnOrAfter",
                            )?;
                        }
                        Field::Recipient => {
                            set_unique_field(&mut recipient, &mut map, "@Recipient")?;
                        }
                        Field::InResponseTo => {
                            set_unique_field(&mut in_response_to, &mut map, "@InResponseTo")?;
                        }
                        Field::Address => set_unique_field(&mut address, &mut map, "@Address")?,
                        Field::Text => content.push_text(&mut map)?,
                        Field::ChildElement => content.push_child(&mut map)?,
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(SubjectConfirmationData {
                    not_before,
                    not_on_or_after,
                    recipient,
                    in_response_to,
                    address,
                    content: content.into_option(),
                })
            }
        }

        deserializer.deserialize_struct(
            "SubjectConfirmationData",
            FIELDS,
            SubjectConfirmationDataVisitor,
        )
    }
}

impl ToXml for SubjectConfirmationData {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self
            .in_response_to
            .as_deref()
            .is_some_and(|irt| !is_valid_ncname(irt))
        {
            return Err(XmlWriteError::UnsupportedContent(
                "SubjectConfirmationData InResponseTo must be a valid XML NCName",
            ));
        }
        let mut root = BytesStart::new(SUBJECT_CONFIRMATION_DATA_NAME);
        push_opt_timestamp_attr(&mut root, "NotBefore", self.not_before)?;
        push_opt_timestamp_attr(&mut root, "NotOnOrAfter", self.not_on_or_after)?;
        push_opt_attr(&mut root, "Recipient", self.recipient.as_deref());
        push_opt_attr(&mut root, "InResponseTo", self.in_response_to.as_deref());
        push_opt_attr(&mut root, "Address", self.address.as_deref());
        writer.write_event(Event::Start(root))?;
        if let Some(content) = &self.content {
            write_xml_text(writer, content)?;
        }
        writer.write_event(Event::End(BytesEnd::new(SUBJECT_CONFIRMATION_DATA_NAME)))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use samael_core::traits::{ParseError, assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_subject_name_id_escaping_and_confirmation_subseconds() {
        let subject = Subject {
            name_id: Some(NameId::with_format(
                r#"alice+<tag>&"'@example.com"#,
                "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            )),
            subject_confirmations: vec![SubjectConfirmation {
                method: "urn:oasis:names:tc:SAML:2.0:cm:bearer".to_owned(),
                name_id: Some(NameId::new("conf-user")),
                subject_confirmation_data: Some(SubjectConfirmationData {
                    not_before: Some("2025-01-01T00:00:00.123456Z".parse().unwrap()),
                    not_on_or_after: Some("2025-01-01T00:05:00.999999999Z".parse().unwrap()),
                    recipient: Some("https://sp.example.com/acs".to_owned()),
                    in_response_to: Some("_req1".to_owned()),
                    address: Some("127.0.0.1".to_owned()),
                    content: Some("<x>&y".to_owned()),
                }),
            }],
        };

        let xml = subject.to_xml().expect("failed to serialize Subject");
        assert!(xml.contains("&lt;tag&gt;&amp;"));
        assert!(xml.contains("&lt;x&gt;&amp;y"));
        assert!(xml.contains("2025-01-01T00:00:00.123456Z"));
        assert!(xml.contains("2025-01-01T00:05:00.999999999Z"));

        let reparsed: Subject = deserialize_xml(&xml).expect("failed to re-parse Subject");
        assert_eq!(reparsed, subject);
        assert_strict_namespaces(&xml);
    }

    #[test]
    fn test_subject_confirmation_allows_holder_of_key_and_empty_name_id() {
        let xml = r#"
<saml2:Subject xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <saml2:NameID/>
  <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key">
    <saml2:SubjectConfirmationData xsi:type="saml2:KeyInfoConfirmationDataType">
      <ds:KeyInfo><ds:KeyName>client-key</ds:KeyName></ds:KeyInfo>
    </saml2:SubjectConfirmationData>
  </saml2:SubjectConfirmation>
  <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
    <saml2:SubjectConfirmationData Recipient="https://sp.example.com/acs" InResponseTo="_req1"/>
  </saml2:SubjectConfirmation>
</saml2:Subject>
"#;
        let parsed: Subject = deserialize_xml(xml).expect("failed to parse Subject with HoK");
        assert_eq!(parsed.name_id.as_ref().map(|n| n.value.as_str()), Some(""));
        assert_eq!(parsed.subject_confirmations.len(), 2);
        assert_eq!(
            parsed.subject_confirmations[0]
                .subject_confirmation_data
                .as_ref()
                .and_then(|d| d.content.as_deref()),
            None
        );
        assert_eq!(
            parsed.subject_confirmations[1]
                .subject_confirmation_data
                .as_ref()
                .and_then(|d| d.recipient.as_deref()),
            Some("https://sp.example.com/acs")
        );

        let interleaved_subject: Subject = deserialize_xml(
            r#"<saml2:Subject xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:SubjectConfirmation Method="m1"/><saml2:NameID>u</saml2:NameID><saml2:EncryptedID/><saml2:SubjectConfirmation Method="m2"/></saml2:Subject>"#,
        )
        .expect("interleaved Subject should parse");
        assert_eq!(
            interleaved_subject
                .name_id
                .as_ref()
                .map(|n| n.value.as_str()),
            Some("u")
        );
        assert_eq!(interleaved_subject.subject_confirmations.len(), 2);

        let mixed = r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">before<ds:KeyInfo/>after</saml2:SubjectConfirmationData>"#;
        let parsed_mixed: SubjectConfirmationData =
            deserialize_xml(mixed).expect("failed to parse mixed confirmation data");
        assert_eq!(parsed_mixed.content, None);

        let split: SubjectConfirmationData = deserialize_xml(
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">foo<!-- c -->bar</saml2:SubjectConfirmationData>"#,
        )
        .expect("failed to parse comment-split confirmation data");
        assert_eq!(split.content.as_deref(), Some("foobar"));

        let spaced_split: SubjectConfirmationData = deserialize_xml(
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">foo<!-- c -->   <!-- d -->bar</saml2:SubjectConfirmationData>"#,
        )
        .expect("failed to parse spaced comment-split confirmation data");
        assert_eq!(spaced_split.content.as_deref(), Some("foo   bar"));

        let blank_comment: SubjectConfirmationData = deserialize_xml(
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">   <!-- c -->   </saml2:SubjectConfirmationData>"#,
        )
        .expect("failed to parse whitespace-only comment confirmation data");
        assert_eq!(blank_comment.content, None);

        let empty_attrs: SubjectConfirmationData = deserialize_xml(
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Recipient="" InResponseTo="" Address=""/>"#,
        )
        .expect("failed to parse empty string attributes");
        assert_eq!(empty_attrs.recipient.as_deref(), Some(""));
        assert_eq!(empty_attrs.in_response_to.as_deref(), Some(""));
        assert_eq!(empty_attrs.address.as_deref(), Some(""));

        for bad_ts in [
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore=""/>"#,
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore="  "/>"#,
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore="2025-01-01T00:00:00"/>"#,
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter=""/>"#,
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter="  "/>"#,
            r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter="2025-01-01T00:00:00"/>"#,
        ] {
            let res = deserialize_xml::<SubjectConfirmationData>(bad_ts);
            assert!(
                matches!(res, Err(ParseError::Xml(_))),
                "expected invalid timestamp ParseError::Xml for {bad_ts}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_subject_confirmations_limit_and_required_method() {
        let missing_method = deserialize_xml::<SubjectConfirmation>(
            r#"<saml2:SubjectConfirmation xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#,
        );
        assert!(
            matches!(&missing_method, Err(ParseError::Xml(msg)) if msg.contains("missing field `@Method`")),
            "expected missing @Method error, got {missing_method:?}"
        );

        let item = r#"<saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>"#;
        let ok_items = item.repeat(MAX_SUBJECT_CONFIRMATIONS);
        let at_limit = format!(
            r#"<saml2:Subject xmlns:saml2="{SAML_ASSERTION_NS}">{ok_items}</saml2:Subject>"#
        );
        let parsed: Subject = deserialize_xml(&at_limit).unwrap();
        assert_eq!(
            parsed.subject_confirmations.len(),
            MAX_SUBJECT_CONFIRMATIONS
        );

        let over_items = item.repeat(MAX_SUBJECT_CONFIRMATIONS + 1);
        let over_limit = format!(
            r#"<saml2:Subject xmlns:saml2="{SAML_ASSERTION_NS}">{over_items}</saml2:Subject>"#
        );
        assert!(matches!(
            deserialize_xml::<Subject>(&over_limit),
            Err(ParseError::Xml(ref msg)) if msg.contains("SubjectConfirmation")
        ));
    }

    #[test]
    fn test_subject_empty_write_guard_and_tolerant_deserialization() {
        let mut buf = Vec::new();
        assert!(matches!(
            Subject::default().write_xml(&mut XmlWriter::new(&mut buf)),
            Err(XmlWriteError::UnsupportedContent(
                "Subject requires a NameID or at least one SubjectConfirmation"
            ))
        ));
        assert!(buf.is_empty());

        for empty_xml in [
            format!(r#"<saml2:Subject xmlns:saml2="{SAML_ASSERTION_NS}"/>"#),
            format!(
                r#"<saml2:Subject xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:EncryptedID/></saml2:Subject>"#
            ),
        ] {
            let parsed: Subject =
                deserialize_xml(&empty_xml).expect("empty Subject should parse tolerantly");
            assert_eq!(parsed, Subject::default());
            let mut empty_buf = Vec::new();
            assert!(matches!(
                parsed.write_xml(&mut XmlWriter::new(&mut empty_buf)),
                Err(XmlWriteError::UnsupportedContent(
                    "Subject requires a NameID or at least one SubjectConfirmation"
                ))
            ));
            assert!(empty_buf.is_empty());
        }

        let name_id_only = Subject {
            name_id: Some(NameId::new("alice@example.com")),
            subject_confirmations: Vec::new(),
        };
        let name_id_xml = name_id_only
            .to_xml()
            .expect("NameID-only Subject should serialize");
        assert_strict_namespaces(&name_id_xml);
        assert_eq!(
            deserialize_xml::<Subject>(&name_id_xml).unwrap(),
            name_id_only
        );

        let confirmation_only = Subject {
            name_id: None,
            subject_confirmations: vec![SubjectConfirmation {
                method: "urn:oasis:names:tc:SAML:2.0:cm:bearer".to_owned(),
                name_id: None,
                subject_confirmation_data: None,
            }],
        };
        let confirmation_xml = confirmation_only
            .to_xml()
            .expect("SubjectConfirmation-only Subject should serialize");
        assert_strict_namespaces(&confirmation_xml);
        assert_eq!(
            deserialize_xml::<Subject>(&confirmation_xml).unwrap(),
            confirmation_only
        );
    }
}
