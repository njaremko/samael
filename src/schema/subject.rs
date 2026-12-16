use crate::crypto::SAML_ASSERTION_NS;
use crate::traits::{format_timestamp, IgnoredElement, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::{de, Deserialize, Deserializer};
use std::io::Write;

const NAME: &str = "saml2:Subject";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Subject {
    #[serde(rename = "NameID")]
    pub name_id: Option<SubjectNameID>,
    #[serde(rename = "SubjectConfirmation")]
    pub subject_confirmations: Option<Vec<SubjectConfirmation>>,
}

impl ToXml for Subject {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        writer.write_event(Event::Start(root))?;
        if let Some(name_id) = &self.name_id {
            name_id.write_xml(writer)?;
        }
        if let Some(subject_confirmations) = &self.subject_confirmations {
            for confirmation in subject_confirmations {
                confirmation.write_xml(writer)?;
            }
        }
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectNameID {
    #[serde(rename = "@Format")]
    pub format: Option<String>,

    #[serde(rename = "$value", default)]
    pub value: String,
}

impl SubjectNameID {
    fn name() -> &'static str {
        "saml2:NameID"
    }
}

impl ToXml for SubjectNameID {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SubjectNameID::name());

        if let Some(format) = &self.format {
            root.push_attribute(("Format", format.as_str()));
        }

        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::Text(BytesText::new(&self.value)))?;
        writer.write_event(Event::End(BytesEnd::new(SubjectNameID::name())))?;
        Ok(())
    }
}

const SUBJECT_CONFIRMATION_NAME: &str = "saml2:SubjectConfirmation";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectConfirmation {
    #[serde(rename = "@Method")]
    pub method: Option<String>,
    #[serde(rename = "NameID")]
    pub name_id: Option<SubjectNameID>,
    #[serde(rename = "SubjectConfirmationData")]
    pub subject_confirmation_data: Option<SubjectConfirmationData>,
}

impl ToXml for SubjectConfirmation {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SUBJECT_CONFIRMATION_NAME);
        if let Some(method) = &self.method {
            root.push_attribute(("Method", method.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(name_id) = &self.name_id {
            name_id.write_xml(writer)?;
        }
        if let Some(subject_confirmation_data) = &self.subject_confirmation_data {
            subject_confirmation_data.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(SUBJECT_CONFIRMATION_NAME)))?;
        Ok(())
    }
}

const SUBJECT_CONFIRMATION_DATA_NAME: &str = "saml2:SubjectConfirmationData";

#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectConfirmationData {
    pub not_before: Option<Timestamp>,
    pub not_on_or_after: Option<Timestamp>,
    pub recipient: Option<String>,
    pub in_response_to: Option<String>,
    pub address: Option<String>,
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

        enum Field {
            NotBefore,
            NotOnOrAfter,
            Recipient,
            InResponseTo,
            Address,
            Text,
            ChildElement,
            Ignore,
        }

        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D2>(deserializer: D2) -> Result<Self, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                struct FieldVisitor;

                impl de::Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a SubjectConfirmationData attribute, text, or child element")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        Ok(match value {
                            "@NotBefore" => Field::NotBefore,
                            "@NotOnOrAfter" => Field::NotOnOrAfter,
                            "@Recipient" => Field::Recipient,
                            "@InResponseTo" => Field::InResponseTo,
                            "@Address" => Field::Address,
                            "$text" => Field::Text,
                            other if other.starts_with('@') => Field::Ignore,
                            _ => Field::ChildElement,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct SubjectConfirmationDataVisitor;

        impl<'de> de::Visitor<'de> for SubjectConfirmationDataVisitor {
            type Value = SubjectConfirmationData;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
                let mut content: Option<String> = None;
                let mut saw_child_element = false;

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::NotBefore => {
                            if not_before.is_some() {
                                return Err(de::Error::duplicate_field("@NotBefore"));
                            }
                            not_before = map.next_value()?;
                        }
                        Field::NotOnOrAfter => {
                            if not_on_or_after.is_some() {
                                return Err(de::Error::duplicate_field("@NotOnOrAfter"));
                            }
                            not_on_or_after = map.next_value()?;
                        }
                        Field::Recipient => {
                            if recipient.is_some() {
                                return Err(de::Error::duplicate_field("@Recipient"));
                            }
                            recipient = map.next_value()?;
                        }
                        Field::InResponseTo => {
                            if in_response_to.is_some() {
                                return Err(de::Error::duplicate_field("@InResponseTo"));
                            }
                            in_response_to = map.next_value()?;
                        }
                        Field::Address => {
                            if address.is_some() {
                                return Err(de::Error::duplicate_field("@Address"));
                            }
                            address = map.next_value()?;
                        }
                        Field::Text => {
                            if saw_child_element {
                                let _ = map.next_value::<IgnoredElement>()?;
                            } else {
                                content = map.next_value()?;
                            }
                        }
                        Field::ChildElement => {
                            saw_child_element = true;
                            content = None;
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                    }
                }

                Ok(SubjectConfirmationData {
                    not_before,
                    not_on_or_after,
                    recipient,
                    in_response_to,
                    address,
                    content,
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
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SUBJECT_CONFIRMATION_DATA_NAME);
        if let Some(not_before) = self.not_before {
            root.push_attribute(("NotBefore", format_timestamp(not_before).as_str()));
        }
        if let Some(not_on_or_after) = self.not_on_or_after {
            root.push_attribute(("NotOnOrAfter", format_timestamp(not_on_or_after).as_str()));
        }
        if let Some(recipient) = &self.recipient {
            root.push_attribute(("Recipient", recipient.as_str()));
        }
        if let Some(in_response_to) = &self.in_response_to {
            root.push_attribute(("InResponseTo", in_response_to.as_str()));
        }
        if let Some(address) = &self.address {
            root.push_attribute(("Address", address.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(content) = &self.content {
            writer.write_event(Event::Text(BytesText::new(content)))?;
        }
        writer.write_event(Event::End(BytesEnd::new(SUBJECT_CONFIRMATION_DATA_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_subject_name_id_escaping_and_confirmation_subseconds() {
        let subject = Subject {
            name_id: Some(SubjectNameID {
                format: Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string()),
                value: r#"alice+<tag>&"'@example.com"#.to_string(),
            }),
            subject_confirmations: Some(vec![SubjectConfirmation {
                method: Some("urn:oasis:names:tc:SAML:2.0:cm:bearer".to_string()),
                name_id: None,
                subject_confirmation_data: Some(SubjectConfirmationData {
                    not_before: Some("2025-01-01T00:00:00.123456Z".parse().unwrap()),
                    not_on_or_after: Some("2025-01-01T00:05:00.999999999Z".parse().unwrap()),
                    recipient: Some("https://sp.example.com/acs".to_string()),
                    in_response_to: Some("_req1".to_string()),
                    address: Some("127.0.0.1".to_string()),
                    content: Some("<x>&y".to_string()),
                }),
            }]),
        };

        let xml = subject.to_xml().expect("failed to serialize Subject");
        assert!(xml.contains("&lt;tag&gt;&amp;"));
        assert!(xml.contains("&lt;x&gt;&amp;y"));
        assert!(xml.contains("2025-01-01T00:00:00.123456Z"));
        assert!(xml.contains("2025-01-01T00:05:00.999999999Z"));

        let reparsed: Subject = quick_xml::de::from_str(&xml).expect("failed to re-parse Subject");
        assert_eq!(reparsed, subject);
        crate::traits::assert_strict_namespaces(&xml);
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
        let parsed: Subject =
            crate::traits::deserialize_xml(xml).expect("failed to parse Subject with HoK");
        assert_eq!(parsed.name_id.as_ref().map(|n| n.value.as_str()), Some(""));
        let confirmations = parsed.subject_confirmations.expect("missing confirmations");
        assert_eq!(confirmations.len(), 2);
        assert_eq!(
            confirmations[0]
                .subject_confirmation_data
                .as_ref()
                .and_then(|d| d.content.as_deref()),
            None
        );
        assert_eq!(
            confirmations[1]
                .subject_confirmation_data
                .as_ref()
                .and_then(|d| d.recipient.as_deref()),
            Some("https://sp.example.com/acs")
        );

        let mixed = r#"<saml2:SubjectConfirmationData xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">before<ds:KeyInfo/>after</saml2:SubjectConfirmationData>"#;
        let parsed_mixed: SubjectConfirmationData =
            crate::traits::deserialize_xml(mixed).expect("failed to parse mixed confirmation data");
        assert_eq!(parsed_mixed.content, None);
    }
}
