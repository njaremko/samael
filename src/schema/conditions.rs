use crate::crypto::SAML_ASSERTION_NS;
use crate::traits::{format_timestamp, write_text_element, IgnoredElement, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::{de, Deserialize, Deserializer};
use std::io::Write;

const NAME: &str = "saml2:Conditions";

#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct UnknownCondition;

impl<'de> Deserialize<'de> for UnknownCondition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let _ = IgnoredElement::deserialize(deserializer)?;
        Ok(UnknownCondition)
    }
}

/// SAML 2.0 `<saml2:Conditions>` element restricting the validity of an assertion or request.
///
/// Any unrecognized child element (including `<saml2:Condition>` and substitution-group
/// extensions such as `<del:DelegationRestrictionType>`) is recorded in
/// [`Self::unknown_conditions`] per SAML 2.0 Core §2.5.1.1 so validators can fail closed.
/// Unrecognized conditions are not serialized by [`ToXml`].
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Conditions {
    pub not_before: Option<Timestamp>,
    pub not_on_or_after: Option<Timestamp>,
    pub audience_restrictions: Option<Vec<AudienceRestriction>>,
    pub one_time_use: Option<OneTimeUse>,
    pub proxy_restriction: Option<ProxyRestriction>,
    /// Unrecognized condition elements encountered during deserialization.
    ///
    /// Entries in this vector are not serialized by [`ToXml`].
    pub unknown_conditions: Vec<UnknownCondition>,
}

impl<'de> Deserialize<'de> for Conditions {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "@NotBefore",
            "@NotOnOrAfter",
            "AudienceRestriction",
            "OneTimeUse",
            "ProxyRestriction",
        ];

        enum ConditionField {
            NotBefore,
            NotOnOrAfter,
            AudienceRestriction,
            OneTimeUse,
            ProxyRestriction,
            UnknownElement,
            Ignore,
        }

        impl<'de> Deserialize<'de> for ConditionField {
            fn deserialize<D2>(deserializer: D2) -> Result<Self, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                struct FieldVisitor;

                impl de::Visitor<'_> for FieldVisitor {
                    type Value = ConditionField;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a Conditions attribute or child element")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        Ok(match value {
                            "@NotBefore" => ConditionField::NotBefore,
                            "@NotOnOrAfter" => ConditionField::NotOnOrAfter,
                            "AudienceRestriction" => ConditionField::AudienceRestriction,
                            "OneTimeUse" => ConditionField::OneTimeUse,
                            "ProxyRestriction" => ConditionField::ProxyRestriction,
                            "$text" | "$value" => ConditionField::Ignore,
                            other if other.starts_with('@') => ConditionField::Ignore,
                            _ => ConditionField::UnknownElement,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct ConditionsVisitor;

        impl<'de> de::Visitor<'de> for ConditionsVisitor {
            type Value = Conditions;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a SAML2 Conditions element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut not_before: Option<Timestamp> = None;
                let mut not_on_or_after: Option<Timestamp> = None;
                let mut audience_restrictions: Option<Vec<AudienceRestriction>> = None;
                let mut one_time_use: Option<OneTimeUse> = None;
                let mut proxy_restriction: Option<ProxyRestriction> = None;
                let mut unknown_conditions = Vec::new();

                while let Some(field) = map.next_key::<ConditionField>()? {
                    match field {
                        ConditionField::NotBefore => {
                            if not_before.is_some() {
                                return Err(de::Error::duplicate_field("@NotBefore"));
                            }
                            not_before = map.next_value()?;
                        }
                        ConditionField::NotOnOrAfter => {
                            if not_on_or_after.is_some() {
                                return Err(de::Error::duplicate_field("@NotOnOrAfter"));
                            }
                            not_on_or_after = map.next_value()?;
                        }
                        ConditionField::AudienceRestriction => {
                            let restriction: AudienceRestriction = map.next_value()?;
                            audience_restrictions
                                .get_or_insert_with(Vec::new)
                                .push(restriction);
                        }
                        ConditionField::OneTimeUse => {
                            if one_time_use.is_some() {
                                return Err(de::Error::duplicate_field("OneTimeUse"));
                            }
                            one_time_use = map.next_value()?;
                        }
                        ConditionField::ProxyRestriction => {
                            if proxy_restriction.is_some() {
                                return Err(de::Error::duplicate_field("ProxyRestriction"));
                            }
                            proxy_restriction = map.next_value()?;
                        }
                        ConditionField::UnknownElement => {
                            unknown_conditions.push(map.next_value::<UnknownCondition>()?);
                        }
                        ConditionField::Ignore => {
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                    }
                }

                Ok(Conditions {
                    not_before,
                    not_on_or_after,
                    audience_restrictions,
                    one_time_use,
                    proxy_restriction,
                    unknown_conditions,
                })
            }
        }

        deserializer.deserialize_struct("Conditions", FIELDS, ConditionsVisitor)
    }
}

impl ToXml for Conditions {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));
        if let Some(not_before) = self.not_before {
            root.push_attribute(("NotBefore", format_timestamp(not_before).as_str()));
        }
        if let Some(not_on_or_after) = self.not_on_or_after {
            root.push_attribute(("NotOnOrAfter", format_timestamp(not_on_or_after).as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(audience_restrictions) = &self.audience_restrictions {
            for restriction in audience_restrictions {
                restriction.write_xml(writer)?;
            }
        }
        if let Some(one_time_use) = &self.one_time_use {
            one_time_use.write_xml(writer)?;
        }
        if let Some(proxy_restriction) = &self.proxy_restriction {
            proxy_restriction.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const AUDIENCE_RESTRICTION_NAME: &str = "saml2:AudienceRestriction";
const AUDIENCE_NAME: &str = "saml2:Audience";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AudienceRestriction {
    #[serde(rename = "Audience")]
    pub audience: Vec<String>,
}

impl ToXml for AudienceRestriction {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(AUDIENCE_RESTRICTION_NAME)))?;
        for aud in &self.audience {
            write_text_element(writer, AUDIENCE_NAME, aud)?;
        }
        writer.write_event(Event::End(BytesEnd::new(AUDIENCE_RESTRICTION_NAME)))?;
        Ok(())
    }
}

const ONE_TIME_USE_NAME: &str = "saml2:OneTimeUse";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct OneTimeUse {}

impl ToXml for OneTimeUse {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Empty(BytesStart::new(ONE_TIME_USE_NAME)))?;
        Ok(())
    }
}

const PROXY_RESTRICTION_NAME: &str = "saml2:ProxyRestriction";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct ProxyRestriction {
    #[serde(rename = "@Count")]
    pub count: Option<usize>,
    #[serde(rename = "Audience")]
    pub audiences: Option<Vec<String>>,
}

impl ToXml for ProxyRestriction {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(PROXY_RESTRICTION_NAME);
        if let Some(count) = self.count {
            root.push_attribute(("Count", count.to_string().as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(audiences) = &self.audiences {
            for aud in audiences {
                write_text_element(writer, AUDIENCE_NAME, aud)?;
            }
        }
        writer.write_event(Event::End(BytesEnd::new(PROXY_RESTRICTION_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_conditions_one_time_use_subseconds_and_escaping() {
        let conditions = Conditions {
            not_before: Some("2025-01-02T03:04:05.123456Z".parse().unwrap()),
            not_on_or_after: Some("2025-01-02T03:09:05.987654321Z".parse().unwrap()),
            audience_restrictions: Some(vec![AudienceRestriction {
                audience: vec![r#"https://sp.example.com/?a=1&b=<2>"'"#.to_string()],
            }]),
            one_time_use: Some(OneTimeUse {}),
            proxy_restriction: Some(ProxyRestriction {
                count: Some(2),
                audiences: Some(vec!["https://proxy.example.com/<x>".to_string()]),
            }),
            unknown_conditions: Vec::new(),
        };

        let xml = conditions.to_xml().expect("failed to serialize Conditions");
        assert!(xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        crate::traits::assert_strict_namespaces(&xml);
        assert!(xml.contains("2025-01-02T03:04:05.123456Z"));
        assert!(xml.contains("2025-01-02T03:09:05.987654321Z"));
        assert!(xml.contains("<saml2:OneTimeUse/>"));
        assert!(xml.contains("&lt;2&gt;"));

        let reparsed: Conditions =
            quick_xml::de::from_str(&xml).expect("failed to re-parse Conditions");
        assert_eq!(reparsed, conditions);
    }

    #[test]
    fn test_conditions_captures_unknown_conditions() {
        let xml = r#"
<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <saml2:Condition xsi:type="custom:MustUnderstand"><custom:Inner>value</custom:Inner></saml2:Condition>
  <saml2:Condition/>
</saml2:Conditions>
"#;
        let parsed: Conditions = quick_xml::de::from_str(xml).expect("failed to parse Conditions");
        assert_eq!(parsed.unknown_conditions.len(), 2);
    }

    #[test]
    fn test_conditions_captures_substitution_group_and_interleaved_elements() {
        let xml = r#"
<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:del="urn:oasis:names:tc:SAML:2.0:conditions:delegation">
  <saml2:AudienceRestriction><saml2:Audience>https://sp1.example.com</saml2:Audience></saml2:AudienceRestriction>
  <saml2:OneTimeUse/>
  <del:DelegationRestrictionType>
    <del:Delegate><saml2:NameID>https://delegate.example.com</saml2:NameID></del:Delegate>
  </del:DelegationRestrictionType>
  <saml2:AudienceRestriction><saml2:Audience>https://sp2.example.com</saml2:Audience></saml2:AudienceRestriction>
</saml2:Conditions>
"#;
        let parsed: Conditions =
            crate::traits::deserialize_xml(xml).expect("failed to parse Conditions");
        assert_eq!(parsed.unknown_conditions.len(), 1);
        assert!(parsed.one_time_use.is_some());
        let audiences = parsed
            .audience_restrictions
            .expect("missing audience_restrictions");
        assert_eq!(audiences.len(), 2);
        assert_eq!(audiences[0].audience, vec!["https://sp1.example.com"]);
        assert_eq!(audiences[1].audience, vec!["https://sp2.example.com"]);
    }
}
