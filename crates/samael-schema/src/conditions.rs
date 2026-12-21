use std::fmt;
use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::ns::SAML_ASSERTION_NS;
use samael_core::timing::set_unique_saml_timestamp;
use samael_core::traits::{
    IgnoredElement, ToXml, XmlWriteError, XmlWriter, push_opt_timestamp_attr, set_unique_field,
    write_all, write_opt, write_text_elements,
};
use samael_core::{define_field_enum, impl_xml_struct_deserialize};
use serde::{Deserialize, Deserializer, de};

const NAME: &str = "saml2:Conditions";

/// Marker representing an unrecognized child condition inside `<saml2:Conditions>`.
#[derive(Clone, Copy, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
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
/// extensions such as `<del:DelegationRestriction>`) is recorded in
/// [`Self::unknown_conditions`] per SAML 2.0 Core §2.5.1.1 so validators can fail closed.
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when [`Self::unknown_conditions`]
/// is non-empty.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Conditions {
    /// Earliest UTC instant at which the assertion is valid (`NotBefore`).
    pub not_before: Option<Timestamp>,
    /// UTC instant at or after which the assertion is no longer valid (`NotOnOrAfter`).
    pub not_on_or_after: Option<Timestamp>,
    /// `<saml2:AudienceRestriction>` elements specifying intended relying-party audiences.
    pub audience_restrictions: Vec<AudienceRestriction>,
    /// Optional `<saml2:OneTimeUse>` marker indicating the assertion should not be cached for reuse.
    pub one_time_use: Option<OneTimeUse>,
    /// Optional `<saml2:ProxyRestriction>` limiting further proxying of the assertion.
    pub proxy_restriction: Option<ProxyRestriction>,
    /// Unrecognized condition elements encountered during deserialization.
    ///
    /// When non-empty, [`ToXml`] fails with [`XmlWriteError::UnsupportedContent`].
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

        define_field_enum! {
            enum ConditionField("a Conditions attribute or child element") {
                variants {
                    NotBefore,
                    NotOnOrAfter,
                    AudienceRestriction,
                    OneTimeUse,
                    ProxyRestriction,
                    UnknownElement,
                    Ignore,
                }
                match {
                    "@NotBefore" => ConditionField::NotBefore,
                    "@NotOnOrAfter" => ConditionField::NotOnOrAfter,
                    "AudienceRestriction" => ConditionField::AudienceRestriction,
                    "OneTimeUse" => ConditionField::OneTimeUse,
                    "ProxyRestriction" => ConditionField::ProxyRestriction,
                    "$text" | "$value" => ConditionField::Ignore,
                    other if other.starts_with('@') => ConditionField::Ignore,
                    _ => ConditionField::UnknownElement,
                }
            }
        }

        struct ConditionsVisitor;

        impl<'de> de::Visitor<'de> for ConditionsVisitor {
            type Value = Conditions;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 Conditions element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut not_before: Option<Timestamp> = None;
                let mut not_on_or_after: Option<Timestamp> = None;
                let mut audience_restrictions = Vec::new();
                let mut one_time_use: Option<OneTimeUse> = None;
                let mut proxy_restriction: Option<ProxyRestriction> = None;
                let mut unknown_conditions = Vec::new();

                while let Some(field) = map.next_key::<ConditionField>()? {
                    match field {
                        ConditionField::NotBefore => {
                            set_unique_saml_timestamp(&mut not_before, &mut map, "@NotBefore")?;
                        }
                        ConditionField::NotOnOrAfter => {
                            set_unique_saml_timestamp(
                                &mut not_on_or_after,
                                &mut map,
                                "@NotOnOrAfter",
                            )?;
                        }
                        ConditionField::AudienceRestriction => {
                            audience_restrictions.push(map.next_value()?);
                        }
                        ConditionField::OneTimeUse => {
                            set_unique_field(&mut one_time_use, &mut map, "OneTimeUse")?;
                        }
                        ConditionField::ProxyRestriction => {
                            set_unique_field(&mut proxy_restriction, &mut map, "ProxyRestriction")?;
                        }
                        ConditionField::UnknownElement => {
                            unknown_conditions.push(map.next_value::<UnknownCondition>()?);
                        }
                        ConditionField::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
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
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if !self.unknown_conditions.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "Conditions contains unrecognized extension conditions",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));
        push_opt_timestamp_attr(&mut root, "NotBefore", self.not_before)?;
        push_opt_timestamp_attr(&mut root, "NotOnOrAfter", self.not_on_or_after)?;
        writer.write_event(Event::Start(root))?;
        write_all(writer, &self.audience_restrictions)?;
        write_opt(writer, self.one_time_use.as_ref())?;
        write_opt(writer, self.proxy_restriction.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }
}

const AUDIENCE_RESTRICTION_NAME: &str = "saml2:AudienceRestriction";
const AUDIENCE_NAME: &str = "saml2:Audience";

/// SAML 2.0 `<saml2:AudienceRestriction>` element restricting an assertion to named audiences.
///
/// [`ToXml`] requires at least one entry in `audiences` and returns
/// [`XmlWriteError::UnsupportedContent`] when empty.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AudienceRestriction {
    /// One or more `<saml2:Audience>` URIs identifying intended recipients.
    pub audiences: Vec<String>,
}

impl_xml_struct_deserialize! {
    for AudienceRestriction (
        "an AudienceRestriction child element",
        "a SAML2 AudienceRestriction element"
    ) {
        non_empty_vec {
            "Audience" => audiences,
        }
    }
}

impl ToXml for AudienceRestriction {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.audiences.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "AudienceRestriction requires at least one Audience",
            ));
        }
        writer.write_event(Event::Start(BytesStart::new(AUDIENCE_RESTRICTION_NAME)))?;
        write_text_elements(writer, AUDIENCE_NAME, &self.audiences)?;
        writer.write_event(Event::End(BytesEnd::new(AUDIENCE_RESTRICTION_NAME)))
    }
}

const ONE_TIME_USE_NAME: &str = "saml2:OneTimeUse";

/// SAML 2.0 `<saml2:OneTimeUse>` condition indicating the assertion should be used immediately once.
#[derive(Clone, Copy, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct OneTimeUse {}

impl ToXml for OneTimeUse {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Empty(BytesStart::new(ONE_TIME_USE_NAME)))
    }
}

const PROXY_RESTRICTION_NAME: &str = "saml2:ProxyRestriction";

/// SAML 2.0 `<saml2:ProxyRestriction>` condition bounding subsequent assertion proxying.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct ProxyRestriction {
    /// Maximum number of indirections permitted when issuing proxied assertions (`Count`).
    pub count: Option<u64>,
    /// `<saml2:Audience>` URIs to which subsequent proxied assertions may be addressed.
    pub audiences: Vec<String>,
}

impl_xml_struct_deserialize! {
    for ProxyRestriction (
        "a ProxyRestriction attribute or child element",
        "a SAML2 ProxyRestriction element"
    ) {
        opt {
            "@Count" => count,
        }
        vec {
            "Audience" => audiences,
        }
    }
}

impl ToXml for ProxyRestriction {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(PROXY_RESTRICTION_NAME);
        if let Some(count) = self.count {
            root.push_attribute(("Count", count.to_string().as_str()));
        }
        writer.write_event(Event::Start(root))?;
        write_text_elements(writer, AUDIENCE_NAME, &self.audiences)?;
        writer.write_event(Event::End(BytesEnd::new(PROXY_RESTRICTION_NAME)))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use samael_core::traits::{ParseError, assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_conditions_one_time_use_subseconds_and_escaping() {
        let conditions = Conditions {
            not_before: Some("2025-01-02T03:04:05.123456Z".parse().unwrap()),
            not_on_or_after: Some("2025-01-02T03:09:05.987654321Z".parse().unwrap()),
            audience_restrictions: vec![AudienceRestriction {
                audiences: vec![r#"https://sp.example.com/?a=1&b=<2>"'"#.to_owned()],
            }],
            one_time_use: Some(OneTimeUse {}),
            proxy_restriction: Some(ProxyRestriction {
                count: Some(2),
                audiences: vec!["https://proxy.example.com/<x>".to_owned()],
            }),
            unknown_conditions: Vec::new(),
        };

        let xml = conditions.to_xml().expect("failed to serialize Conditions");
        assert!(xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert_strict_namespaces(&xml);
        assert!(xml.contains("2025-01-02T03:04:05.123456Z"));
        assert!(xml.contains("2025-01-02T03:09:05.987654321Z"));
        assert!(xml.contains("<saml2:OneTimeUse/>"));
        assert!(xml.contains("&lt;2&gt;"));

        let reparsed: Conditions = deserialize_xml(&xml).expect("failed to re-parse Conditions");
        assert_eq!(reparsed, conditions);

        let empty_proxy: ProxyRestriction = deserialize_xml(
            r#"<saml2:ProxyRestriction xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Count="0"/>"#,
        )
        .expect("failed to parse empty ProxyRestriction");
        assert_eq!(empty_proxy.count, Some(0));
        assert!(empty_proxy.audiences.is_empty());

        let max_proxy: ProxyRestriction = deserialize_xml(&format!(
            r#"<saml2:ProxyRestriction xmlns:saml2="{SAML_ASSERTION_NS}" Count="{}"/>"#,
            u64::MAX
        ))
        .expect("u64::MAX Count should parse");
        assert_eq!(max_proxy.count, Some(u64::MAX));
    }

    #[test]
    fn test_conditions_captures_unknown_conditions() {
        let xml = r#"
<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:custom="urn:custom">
  <saml2:Condition xsi:type="custom:MustUnderstand"><custom:Inner>value</custom:Inner></saml2:Condition>
  <saml2:Condition/>
</saml2:Conditions>
"#;
        let parsed: Conditions = deserialize_xml(xml).expect("failed to parse Conditions");
        assert_eq!(parsed.unknown_conditions.len(), 2);
        assert!(parsed.audience_restrictions.is_empty());

        let foreign = r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><ext:AudienceRestriction xmlns:ext="urn:evil"/></saml2:Conditions>"#;
        let parsed_foreign: Conditions =
            deserialize_xml(foreign).expect("failed to parse foreign Conditions child");
        assert_eq!(parsed_foreign.unknown_conditions, vec![UnknownCondition]);
        assert!(parsed_foreign.audience_restrictions.is_empty());
        assert!(matches!(
            parsed.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "Conditions contains unrecognized extension conditions"
            ))
        ));
        assert!(matches!(
            parsed_foreign.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "Conditions contains unrecognized extension conditions"
            ))
        ));
        let unknown_copy = UnknownCondition;
        assert_eq!(unknown_copy, UnknownCondition);
        let otu = OneTimeUse {};
        let otu_copy = otu;
        assert_eq!(otu, otu_copy);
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
        let parsed: Conditions = deserialize_xml(xml).expect("failed to parse Conditions");
        assert_eq!(parsed.unknown_conditions.len(), 1);
        assert!(parsed.one_time_use.is_some());
        assert_eq!(parsed.audience_restrictions.len(), 2);
        assert_eq!(
            parsed.audience_restrictions[0].audiences,
            vec!["https://sp1.example.com"]
        );
        assert_eq!(
            parsed.audience_restrictions[1].audiences,
            vec!["https://sp2.example.com"]
        );

        for bad_ts in [
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore=""/>"#,
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore="  "/>"#,
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore="2025-01-01T00:00:00"/>"#,
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter=""/>"#,
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter="  "/>"#,
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter="2025-01-01T00:00:00"/>"#,
        ] {
            let res = deserialize_xml::<Conditions>(bad_ts);
            assert!(
                matches!(res, Err(ParseError::Xml(_))),
                "expected invalid timestamp ParseError::Xml for {bad_ts}, got {res:?}"
            );
        }

        // `OneTimeUse` is deserialized as a required struct when present, so `xsi:nil="true"`
        // does not silently clear it.
        let nil_one_time: Conditions = deserialize_xml(
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><saml2:OneTimeUse xsi:nil="true"/></saml2:Conditions>"#,
        )
        .expect("failed to parse OneTimeUse with xsi:nil");
        assert_eq!(nil_one_time.one_time_use, Some(OneTimeUse {}));

        let missing_aud = deserialize_xml::<AudienceRestriction>(
            r#"<saml2:AudienceRestriction xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#,
        );
        assert!(
            matches!(&missing_aud, Err(ParseError::Xml(msg)) if msg.contains("missing field `Audience`")),
            "expected missing Audience error, got {missing_aud:?}"
        );
        let interleaved_aud: AudienceRestriction = deserialize_xml(
            r#"<saml2:AudienceRestriction xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:ext"><saml2:Audience>a</saml2:Audience><ext:Ignored/><saml2:Audience>b</saml2:Audience></saml2:AudienceRestriction>"#,
        )
        .expect("interleaved AudienceRestriction should parse");
        assert_eq!(interleaved_aud.audiences, vec!["a", "b"]);

        let interleaved_proxy: ProxyRestriction = deserialize_xml(
            r#"<saml2:ProxyRestriction xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:ext" Count="3"><saml2:Audience>p1</saml2:Audience><ext:Ignored/><saml2:Audience>p2</saml2:Audience></saml2:ProxyRestriction>"#,
        )
        .expect("interleaved ProxyRestriction should parse");
        assert_eq!(interleaved_proxy.count, Some(3));
        assert_eq!(interleaved_proxy.audiences, vec!["p1", "p2"]);
    }

    #[test]
    fn test_audience_restriction_rejects_empty_on_serialize() {
        assert!(matches!(
            AudienceRestriction::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AudienceRestriction requires at least one Audience"
            ))
        ));
        let conditions = Conditions {
            audience_restrictions: vec![AudienceRestriction::default()],
            ..Conditions::default()
        };
        assert!(matches!(
            conditions.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AudienceRestriction requires at least one Audience"
            ))
        ));
    }
}
