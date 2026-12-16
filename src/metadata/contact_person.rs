use crate::traits::{write_text_element, ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;
use std::io::Write;

const NAME: &str = "md:ContactPerson";
const REMD_NS: &str = "http://refeds.org/metadata";

fn is_standard_contact_type(value: &str) -> bool {
    matches!(
        value,
        "technical" | "support" | "administrative" | "billing" | "other"
    )
}

#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct ContactPerson {
    pub contact_type: Option<String>,
    /// Optional REFEDS metadata extension attribute (`remd:contactType`).
    pub remd_contact_type: Option<String>,
    pub company: Option<String>,
    pub given_name: Option<String>,
    pub sur_name: Option<String>,
    pub email_addresses: Option<Vec<String>>,
    pub telephone_numbers: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for ContactPerson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        enum Field {
            ContactType,
            Company,
            GivenName,
            SurName,
            EmailAddress,
            TelephoneNumber,
            Ignore,
        }

        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a ContactPerson attribute or child element")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        Ok(match value {
                            "@contactType" => Field::ContactType,
                            "Company" => Field::Company,
                            "GivenName" => Field::GivenName,
                            "SurName" => Field::SurName,
                            "EmailAddress" => Field::EmailAddress,
                            "TelephoneNumber" => Field::TelephoneNumber,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct ContactPersonVisitor;

        impl<'de> Visitor<'de> for ContactPersonVisitor {
            type Value = ContactPerson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("ContactPerson element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut contact_type: Option<String> = None;
                let mut remd_contact_type: Option<String> = None;
                let mut company = None;
                let mut given_name = None;
                let mut sur_name = None;
                let mut email_addresses: Option<Vec<String>> = None;
                let mut telephone_numbers: Option<Vec<String>> = None;

                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        // `quick-xml` strips non-`xml:` attribute prefixes (while rejecting
                        // literal duplicate unprefixed attributes itself), so `contactType` and
                        // `remd:contactType` both arrive as `@contactType`.
                        Field::ContactType => {
                            let value: String = map.next_value()?;
                            if is_standard_contact_type(&value) {
                                match &contact_type {
                                    None => contact_type = Some(value),
                                    Some(existing)
                                        if existing != "other"
                                            && value == "other"
                                            && remd_contact_type.is_none() =>
                                    {
                                        // Under REFEDS metadata, `contactType="other"` is the
                                        // standard carrier attribute when paired with a
                                        // prefixed `remd:contactType` attribute.
                                        remd_contact_type = contact_type.replace(value);
                                    }
                                    Some(_) if remd_contact_type.is_none() => {
                                        remd_contact_type = Some(value);
                                    }
                                    Some(_) => {}
                                }
                            } else if remd_contact_type.is_none() {
                                remd_contact_type = Some(value);
                            }
                        }
                        Field::Company => {
                            if company.is_some() {
                                return Err(de::Error::duplicate_field("Company"));
                            }
                            company = Some(map.next_value()?);
                        }
                        Field::GivenName => {
                            if given_name.is_some() {
                                return Err(de::Error::duplicate_field("GivenName"));
                            }
                            given_name = Some(map.next_value()?);
                        }
                        Field::SurName => {
                            if sur_name.is_some() {
                                return Err(de::Error::duplicate_field("SurName"));
                            }
                            sur_name = Some(map.next_value()?);
                        }
                        Field::EmailAddress => {
                            let val: String = map.next_value()?;
                            email_addresses.get_or_insert_with(Vec::new).push(val);
                        }
                        Field::TelephoneNumber => {
                            let val: String = map.next_value()?;
                            telephone_numbers.get_or_insert_with(Vec::new).push(val);
                        }
                        Field::Ignore => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(ContactPerson {
                    contact_type,
                    remd_contact_type,
                    company,
                    given_name,
                    sur_name,
                    email_addresses,
                    telephone_numbers,
                })
            }
        }

        deserializer.deserialize_map(ContactPersonVisitor)
    }
}

impl ToXml for ContactPerson {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        match (&self.contact_type, &self.remd_contact_type) {
            (ct, Some(remd)) => {
                root.push_attribute(("xmlns:remd", REMD_NS));
                let standard_ct = ct
                    .as_deref()
                    .filter(|value| is_standard_contact_type(value))
                    .unwrap_or("other");
                root.push_attribute(("contactType", standard_ct));
                root.push_attribute(("remd:contactType", remd.as_str()));
            }
            (Some(ct), None) if !is_standard_contact_type(ct) => {
                root.push_attribute(("xmlns:remd", REMD_NS));
                root.push_attribute(("contactType", "other"));
                root.push_attribute(("remd:contactType", ct.as_str()));
            }
            (Some(ct), None) => {
                root.push_attribute(("contactType", ct.as_str()));
            }
            (None, None) => {}
        }
        writer.write_event(Event::Start(root))?;

        if let Some(company) = &self.company {
            write_text_element(writer, "md:Company", company)?;
        }
        if let Some(given_name) = &self.given_name {
            write_text_element(writer, "md:GivenName", given_name)?;
        }
        if let Some(sur_name) = &self.sur_name {
            write_text_element(writer, "md:SurName", sur_name)?;
        }
        for email in self.email_addresses.iter().flatten() {
            write_text_element(writer, "md:EmailAddress", email)?;
        }
        for number in self.telephone_numbers.iter().flatten() {
            write_text_element(writer, "md:TelephoneNumber", number)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::deserialize_xml;

    const SECURITY_URI: &str = "http://refeds.org/metadata/contactType/security";

    #[test]
    fn preserves_remd_contact_type_with_standard_contact_type() {
        for xml in [
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NS}" contactType="other" remd:contactType="{SECURITY_URI}"/>"#
            ),
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NS}" remd:contactType="{SECURITY_URI}" contactType="other"/>"#
            ),
        ] {
            let parsed: ContactPerson = deserialize_xml(&xml).expect("valid ContactPerson");
            assert_eq!(parsed.contact_type.as_deref(), Some("other"));
            assert_eq!(parsed.remd_contact_type.as_deref(), Some(SECURITY_URI));

            let serialized = parsed.to_xml().expect("serialize ContactPerson");
            assert!(serialized.contains(&format!(r#"xmlns:remd="{REMD_NS}""#)));
            assert!(serialized.contains(r#"contactType="other""#));
            assert!(serialized.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));

            let reparsed: ContactPerson =
                deserialize_xml(&serialized).expect("round-trip ContactPerson");
            assert_eq!(reparsed, parsed);
        }
    }

    #[test]
    fn lone_remd_contact_type_does_not_emit_invalid_contact_type() {
        let xml = format!(
            r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NS}" remd:contactType="{SECURITY_URI}"/>"#
        );
        let parsed: ContactPerson = deserialize_xml(&xml).expect("valid lone remd:contactType");
        assert_eq!(parsed.contact_type, None);
        assert_eq!(parsed.remd_contact_type.as_deref(), Some(SECURITY_URI));

        let serialized = parsed.to_xml().expect("serialize lone remd:contactType");
        assert!(!serialized.contains(r#" contactType="http://"#));
        assert!(serialized.contains(&format!(r#"xmlns:remd="{REMD_NS}""#)));
        assert!(serialized.contains(r#"contactType="other""#));
        assert!(serialized.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));

        // Manually setting a non-standard value in `contact_type` also avoids emitting it directly.
        let manual = ContactPerson {
            contact_type: Some(SECURITY_URI.to_string()),
            ..ContactPerson::default()
        };
        let manual_xml = manual.to_xml().expect("serialize manual ContactPerson");
        assert!(!manual_xml.contains(r#" contactType="http://"#));
        assert!(manual_xml.contains(r#"contactType="other""#));
        assert!(manual_xml.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));
    }

    #[test]
    fn allows_standard_valued_remd_contact_type_with_other() {
        for xml in [
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NS}" contactType="other" remd:contactType="technical"/>"#
            ),
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NS}" remd:contactType="technical" contactType="other"/>"#
            ),
        ] {
            let parsed: ContactPerson =
                deserialize_xml(&xml).expect("remd:contactType=technical with other must succeed");
            assert_eq!(parsed.contact_type.as_deref(), Some("other"));
            assert_eq!(parsed.remd_contact_type.as_deref(), Some("technical"));
        }
    }

    #[test]
    fn rejects_duplicate_single_valued_elements() {
        for xml in [
            r#"<ContactPerson contactType="technical"><Company>A</Company><Company>B</Company></ContactPerson>"#,
            r#"<ContactPerson contactType="technical"><GivenName>A</GivenName><GivenName>B</GivenName></ContactPerson>"#,
            r#"<ContactPerson contactType="technical"><SurName>A</SurName><SurName>B</SurName></ContactPerson>"#,
            r#"<ContactPerson contactType="technical" contactType="support"/>"#,
        ] {
            assert!(
                deserialize_xml::<ContactPerson>(xml).is_err(),
                "expected duplicate error for: {xml}"
            );
        }
    }

    #[test]
    fn preserves_multiple_emails_and_phones() {
        let xml = r#"<ContactPerson contactType="support">
          <EmailAddress>mailto:a@example.org</EmailAddress>
          <EmailAddress>mailto:b@example.org</EmailAddress>
          <TelephoneNumber>+1-555-0100</TelephoneNumber>
          <TelephoneNumber>+1-555-0101</TelephoneNumber>
        </ContactPerson>"#;
        let parsed: ContactPerson = deserialize_xml(xml).expect("valid ContactPerson");
        assert_eq!(
            parsed.email_addresses.as_deref(),
            Some(
                &[
                    "mailto:a@example.org".to_string(),
                    "mailto:b@example.org".to_string()
                ][..]
            )
        );
        assert_eq!(
            parsed.telephone_numbers.as_deref(),
            Some(&["+1-555-0100".to_string(), "+1-555-0101".to_string()][..])
        );
    }
}
