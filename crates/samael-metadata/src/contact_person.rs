use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::ns::REMD_NAMESPACE;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, push_xml_attr, trim_xml_ws, write_text_elements,
};

const NAME: &str = "md:ContactPerson";

fn is_standard_contact_type(value: &str) -> bool {
    matches!(
        value,
        "technical" | "support" | "administrative" | "billing" | "other"
    )
}

/// SAML 2.0 `<md:ContactPerson>` element describing a contact for an entity or role.
///
/// [`ToXml`] requires at least one of `contact_type` or `remd_contact_type` to contain
/// a character other than XML whitespace. It treats blank values as absent.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct ContactPerson {
    /// Without a `remd_contact_type`, [`ToXml`] writes `technical`, `support`, `administrative`,
    /// `billing`, or `other` as `contactType`. It writes any other nonblank value as
    /// `remd:contactType` with `contactType="other"`.
    pub contact_type: Option<String>,
    /// REFEDS extension (`remd:contactType`). A nonblank value takes precedence over
    /// `contact_type` and forces `contactType="other"` during serialization.
    pub remd_contact_type: Option<String>,
    /// Optional company or organization name (`<md:Company>`).
    pub company: Option<String>,
    /// Optional given (first) name (`<md:GivenName>`).
    pub given_name: Option<String>,
    /// Optional surname (family name) (`<md:SurName>`).
    pub sur_name: Option<String>,
    /// Email addresses for the contact (`<md:EmailAddress>`).
    pub email_addresses: Vec<String>,
    /// Telephone numbers for the contact (`<md:TelephoneNumber>`).
    pub telephone_numbers: Vec<String>,
}

impl_xml_struct_deserialize! {
    for ContactPerson (
        "a ContactPerson attribute or child element",
        "ContactPerson element"
    ) {
        opt {
            "@contactType" => contact_type,
            "@remd:contactType" => remd_contact_type,
            "Company" => company,
            "GivenName" => given_name,
            "SurName" => sur_name,
        }
        vec {
            "EmailAddress" => email_addresses,
            "TelephoneNumber" => telephone_numbers,
        }
    }
}

impl ToXml for ContactPerson {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        let contact_type = self
            .contact_type
            .as_deref()
            .filter(|s| !trim_xml_ws(s).is_empty());
        let remd = self
            .remd_contact_type
            .as_deref()
            .filter(|s| !trim_xml_ws(s).is_empty());
        match (contact_type, remd) {
            (Some(ct), None) if is_standard_contact_type(ct) => {
                push_xml_attr(&mut root, "contactType", ct);
            }
            (_, Some(extension)) | (Some(extension), None) => {
                root.push_attribute(("xmlns:remd", REMD_NAMESPACE));
                root.push_attribute(("contactType", "other"));
                push_xml_attr(&mut root, "remd:contactType", extension);
            }
            (None, None) => {
                return Err(XmlWriteError::UnsupportedContent(
                    "md:ContactPerson requires a non-empty contactType or remd:contactType",
                ));
            }
        }
        writer.write_event(Event::Start(root))?;

        write_text_elements(writer, "md:Company", self.company.as_slice())?;
        write_text_elements(writer, "md:GivenName", self.given_name.as_slice())?;
        write_text_elements(writer, "md:SurName", self.sur_name.as_slice())?;
        write_text_elements(writer, "md:EmailAddress", &self.email_addresses)?;
        write_text_elements(writer, "md:TelephoneNumber", &self.telephone_numbers)?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use samael_core::traits::{ParseError, deserialize_xml};

    use super::*;
    use crate::{EntityDescriptor, assert_unsupported};

    const SECURITY_URI: &str = "http://refeds.org/metadata/contactType/security";

    fn parse_fragment(fragment: &str) -> ContactPerson {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test">{fragment}</md:EntityDescriptor>"#
        );
        EntityDescriptor::from_xml(&xml)
            .unwrap()
            .contact_people
            .pop()
            .unwrap()
    }

    #[test]
    fn preserves_remd_contact_type_with_standard_contact_type() {
        for xml in [
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" contactType="other" remd:contactType="{SECURITY_URI}"/>"#
            ),
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="{SECURITY_URI}" contactType="other"/>"#
            ),
        ] {
            let parsed: ContactPerson = deserialize_xml(&xml).expect("valid ContactPerson");
            assert_eq!(parsed.contact_type.as_deref(), Some("other"));
            assert_eq!(parsed.remd_contact_type.as_deref(), Some(SECURITY_URI));

            let serialized = parsed.to_xml().expect("serialize ContactPerson");
            assert!(serialized.contains(&format!(r#"xmlns:remd="{REMD_NAMESPACE}""#)));
            assert!(serialized.contains(r#"contactType="other""#));
            assert!(serialized.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));

            assert_eq!(parse_fragment(&serialized), parsed);
        }
    }

    #[test]
    fn lone_remd_contact_type_does_not_emit_invalid_contact_type() {
        let xml = format!(
            r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="{SECURITY_URI}"/>"#
        );
        let parsed: ContactPerson = deserialize_xml(&xml).expect("valid lone remd:contactType");
        assert_eq!(parsed.contact_type, None);
        assert_eq!(parsed.remd_contact_type.as_deref(), Some(SECURITY_URI));

        let serialized = parsed.to_xml().expect("serialize lone remd:contactType");
        assert!(!serialized.contains(r#" contactType="http://"#));
        assert!(serialized.contains(&format!(r#"xmlns:remd="{REMD_NAMESPACE}""#)));
        assert!(serialized.contains(r#"contactType="other""#));
        assert!(serialized.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));

        // Manually setting a non-standard value in `contact_type` also avoids emitting it directly.
        let manual = ContactPerson {
            contact_type: Some(SECURITY_URI.to_owned()),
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
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" contactType="other" remd:contactType="technical"/>"#
            ),
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="technical" contactType="other"/>"#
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
        for (xml, field) in [
            (
                r#"<ContactPerson contactType="technical"><Company>A</Company><Company>B</Company></ContactPerson>"#,
                "Company",
            ),
            (
                r#"<ContactPerson contactType="technical"><GivenName>A</GivenName><GivenName>B</GivenName></ContactPerson>"#,
                "GivenName",
            ),
            (
                r#"<ContactPerson contactType="technical"><SurName>A</SurName><SurName>B</SurName></ContactPerson>"#,
                "SurName",
            ),
        ] {
            let err = deserialize_xml::<ContactPerson>(xml)
                .expect_err("expected duplicate element error");
            assert!(
                matches!(err, ParseError::Xml(ref msg) if msg.contains("duplicate") && msg.contains(field)),
                "expected duplicate {field} ParseError::Xml for {xml}, got: {err:?}"
            );
        }
        let attr_err = deserialize_xml::<ContactPerson>(
            r#"<ContactPerson contactType="technical" contactType="support"/>"#,
        )
        .expect_err("expected duplicate attribute error");
        assert!(
            matches!(attr_err, ParseError::InvalidValue(ref msg) if msg.contains("duplicate") && msg.contains("contactType")),
            "expected duplicate contactType ParseError::InvalidValue, got: {attr_err:?}"
        );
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
            parsed.email_addresses,
            vec!["mailto:a@example.org", "mailto:b@example.org"]
        );
        assert_eq!(parsed.telephone_numbers, vec!["+1-555-0100", "+1-555-0101"]);
    }

    #[test]
    fn empty_contact_type_and_duplicate_attributes() {
        let parsed: ContactPerson =
            deserialize_xml(r#"<ContactPerson contactType=""/>"#).expect("empty contactType");
        assert_eq!(parsed.contact_type.as_deref(), Some(""));
        assert_eq!(parsed.remd_contact_type, None);

        assert_unsupported(&parsed);

        // Empty `remd_contact_type` omits `xmlns:remd` and `remd:contactType` when serialized.
        let empty_remd = ContactPerson {
            contact_type: Some("other".to_owned()),
            remd_contact_type: Some(String::new()),
            ..ContactPerson::default()
        };
        let empty_remd_xml = empty_remd.to_xml().expect("serialize empty remd");
        assert!(!empty_remd_xml.contains("remd"));
        assert!(empty_remd_xml.contains(r#"contactType="other""#));

        // Attribute order independence with empty `contactType` or empty `remd:contactType`.
        let empty_ct_with_remd: ContactPerson = deserialize_xml(&format!(
            r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="{SECURITY_URI}" contactType=""/>"#
        ))
        .expect("empty contactType after remd:contactType");
        assert_eq!(empty_ct_with_remd.contact_type.as_deref(), Some(""));
        assert_eq!(
            empty_ct_with_remd.remd_contact_type.as_deref(),
            Some(SECURITY_URI)
        );

        let empty_remd_before_tech: ContactPerson = deserialize_xml(&format!(
            r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="" contactType="technical"/>"#
        ))
        .expect("empty remd:contactType before standard contactType");
        assert_eq!(
            empty_remd_before_tech.contact_type.as_deref(),
            Some("technical")
        );
        assert_eq!(
            empty_remd_before_tech.remd_contact_type.as_deref(),
            Some("")
        );

        // Foreign-namespace `ext:contactType` attributes are ignored (not confused with
        // `contactType` or `remd:contactType`), while arbitrary prefixes bound to
        // `REMD_NAMESPACE` map to `remd_contact_type`.
        for (xml, expected_ct, expected_remd) in [
            (
                format!(
                    r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" xmlns:ext="urn:example:ext" contactType="other" remd:contactType="{SECURITY_URI}" ext:contactType="urn:example:other"/>"#
                ),
                Some("other"),
                Some(SECURITY_URI),
            ),
            (
                format!(
                    r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:r="{REMD_NAMESPACE}" xmlns:ext="urn:example:ext" contactType="other" r:contactType="technical" ext:contactType="support"/>"#
                ),
                Some("other"),
                Some("technical"),
            ),
            (
                format!(
                    r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" xmlns:ext="urn:example:ext" remd:contactType="{SECURITY_URI}" ext:contactType="urn:example:other"/>"#
                ),
                None,
                Some(SECURITY_URI),
            ),
            (
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ext="urn:example:ext" contactType="technical" ext:contactType="spoof"/>"#
                    .to_owned(),
                Some("technical"),
                None,
            ),
        ] {
            let parsed: ContactPerson = deserialize_xml(&xml).expect("foreign ext:contactType");
            assert_eq!(parsed.contact_type.as_deref(), expected_ct);
            assert_eq!(parsed.remd_contact_type.as_deref(), expected_remd);
        }

        // Duplicate `REMD_NAMESPACE` `contactType` attributes (same or distinct prefixes) fail.
        for dup in [
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" remd:contactType="{SECURITY_URI}" remd:contactType="urn:example:other"/>"#
            ),
            format!(
                r#"<md:ContactPerson xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:remd="{REMD_NAMESPACE}" xmlns:r2="{REMD_NAMESPACE}" remd:contactType="{SECURITY_URI}" r2:contactType="urn:example:other"/>"#
            ),
        ] {
            let err = deserialize_xml::<ContactPerson>(&dup)
                .expect_err("expected duplicate remd:contactType error");
            assert!(
                matches!(err, ParseError::InvalidValue(ref msg) if msg.contains("duplicate") && msg.contains("contactType")),
                "expected duplicate remd:contactType ParseError::InvalidValue for {dup}, got: {err:?}"
            );
        }
    }

    #[test]
    fn empty_contact_person_defaults_to_empty_vecs() {
        let parsed: ContactPerson =
            deserialize_xml("<ContactPerson/>").expect("empty ContactPerson");
        assert_eq!(parsed, ContactPerson::default());
        assert_unsupported(&parsed);
        assert!(parsed.email_addresses.is_empty());
        assert!(parsed.telephone_numbers.is_empty());
    }

    #[test]
    fn remd_contact_type_forces_contact_type_other() {
        let contact = ContactPerson {
            contact_type: Some("technical".to_owned()),
            remd_contact_type: Some(SECURITY_URI.to_owned()),
            ..ContactPerson::default()
        };
        let xml = contact.to_xml().expect("serialize ContactPerson");
        assert!(xml.contains(r#" contactType="other""#));
        assert!(!xml.contains(r#" contactType="technical""#));
        assert!(xml.contains(&format!(r#"remd:contactType="{SECURITY_URI}""#)));
    }

    #[test]
    fn whitespace_only_contact_types_behave_like_empty() {
        for ws in ["   ", " \t\r\n "] {
            let contact = ContactPerson {
                contact_type: Some("technical".to_owned()),
                remd_contact_type: Some(ws.to_owned()),
                ..ContactPerson::default()
            };
            let xml = contact.to_xml().expect("serialize ContactPerson");
            assert!(xml.contains(r#"contactType="technical""#), "xml: {xml}");
            assert!(!xml.contains("remd"), "xml: {xml}");

            let lone_remd = ContactPerson {
                contact_type: None,
                remd_contact_type: Some(ws.to_owned()),
                ..ContactPerson::default()
            };
            assert_unsupported(&lone_remd);
            assert_unsupported(&ContactPerson {
                contact_type: Some(ws.to_owned()),
                ..ContactPerson::default()
            });
        }
    }
}
