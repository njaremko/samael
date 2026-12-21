use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter};

use crate::localized::write_localized_names;
use crate::{LocalizedName, LocalizedUri};

const NAME: &str = "md:Organization";

/// SAML 2.0 `<md:Organization>` element identifying the organization responsible for an entity or role.
///
/// [`ToXml`] requires at least one name, one display name, and one URL. Each entry
/// must have a nonblank `xml:lang`.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Organization {
    /// Formal localized organization names (`<md:OrganizationName>`).
    pub organization_names: Vec<LocalizedName>,
    /// Human-readable localized display names (`<md:OrganizationDisplayName>`).
    pub organization_display_names: Vec<LocalizedName>,
    /// Localized URLs with information about the organization (`<md:OrganizationURL>`).
    pub organization_urls: Vec<LocalizedUri>,
}

impl_xml_struct_deserialize! {
    for Organization ("an Organization child element", "a SAML2 Organization element") {
        vec {
            "OrganizationName" => organization_names,
            "OrganizationDisplayName" => organization_display_names,
            "OrganizationURL" => organization_urls,
        }
    }
}

impl ToXml for Organization {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.organization_names.is_empty()
            || self.organization_display_names.is_empty()
            || self.organization_urls.is_empty()
        {
            return Err(XmlWriteError::UnsupportedContent(
                "md:Organization requires OrganizationName, OrganizationDisplayName and OrganizationURL",
            ));
        }
        writer.write_event(Event::Start(BytesStart::new(NAME)))?;
        write_localized_names(writer, "md:OrganizationName", &self.organization_names)?;
        write_localized_names(
            writer,
            "md:OrganizationDisplayName",
            &self.organization_display_names,
        )?;
        write_localized_names(writer, "md:OrganizationURL", &self.organization_urls)?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use samael_core::traits::{ToXml, deserialize_xml};

    use super::Organization;
    use crate::{assert_unsupported, assert_unsupported_before_write};

    fn organization() -> Organization {
        deserialize_xml(
            r#"<Organization>
            <OrganizationName xml:lang="en">Example Inc.</OrganizationName>
            <OrganizationDisplayName xml:lang="en">Example</OrganizationDisplayName>
            <OrganizationURL xml:lang="en">https://example.org/</OrganizationURL>
            <OrganizationURL xml:lang="en">https://example.org/about</OrganizationURL>
        </Organization>"#,
        )
        .unwrap()
    }

    #[test]
    fn organization_allows_multiple_urls_in_one_language() {
        let org = organization();
        let xml = org.to_xml().unwrap();
        assert_eq!(
            xml.matches(r#"<md:OrganizationURL xml:lang="en">"#).count(),
            2
        );
        assert!(xml.contains(">https://example.org/</md:OrganizationURL>"));
        assert!(xml.contains(">https://example.org/about</md:OrganizationURL>"));
    }

    #[test]
    fn organization_requires_names_display_names_and_urls_before_start_tag() {
        let org = organization();
        assert_unsupported_before_write(&Organization {
            organization_names: vec![],
            ..org.clone()
        });
        assert_unsupported_before_write(&Organization {
            organization_display_names: vec![],
            ..org.clone()
        });
        assert_unsupported_before_write(&Organization {
            organization_urls: vec![],
            ..org
        });
    }

    #[test]
    fn organization_requires_language_on_every_entry() {
        for lang in [None, Some(""), Some(" \t\r\n")] {
            let mut org = organization();
            org.organization_urls[1].lang = lang.map(str::to_owned);
            assert_unsupported(&org);
        }
    }
}
