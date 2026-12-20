use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter};

use crate::localized::write_localized_names;
use crate::{LocalizedName, LocalizedUri};

const NAME: &str = "md:Organization";

/// SAML 2.0 `<md:Organization>` element identifying the organization responsible for an entity or role.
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
    use samael_core::traits::deserialize_xml;

    use super::Organization;
    use crate::assert_unsupported;

    #[test]
    fn organization_rejects_duplicate_languages_per_element() {
        for name in [
            "OrganizationName",
            "OrganizationDisplayName",
            "OrganizationURL",
        ] {
            let xml = format!(
                r#"<Organization>
                    <{name} xml:lang="fr">one</{name}>
                    <{name} xml:lang=" FR&#xD;">two</{name}>
                </Organization>"#
            );
            assert_unsupported(&deserialize_xml::<Organization>(&xml).unwrap());
        }
    }
}
