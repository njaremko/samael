use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter};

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
        writer
            .inner_mut()
            .write_event(Event::Start(BytesStart::new(NAME)))?;
        for name in &self.organization_names {
            name.write_xml_as(writer, "md:OrganizationName")?;
        }
        for name in &self.organization_display_names {
            name.write_xml_as(writer, "md:OrganizationDisplayName")?;
        }
        for url in &self.organization_urls {
            url.write_xml_as(writer, "md:OrganizationURL")?;
        }
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
