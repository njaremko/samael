use crate::metadata::{LocalizedName, LocalizedUri};
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:Organization";

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Organization {
    #[serde(rename = "OrganizationName")]
    pub organization_names: Option<Vec<LocalizedName>>,
    #[serde(rename = "OrganizationDisplayName")]
    pub organization_display_names: Option<Vec<LocalizedName>>,
    #[serde(rename = "OrganizationURL")]
    pub organization_urls: Option<Vec<LocalizedUri>>,
}

impl ToXml for Organization {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(NAME)))?;
        for name in self.organization_names.iter().flatten() {
            name.write_xml_as(writer, "md:OrganizationName")?;
        }
        for name in self.organization_display_names.iter().flatten() {
            name.write_xml_as(writer, "md:OrganizationDisplayName")?;
        }
        for url in self.organization_urls.iter().flatten() {
            url.write_xml_as(writer, "md:OrganizationURL")?;
        }
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
