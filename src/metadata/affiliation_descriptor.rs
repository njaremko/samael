use crate::metadata::KeyDescriptor;
use crate::signature::Signature;
use crate::traits::{format_timestamp, write_text_element, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:AffiliationDescriptor";

#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AffiliationDescriptor {
    #[serde(rename = "@affiliationOwnerID")]
    pub affiliation_owner_id: Option<String>,
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    #[serde(rename = "@validUntil")]
    pub valid_until: Option<Timestamp>,
    #[serde(rename = "@cacheDuration")]
    pub cache_duration: Option<String>,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    #[serde(rename = "AffiliateMember", default)]
    pub affiliate_members: Vec<String>,
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
}

impl ToXml for AffiliationDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        if let Some(owner_id) = &self.affiliation_owner_id {
            root.push_attribute(("affiliationOwnerID", owner_id.as_str()));
        }
        if let Some(id) = &self.id {
            root.push_attribute(("ID", id.as_str()));
        }
        if let Some(valid_until) = self.valid_until {
            let formatted = format_timestamp(valid_until);
            root.push_attribute(("validUntil", formatted.as_str()));
        }
        if let Some(cache_duration) = &self.cache_duration {
            root.push_attribute(("cacheDuration", cache_duration.as_str()));
        }
        writer.write_event(Event::Start(root))?;

        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        for member in &self.affiliate_members {
            write_text_element(writer, "md:AffiliateMember", member)?;
        }
        for key_descriptor in &self.key_descriptors {
            key_descriptor.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
