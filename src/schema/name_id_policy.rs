use crate::crypto::SAML_PROTOCOL_NS;
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "saml2p:NameIDPolicy";

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct NameIdPolicy {
    #[serde(rename = "@Format")]
    pub format: Option<String>,
    #[serde(rename = "@SPNameQualifier")]
    pub sp_name_qualifier: Option<String>,
    #[serde(rename = "@AllowCreate")]
    pub allow_create: Option<bool>,
}

impl ToXml for NameIdPolicy {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("xmlns:saml2p", SAML_PROTOCOL_NS));
        if let Some(format) = &self.format {
            root.push_attribute(("Format", format.as_str()));
        }
        if let Some(sp_name_qualifier) = &self.sp_name_qualifier {
            root.push_attribute(("SPNameQualifier", sp_name_qualifier.as_str()));
        }
        if let Some(allow_create) = self.allow_create {
            root.push_attribute(("AllowCreate", if allow_create { "true" } else { "false" }));
        }
        writer.write_event(Event::Empty(root))?;
        Ok(())
    }
}
