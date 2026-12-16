use crate::traits::XmlWriteError;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LocalizedName {
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl LocalizedName {
    pub fn write_xml_as<W: Write>(
        &self,
        writer: &mut Writer<W>,
        element_name: &str,
    ) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(element_name);
        if let Some(lang) = &self.lang {
            root.push_attribute(("xml:lang", lang.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::Text(BytesText::new(&self.value)))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}

pub type LocalizedUri = LocalizedName;
