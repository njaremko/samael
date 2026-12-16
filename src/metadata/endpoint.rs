use crate::traits::XmlWriteError;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Endpoint {
    #[serde(rename = "@Binding")]
    pub binding: String,
    #[serde(rename = "@Location")]
    pub location: String,
    #[serde(rename = "@ResponseLocation")]
    pub response_location: Option<String>,
}

impl Endpoint {
    pub fn write_xml_as<W: Write>(
        &self,
        writer: &mut Writer<W>,
        element_name: &str,
    ) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(element_name);
        root.push_attribute(("Binding", self.binding.as_str()));
        root.push_attribute(("Location", self.location.as_str()));
        if let Some(response_location) = &self.response_location {
            root.push_attribute(("ResponseLocation", response_location.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct IndexedEndpoint {
    #[serde(rename = "@Binding")]
    pub binding: String,
    #[serde(rename = "@Location")]
    pub location: String,
    #[serde(rename = "@ResponseLocation")]
    pub response_location: Option<String>,
    #[serde(rename = "@index")]
    pub index: usize,
    #[serde(rename = "@isDefault")]
    pub is_default: Option<bool>,
}

impl IndexedEndpoint {
    pub fn write_xml_as<W: Write>(
        &self,
        writer: &mut Writer<W>,
        element_name: &str,
    ) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(element_name);
        let index = self.index.to_string();
        root.push_attribute(("Binding", self.binding.as_str()));
        root.push_attribute(("Location", self.location.as_str()));
        root.push_attribute(("index", index.as_str()));
        if let Some(response_location) = &self.response_location {
            root.push_attribute(("ResponseLocation", response_location.as_str()));
        }
        if let Some(is_default) = self.is_default {
            root.push_attribute(("isDefault", if is_default { "true" } else { "false" }));
        }
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}
