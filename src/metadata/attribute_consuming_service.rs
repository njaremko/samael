use crate::attribute::AttributeValue;
use crate::metadata::LocalizedName;
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:AttributeConsumingService";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeConsumingService {
    #[serde(rename = "@index")]
    pub index: usize,
    #[serde(rename = "@isDefault")]
    pub is_default: Option<bool>,
    #[serde(rename = "ServiceName", default)]
    pub service_names: Vec<LocalizedName>,
    #[serde(rename = "ServiceDescription")]
    pub service_descriptions: Option<Vec<LocalizedName>>,
    #[serde(rename = "RequestedAttribute", default)]
    pub request_attributes: Vec<RequestedAttribute>,
}

impl ToXml for AttributeConsumingService {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        let index = self.index.to_string();
        root.push_attribute(("index", index.as_str()));
        if let Some(is_default) = self.is_default {
            root.push_attribute(("isDefault", if is_default { "true" } else { "false" }));
        }
        writer.write_event(Event::Start(root))?;

        for name in &self.service_names {
            name.write_xml_as(writer, "md:ServiceName")?;
        }
        for description in self.service_descriptions.iter().flatten() {
            description.write_xml_as(writer, "md:ServiceDescription")?;
        }
        for requested_attribute in &self.request_attributes {
            requested_attribute.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const REQUESTED_ATTRIBUTE_NAME: &str = "md:RequestedAttribute";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestedAttribute {
    #[serde(rename = "@FriendlyName")]
    pub friendly_name: Option<String>,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@NameFormat")]
    pub name_format: Option<String>,
    #[serde(rename = "AttributeValue")]
    pub values: Option<Vec<AttributeValue>>,
    #[serde(rename = "@isRequired")]
    pub is_required: Option<bool>,
}

impl ToXml for RequestedAttribute {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(REQUESTED_ATTRIBUTE_NAME);
        root.push_attribute(("Name", self.name.as_str()));
        if let Some(name_format) = &self.name_format {
            root.push_attribute(("NameFormat", name_format.as_str()));
        }
        if let Some(friendly_name) = &self.friendly_name {
            root.push_attribute(("FriendlyName", friendly_name.as_str()));
        }
        if let Some(is_required) = self.is_required {
            root.push_attribute(("isRequired", if is_required { "true" } else { "false" }));
        }
        writer.write_event(Event::Start(root))?;

        for value in self.values.iter().flatten() {
            value.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(REQUESTED_ATTRIBUTE_NAME)))?;
        Ok(())
    }
}
