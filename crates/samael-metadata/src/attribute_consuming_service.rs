use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::attribute::AttributeValue;
use samael_core::impl_xml_struct_deserialize;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, push_opt_bool_attr, write_all,
};

use crate::LocalizedName;

const NAME: &str = "md:AttributeConsumingService";

/// SAML 2.0 `<md:AttributeConsumingService>` element describing a service and its requested attributes.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeConsumingService {
    /// Unique non-negative index identifying this service (`index`).
    pub index: usize,
    /// Optional flag indicating whether this service is the default (`isDefault`).
    pub is_default: Option<bool>,
    /// Localized names for the service (`<md:ServiceName>`).
    pub service_names: Vec<LocalizedName>,
    /// Localized descriptions of the service (`<md:ServiceDescription>`).
    pub service_descriptions: Vec<LocalizedName>,
    /// Attributes requested by this service (`<md:RequestedAttribute>`).
    pub requested_attributes: Vec<RequestedAttribute>,
}

impl_xml_struct_deserialize! {
    for AttributeConsumingService (
        "an AttributeConsumingService attribute or child element",
        "a SAML2 AttributeConsumingService element"
    ) {
        req {
            "@index" => index,
        }
        opt {
            "@isDefault" => is_default,
        }
        vec {
            "ServiceName" => service_names,
            "ServiceDescription" => service_descriptions,
            "RequestedAttribute" => requested_attributes,
        }
    }
}

impl ToXml for AttributeConsumingService {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        let index = self.index.to_string();
        root.push_attribute(("index", index.as_str()));
        push_opt_bool_attr(&mut root, "isDefault", self.is_default);
        writer.inner_mut().write_event(Event::Start(root))?;

        for name in &self.service_names {
            name.write_xml_as(writer, "md:ServiceName")?;
        }
        for description in &self.service_descriptions {
            description.write_xml_as(writer, "md:ServiceDescription")?;
        }
        write_all(writer, &self.requested_attributes)?;

        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const REQUESTED_ATTRIBUTE_NAME: &str = "md:RequestedAttribute";

/// SAML 2.0 `<md:RequestedAttribute>` element identifying an attribute requested by a service.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestedAttribute {
    /// Optional human-readable attribute name (`FriendlyName`).
    pub friendly_name: Option<String>,
    /// Attribute identifier (`Name`).
    pub name: String,
    /// Optional URI classifying the format of `Name` (`NameFormat`).
    pub name_format: Option<String>,
    /// Optional requested or constrained attribute values (`<saml2:AttributeValue>`).
    pub values: Vec<AttributeValue>,
    /// Optional flag indicating whether the attribute is required by the service (`isRequired`).
    pub is_required: Option<bool>,
}

impl_xml_struct_deserialize! {
    for RequestedAttribute (
        "a RequestedAttribute attribute or child element",
        "a SAML2 RequestedAttribute element"
    ) {
        req {
            "@Name" => name,
        }
        opt {
            "@FriendlyName" => friendly_name,
            "@NameFormat" => name_format,
            "@isRequired" => is_required,
        }
        vec {
            "AttributeValue" => values,
        }
    }
}

impl ToXml for RequestedAttribute {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(REQUESTED_ATTRIBUTE_NAME);
        root.push_attribute(("Name", self.name.as_str()));
        push_opt_attr(&mut root, "NameFormat", self.name_format.as_deref());
        push_opt_attr(&mut root, "FriendlyName", self.friendly_name.as_deref());
        push_opt_bool_attr(&mut root, "isRequired", self.is_required);
        writer.inner_mut().write_event(Event::Start(root))?;

        write_all(writer, &self.values)?;

        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(REQUESTED_ATTRIBUTE_NAME)))?;
        Ok(())
    }
}
