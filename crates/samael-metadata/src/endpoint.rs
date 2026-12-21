use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::traits::{
    XmlWriteError, XmlWriter, push_opt_attr, push_opt_bool_attr, push_xml_attr,
};
use serde::Deserialize;

/// SAML 2.0 metadata `EndpointType` describing a protocol endpoint.
#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Endpoint {
    /// SAML binding URI supported by this endpoint (`Binding`).
    #[serde(rename = "@Binding")]
    pub binding: String,
    /// Destination URI where protocol messages are sent (`Location`).
    #[serde(rename = "@Location")]
    pub location: String,
    /// Optional URI where responses are sent instead of `Location` (`ResponseLocation`).
    #[serde(rename = "@ResponseLocation")]
    pub response_location: Option<String>,
}

impl Endpoint {
    pub(crate) fn write_xml_as<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        element_name: &str,
        allow_response_location: bool,
    ) -> Result<(), XmlWriteError> {
        if !allow_response_location && self.response_location.is_some() {
            return Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint",
            ));
        }
        let mut root = BytesStart::new(element_name);
        push_xml_attr(&mut root, "Binding", &self.binding);
        push_xml_attr(&mut root, "Location", &self.location);
        push_opt_attr(
            &mut root,
            "ResponseLocation",
            self.response_location.as_deref(),
        );
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}

/// SAML 2.0 metadata `IndexedEndpointType` extending an endpoint with an index and default flag.
#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct IndexedEndpoint {
    /// SAML binding URI supported by this endpoint (`Binding`).
    #[serde(rename = "@Binding")]
    pub binding: String,
    /// Destination URI where protocol messages are sent (`Location`).
    #[serde(rename = "@Location")]
    pub location: String,
    /// Optional URI where responses are sent instead of `Location` (`ResponseLocation`).
    #[serde(rename = "@ResponseLocation")]
    pub response_location: Option<String>,
    /// Unique non-negative index identifying this endpoint (`index`).
    #[serde(rename = "@index")]
    pub index: u16,
    /// Optional flag indicating whether this endpoint is the default (`isDefault`).
    #[serde(rename = "@isDefault")]
    pub is_default: Option<bool>,
}

impl IndexedEndpoint {
    pub(crate) fn write_xml_as<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        element_name: &str,
        allow_response_location: bool,
    ) -> Result<(), XmlWriteError> {
        if !allow_response_location && self.response_location.is_some() {
            return Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint",
            ));
        }
        let mut root = BytesStart::new(element_name);
        push_xml_attr(&mut root, "Binding", &self.binding);
        push_xml_attr(&mut root, "Location", &self.location);
        push_xml_attr(&mut root, "index", &self.index.to_string());
        push_opt_attr(
            &mut root,
            "ResponseLocation",
            self.response_location.as_deref(),
        );
        push_opt_bool_attr(&mut root, "isDefault", self.is_default);
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}
