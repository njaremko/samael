use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use samael_core::traits::{XmlWriteError, XmlWriter, push_opt_attr};
use serde::Deserialize;

/// SAML 2.0 metadata `localizedNameType` pairing text with an optional language tag.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LocalizedName {
    /// Optional language tag (`xml:lang`).
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// Localized string value.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl LocalizedName {
    pub(crate) fn write_xml_as<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        element_name: &str,
    ) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut root = BytesStart::new(element_name);
        push_opt_attr(&mut root, "xml:lang", self.lang.as_deref());
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::Text(BytesText::new(&self.value)))?;
        writer.write_event(Event::End(BytesEnd::new(element_name)))?;
        Ok(())
    }
}

/// SAML 2.0 metadata `localizedURIType` pairing a URI with an optional language tag.
pub type LocalizedUri = LocalizedName;
