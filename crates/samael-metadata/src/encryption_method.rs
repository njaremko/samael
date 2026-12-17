use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter};
use serde::Deserialize;

const NAME: &str = "md:EncryptionMethod";

/// SAML 2.0 `<md:EncryptionMethod>` element specifying a supported encryption algorithm.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptionMethod {
    /// XML Encryption algorithm URI (`Algorithm`).
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
}

impl ToXml for EncryptionMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
