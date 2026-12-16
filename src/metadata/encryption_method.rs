use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:EncryptionMethod";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptionMethod {
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
}

impl ToXml for EncryptionMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
