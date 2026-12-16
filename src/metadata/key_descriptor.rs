use crate::key_info::KeyInfo;
use crate::metadata::EncryptionMethod;
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:KeyDescriptor";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct KeyDescriptor {
    #[serde(rename = "@use")]
    pub key_use: Option<String>,
    #[serde(rename = "KeyInfo")]
    pub key_info: KeyInfo,
    #[serde(rename = "EncryptionMethod")]
    pub encryption_methods: Option<Vec<EncryptionMethod>>,
}

impl KeyDescriptor {
    /// Returns `true` if this key may be used for signing (SAML2 Metadata §2.4.1.1:
    /// an omitted `use` attribute is valid for both signing and encryption).
    pub fn is_signing(&self) -> bool {
        self.key_use.as_deref().is_none_or(|u| u == "signing")
    }

    /// Returns `true` if this key may be used for encryption (SAML2 Metadata §2.4.1.1:
    /// an omitted `use` attribute is valid for both signing and encryption).
    pub fn is_encryption(&self) -> bool {
        self.key_use.as_deref().is_none_or(|u| u == "encryption")
    }
}

impl ToXml for KeyDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        if let Some(key_use) = &self.key_use {
            root.push_attribute(("use", key_use.as_str()));
        }
        writer.write_event(Event::Start(root))?;

        self.key_info.write_xml(writer)?;

        for method in self.encryption_methods.iter().flatten() {
            method.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::KeyDescriptor;

    fn parse(xml: &str) -> KeyDescriptor {
        quick_xml::de::from_str(xml).expect("valid KeyDescriptor")
    }

    #[test]
    fn key_use_semantics() {
        let omitted = parse("<KeyDescriptor><KeyInfo/></KeyDescriptor>");
        assert!(omitted.is_signing());
        assert!(omitted.is_encryption());

        let signing = parse(r#"<KeyDescriptor use="signing"><KeyInfo/></KeyDescriptor>"#);
        assert!(signing.is_signing());
        assert!(!signing.is_encryption());

        let encryption = parse(r#"<KeyDescriptor use="encryption"><KeyInfo/></KeyDescriptor>"#);
        assert!(!encryption.is_signing());
        assert!(encryption.is_encryption());

        let empty = parse(r#"<KeyDescriptor use=""><KeyInfo/></KeyDescriptor>"#);
        assert!(!empty.is_signing());
        assert!(!empty.is_encryption());
    }
}
