use crate::crypto::SAML_ASSERTION_NS;
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "saml2:Issuer";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Issuer {
    #[serde(rename = "@NameQualifier")]
    pub name_qualifier: Option<String>,
    #[serde(rename = "@SPNameQualifier")]
    pub sp_name_qualifier: Option<String>,
    #[serde(rename = "@Format")]
    pub format: Option<String>,
    #[serde(rename = "@SPProvidedID")]
    pub sp_provided_id: Option<String>,
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl ToXml for Issuer {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        if let Some(name_qualifier) = &self.name_qualifier {
            root.push_attribute(("NameQualifier", name_qualifier.as_str()));
        }
        if let Some(sp_name_qualifier) = &self.sp_name_qualifier {
            root.push_attribute(("SPNameQualifier", sp_name_qualifier.as_str()));
        }
        if let Some(format) = &self.format {
            root.push_attribute(("Format", format.as_str()));
        }
        if let Some(sp_provided_id) = &self.sp_provided_id {
            root.push_attribute(("SPProvidedID", sp_provided_id.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(value) = &self.value {
            writer.write_event(Event::Text(BytesText::new(value)))?;
        }
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_issuer_escaping_round_trip() {
        let issuer = Issuer {
            value: Some(r#"https://idp.example.com/?a=1&b=<2>"'"#.to_string()),
            ..Default::default()
        };
        let xml = issuer.to_xml().expect("failed to serialize Issuer");
        assert!(xml.contains("&lt;2&gt;"));
        let reparsed: Issuer = quick_xml::de::from_str(&xml).expect("failed to re-parse Issuer");
        assert_eq!(reparsed, issuer);
    }
}
