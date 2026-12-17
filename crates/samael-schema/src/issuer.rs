use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use samael_core::ns::SAML_ASSERTION_NS;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter, push_opt_attr};
use serde::Deserialize;

const NAME: &str = "saml2:Issuer";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);

/// SAML 2.0 `<saml2:Issuer>` element identifying the entity that generated a message or assertion.
#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Issuer {
    /// Security or administrative domain that qualifies the issuer identifier (`NameQualifier`).
    #[serde(rename = "@NameQualifier")]
    pub name_qualifier: Option<String>,
    /// Service provider domain that further qualifies the issuer identifier (`SPNameQualifier`).
    #[serde(rename = "@SPNameQualifier")]
    pub sp_name_qualifier: Option<String>,
    /// URI classifying the syntax and semantics of the issuer identifier (`Format`).
    #[serde(rename = "@Format")]
    pub format: Option<String>,
    /// Alternative identifier for the issuer established by a service provider (`SPProvidedID`).
    #[serde(rename = "@SPProvidedID")]
    pub sp_provided_id: Option<String>,
    /// Text content of the `<saml2:Issuer>` element (typically the entity ID URI).
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl ToXml for Issuer {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        push_opt_attr(&mut root, "NameQualifier", self.name_qualifier.as_deref());
        push_opt_attr(
            &mut root,
            "SPNameQualifier",
            self.sp_name_qualifier.as_deref(),
        );
        push_opt_attr(&mut root, "Format", self.format.as_deref());
        push_opt_attr(&mut root, "SPProvidedID", self.sp_provided_id.as_deref());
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
            value: Some(r#"https://idp.example.com/?a=1&b=<2>"'"#.to_owned()),
            ..Default::default()
        };
        let xml = issuer.to_xml().expect("failed to serialize Issuer");
        assert!(xml.contains("&lt;2&gt;"));
        let reparsed: Issuer =
            samael_core::traits::deserialize_xml(&xml).expect("failed to re-parse Issuer");
        assert_eq!(reparsed, issuer);
    }
}
