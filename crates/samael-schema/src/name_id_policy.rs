use std::io::Write;

use quick_xml::events::{BytesStart, Event};
use samael_core::ns::{NAMEID_FORMAT_TRANSIENT, SAML_PROTOCOL_NS};
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, push_opt_bool_attr, trim_xml_ws,
};
use serde::Deserialize;

const NAME: &str = "saml2p:NameIDPolicy";

/// SAML 2.0 `<saml2p:NameIDPolicy>` element constraining the subject identifier returned to a requester.
///
/// # Serialization guards
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if [`Self::allow_create`] is `Some`
/// while [`Self::format`] (after trimming XML 1.0 whitespace) is the transient format
/// (`urn:oasis:names:tc:SAML:2.0:nameid-format:transient`).
#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct NameIdPolicy {
    /// Requested `NameID` format URI (`Format`).
    #[serde(rename = "@Format")]
    pub format: Option<String>,
    /// Affiliation or service provider domain requested to qualify the `NameID` (`SPNameQualifier`).
    #[serde(rename = "@SPNameQualifier")]
    pub sp_name_qualifier: Option<String>,
    /// Whether the identity provider is permitted to create a new identifier for the principal (`AllowCreate`).
    #[serde(rename = "@AllowCreate")]
    pub allow_create: Option<bool>,
}

impl ToXml for NameIdPolicy {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.format.as_deref().map(trim_xml_ws) == Some(NAMEID_FORMAT_TRANSIENT)
            && self.allow_create.is_some()
        {
            return Err(XmlWriteError::UnsupportedContent(
                "NameIDPolicy AllowCreate is forbidden with transient format",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute(("xmlns:saml2p", SAML_PROTOCOL_NS));
        push_opt_attr(&mut root, "Format", self.format.as_deref());
        push_opt_attr(
            &mut root,
            "SPNameQualifier",
            self.sp_name_qualifier.as_deref(),
        );
        push_opt_bool_attr(&mut root, "AllowCreate", self.allow_create);
        writer.write_event(Event::Empty(root))
    }
}
