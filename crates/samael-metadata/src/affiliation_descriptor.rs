use std::io::Write;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::signature::Signature;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, non_empty_trimmed, push_opt_attr, push_opt_timestamp_attr,
    trim_xml_ws, write_all, write_opt, write_text_elements,
};

use crate::KeyDescriptor;

const NAME: &str = "md:AffiliationDescriptor";

/// SAML 2.0 `<md:AffiliationDescriptor>` element describing a group of affiliated entities.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AffiliationDescriptor {
    /// Entity ID of the affiliation owner (`affiliationOwnerID`).
    pub affiliation_owner_id: Option<String>,
    /// Optional document-unique XML identifier (`ID`).
    pub id: Option<String>,
    /// Optional expiration instant after which this descriptor is invalid (`validUntil`).
    pub valid_until: Option<Timestamp>,
    /// Optional maximum cache lifetime as an `xs:duration` string (`cacheDuration`).
    pub cache_duration: Option<String>,
    /// Optional XML digital signature (`<ds:Signature>`) over this descriptor.
    pub signature: Option<Signature>,
    /// Entity IDs of members belonging to the affiliation (`<md:AffiliateMember>`).
    pub affiliate_members: Vec<String>,
    /// Cryptographic keys associated with the affiliation (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
}

impl_xml_struct_deserialize! {
    for AffiliationDescriptor (
        "an AffiliationDescriptor attribute or child element",
        "a SAML2 AffiliationDescriptor element"
    ) {
        opt {
            "@affiliationOwnerID" => affiliation_owner_id,
            "@ID" => id,
            "@validUntil" => valid_until [timestamp],
            "@cacheDuration" => cache_duration,
            "Signature" => signature,
        }
        vec {
            "AffiliateMember" => affiliate_members,
            "KeyDescriptor" => key_descriptors,
        }
    }
}

impl ToXml for AffiliationDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if non_empty_trimmed(self.affiliation_owner_id.as_deref()).is_none() {
            return Err(XmlWriteError::UnsupportedContent(
                "md:AffiliationDescriptor requires a non-empty affiliationOwnerID",
            ));
        }
        if self.affiliate_members.is_empty()
            || self
                .affiliate_members
                .iter()
                .any(|id| trim_xml_ws(id).is_empty())
        {
            return Err(XmlWriteError::UnsupportedContent(
                "md:AffiliationDescriptor requires one or more non-empty AffiliateMember IDs",
            ));
        }
        let mut root = BytesStart::new(NAME);
        push_opt_attr(
            &mut root,
            "affiliationOwnerID",
            self.affiliation_owner_id.as_deref(),
        );
        push_opt_attr(&mut root, "ID", self.id.as_deref());
        push_opt_timestamp_attr(&mut root, "validUntil", self.valid_until);
        push_opt_attr(&mut root, "cacheDuration", self.cache_duration.as_deref());
        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.signature.as_ref())?;
        write_text_elements(writer, "md:AffiliateMember", &self.affiliate_members)?;
        write_all(writer, &self.key_descriptors)?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
