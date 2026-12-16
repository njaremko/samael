use crate::metadata::{
    push_role_descriptor_attrs, write_role_descriptor_children, write_sso_descriptor_children,
    AttributeConsumingService, ContactPerson, Endpoint, IndexedEndpoint, KeyDescriptor,
    Organization, RoleExtensions,
};
use crate::signature::Signature;
use crate::traits::{ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "md:SPSSODescriptor";

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SpSsoDescriptor {
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    #[serde(rename = "@validUntil")]
    pub valid_until: Option<Timestamp>,
    #[serde(rename = "@cacheDuration")]
    pub cache_duration: Option<String>,
    #[serde(rename = "@protocolSupportEnumeration")]
    pub protocol_support_enumeration: Option<String>,
    #[serde(rename = "@errorURL")]
    pub error_url: Option<String>,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
    #[serde(rename = "Extensions")]
    pub extensions: Option<RoleExtensions>,
    #[serde(rename = "KeyDescriptor")]
    pub key_descriptors: Option<Vec<KeyDescriptor>>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson")]
    pub contact_people: Option<Vec<ContactPerson>>,
    #[serde(rename = "ArtifactResolutionService")]
    pub artifact_resolution_service: Option<Vec<IndexedEndpoint>>,
    #[serde(rename = "SingleLogoutService")]
    pub single_logout_services: Option<Vec<Endpoint>>,
    #[serde(rename = "ManageNameIDService")]
    pub manage_name_id_services: Option<Vec<Endpoint>>,
    #[serde(rename = "NameIDFormat")]
    pub name_id_formats: Option<Vec<String>>,
    // ^-SSODescriptor
    #[serde(rename = "@AuthnRequestsSigned")]
    pub authn_requests_signed: Option<bool>,
    #[serde(rename = "@WantAssertionsSigned")]
    pub want_assertions_signed: Option<bool>,
    #[serde(rename = "AssertionConsumerService")]
    pub assertion_consumer_services: Vec<IndexedEndpoint>,
    #[serde(rename = "AttributeConsumingService")]
    pub attribute_consuming_services: Option<Vec<AttributeConsumingService>>,
}

impl ToXml for SpSsoDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        if let Some(authn_requests_signed) = self.authn_requests_signed {
            root.push_attribute((
                "AuthnRequestsSigned",
                if authn_requests_signed {
                    "true"
                } else {
                    "false"
                },
            ));
        }
        if let Some(want_assertions_signed) = self.want_assertions_signed {
            root.push_attribute((
                "WantAssertionsSigned",
                if want_assertions_signed {
                    "true"
                } else {
                    "false"
                },
            ));
        }
        writer.write_event(Event::Start(root))?;

        write_role_descriptor_children(
            writer,
            self.signature.as_ref(),
            self.key_descriptors.as_deref().unwrap_or(&[]),
            self.organization.as_ref(),
            self.contact_people.as_deref().unwrap_or(&[]),
        )?;
        write_sso_descriptor_children(
            writer,
            self.artifact_resolution_service.as_deref().unwrap_or(&[]),
            self.single_logout_services.as_deref().unwrap_or(&[]),
            self.manage_name_id_services.as_deref().unwrap_or(&[]),
            self.name_id_formats.as_deref().unwrap_or(&[]),
        )?;
        for service in &self.assertion_consumer_services {
            service.write_xml_as(writer, "md:AssertionConsumerService")?;
        }
        for service in self.attribute_consuming_services.iter().flatten() {
            service.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}
