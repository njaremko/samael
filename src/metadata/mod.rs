mod affiliation_descriptor;
mod attribute_consuming_service;
mod contact_person;
mod encryption_method;
mod endpoint;
mod entity_descriptor;
mod helpers;
mod key_descriptor;
mod localized;
mod mdui;
mod organization;
mod sp_sso_descriptor;

pub use affiliation_descriptor::*;
pub use attribute_consuming_service::{AttributeConsumingService, RequestedAttribute};
pub use contact_person::*;
pub use encryption_method::EncryptionMethod;
pub use endpoint::*;
pub use entity_descriptor::{
    EntitiesDescriptor, EntityDescriptor, EntityDescriptorIterator, EntityDescriptorType, Error,
    MAX_ENTITIES_DESCRIPTOR_DEPTH,
};
pub use helpers::IgnoredElement;
pub use key_descriptor::KeyDescriptor;
pub use localized::*;
pub use mdui::{Keywords, Logo, RoleExtensions, UiInfo};
pub use organization::Organization;
pub use sp_sso_descriptor::SpSsoDescriptor;

use crate::attribute::Attribute;
use crate::signature::Signature;
use crate::traits::{format_timestamp, write_text_element, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;

// HTTP_POST_BINDING is the official URN for the HTTP-POST binding (transport)
pub const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

// HTTP_REDIRECT_BINDING is the official URN for the HTTP-Redirect binding (transport)
pub const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

#[derive(Clone, Copy, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum NameIdFormat {
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")]
    UnspecifiedNameIDFormat,
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient")]
    TransientNameIDFormat,
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")]
    EmailAddressNameIDFormat,
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")]
    PersistentNameIDFormat,
}

impl NameIdFormat {
    pub fn value(&self) -> &'static str {
        match self {
            NameIdFormat::UnspecifiedNameIDFormat => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
            }
            NameIdFormat::TransientNameIDFormat => {
                "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
            }
            NameIdFormat::EmailAddressNameIDFormat => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
            }
            NameIdFormat::PersistentNameIDFormat => {
                "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
            }
        }
    }
}

pub(crate) fn push_role_descriptor_attrs(
    root: &mut BytesStart<'_>,
    id: Option<&str>,
    valid_until: Option<Timestamp>,
    cache_duration: Option<&str>,
    protocol_support_enumeration: Option<&str>,
    error_url: Option<&str>,
) {
    if let Some(id) = id {
        root.push_attribute(("ID", id));
    }
    if let Some(valid_until) = valid_until {
        let formatted = format_timestamp(valid_until);
        root.push_attribute(("validUntil", formatted.as_str()));
    }
    if let Some(cache_duration) = cache_duration {
        root.push_attribute(("cacheDuration", cache_duration));
    }
    if let Some(protocol_support_enumeration) = protocol_support_enumeration {
        root.push_attribute(("protocolSupportEnumeration", protocol_support_enumeration));
    }
    if let Some(error_url) = error_url {
        root.push_attribute(("errorURL", error_url));
    }
}

pub(crate) fn write_role_descriptor_children<W: Write>(
    writer: &mut Writer<W>,
    signature: Option<&Signature>,
    key_descriptors: &[KeyDescriptor],
    organization: Option<&Organization>,
    contact_people: &[ContactPerson],
) -> Result<(), XmlWriteError> {
    if let Some(signature) = signature {
        signature.write_xml(writer)?;
    }
    for descriptor in key_descriptors {
        descriptor.write_xml(writer)?;
    }
    if let Some(organization) = organization {
        organization.write_xml(writer)?;
    }
    for contact in contact_people {
        contact.write_xml(writer)?;
    }
    Ok(())
}

pub(crate) fn write_sso_descriptor_children<W: Write>(
    writer: &mut Writer<W>,
    artifact_resolution_service: &[IndexedEndpoint],
    single_logout_services: &[Endpoint],
    manage_name_id_services: &[Endpoint],
    name_id_formats: &[String],
) -> Result<(), XmlWriteError> {
    for service in artifact_resolution_service {
        service.write_xml_as(writer, "md:ArtifactResolutionService")?;
    }
    for service in single_logout_services {
        service.write_xml_as(writer, "md:SingleLogoutService")?;
    }
    for service in manage_name_id_services {
        service.write_xml_as(writer, "md:ManageNameIDService")?;
    }
    for format in name_id_formats {
        write_text_element(writer, "md:NameIDFormat", format)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoleDescriptor {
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
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson", default)]
    pub contact_people: Vec<ContactPerson>,
}

const ROLE_DESCRIPTOR_NAME: &str = "md:RoleDescriptor";

impl ToXml for RoleDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ROLE_DESCRIPTOR_NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        writer.write_event(Event::Start(root))?;
        write_role_descriptor_children(
            writer,
            self.signature.as_ref(),
            &self.key_descriptors,
            self.organization.as_ref(),
            &self.contact_people,
        )?;
        writer.write_event(Event::End(BytesEnd::new(ROLE_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct IdpSsoDescriptor {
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
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson", default)]
    pub contact_people: Vec<ContactPerson>,
    #[serde(rename = "ArtifactResolutionService", default)]
    pub artifact_resolution_service: Vec<IndexedEndpoint>,
    #[serde(rename = "SingleLogoutService", default)]
    pub single_logout_services: Vec<Endpoint>,
    #[serde(rename = "ManageNameIDService", default)]
    pub manage_name_id_services: Vec<Endpoint>,
    #[serde(rename = "NameIDFormat", default)]
    pub name_id_formats: Vec<String>,
    // ^-SSODescriptor
    #[serde(rename = "@WantAuthnRequestsSigned")]
    pub want_authn_requests_signed: Option<bool>,
    #[serde(rename = "SingleSignOnService", default)]
    pub single_sign_on_services: Vec<Endpoint>,
    #[serde(rename = "NameIDMappingService", default)]
    pub name_id_mapping_services: Vec<Endpoint>,
    #[serde(rename = "AssertionIDRequestService", default)]
    pub assertion_id_request_services: Vec<Endpoint>,
    #[serde(rename = "AttributeProfile", default)]
    pub attribute_profiles: Vec<String>,
    #[serde(rename = "Attribute", default)]
    pub attributes: Vec<Attribute>,
}

impl IdpSsoDescriptor {
    /// Returns the first `SingleSignOnService` location matching `binding`.
    pub fn sso_binding_location(&self, binding: &str) -> Option<&str> {
        self.single_sign_on_services
            .iter()
            .find(|service| service.binding == binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first `SingleLogoutService` location matching `binding`.
    pub fn slo_binding_location(&self, binding: &str) -> Option<&str> {
        self.single_logout_services
            .iter()
            .find(|service| service.binding == binding)
            .map(|service| service.location.as_str())
    }
}

const IDP_SSO_DESCRIPTOR_NAME: &str = "md:IDPSSODescriptor";

impl ToXml for IdpSsoDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(IDP_SSO_DESCRIPTOR_NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        if let Some(want_authn_requests_signed) = self.want_authn_requests_signed {
            root.push_attribute((
                "WantAuthnRequestsSigned",
                if want_authn_requests_signed {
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
            &self.key_descriptors,
            self.organization.as_ref(),
            &self.contact_people,
        )?;
        write_sso_descriptor_children(
            writer,
            &self.artifact_resolution_service,
            &self.single_logout_services,
            &self.manage_name_id_services,
            &self.name_id_formats,
        )?;
        for service in &self.single_sign_on_services {
            service.write_xml_as(writer, "md:SingleSignOnService")?;
        }
        for service in &self.name_id_mapping_services {
            service.write_xml_as(writer, "md:NameIDMappingService")?;
        }
        for service in &self.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        for profile in &self.attribute_profiles {
            write_text_element(writer, "md:AttributeProfile", profile)?;
        }
        for attribute in &self.attributes {
            attribute.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(IDP_SSO_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnAuthorityDescriptors {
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
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson", default)]
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    #[serde(rename = "AuthnQueryService", default)]
    pub authn_query_services: Vec<Endpoint>,
    #[serde(rename = "AssertionIDRequestService", default)]
    pub assertion_id_request_services: Vec<Endpoint>,
    #[serde(rename = "NameIDFormat", default)]
    pub name_id_formats: Vec<String>,
}

const AUTHN_AUTHORITY_DESCRIPTOR_NAME: &str = "md:AuthnAuthorityDescriptor";

impl ToXml for AuthnAuthorityDescriptors {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(AUTHN_AUTHORITY_DESCRIPTOR_NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        writer.write_event(Event::Start(root))?;
        write_role_descriptor_children(
            writer,
            self.signature.as_ref(),
            &self.key_descriptors,
            self.organization.as_ref(),
            &self.contact_people,
        )?;
        for service in &self.authn_query_services {
            service.write_xml_as(writer, "md:AuthnQueryService")?;
        }
        for service in &self.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        for format in &self.name_id_formats {
            write_text_element(writer, "md:NameIDFormat", format)?;
        }
        writer.write_event(Event::End(BytesEnd::new(AUTHN_AUTHORITY_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeAuthorityDescriptors {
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
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson", default)]
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    #[serde(rename = "AttributeService", default)]
    pub attribute_services: Vec<Endpoint>,
    #[serde(rename = "AssertionIDRequestService", default)]
    pub assertion_id_request_services: Vec<Endpoint>,
    #[serde(rename = "NameIDFormat", default)]
    pub name_id_formats: Vec<String>,
    #[serde(rename = "AttributeProfile", default)]
    pub attribute_profiles: Vec<String>,
    #[serde(rename = "Attribute", default)]
    pub attributes: Vec<Attribute>,
}

const ATTRIBUTE_AUTHORITY_DESCRIPTOR_NAME: &str = "md:AttributeAuthorityDescriptor";

impl ToXml for AttributeAuthorityDescriptors {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_AUTHORITY_DESCRIPTOR_NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        writer.write_event(Event::Start(root))?;
        write_role_descriptor_children(
            writer,
            self.signature.as_ref(),
            &self.key_descriptors,
            self.organization.as_ref(),
            &self.contact_people,
        )?;
        for service in &self.attribute_services {
            service.write_xml_as(writer, "md:AttributeService")?;
        }
        for service in &self.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        for format in &self.name_id_formats {
            write_text_element(writer, "md:NameIDFormat", format)?;
        }
        for profile in &self.attribute_profiles {
            write_text_element(writer, "md:AttributeProfile", profile)?;
        }
        for attribute in &self.attributes {
            attribute.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(
            ATTRIBUTE_AUTHORITY_DESCRIPTOR_NAME,
        )))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct PdpDescriptors {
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
    #[serde(rename = "KeyDescriptor", default)]
    pub key_descriptors: Vec<KeyDescriptor>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
    #[serde(rename = "ContactPerson", default)]
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    #[serde(rename = "AuthzService", default)]
    pub authz_services: Vec<Endpoint>,
    #[serde(rename = "AssertionIDRequestService", default)]
    pub assertion_id_request_services: Vec<Endpoint>,
    #[serde(rename = "NameIDFormat", default)]
    pub name_id_formats: Vec<String>,
}

const PDP_DESCRIPTOR_NAME: &str = "md:PDPDescriptor";

impl ToXml for PdpDescriptors {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(PDP_DESCRIPTOR_NAME);
        push_role_descriptor_attrs(
            &mut root,
            self.id.as_deref(),
            self.valid_until,
            self.cache_duration.as_deref(),
            self.protocol_support_enumeration.as_deref(),
            self.error_url.as_deref(),
        );
        writer.write_event(Event::Start(root))?;
        write_role_descriptor_children(
            writer,
            self.signature.as_ref(),
            &self.key_descriptors,
            self.organization.as_ref(),
            &self.contact_people,
        )?;
        for service in &self.authz_services {
            service.write_xml_as(writer, "md:AuthzService")?;
        }
        for service in &self.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        for format in &self.name_id_formats {
            write_text_element(writer, "md:NameIDFormat", format)?;
        }
        writer.write_event(Event::End(BytesEnd::new(PDP_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}
