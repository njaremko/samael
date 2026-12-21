use jiff::Timestamp;
use samael_core::signature::Signature;
use samael_core::traits::{push_opt_bool_attr, write_all};

use crate::{
    AttributeConsumingService, ContactPerson, Endpoint, IndexedEndpoint, KeyDescriptor,
    Organization, RoleExtensions, deserialize_role_descriptor, write_role_descriptor_xml,
    write_sso_descriptor_children,
};

/// SAML 2.0 `<md:SPSSODescriptor>` element describing a service provider SSO role.
///
/// [`crate::ToXml`] requires a nonblank `protocol_support_enumeration`, at least one
/// `assertion_consumer_services` entry, unique `index` values within each indexed collection
/// (`artifact_resolution_services`, `assertion_consumer_services`, and
/// `attribute_consuming_services`), and `response_location: None` on every
/// `artifact_resolution_services` entry. An `id`, if present, must be an XML NCName; a `signature`
/// requires an `id` and a single `<ds:Reference>` targeting `#<ID>`; and `valid_until`, if
/// present, must be at or after `0001-01-01T00:00:00Z`. Violations return
/// [`crate::XmlWriteError::UnsupportedContent`].
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SpSsoDescriptor {
    /// Optional document-unique XML identifier (`ID`).
    pub id: Option<String>,
    /// Optional expiration instant after which this role descriptor is invalid (`validUntil`).
    pub valid_until: Option<Timestamp>,
    /// Optional maximum cache lifetime as an `xs:duration` string (`cacheDuration`).
    pub cache_duration: Option<String>,
    /// Space-delimited list of supported protocol namespace URIs (`protocolSupportEnumeration`).
    pub protocol_support_enumeration: Option<String>,
    /// Optional URI to direct users to when an error occurs (`errorURL`).
    pub error_url: Option<String>,
    /// Optional XML digital signature (`<ds:Signature>`) over this role descriptor.
    pub signature: Option<Box<Signature>>,
    /// Optional role extensions, including `<mdui:UIInfo>`.
    pub extensions: Option<Box<RoleExtensions>>,
    /// Cryptographic keys used by this role (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
    /// Optional organization responsible for this role (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
    /// Contacts associated with this role (`<md:ContactPerson>`).
    pub contact_people: Vec<ContactPerson>,
    /// Indexed endpoints supporting the Artifact Resolution profile (`<md:ArtifactResolutionService>`).
    pub artifact_resolution_services: Vec<IndexedEndpoint>,
    /// Endpoints supporting the Single Logout profile (`<md:SingleLogoutService>`).
    pub single_logout_services: Vec<Endpoint>,
    /// Endpoints supporting the Name Identifier Management profile (`<md:ManageNameIDService>`).
    pub manage_name_id_services: Vec<Endpoint>,
    /// Supported `NameID` format URIs (`<md:NameIDFormat>`).
    pub name_id_formats: Vec<String>,
    // ^-SSODescriptor
    /// Optional flag indicating whether outgoing `<samlp:AuthnRequest>` messages are signed (`AuthnRequestsSigned`).
    pub authn_requests_signed: Option<bool>,
    /// Optional flag indicating whether incoming assertions must be signed (`WantAssertionsSigned`).
    pub want_assertions_signed: Option<bool>,
    /// Indexed endpoints where assertions may be delivered (`<md:AssertionConsumerService>`).
    pub assertion_consumer_services: Vec<IndexedEndpoint>,
    /// Services and requested attributes advertised by this SP (`<md:AttributeConsumingService>`).
    pub attribute_consuming_services: Vec<AttributeConsumingService>,
}

deserialize_role_descriptor!(
    SpSsoDescriptor,
    "an SPSSODescriptor attribute or child element",
    "a SAML2 SPSSODescriptor element",
    opt {
        "@AuthnRequestsSigned" => authn_requests_signed,
        "@WantAssertionsSigned" => want_assertions_signed,
    },
    vec {
        "ArtifactResolutionService" => artifact_resolution_services,
        "SingleLogoutService" => single_logout_services,
        "ManageNameIDService" => manage_name_id_services,
        "NameIDFormat" => name_id_formats,
        "AssertionConsumerService" => assertion_consumer_services,
        "AttributeConsumingService" => attribute_consuming_services,
    },
);

write_role_descriptor_xml!(
    SpSsoDescriptor,
    "md:SPSSODescriptor",
    required: assertion_consumer_services => "md:AssertionConsumerService",
    indexed: [
        artifact_resolution_services,
        assertion_consumer_services,
        attribute_consuming_services,
    ],
    attrs: |this, root| {
        push_opt_bool_attr(root, "AuthnRequestsSigned", this.authn_requests_signed);
        push_opt_bool_attr(root, "WantAssertionsSigned", this.want_assertions_signed);
    },
    children: |this, writer| {
        write_sso_descriptor_children(
            writer,
            &this.artifact_resolution_services,
            &this.single_logout_services,
            &this.manage_name_id_services,
            &this.name_id_formats,
        )?;
        for service in &this.assertion_consumer_services {
            service.write_xml_as(writer, "md:AssertionConsumerService", true)?;
        }
        write_all(writer, &this.attribute_consuming_services)?;
    },
);
