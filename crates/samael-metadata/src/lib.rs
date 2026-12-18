#![forbid(unsafe_code)]

//! SAML 2.0 metadata and MDUI types for `samael`.

mod affiliation_descriptor;
mod attribute_consuming_service;
mod contact_person;
mod encryption_method;
mod endpoint;
mod entity_descriptor;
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
    EntitiesDescriptor, EntityDescriptor, EntityDescriptorIterator, EntityDescriptorType,
    EntityDescriptorValidUntilIterator, MAX_CONTACT_PEOPLE_PER_ENTITY,
    MAX_ENTITIES_DESCRIPTOR_DEPTH, MAX_ROLE_DESCRIPTORS_PER_ENTITY,
};
pub use key_descriptor::KeyDescriptor;
pub use localized::*;
pub use mdui::{Keywords, Logo, RoleExtensions, UiInfo};
pub use organization::Organization;
pub use samael_core::Timestamp;
pub use samael_core::ns::DEFAULT_MAX_XML_BYTES;
pub use samael_core::traits::{IgnoredElement, ParseError, ToXml, XmlWriteError, XmlWriter};
pub use sp_sso_descriptor::SpSsoDescriptor;

use std::fmt;
use std::io::Write;
use std::str::FromStr;

use quick_xml::events::BytesStart;
use samael_core::attribute::Attribute;
use samael_core::signature::Signature;
use samael_core::traits::{
    push_opt_attr, push_opt_bool_attr, push_opt_timestamp_attr, supports_saml2_protocol, write_all,
    write_opt, write_text_elements,
};
use serde::Deserialize;

/// Official URN for the SAML 2.0 HTTP-POST binding.
pub const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// Official URN for the SAML 2.0 HTTP-Redirect binding.
pub const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

/// Supported SAML 2.0 transport bindings.
#[derive(Clone, Copy, Debug, Deserialize, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Binding {
    /// HTTP-POST binding (`urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")]
    HttpPost,
    /// HTTP-Redirect binding (`urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")]
    HttpRedirect,
}

impl Binding {
    /// Returns the official SAML 2.0 URN for this binding.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::HttpPost => HTTP_POST_BINDING,
            Self::HttpRedirect => HTTP_REDIRECT_BINDING,
        }
    }

    /// Parses a SAML 2.0 binding URN, returning `None` if it is unsupported.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            HTTP_POST_BINDING => Some(Self::HttpPost),
            HTTP_REDIRECT_BINDING => Some(Self::HttpRedirect),
            _ => None,
        }
    }
}

impl AsRef<str> for Binding {
    fn as_ref(&self) -> &str {
        self.uri()
    }
}

impl fmt::Display for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.uri())
    }
}

impl FromStr for Binding {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_uri(s)
            .ok_or_else(|| ParseError::InvalidValue(format!("unsupported SAML binding URI: {s}")))
    }
}

/// Supported SAML `NameID` format identifiers.
#[derive(Clone, Copy, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[non_exhaustive]
pub enum NameIdFormat {
    /// Unspecified `NameID` format (`urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified`).
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")]
    UnspecifiedNameIDFormat,
    /// Transient `NameID` format (`urn:oasis:names:tc:SAML:2.0:nameid-format:transient`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient")]
    TransientNameIDFormat,
    /// Email address `NameID` format (`urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`).
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")]
    EmailAddressNameIDFormat,
    /// Persistent `NameID` format (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")]
    PersistentNameIDFormat,
}

impl NameIdFormat {
    /// Returns the official SAML URN for this `NameID` format.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::UnspecifiedNameIDFormat => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
            }
            Self::TransientNameIDFormat => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            Self::EmailAddressNameIDFormat => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
            }
            Self::PersistentNameIDFormat => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        }
    }
}

impl AsRef<str> for NameIdFormat {
    fn as_ref(&self) -> &str {
        self.value()
    }
}

impl fmt::Display for NameIdFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.value())
    }
}

impl FromStr for NameIdFormat {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" => {
                Ok(Self::UnspecifiedNameIDFormat)
            }
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" => {
                Ok(Self::TransientNameIDFormat)
            }
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" => {
                Ok(Self::EmailAddressNameIDFormat)
            }
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" => {
                Ok(Self::PersistentNameIDFormat)
            }
            other => Err(ParseError::InvalidValue(format!(
                "unsupported SAML NameID format URI: {other}"
            ))),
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
    push_opt_attr(root, "ID", id);
    push_opt_timestamp_attr(root, "validUntil", valid_until);
    push_opt_attr(root, "cacheDuration", cache_duration);
    push_opt_attr(
        root,
        "protocolSupportEnumeration",
        protocol_support_enumeration,
    );
    push_opt_attr(root, "errorURL", error_url);
}

pub(crate) fn write_role_descriptor_children<W: Write>(
    writer: &mut XmlWriter<W>,
    signature: Option<&Signature>,
    key_descriptors: &[KeyDescriptor],
    organization: Option<&Organization>,
    contact_people: &[ContactPerson],
) -> Result<(), XmlWriteError> {
    write_opt(writer, signature)?;
    write_all(writer, key_descriptors)?;
    write_opt(writer, organization)?;
    write_all(writer, contact_people)
}

pub(crate) fn write_sso_descriptor_children<W: Write>(
    writer: &mut XmlWriter<W>,
    artifact_resolution_services: &[IndexedEndpoint],
    single_logout_services: &[Endpoint],
    manage_name_id_services: &[Endpoint],
    name_id_formats: &[String],
) -> Result<(), XmlWriteError> {
    for service in artifact_resolution_services {
        service.write_xml_as(writer, "md:ArtifactResolutionService")?;
    }
    for service in single_logout_services {
        service.write_xml_as(writer, "md:SingleLogoutService")?;
    }
    for service in manage_name_id_services {
        service.write_xml_as(writer, "md:ManageNameIDService")?;
    }
    write_text_elements(writer.inner_mut(), "md:NameIDFormat", name_id_formats)
}

macro_rules! write_role_descriptor_xml {
    (
        $ty:ty,
        $name:expr
        $(, attrs: |$this_a:ident, $root:ident| $attrs:block)?
        $(, children: |$this_c:ident, $writer:ident| $children:block)?
        $(,)?
    ) => {
        impl ::samael_core::traits::ToXml for $ty {
            fn write_xml<W: ::std::io::Write>(
                &self,
                writer: &mut ::samael_core::traits::XmlWriter<W>,
            ) -> ::core::result::Result<(), ::samael_core::traits::XmlWriteError> {
                let name: &str = $name;
                let mut root = ::quick_xml::events::BytesStart::new(name);
                $crate::push_role_descriptor_attrs(
                    &mut root,
                    self.id.as_deref(),
                    self.valid_until,
                    self.cache_duration.as_deref(),
                    self.protocol_support_enumeration.as_deref(),
                    self.error_url.as_deref(),
                );
                $(
                    {
                        let $this_a = self;
                        let $root = &mut root;
                        $attrs
                    }
                )?
                writer
                    .inner_mut()
                    .write_event(::quick_xml::events::Event::Start(root))?;
                $crate::write_role_descriptor_children(
                    writer,
                    self.signature.as_deref(),
                    &self.key_descriptors,
                    self.organization.as_deref(),
                    &self.contact_people,
                )?;
                $(
                    {
                        let $this_c = self;
                        let $writer = &mut *writer;
                        $children
                    }
                )?
                writer.inner_mut().write_event(::quick_xml::events::Event::End(
                    ::quick_xml::events::BytesEnd::new(name),
                ))?;
                Ok(())
            }
        }
    };
}
pub(crate) use write_role_descriptor_xml;

macro_rules! deserialize_role_descriptor {
    (
        $ty:ident,
        $expecting_field:literal,
        $expecting_struct:literal
        $(, opt { $($opt_xml:literal => $opt_field:ident),* $(,)? })?
        $(, vec { $($vec_xml:literal => $vec_field:ident),* $(,)? })?
        $(,)?
    ) => {
        ::samael_core::impl_xml_struct_deserialize! {
            for $ty ($expecting_field, $expecting_struct) {
                opt {
                    "@ID" => id,
                    "@validUntil" => valid_until [timestamp],
                    "@cacheDuration" => cache_duration,
                    "@protocolSupportEnumeration" => protocol_support_enumeration,
                    "@errorURL" => error_url,
                    "Signature" => signature,
                    "Extensions" => extensions,
                    "Organization" => organization,
                    $($($opt_xml => $opt_field,)*)?
                }
                vec {
                    "KeyDescriptor" => key_descriptors,
                    "ContactPerson" => contact_people,
                    $($($vec_xml => $vec_field,)*)?
                }
            }
        }
    };
}
pub(crate) use deserialize_role_descriptor;

/// SAML 2.0 `<md:RoleDescriptor>` element representing an extensible entity role.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoleDescriptor {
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
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
    pub extensions: Option<Box<RoleExtensions>>,
    /// Cryptographic keys used by this role (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
    /// Optional organization responsible for this role (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
    /// Contacts associated with this role (`<md:ContactPerson>`).
    pub contact_people: Vec<ContactPerson>,
}

deserialize_role_descriptor!(
    RoleDescriptor,
    "a RoleDescriptor attribute or child element",
    "a SAML2 RoleDescriptor element",
);

write_role_descriptor_xml!(RoleDescriptor, "md:RoleDescriptor");

/// SAML 2.0 `<md:IDPSSODescriptor>` element describing an identity provider SSO role.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct IdpSsoDescriptor {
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
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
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
    /// Optional flag indicating whether incoming `<samlp:AuthnRequest>` messages must be signed (`WantAuthnRequestsSigned`).
    pub want_authn_requests_signed: Option<bool>,
    /// Endpoints accepting authentication requests (`<md:SingleSignOnService>`).
    pub single_sign_on_services: Vec<Endpoint>,
    /// Endpoints supporting the Name Identifier Mapping profile (`<md:NameIDMappingService>`).
    pub name_id_mapping_services: Vec<Endpoint>,
    /// Endpoints supporting the Assertion Query/Request profile by ID (`<md:AssertionIDRequestService>`).
    pub assertion_id_request_services: Vec<Endpoint>,
    /// Supported attribute profile URIs (`<md:AttributeProfile>`).
    pub attribute_profiles: Vec<String>,
    /// Attributes recognized or assertable by this identity provider (`<saml2:Attribute>`).
    pub attributes: Vec<Attribute>,
}

impl IdpSsoDescriptor {
    fn is_active_saml2_at(&self, now: Timestamp) -> bool {
        self.valid_until.is_none_or(|v| v > now)
            && supports_saml2_protocol(self.protocol_support_enumeration.as_deref())
    }

    /// Returns the first `SingleSignOnService` location matching `binding`.
    ///
    /// # Warning
    ///
    /// Unlike [`Self::sso_binding_location_at`], this method ignores `self.valid_until`, any
    /// enclosing [`EntityDescriptor`] or [`EntitiesDescriptor`] `valid_until`, and
    /// `self.protocol_support_enumeration`. It returns the raw, unvalidated `Location` string
    /// from the metadata XML (like `ServiceProvider::idp_sso_url_at` / `idp_slo_url_at`; validate via `ServiceProvider::make_authn_request_at` or `samael_core::url::validate_http_url` before redirecting).
    #[must_use]
    pub fn sso_binding_location_ignoring_expiry(&self, binding: &str) -> Option<&str> {
        self.single_sign_on_services
            .iter()
            .find(|service| service.binding == binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first `SingleLogoutService` location matching `binding`.
    ///
    /// # Warning
    ///
    /// Unlike [`Self::slo_binding_location_at`], this method ignores `self.valid_until`, any
    /// enclosing [`EntityDescriptor`] or [`EntitiesDescriptor`] `valid_until`, and
    /// `self.protocol_support_enumeration`. It returns the raw, unvalidated `Location` string
    /// from the metadata XML (like `ServiceProvider::idp_sso_url_at` / `idp_slo_url_at`; validate via `ServiceProvider::make_authn_request_at` or `samael_core::url::validate_http_url` before redirecting).
    #[must_use]
    pub fn slo_binding_location_ignoring_expiry(&self, binding: &str) -> Option<&str> {
        self.single_logout_services
            .iter()
            .find(|service| service.binding == binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first `SingleSignOnService` location matching `binding` when this descriptor
    /// has not expired at `now` (`valid_until > now` when set) and supports SAML 2.0
    /// (`protocol_support_enumeration` is omitted or includes the SAML 2.0 protocol namespace).
    ///
    /// Callers must still check any enclosing [`EntityDescriptor`] or [`EntitiesDescriptor`]
    /// `valid_until` (or use [`EntityDescriptor::sso_binding_location_at`]). The returned
    /// `Location` string is raw and unvalidated (like `ServiceProvider::idp_sso_url_at` / `idp_slo_url_at`; validate via `ServiceProvider::make_authn_request_at` or `samael_core::url::validate_http_url` before redirecting).
    #[must_use]
    pub fn sso_binding_location_at(&self, binding: &str, now: Timestamp) -> Option<&str> {
        if self.is_active_saml2_at(now) {
            self.sso_binding_location_ignoring_expiry(binding)
        } else {
            None
        }
    }

    /// Returns the first `SingleLogoutService` location matching `binding` when this descriptor
    /// has not expired at `now` (`valid_until > now` when set) and supports SAML 2.0
    /// (`protocol_support_enumeration` is omitted or includes the SAML 2.0 protocol namespace).
    ///
    /// Callers must still check any enclosing [`EntityDescriptor`] or [`EntitiesDescriptor`]
    /// `valid_until` (or use [`EntityDescriptor::slo_binding_location_at`]). The returned
    /// `Location` string is raw and unvalidated (like `ServiceProvider::idp_sso_url_at` / `idp_slo_url_at`; validate via `ServiceProvider::make_authn_request_at` or `samael_core::url::validate_http_url` before redirecting).
    #[must_use]
    pub fn slo_binding_location_at(&self, binding: &str, now: Timestamp) -> Option<&str> {
        if self.is_active_saml2_at(now) {
            self.slo_binding_location_ignoring_expiry(binding)
        } else {
            None
        }
    }
}

deserialize_role_descriptor!(
    IdpSsoDescriptor,
    "an IDPSSODescriptor attribute or child element",
    "a SAML2 IDPSSODescriptor element",
    opt {
        "@WantAuthnRequestsSigned" => want_authn_requests_signed,
    },
    vec {
        "ArtifactResolutionService" => artifact_resolution_services,
        "SingleLogoutService" => single_logout_services,
        "ManageNameIDService" => manage_name_id_services,
        "NameIDFormat" => name_id_formats,
        "SingleSignOnService" => single_sign_on_services,
        "NameIDMappingService" => name_id_mapping_services,
        "AssertionIDRequestService" => assertion_id_request_services,
        "AttributeProfile" => attribute_profiles,
        "Attribute" => attributes,
    },
);

write_role_descriptor_xml!(
    IdpSsoDescriptor,
    "md:IDPSSODescriptor",
    attrs: |this, root| {
        push_opt_bool_attr(root, "WantAuthnRequestsSigned", this.want_authn_requests_signed);
    },
    children: |this, writer| {
        write_sso_descriptor_children(
            writer,
            &this.artifact_resolution_services,
            &this.single_logout_services,
            &this.manage_name_id_services,
            &this.name_id_formats,
        )?;
        for service in &this.single_sign_on_services {
            service.write_xml_as(writer, "md:SingleSignOnService")?;
        }
        for service in &this.name_id_mapping_services {
            service.write_xml_as(writer, "md:NameIDMappingService")?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        write_text_elements(
            writer.inner_mut(),
            "md:AttributeProfile",
            &this.attribute_profiles,
        )?;
        write_all(writer, &this.attributes)?;
    },
);

/// SAML 2.0 `<md:AuthnAuthorityDescriptor>` element describing an authentication authority role.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnAuthorityDescriptor {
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
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
    pub extensions: Option<Box<RoleExtensions>>,
    /// Cryptographic keys used by this role (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
    /// Optional organization responsible for this role (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
    /// Contacts associated with this role (`<md:ContactPerson>`).
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    /// Endpoints accepting authentication query messages (`<md:AuthnQueryService>`).
    pub authn_query_services: Vec<Endpoint>,
    /// Endpoints supporting the Assertion Query/Request profile by ID (`<md:AssertionIDRequestService>`).
    pub assertion_id_request_services: Vec<Endpoint>,
    /// Supported `NameID` format URIs (`<md:NameIDFormat>`).
    pub name_id_formats: Vec<String>,
}

deserialize_role_descriptor!(
    AuthnAuthorityDescriptor,
    "an AuthnAuthorityDescriptor attribute or child element",
    "a SAML2 AuthnAuthorityDescriptor element",
    vec {
        "AuthnQueryService" => authn_query_services,
        "AssertionIDRequestService" => assertion_id_request_services,
        "NameIDFormat" => name_id_formats,
    },
);

write_role_descriptor_xml!(
    AuthnAuthorityDescriptor,
    "md:AuthnAuthorityDescriptor",
    children: |this, writer| {
        for service in &this.authn_query_services {
            service.write_xml_as(writer, "md:AuthnQueryService")?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        write_text_elements(writer.inner_mut(), "md:NameIDFormat", &this.name_id_formats)?;
    },
);

/// SAML 2.0 `<md:AttributeAuthorityDescriptor>` element describing an attribute authority role.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeAuthorityDescriptor {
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
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
    pub extensions: Option<Box<RoleExtensions>>,
    /// Cryptographic keys used by this role (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
    /// Optional organization responsible for this role (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
    /// Contacts associated with this role (`<md:ContactPerson>`).
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    /// Endpoints accepting attribute query messages (`<md:AttributeService>`).
    pub attribute_services: Vec<Endpoint>,
    /// Endpoints supporting the Assertion Query/Request profile by ID (`<md:AssertionIDRequestService>`).
    pub assertion_id_request_services: Vec<Endpoint>,
    /// Supported `NameID` format URIs (`<md:NameIDFormat>`).
    pub name_id_formats: Vec<String>,
    /// Supported attribute profile URIs (`<md:AttributeProfile>`).
    pub attribute_profiles: Vec<String>,
    /// Attributes recognized or queryable at this attribute authority (`<saml2:Attribute>`).
    pub attributes: Vec<Attribute>,
}

deserialize_role_descriptor!(
    AttributeAuthorityDescriptor,
    "an AttributeAuthorityDescriptor attribute or child element",
    "a SAML2 AttributeAuthorityDescriptor element",
    vec {
        "AttributeService" => attribute_services,
        "AssertionIDRequestService" => assertion_id_request_services,
        "NameIDFormat" => name_id_formats,
        "AttributeProfile" => attribute_profiles,
        "Attribute" => attributes,
    },
);

write_role_descriptor_xml!(
    AttributeAuthorityDescriptor,
    "md:AttributeAuthorityDescriptor",
    children: |this, writer| {
        for service in &this.attribute_services {
            service.write_xml_as(writer, "md:AttributeService")?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        write_text_elements(writer.inner_mut(), "md:NameIDFormat", &this.name_id_formats)?;
        write_text_elements(
            writer.inner_mut(),
            "md:AttributeProfile",
            &this.attribute_profiles,
        )?;
        write_all(writer, &this.attributes)?;
    },
);

/// SAML 2.0 `<md:PDPDescriptor>` element describing a policy decision point role.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct PdpDescriptor {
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
    /// Role-descriptor `<md:Extensions>` (parsed as read-only; not emitted by [`ToXml`]).
    pub extensions: Option<Box<RoleExtensions>>,
    /// Cryptographic keys used by this role (`<md:KeyDescriptor>`).
    pub key_descriptors: Vec<KeyDescriptor>,
    /// Optional organization responsible for this role (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
    /// Contacts associated with this role (`<md:ContactPerson>`).
    pub contact_people: Vec<ContactPerson>,
    // ^- RoleDescriptor
    /// Endpoints accepting authorization decision query messages (`<md:AuthzService>`).
    pub authz_services: Vec<Endpoint>,
    /// Endpoints supporting the Assertion Query/Request profile by ID (`<md:AssertionIDRequestService>`).
    pub assertion_id_request_services: Vec<Endpoint>,
    /// Supported `NameID` format URIs (`<md:NameIDFormat>`).
    pub name_id_formats: Vec<String>,
}

deserialize_role_descriptor!(
    PdpDescriptor,
    "a PDPDescriptor attribute or child element",
    "a SAML2 PDPDescriptor element",
    vec {
        "AuthzService" => authz_services,
        "AssertionIDRequestService" => assertion_id_request_services,
        "NameIDFormat" => name_id_formats,
    },
);

write_role_descriptor_xml!(
    PdpDescriptor,
    "md:PDPDescriptor",
    children: |this, writer| {
        for service in &this.authz_services {
            service.write_xml_as(writer, "md:AuthzService")?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService")?;
        }
        write_text_elements(writer.inner_mut(), "md:NameIDFormat", &this.name_id_formats)?;
    },
);

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn binding_uri_display_and_from_str() {
        const POST: &str = Binding::HttpPost.uri();
        const REDIRECT: &str = Binding::HttpRedirect.uri();
        assert_eq!(POST, HTTP_POST_BINDING);
        assert_eq!(REDIRECT, HTTP_REDIRECT_BINDING);

        assert_eq!(Binding::HttpPost.to_string(), HTTP_POST_BINDING);
        assert_eq!(Binding::HttpRedirect.to_string(), HTTP_REDIRECT_BINDING);

        assert_eq!(Binding::HttpPost.as_ref(), HTTP_POST_BINDING);
        assert_eq!(Binding::HttpRedirect.as_ref(), HTTP_REDIRECT_BINDING);

        assert_eq!(
            Binding::from_uri(HTTP_POST_BINDING),
            Some(Binding::HttpPost)
        );
        assert_eq!(
            Binding::from_uri(HTTP_REDIRECT_BINDING),
            Some(Binding::HttpRedirect)
        );
        assert_eq!(
            HTTP_POST_BINDING.parse::<Binding>().unwrap(),
            Binding::HttpPost
        );
        assert_eq!(
            HTTP_REDIRECT_BINDING.parse::<Binding>().unwrap(),
            Binding::HttpRedirect
        );

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct BindingHolder {
            #[serde(rename = "@Binding")]
            binding: Binding,
        }
        let parsed_attr: BindingHolder = samael_core::traits::deserialize_xml(&format!(
            r#"<Endpoint Binding="{HTTP_POST_BINDING}"/>"#
        ))
        .unwrap();
        assert_eq!(parsed_attr.binding, Binding::HttpPost);
        let parsed_elem: Binding = samael_core::traits::deserialize_xml(&format!(
            "<Binding>{HTTP_REDIRECT_BINDING}</Binding>"
        ))
        .unwrap();
        assert_eq!(parsed_elem, Binding::HttpRedirect);

        for invalid in [
            "",
            " ",
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact",
            " urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST ",
        ] {
            assert_eq!(Binding::from_uri(invalid), None);
            assert!(
                matches!(invalid.parse::<Binding>(), Err(ParseError::InvalidValue(_))),
                "expected InvalidValue for {invalid:?}"
            );
            let err = samael_core::traits::deserialize_xml::<BindingHolder>(&format!(
                r#"<Endpoint Binding="{invalid}"/>"#
            ))
            .expect_err("expected deserialize error");
            assert!(
                matches!(err, ParseError::Xml(ref msg) if msg.contains("unknown variant")),
                "expected ParseError::Xml unknown variant for {invalid:?}, got: {err:?}"
            );
        }

        let set = BTreeSet::from([Binding::HttpRedirect, Binding::HttpPost, Binding::HttpPost]);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn name_id_format_value_display_and_from_str() {
        const TRANSIENT: &str = NameIdFormat::TransientNameIDFormat.value();
        assert_eq!(
            TRANSIENT,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        );

        for format in [
            NameIdFormat::UnspecifiedNameIDFormat,
            NameIdFormat::TransientNameIDFormat,
            NameIdFormat::EmailAddressNameIDFormat,
            NameIdFormat::PersistentNameIDFormat,
        ] {
            let uri = format.value();
            assert_eq!(format.as_ref(), uri);
            assert_eq!(format.to_string(), uri);
            assert_eq!(uri.parse::<NameIdFormat>().unwrap(), format);
        }

        for invalid in [
            "",
            " ",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
            " urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient ",
        ] {
            assert!(
                matches!(
                    invalid.parse::<NameIdFormat>(),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {invalid:?}"
            );
        }
    }

    #[test]
    fn idp_sso_descriptor_binding_location_at_checks_expiry_and_protocol() {
        let valid_until: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let before: Timestamp = "2026-06-01T11:59:59Z".parse().unwrap();
        let after: Timestamp = "2026-06-01T12:00:01Z".parse().unwrap();

        let base = IdpSsoDescriptor {
            valid_until: Some(valid_until),
            protocol_support_enumeration: Some(samael_core::ns::SAML_PROTOCOL_NS.to_owned()),
            single_sign_on_services: vec![Endpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: "https://idp.example.org/sso".to_owned(),
                response_location: None,
            }],
            single_logout_services: vec![Endpoint {
                binding: HTTP_REDIRECT_BINDING.to_owned(),
                location: "https://idp.example.org/slo".to_owned(),
                response_location: None,
            }],
            ..IdpSsoDescriptor::default()
        };

        assert_eq!(
            base.sso_binding_location_at(HTTP_POST_BINDING, before),
            Some("https://idp.example.org/sso")
        );
        assert_eq!(
            base.slo_binding_location_at(HTTP_REDIRECT_BINDING, before),
            Some("https://idp.example.org/slo")
        );
        assert_eq!(
            base.sso_binding_location_at(HTTP_REDIRECT_BINDING, before),
            None
        );

        // Exact `validUntil == now` and past timestamps are rejected; `*_ignoring_expiry` keeps them.
        for expired_now in [valid_until, after] {
            assert_eq!(
                base.sso_binding_location_at(HTTP_POST_BINDING, expired_now),
                None
            );
            assert_eq!(
                base.slo_binding_location_at(HTTP_REDIRECT_BINDING, expired_now),
                None
            );
        }
        assert_eq!(
            base.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            Some("https://idp.example.org/sso")
        );
        assert_eq!(
            base.slo_binding_location_ignoring_expiry(HTTP_REDIRECT_BINDING),
            Some("https://idp.example.org/slo")
        );

        // Non-SAML 2.0 protocol is rejected by `*_at` and ignored by `*_ignoring_expiry`.
        let non_saml2 = IdpSsoDescriptor {
            protocol_support_enumeration: Some("urn:oasis:names:tc:SAML:1.1:protocol".to_owned()),
            ..base.clone()
        };
        assert_eq!(
            non_saml2.sso_binding_location_at(HTTP_POST_BINDING, before),
            None
        );
        assert_eq!(
            non_saml2.slo_binding_location_at(HTTP_REDIRECT_BINDING, before),
            None
        );
        assert_eq!(
            non_saml2.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            Some("https://idp.example.org/sso")
        );

        // Omitted `protocolSupportEnumeration` and omitted `validUntil` are accepted.
        let omitted = IdpSsoDescriptor {
            valid_until: None,
            protocol_support_enumeration: None,
            ..base
        };
        assert_eq!(
            omitted.sso_binding_location_at(HTTP_POST_BINDING, after),
            Some("https://idp.example.org/sso")
        );
        assert_eq!(
            omitted.slo_binding_location_at(HTTP_REDIRECT_BINDING, after),
            Some("https://idp.example.org/slo")
        );
    }
}
