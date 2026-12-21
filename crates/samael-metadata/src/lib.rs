#![forbid(unsafe_code)]

//! Read and write SAML 2.0 metadata. Most SAML applications should depend on the root
//! `samael` crate with its `metadata` feature and use `samael::metadata`.
//!
//! Use [`EntityDescriptor::from_xml`] for a single entity, [`EntitiesDescriptor::from_xml`]
//! for an aggregate, or [`EntityDescriptorType::from_xml`] to accept either root. All three
//! types implement [`ToXmlDocument`] for writing standalone XML documents.
//!
//! [`Binding`] and [`NameIdFormat`] identify supported transport bindings and `NameID` formats.
//! [`RoleExtensions`] holds login and discovery UI metadata (MDUI) in [`UiInfo`], including
//! localized display names, [`Keywords`], and [`Logo`] images.
//!
//! # Security: metadata trust
//!
//! Parsing does **not** authenticate metadata or verify embedded `<ds:Signature>` elements.
//! Callers must establish trust independently before relying on metadata keys or endpoints.
//!
//! For untrusted input, use `from_xml` (limited to 4 MiB by [`DEFAULT_MAX_XML_BYTES`]) or
//! `from_xml_with_max_bytes` with an explicit byte limit. [`FromStr`] imposes no input byte limit.

mod affiliation_descriptor;
mod attribute_consuming_service;
mod contact_person;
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
pub use endpoint::*;
pub use entity_descriptor::{
    EntitiesDescriptor, EntityDescriptor, EntityDescriptorType, EntityDescriptorValidUntilIterator,
    MAX_CONTACT_PEOPLE_PER_ENTITY, MAX_ENTITIES_DESCRIPTOR_DEPTH, MAX_ROLE_DESCRIPTORS_PER_ENTITY,
};
pub use key_descriptor::KeyDescriptor;
pub use localized::*;
pub use mdui::{Keywords, Logo, RoleExtensions, UiInfo};
pub use organization::Organization;
#[doc(no_inline)]
pub use samael_core::Timestamp;
pub use samael_core::encryption::{EncryptionMethod, Mgf};
pub use samael_core::ns::DEFAULT_MAX_XML_BYTES;
pub use samael_core::traits::{ParseError, ToXml, ToXmlDocument, XmlWriteError, XmlWriter};
pub use sp_sso_descriptor::SpSsoDescriptor;

use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::str::FromStr;

use quick_xml::events::BytesStart;
use samael_core::attribute::Attribute;
use samael_core::ns::{MAX_ENTITY_ID_CHARS, NAMEID_FORMAT_ENTITY};
use samael_core::signature::Signature;
use samael_core::traits::{
    is_valid_ncname, non_empty_trimmed, push_opt_attr, push_opt_bool_attr, push_opt_timestamp_attr,
    supports_saml2_protocol, trim_xml_ws, write_all, write_opt, write_text_elements,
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

impl From<Binding> for String {
    fn from(binding: Binding) -> Self {
        binding.uri().to_owned()
    }
}

/// Supported SAML `NameID` format identifiers.
#[derive(Clone, Copy, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[non_exhaustive]
pub enum NameIdFormat {
    /// Unspecified `NameID` format (`urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified`).
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")]
    Unspecified,
    /// Transient `NameID` format (`urn:oasis:names:tc:SAML:2.0:nameid-format:transient`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient")]
    Transient,
    /// Email address `NameID` format (`urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`).
    #[serde(rename = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")]
    EmailAddress,
    /// Persistent `NameID` format (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")]
    Persistent,
    /// Entity `NameID` format (`urn:oasis:names:tc:SAML:2.0:nameid-format:entity`).
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")]
    Entity,
}

impl NameIdFormat {
    /// Returns the official SAML URN for this `NameID` format.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            Self::Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            Self::EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            Self::Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            Self::Entity => NAMEID_FORMAT_ENTITY,
        }
    }

    /// Parses a supported SAML `NameID` format URI.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        [
            Self::Unspecified,
            Self::Transient,
            Self::EmailAddress,
            Self::Persistent,
            Self::Entity,
        ]
        .into_iter()
        .find(|format| format.uri() == uri)
    }
}

impl AsRef<str> for NameIdFormat {
    fn as_ref(&self) -> &str {
        self.uri()
    }
}

impl fmt::Display for NameIdFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.uri())
    }
}

impl FromStr for NameIdFormat {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_uri(s).ok_or_else(|| {
            ParseError::InvalidValue(format!("unsupported SAML NameID format URI: {s}"))
        })
    }
}

impl From<NameIdFormat> for String {
    fn from(format: NameIdFormat) -> Self {
        format.uri().to_owned()
    }
}

fn check_entity_id(id: &str) -> Result<(), XmlWriteError> {
    if trim_xml_ws(id).is_empty() || id.chars().count() > MAX_ENTITY_ID_CHARS {
        return Err(XmlWriteError::UnsupportedContent(
            "metadata entity IDs must be non-blank and at most 1024 characters long",
        ));
    }
    Ok(())
}

pub(crate) fn check_descriptor_id_and_signature(
    id: Option<&str>,
    signature: Option<&Signature>,
) -> Result<(), XmlWriteError> {
    if let Some(id) = id
        && !is_valid_ncname(id)
    {
        return Err(XmlWriteError::UnsupportedContent(
            "metadata ID must be a valid XML NCName",
        ));
    }
    if let Some(sig) = signature {
        let Some(id) = id else {
            return Err(XmlWriteError::UnsupportedContent(
                "signed metadata descriptor requires an ID attribute",
            ));
        };
        let matches_id = matches!(
            sig.signed_info.references.as_slice(),
            [reference] if reference.uri.as_deref().and_then(|u| u.strip_prefix('#')) == Some(id)
        );
        if !matches_id {
            return Err(XmlWriteError::UnsupportedContent(
                "signed metadata descriptor signature must contain a single Reference targeting #<ID>",
            ));
        }
    }
    Ok(())
}

fn check_unique_indices(indices: impl ExactSizeIterator<Item = u16>) -> Result<(), XmlWriteError> {
    let duplicate = XmlWriteError::UnsupportedContent("duplicate index for the same service type");
    if indices.len() > usize::from(u16::MAX) + 1 {
        return Err(duplicate);
    }
    let mut inline = [0u16; 16];
    if indices.len() <= inline.len() {
        for (i, index) in indices.enumerate() {
            if inline[..i].contains(&index) {
                return Err(duplicate);
            }
            inline[i] = index;
        }
    } else {
        let mut seen = HashSet::with_capacity(indices.len());
        for index in indices {
            if !seen.insert(index) {
                return Err(duplicate);
            }
        }
    }
    Ok(())
}

pub(crate) fn push_role_descriptor_attrs(
    root: &mut BytesStart<'_>,
    id: Option<&str>,
    valid_until: Option<Timestamp>,
    cache_duration: Option<&str>,
    protocol_support_enumeration: Option<&str>,
    error_url: Option<&str>,
) -> Result<(), XmlWriteError> {
    if non_empty_trimmed(protocol_support_enumeration).is_none() {
        return Err(XmlWriteError::UnsupportedContent(
            "role descriptors require a non-empty protocolSupportEnumeration",
        ));
    }
    push_opt_attr(root, "ID", id);
    push_opt_timestamp_attr(root, "validUntil", valid_until)?;
    push_opt_attr(root, "cacheDuration", cache_duration);
    push_opt_attr(
        root,
        "protocolSupportEnumeration",
        protocol_support_enumeration,
    );
    push_opt_attr(root, "errorURL", error_url);
    Ok(())
}

pub(crate) fn write_role_descriptor_children<W: Write>(
    writer: &mut XmlWriter<W>,
    signature: Option<&Signature>,
    extensions: Option<&RoleExtensions>,
    key_descriptors: &[KeyDescriptor],
    organization: Option<&Organization>,
    contact_people: &[ContactPerson],
) -> Result<(), XmlWriteError> {
    write_opt(writer, signature)?;
    write_opt(writer, extensions)?;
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
        service.write_xml_as(writer, "md:ArtifactResolutionService", false)?;
    }
    for service in single_logout_services {
        service.write_xml_as(writer, "md:SingleLogoutService", true)?;
    }
    for service in manage_name_id_services {
        service.write_xml_as(writer, "md:ManageNameIDService", true)?;
    }
    write_text_elements(writer, "md:NameIDFormat", name_id_formats)
}

macro_rules! write_role_descriptor_xml {
    (
        $ty:ty,
        $name:literal,
        required: $required:ident => $endpoint:literal
        $(, indexed: [$($indexed:ident),+ $(,)?])?
        $(, attrs: |$this_a:ident, $root:ident| $attrs:block)?
        $(, children: |$this_c:ident, $writer:ident| $children:block)?
        $(,)?
    ) => {
        impl ::samael_core::traits::ToXml for $ty {
            fn write_xml<W: ::std::io::Write>(
                &self,
                writer: &mut ::samael_core::traits::XmlWriter<W>,
            ) -> ::core::result::Result<(), ::samael_core::traits::XmlWriteError> {
                if self.$required.is_empty() {
                    return Err($crate::XmlWriteError::UnsupportedContent(concat!(
                        $name, " requires at least one ", $endpoint,
                    )));
                }
                $($(
                    $crate::check_unique_indices(self.$indexed.iter().map(|service| service.index))?;
                )+)?
                $crate::check_descriptor_id_and_signature(
                    self.id.as_deref(),
                    self.signature.as_deref(),
                )?;
                let name: &str = $name;
                let mut root = ::quick_xml::events::BytesStart::new(name);
                $crate::push_role_descriptor_attrs(
                    &mut root,
                    self.id.as_deref(),
                    self.valid_until,
                    self.cache_duration.as_deref(),
                    self.protocol_support_enumeration.as_deref(),
                    self.error_url.as_deref(),
                )?;
                $(
                    {
                        let $this_a = self;
                        let $root = &mut root;
                        $attrs
                    }
                )?
                writer.write_event(::quick_xml::events::Event::Start(root))?;
                $crate::write_role_descriptor_children(
                    writer,
                    self.signature.as_deref(),
                    self.extensions.as_deref(),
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
                writer.write_event(::quick_xml::events::Event::End(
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
///
/// Serialization requires a concrete role type. [`ToXml`] rejects this abstract role.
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
    /// Optional role extensions, including `<mdui:UIInfo>`.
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

impl ToXml for RoleDescriptor {
    fn write_xml<W: Write>(&self, _writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        Err(XmlWriteError::UnsupportedContent(
            "abstract md:RoleDescriptor cannot be serialized without a concrete xsi:type",
        ))
    }
}

/// SAML 2.0 `<md:IDPSSODescriptor>` element describing an identity provider SSO role.
///
/// [`ToXml`] requires a nonblank `protocol_support_enumeration`, at least one
/// `single_sign_on_services` entry, and unique `index` values within
/// `artifact_resolution_services`. `response_location` must be `None` on every
/// `artifact_resolution_services`, `single_sign_on_services`, and `name_id_mapping_services`
/// entry. An `id`, if present, must be an XML NCName; a `signature` requires an `id` and a single
/// `<ds:Reference>` targeting `#<ID>`; and `valid_until`, if present, must be at or after
/// `0001-01-01T00:00:00Z`. Violations return [`XmlWriteError::UnsupportedContent`].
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
    /// Skips the SAML 2.0 protocol check and all expiry checks (role, entity, and aggregate).
    /// [`EntityDescriptor::sso_binding_location_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// `Location` is a raw, unvalidated URL from metadata. Validate it before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn sso_binding_location_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&str> {
        let binding = binding.as_ref();
        self.single_sign_on_services
            .iter()
            .find(|service| service.binding == binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first `SingleLogoutService` location matching `binding`.
    ///
    /// # Warning
    ///
    /// Skips the SAML 2.0 protocol check and all expiry checks (role, entity, and aggregate).
    /// [`EntityDescriptor::slo_binding_location_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// `Location` is a raw, unvalidated URL from metadata. Validate it before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_binding_location_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&str> {
        self.slo_endpoint_ignoring_expiry(binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first logout endpoint matching `binding`.
    ///
    /// # Warning
    ///
    /// Skips the SAML 2.0 protocol check and all expiry checks (role, entity, and aggregate).
    /// [`EntityDescriptor::slo_endpoint_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// [`Endpoint::location`] and [`Endpoint::response_location`] are raw, unvalidated URLs
    /// from metadata. Validate the destination before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_endpoint_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&Endpoint> {
        let binding = binding.as_ref();
        self.single_logout_services
            .iter()
            .find(|service| service.binding == binding)
    }

    /// Returns the first `SingleSignOnService` location matching `binding`
    /// if this role supports SAML 2.0 and has not expired (`valid_until > now` when set).
    ///
    /// This method does not check the enclosing entity or aggregates for expiry.
    /// [`EntityDescriptor::sso_binding_location_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// `Location` is a raw, unvalidated URL from metadata. Validate it before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn sso_binding_location_at(
        &self,
        binding: impl AsRef<str>,
        now: Timestamp,
    ) -> Option<&str> {
        if self.is_active_saml2_at(now) {
            self.sso_binding_location_ignoring_expiry(binding)
        } else {
            None
        }
    }

    /// Returns the first `SingleLogoutService` location matching `binding`
    /// if this role supports SAML 2.0 and has not expired (`valid_until > now` when set).
    ///
    /// This method does not check the enclosing entity or aggregates for expiry.
    /// [`EntityDescriptor::slo_binding_location_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// `Location` is a raw, unvalidated URL from metadata. Validate it before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_binding_location_at(
        &self,
        binding: impl AsRef<str>,
        now: Timestamp,
    ) -> Option<&str> {
        self.slo_endpoint_at(binding, now)
            .map(|service| service.location.as_str())
    }

    /// Returns the first logout endpoint matching `binding`
    /// if this role supports SAML 2.0 and has not expired (`valid_until > now` when set).
    ///
    /// This method does not check the enclosing entity or aggregates for expiry.
    /// [`EntityDescriptor::slo_endpoint_at`] checks entity and role expiry only.
    /// For aggregates, check the effective `valid_until` from [`EntitiesDescriptor::iter`]
    /// or use [`EntityDescriptor::with_effective_valid_until`] before the entity lookup.
    ///
    /// [`Endpoint::location`] and [`Endpoint::response_location`] are raw, unvalidated URLs
    /// from metadata. Validate the destination before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_endpoint_at(&self, binding: impl AsRef<str>, now: Timestamp) -> Option<&Endpoint> {
        if self.is_active_saml2_at(now) {
            self.slo_endpoint_ignoring_expiry(binding)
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
    required: single_sign_on_services => "md:SingleSignOnService",
    indexed: [artifact_resolution_services],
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
            service.write_xml_as(writer, "md:SingleSignOnService", false)?;
        }
        for service in &this.name_id_mapping_services {
            service.write_xml_as(writer, "md:NameIDMappingService", false)?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService", true)?;
        }
        write_text_elements(
            writer,
            "md:AttributeProfile",
            &this.attribute_profiles,
        )?;
        write_all(writer, &this.attributes)?;
    },
);

/// SAML 2.0 `<md:AuthnAuthorityDescriptor>` element describing an authentication authority role.
///
/// [`ToXml`] requires a nonblank `protocol_support_enumeration` and at least one
/// `authn_query_services` entry, plus the shared descriptor rules (valid NCName `id`, `signature`
/// targeting `#<ID>`, and `valid_until` at or after `0001-01-01T00:00:00Z`), returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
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
    /// Optional role extensions, including `<mdui:UIInfo>`.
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
    required: authn_query_services => "md:AuthnQueryService",
    children: |this, writer| {
        for service in &this.authn_query_services {
            service.write_xml_as(writer, "md:AuthnQueryService", true)?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService", true)?;
        }
        write_text_elements(writer, "md:NameIDFormat", &this.name_id_formats)?;
    },
);

/// SAML 2.0 `<md:AttributeAuthorityDescriptor>` element describing an attribute authority role.
///
/// [`ToXml`] requires a nonblank `protocol_support_enumeration` and at least one
/// `attribute_services` entry, plus the shared descriptor rules (valid NCName `id`, `signature`
/// targeting `#<ID>`, and `valid_until` at or after `0001-01-01T00:00:00Z`), returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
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
    /// Optional role extensions, including `<mdui:UIInfo>`.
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
    required: attribute_services => "md:AttributeService",
    children: |this, writer| {
        for service in &this.attribute_services {
            service.write_xml_as(writer, "md:AttributeService", true)?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService", true)?;
        }
        write_text_elements(writer, "md:NameIDFormat", &this.name_id_formats)?;
        write_text_elements(
            writer,
            "md:AttributeProfile",
            &this.attribute_profiles,
        )?;
        write_all(writer, &this.attributes)?;
    },
);

/// SAML 2.0 `<md:PDPDescriptor>` element describing a policy decision point role.
///
/// [`ToXml`] requires a nonblank `protocol_support_enumeration` and at least one `authz_services`
/// entry, plus the shared descriptor rules (valid NCName `id`, `signature` targeting `#<ID>`, and
/// `valid_until` at or after `0001-01-01T00:00:00Z`), returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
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
    /// Optional role extensions, including `<mdui:UIInfo>`.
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
    required: authz_services => "md:AuthzService",
    children: |this, writer| {
        for service in &this.authz_services {
            service.write_xml_as(writer, "md:AuthzService", true)?;
        }
        for service in &this.assertion_id_request_services {
            service.write_xml_as(writer, "md:AssertionIDRequestService", true)?;
        }
        write_text_elements(writer, "md:NameIDFormat", &this.name_id_formats)?;
    },
);

#[cfg(test)]
fn sp_entity(entity_id: &str) -> EntityDescriptor {
    EntityDescriptor {
        entity_id: entity_id.to_owned(),
        sp_sso_descriptors: vec![SpSsoDescriptor {
            protocol_support_enumeration: Some(samael_core::ns::SAML_PROTOCOL_NS.to_owned()),
            assertion_consumer_services: vec![IndexedEndpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: "https://sp.example.org/acs".to_owned(),
                ..IndexedEndpoint::default()
            }],
            ..SpSsoDescriptor::default()
        }],
        ..EntityDescriptor::default()
    }
}

#[cfg(test)]
#[track_caller]
fn assert_unsupported_before_write(value: &impl ToXml) {
    let mut buf = Vec::new();
    let result = value.to_writer(&mut buf);
    assert!(
        matches!(result, Err(XmlWriteError::UnsupportedContent(_))),
        "expected UnsupportedContent, got {result:?}"
    );
    assert!(
        buf.is_empty(),
        "unexpected output: {}",
        String::from_utf8_lossy(&buf)
    );
}

#[cfg(test)]
fn assert_unsupported(value: &impl ToXml) {
    let result = value.to_xml();
    assert!(
        matches!(result, Err(XmlWriteError::UnsupportedContent(_))),
        "expected UnsupportedContent, got {result:?}"
    );
}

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

        assert_eq!(String::from(Binding::HttpPost), HTTP_POST_BINDING);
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
    fn name_id_format_uri_display_and_from_str() {
        const TRANSIENT: &str = NameIdFormat::Transient.uri();
        assert_eq!(
            TRANSIENT,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        );

        for format in [
            NameIdFormat::Unspecified,
            NameIdFormat::Transient,
            NameIdFormat::EmailAddress,
            NameIdFormat::Persistent,
            NameIdFormat::Entity,
        ] {
            let uri = format.uri();
            assert_eq!(NameIdFormat::from_uri(uri), Some(format));
            assert_eq!(String::from(format), uri);
            let xml = format!("<NameIDFormat>{uri}</NameIDFormat>");
            assert_eq!(
                samael_core::traits::deserialize_xml::<NameIdFormat>(&xml).unwrap(),
                format
            );
            assert_eq!(format.as_ref(), uri);
            assert_eq!(format.to_string(), uri);
            assert_eq!(uri.parse::<NameIdFormat>().unwrap(), format);
        }

        for invalid in [
            "",
            " ",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:unknown",
            " urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient ",
        ] {
            assert_eq!(NameIdFormat::from_uri(invalid), None);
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
            base.sso_binding_location_at(Binding::HttpPost, before),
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

        let unbounded = IdpSsoDescriptor {
            valid_until: None,
            ..base
        };
        assert_eq!(
            unbounded.sso_binding_location_at(Binding::HttpPost, after),
            Some("https://idp.example.org/sso")
        );
        let omitted = IdpSsoDescriptor {
            protocol_support_enumeration: None,
            ..unbounded
        };
        assert_eq!(
            omitted.sso_binding_location_at(HTTP_POST_BINDING, after),
            None
        );
        assert_eq!(omitted.slo_endpoint_at(Binding::HttpRedirect, after), None);
    }

    #[test]
    fn concrete_roles_require_protocol_and_endpoint_before_start_tag() {
        let endpoint = Endpoint {
            binding: HTTP_POST_BINDING.to_owned(),
            location: "https://example.org/service".to_owned(),
            response_location: None,
        };
        macro_rules! check_role {
            ($role:ident, $services:ident, $endpoint:expr) => {{
                let mut role = $role {
                    protocol_support_enumeration: Some(
                        samael_core::ns::SAML_PROTOCOL_NS.to_owned(),
                    ),
                    ..$role::default()
                };
                assert_unsupported_before_write(&role);
                role.$services.push($endpoint);
                role.to_xml().unwrap();
                for protocols in [None, Some(""), Some(" \t\n\r")] {
                    role.protocol_support_enumeration = protocols.map(str::to_owned);
                    assert_unsupported_before_write(&role);
                }
            }};
        }
        check_role!(IdpSsoDescriptor, single_sign_on_services, endpoint.clone());
        check_role!(
            AuthnAuthorityDescriptor,
            authn_query_services,
            endpoint.clone()
        );
        check_role!(
            AttributeAuthorityDescriptor,
            attribute_services,
            endpoint.clone()
        );
        check_role!(PdpDescriptor, authz_services, endpoint.clone());
        check_role!(
            SpSsoDescriptor,
            assertion_consumer_services,
            IndexedEndpoint {
                binding: endpoint.binding,
                location: endpoint.location,
                ..IndexedEndpoint::default()
            }
        );
    }

    #[test]
    fn indexed_services_are_unique_within_each_kind() {
        let mut sp: SpSsoDescriptor = samael_core::traits::deserialize_xml(
            r#"<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="urn:ars" index="0"/>
                <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="urn:acs" index="0"/>
                <AttributeConsumingService index="0">
                    <ServiceName xml:lang="en">Example</ServiceName>
                    <RequestedAttribute Name="mail"/>
                </AttributeConsumingService>
            </SPSSODescriptor>"#,
        ).unwrap();
        sp.to_xml().unwrap();
        assert_unsupported_before_write(&SpSsoDescriptor {
            attribute_consuming_services: vec![sp.attribute_consuming_services[0].clone(); 2],
            ..sp.clone()
        });
        assert_unsupported_before_write(&SpSsoDescriptor {
            assertion_consumer_services: vec![sp.assertion_consumer_services[0].clone(); 2],
            ..sp.clone()
        });
        sp.artifact_resolution_services
            .push(sp.artifact_resolution_services[0].clone());
        assert_unsupported_before_write(&sp);
        let mut idp = IdpSsoDescriptor {
            protocol_support_enumeration: sp.protocol_support_enumeration,
            single_sign_on_services: vec![Endpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: "https://idp.example.org/sso".to_owned(),
                response_location: None,
            }],
            artifact_resolution_services: sp.artifact_resolution_services,
            ..IdpSsoDescriptor::default()
        };
        assert_unsupported_before_write(&idp);
        idp.artifact_resolution_services[1].index = 1;
        idp.to_xml().unwrap();
    }

    #[test]
    fn service_index_checks_cover_inline_and_larger_collections() {
        let mut entity = sp_entity("urn:sp");
        let sp = &mut entity.sp_sso_descriptors[0];
        let first = sp.assertion_consumer_services[0].clone();
        for count in [16, 17] {
            sp.assertion_consumer_services = (0..count)
                .map(|index| IndexedEndpoint {
                    index,
                    location: format!("https://sp.example.org/acs/{index}"),
                    ..first.clone()
                })
                .collect();
            sp.to_xml().unwrap();
            sp.assertion_consumer_services.last_mut().unwrap().index = 0;
            assert_unsupported_before_write(sp);
        }
    }

    #[test]
    fn all_unsigned_short_indices_can_coexist() {
        check_unique_indices(0..=u16::MAX).unwrap();
        let too_many = std::iter::repeat_n(0, usize::from(u16::MAX) + 2);
        assert!(matches!(
            check_unique_indices(too_many),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
    }

    #[test]
    fn abstract_role_descriptor_rejects_serialization() {
        let role = RoleDescriptor::default();
        assert!(matches!(
            role.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "abstract md:RoleDescriptor cannot be serialized without a concrete xsi:type"
            ))
        ));
    }

    #[test]
    fn response_location_rejected_on_forbidden_endpoints_and_allowed_elsewhere() {
        let endpoint_with_resp = Endpoint {
            binding: HTTP_POST_BINDING.to_owned(),
            location: "https://example.org/endpoint".to_owned(),
            response_location: Some("https://example.org/response".to_owned()),
        };
        let indexed_with_resp = IndexedEndpoint {
            binding: HTTP_POST_BINDING.to_owned(),
            location: "https://example.org/indexed".to_owned(),
            response_location: Some("https://example.org/indexed/response".to_owned()),
            ..IndexedEndpoint::default()
        };

        // Direct endpoint writes fail before emitting Event::Start.
        let mut buf = Vec::new();
        let mut writer = XmlWriter::new(&mut buf);
        assert!(matches!(
            endpoint_with_resp.write_xml_as(&mut writer, "md:SingleSignOnService", false),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));
        assert!(buf.is_empty());

        let mut indexed_buf = Vec::new();
        let mut indexed_writer = XmlWriter::new(&mut indexed_buf);
        assert!(matches!(
            indexed_with_resp.write_xml_as(
                &mut indexed_writer,
                "md:ArtifactResolutionService",
                false
            ),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));
        assert!(indexed_buf.is_empty());

        let base_idp = IdpSsoDescriptor {
            protocol_support_enumeration: Some(samael_core::ns::SAML_PROTOCOL_NS.to_owned()),
            single_sign_on_services: vec![Endpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: "https://idp.example.org/sso".to_owned(),
                response_location: None,
            }],
            ..IdpSsoDescriptor::default()
        };

        // Forbidden on ArtifactResolutionService, SingleSignOnService, NameIDMappingService.
        let bad_ars_idp = IdpSsoDescriptor {
            artifact_resolution_services: vec![indexed_with_resp.clone()],
            ..base_idp.clone()
        };
        assert!(matches!(
            bad_ars_idp.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));

        let bad_sso = IdpSsoDescriptor {
            single_sign_on_services: vec![endpoint_with_resp.clone()],
            ..base_idp.clone()
        };
        assert!(matches!(
            bad_sso.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));

        let bad_nim = IdpSsoDescriptor {
            name_id_mapping_services: vec![endpoint_with_resp.clone()],
            ..base_idp.clone()
        };
        assert!(matches!(
            bad_nim.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));

        // Also forbidden on SPSSODescriptor ArtifactResolutionService.
        let mut sp = sp_entity("urn:sp").sp_sso_descriptors.remove(0);
        let mut bad_ars_sp = sp.clone();
        bad_ars_sp
            .artifact_resolution_services
            .push(indexed_with_resp.clone());
        assert!(matches!(
            bad_ars_sp.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ResponseLocation is forbidden on this metadata endpoint"
            ))
        ));

        // Allowed on SingleLogoutService, ManageNameIDService, AssertionIDRequestService, and ACS.
        let allowed_idp = IdpSsoDescriptor {
            single_logout_services: vec![endpoint_with_resp.clone()],
            manage_name_id_services: vec![endpoint_with_resp.clone()],
            assertion_id_request_services: vec![endpoint_with_resp.clone()],
            ..base_idp
        };
        let idp_xml = allowed_idp.to_xml().unwrap();
        assert_eq!(
            idp_xml
                .matches(r#"ResponseLocation="https://example.org/response""#)
                .count(),
            3
        );

        sp.single_logout_services.push(endpoint_with_resp.clone());
        sp.manage_name_id_services.push(endpoint_with_resp);
        sp.assertion_consumer_services = vec![indexed_with_resp];
        let sp_xml = sp.to_xml().unwrap();
        assert!(sp_xml.contains(r#"ResponseLocation="https://example.org/response""#));
        assert!(sp_xml.contains(r#"ResponseLocation="https://example.org/indexed/response""#));
    }
}
