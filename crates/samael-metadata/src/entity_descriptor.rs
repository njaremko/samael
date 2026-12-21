use std::cell::Cell;
use std::fmt;
use std::io::Write;
use std::slice;

use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::ns::{SAML_ASSERTION_NS, SAML_METADATA_NS, XML_DSIG_NS};
use samael_core::signature::Signature;
use samael_core::timing::set_unique_saml_timestamp;
use samael_core::traits::{
    ToXml, ToXmlDocument, XmlWriteError, XmlWriter, enter_depth, push_opt_attr,
    push_opt_timestamp_attr, push_xml_attr, set_unique_field, supports_saml2_protocol, write_all,
    write_opt,
};
use samael_core::{define_field_enum, impl_xml_parse, impl_xml_struct_deserialize};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::{
    AffiliationDescriptor, AttributeAuthorityDescriptor, AuthnAuthorityDescriptor, ContactPerson,
    Endpoint, IdpSsoDescriptor, Organization, PdpDescriptor, RoleDescriptor, SpSsoDescriptor,
    check_descriptor_id_and_signature, check_entity_id,
};

/// Maximum permitted nesting depth of `<EntitiesDescriptor>` elements.
///
/// Guards recursive `serde` deserialization against stack overflow on
/// maliciously nested metadata aggregates.
pub const MAX_ENTITIES_DESCRIPTOR_DEPTH: usize = 64;

/// Maximum number of role descriptors of each kind permitted per `<EntityDescriptor>`.
pub const MAX_ROLE_DESCRIPTORS_PER_ENTITY: usize = 64;

/// Maximum number of `<md:ContactPerson>` elements accepted per [`EntityDescriptor`].
pub const MAX_CONTACT_PEOPLE_PER_ENTITY: usize = 64;

thread_local! {
    static ENTITIES_DEPTH: Cell<usize> = const { Cell::new(0) };
}

fn min_valid_until(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Root SAML 2.0 metadata element: either `<md:EntitiesDescriptor>` or `<md:EntityDescriptor>`.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum EntityDescriptorType {
    /// Aggregate `<md:EntitiesDescriptor>` containing one or more nested descriptors.
    #[serde(rename = "EntitiesDescriptor")]
    EntitiesDescriptor(Box<EntitiesDescriptor>),
    /// Single `<md:EntityDescriptor>` describing one SAML entity.
    #[serde(rename = "EntityDescriptor")]
    EntityDescriptor(Box<EntityDescriptor>),
}

impl EntityDescriptorType {
    /// Iterates over all [`EntityDescriptor`] leaves in depth-first document order,
    /// paired with each leaf's effective `validUntil` timestamp (the minimum `validUntil`
    /// across all enclosing [`EntitiesDescriptor`] ancestors and the leaf itself, per
    /// SAML 2.0 Metadata §2.3.1).
    ///
    /// When passing a cloned leaf into `SpConfig::with_idp` or `SpMetadata::from_descriptor`,
    /// apply the returned effective `validUntil` with
    /// [`EntityDescriptor::with_effective_valid_until`] so ancestor expiration bounds are
    /// preserved.
    #[must_use]
    pub fn iter(&self) -> EntityDescriptorValidUntilIterator<'_> {
        EntityDescriptorValidUntilIterator::new(self)
    }
}

impl<'a> IntoIterator for &'a EntityDescriptorType {
    type Item = (&'a EntityDescriptor, Option<Timestamp>);
    type IntoIter = EntityDescriptorValidUntilIterator<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl_xml_parse!(
    EntityDescriptorType,
    "an `<EntityDescriptor>` or `<EntitiesDescriptor>`",
    ["EntityDescriptor", "EntitiesDescriptor"],
    SAML_METADATA_NS
);

impl ToXmlDocument for EntityDescriptorType {}

impl ToXml for EntityDescriptorType {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        match self {
            EntityDescriptorType::EntitiesDescriptor(descriptor) => descriptor.write_xml(writer),
            EntityDescriptorType::EntityDescriptor(descriptor) => descriptor.write_xml(writer),
        }
    }

    fn xml_size_hint(&self) -> usize {
        match self {
            EntityDescriptorType::EntitiesDescriptor(descriptor) => descriptor.xml_size_hint(),
            EntityDescriptorType::EntityDescriptor(descriptor) => descriptor.xml_size_hint(),
        }
    }
}

const ENTITIES_DESCRIPTOR_NAME: &str = "md:EntitiesDescriptor";

/// SAML 2.0 `<md:EntitiesDescriptor>` aggregate containing entity or nested entities descriptors.
///
/// [`ToXml`] requires at least one child descriptor in each aggregate. An `ID`, if present,
/// must be an XML NCName. A signature requires an `ID` and exactly one `<ds:Reference>`
/// targeting `#<ID>`. Any `validUntil` must be at or after `0001-01-01T00:00:00Z`.
///
/// SAML Metadata §§2.3.1–2.3.2 require at least one of `validUntil` or `cacheDuration` on the
/// root element of a metadata document. This serializer deliberately leaves both optional to
/// support nested descriptors and partial fixtures.
///
/// # Note
///
/// This type implements an iterative [`Drop`] to prevent stack overflow on deeply nested trees.
/// Because of the custom `Drop` implementation, Rust disables `..Default::default()` struct update
/// syntax and partial moves; construct and assign fields on a `mut` binding instead
/// (for example, `let mut d = EntitiesDescriptor::default();`).
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EntitiesDescriptor {
    /// Optional document-unique XML identifier (`ID`).
    pub id: Option<String>,
    /// Optional name identifying this group of entities (`Name`).
    pub name: Option<String>,
    /// Optional expiration instant after which this metadata is invalid (`validUntil`).
    pub valid_until: Option<Timestamp>,
    /// Optional maximum cache lifetime as an `xs:duration` string (`cacheDuration`).
    pub cache_duration: Option<String>,
    /// Optional embedded `<ds:Signature>`. Parsing stores the signature without verifying it.
    pub signature: Option<Box<Signature>>,
    /// Contained `<md:EntityDescriptor>` and nested `<md:EntitiesDescriptor>` entries in document order.
    pub descriptors: Vec<EntityDescriptorType>,
}

impl EntitiesDescriptor {
    /// Iterates over all [`EntityDescriptor`] leaves in depth-first document order,
    /// paired with each leaf's effective `validUntil` timestamp (the minimum `validUntil`
    /// across this [`EntitiesDescriptor`], any nested enclosing [`EntitiesDescriptor`]s,
    /// and the leaf itself, per SAML 2.0 Metadata §2.3.1).
    ///
    /// When passing a cloned leaf into `SpConfig::with_idp` or `SpMetadata::from_descriptor`,
    /// apply the returned effective `validUntil` with
    /// [`EntityDescriptor::with_effective_valid_until`] so ancestor expiration bounds are
    /// preserved.
    #[must_use]
    pub fn iter(&self) -> EntityDescriptorValidUntilIterator<'_> {
        EntityDescriptorValidUntilIterator::from_entities(self)
    }

    fn write_start<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.descriptors.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "md:EntitiesDescriptor requires at least one descriptor",
            ));
        }
        check_descriptor_id_and_signature(self.id.as_deref(), self.signature.as_deref())?;
        let mut root = BytesStart::new(ENTITIES_DESCRIPTOR_NAME);
        root.push_attribute(("xmlns:md", SAML_METADATA_NS));
        root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));
        push_opt_attr(&mut root, "ID", self.id.as_deref());
        push_opt_attr(&mut root, "Name", self.name.as_deref());
        push_opt_timestamp_attr(&mut root, "validUntil", self.valid_until)?;
        push_opt_attr(&mut root, "cacheDuration", self.cache_duration.as_deref());
        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.signature.as_deref())
    }
}

impl<'a> IntoIterator for &'a EntitiesDescriptor {
    type Item = (&'a EntityDescriptor, Option<Timestamp>);
    type IntoIter = EntityDescriptorValidUntilIterator<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Drop for EntitiesDescriptor {
    fn drop(&mut self) {
        if self.descriptors.is_empty() {
            return;
        }
        let mut stack = std::mem::take(&mut self.descriptors);
        while let Some(descriptor) = stack.pop() {
            if let EntityDescriptorType::EntitiesDescriptor(mut nested) = descriptor {
                stack.append(&mut nested.descriptors);
                // `nested.descriptors` is now empty, so dropping `nested` does not recurse.
            }
        }
    }
}

impl<'de> Deserialize<'de> for EntitiesDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "@ID",
            "@Name",
            "@validUntil",
            "@cacheDuration",
            "Signature",
            "EntitiesDescriptor",
            "EntityDescriptor",
        ];

        define_field_enum! {
            enum Field("an EntitiesDescriptor attribute or child element") {
                "@ID" => Id,
                "@Name" => Name,
                "@validUntil" => ValidUntil,
                "@cacheDuration" => CacheDuration,
                "Signature" => Signature,
                "EntitiesDescriptor" => EntitiesDescriptor,
                "EntityDescriptor" => EntityDescriptor,
            }
        }

        struct EntitiesDescriptorVisitor;

        impl<'de> Visitor<'de> for EntitiesDescriptorVisitor {
            type Value = EntitiesDescriptor;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("EntitiesDescriptor element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut id = None;
                let mut name = None;
                let mut valid_until = None;
                let mut cache_duration = None;
                let mut signature = None;
                let mut descriptors = Vec::new();

                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::Id => set_unique_field(&mut id, &mut map, "@ID")?,
                        Field::Name => set_unique_field(&mut name, &mut map, "@Name")?,
                        Field::ValidUntil => {
                            set_unique_saml_timestamp(&mut valid_until, &mut map, "@validUntil")?;
                        }
                        Field::CacheDuration => {
                            set_unique_field(&mut cache_duration, &mut map, "@cacheDuration")?;
                        }
                        Field::Signature => {
                            set_unique_field(&mut signature, &mut map, "Signature")?;
                        }
                        Field::EntitiesDescriptor => {
                            descriptors.push(EntityDescriptorType::EntitiesDescriptor(Box::new(
                                map.next_value()?,
                            )));
                        }
                        Field::EntityDescriptor => {
                            descriptors.push(EntityDescriptorType::EntityDescriptor(Box::new(
                                map.next_value()?,
                            )));
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(EntitiesDescriptor {
                    id,
                    name,
                    valid_until,
                    cache_duration,
                    signature,
                    descriptors,
                })
            }
        }

        let _guard =
            enter_depth(&ENTITIES_DEPTH, MAX_ENTITIES_DESCRIPTOR_DEPTH).map_err(|max| {
                de::Error::custom(format!(
                    "EntitiesDescriptor nesting depth exceeds maximum {max}"
                ))
            })?;
        deserializer.deserialize_struct("EntitiesDescriptor", FIELDS, EntitiesDescriptorVisitor)
    }
}

impl_xml_parse!(
    EntitiesDescriptor,
    "an `<EntitiesDescriptor>`",
    ["EntitiesDescriptor"],
    SAML_METADATA_NS
);

impl ToXmlDocument for EntitiesDescriptor {}

impl ToXml for EntitiesDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut stack: Vec<slice::Iter<'_, EntityDescriptorType>> = Vec::new();
        self.write_start(writer)?;
        let mut current = self.descriptors.iter();
        loop {
            match current.next() {
                Some(EntityDescriptorType::EntityDescriptor(entity)) => {
                    entity.write_xml(writer)?;
                }
                Some(EntityDescriptorType::EntitiesDescriptor(nested)) => {
                    nested.write_start(writer)?;
                    stack.push(current);
                    current = nested.descriptors.iter();
                }
                None => {
                    writer.write_event(Event::End(BytesEnd::new(ENTITIES_DESCRIPTOR_NAME)))?;
                    match stack.pop() {
                        Some(parent) => current = parent,
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    fn xml_size_hint(&self) -> usize {
        self.descriptors
            .len()
            .saturating_mul(2048)
            .clamp(256, 1024 * 1024)
    }
}

const ENTITY_DESCRIPTOR_NAME: &str = "md:EntityDescriptor";

/// SAML 2.0 `<md:EntityDescriptor>` element specifying metadata for a single SAML entity.
///
/// [`ToXml`] requires a nonblank `entity_id` of at most 1024 characters and either one or
/// more concrete roles or an affiliation, never both. The abstract `role_descriptors` list
/// must be empty. An `ID`, if present, must be an XML NCName. A signature requires an `ID`
/// and exactly one `<ds:Reference>` targeting `#<ID>`. Any `validUntil` must be at or after
/// `0001-01-01T00:00:00Z`.
///
/// SAML Metadata §§2.3.1–2.3.2 require at least one of `validUntil` or `cacheDuration` on the
/// root element of a metadata document. This serializer deliberately leaves both optional to
/// support nested descriptors and partial fixtures.
///
/// During deserialization, each role-descriptor collection is capped at
/// [`MAX_ROLE_DESCRIPTORS_PER_ENTITY`] (64) entries per kind, and `contact_people` is capped
/// at [`MAX_CONTACT_PEOPLE_PER_ENTITY`] (64) entries; documents exceeding either limit are
/// rejected.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EntityDescriptor {
    /// Unique URI identifying the entity (`entityID`).
    pub entity_id: String,
    /// Optional document-unique XML identifier (`ID`).
    pub id: Option<String>,
    /// Optional embedded `<ds:Signature>`. Parsing stores the signature without verifying it.
    pub signature: Option<Box<Signature>>,
    /// Optional expiration instant after which this metadata is invalid (`validUntil`).
    pub valid_until: Option<Timestamp>,
    /// Optional maximum cache lifetime as an `xs:duration` string (`cacheDuration`).
    pub cache_duration: Option<String>,
    /// Extensible role descriptors (`<md:RoleDescriptor>`).
    pub role_descriptors: Vec<RoleDescriptor>,
    /// Identity provider SSO role descriptors (`<md:IDPSSODescriptor>`).
    pub idp_sso_descriptors: Vec<IdpSsoDescriptor>,
    /// Service provider SSO role descriptors (`<md:SPSSODescriptor>`).
    pub sp_sso_descriptors: Vec<SpSsoDescriptor>,
    /// Authentication authority role descriptors (`<md:AuthnAuthorityDescriptor>`).
    pub authn_authority_descriptors: Vec<AuthnAuthorityDescriptor>,
    /// Attribute authority role descriptors (`<md:AttributeAuthorityDescriptor>`).
    pub attribute_authority_descriptors: Vec<AttributeAuthorityDescriptor>,
    /// Policy decision point role descriptors (`<md:PDPDescriptor>`).
    pub pdp_descriptors: Vec<PdpDescriptor>,
    /// Optional affiliation descriptor (`<md:AffiliationDescriptor>`) for a group of entities.
    pub affiliation_descriptor: Option<Box<AffiliationDescriptor>>,
    /// Contacts associated with this entity (`<md:ContactPerson>`; capped at
    /// [`MAX_CONTACT_PEOPLE_PER_ENTITY`] during deserialization).
    pub contact_people: Vec<ContactPerson>,
    /// Optional organization responsible for this entity (`<md:Organization>`).
    pub organization: Option<Box<Organization>>,
}

impl_xml_struct_deserialize! {
    for EntityDescriptor (
        "an EntityDescriptor attribute or child element",
        "a SAML2 EntityDescriptor element"
    ) {
        req {
            "@entityID" => entity_id,
        }
        opt {
            "@ID" => id,
            "Signature" => signature,
            "@validUntil" => valid_until [timestamp],
            "@cacheDuration" => cache_duration,
            "AffiliationDescriptor" => affiliation_descriptor,
            "Organization" => organization,
        }
        vec {
            "RoleDescriptor" => role_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "IDPSSODescriptor" => idp_sso_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "SPSSODescriptor" => sp_sso_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "AuthnAuthorityDescriptor" => authn_authority_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "AttributeAuthorityDescriptor" => attribute_authority_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "PDPDescriptor" => pdp_descriptors [max = MAX_ROLE_DESCRIPTORS_PER_ENTITY],
            "ContactPerson" => contact_people [max = MAX_CONTACT_PEOPLE_PER_ENTITY],
        }
    }
}

impl EntityDescriptor {
    /// Returns a clone of this descriptor whose `valid_until` is set to the minimum of
    /// `self.valid_until` and `ancestor_valid_until` (per SAML 2.0 Metadata §2.3.1).
    #[must_use]
    pub fn with_effective_valid_until(&self, ancestor_valid_until: Option<Timestamp>) -> Self {
        let mut cloned = self.clone();
        cloned.valid_until = min_valid_until(self.valid_until, ancestor_valid_until);
        cloned
    }

    fn find_idp_service<'a, T>(
        &'a self,
        now: Option<Timestamp>,
        select: impl Fn(&'a IdpSsoDescriptor) -> Option<T>,
    ) -> Option<T> {
        if let Some(now) = now
            && self.valid_until.is_some_and(|v| v <= now)
        {
            return None;
        }
        self.idp_sso_descriptors
            .iter()
            .filter(|descriptor| {
                now.is_none_or(|now| descriptor.valid_until.is_none_or(|v| v > now))
                    && supports_saml2_protocol(descriptor.protocol_support_enumeration.as_deref())
            })
            .find_map(select)
    }

    /// Returns the first `SingleSignOnService` location matching `binding` across all
    /// `IDPSSODescriptor`s that explicitly support SAML 2.0.
    /// Ignores expiry on the entity, its roles, and all enclosing aggregates.
    ///
    /// The returned `Location` is a raw, unvalidated URL from metadata.
    /// Validate the destination before redirecting (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn sso_binding_location_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&str> {
        self.find_idp_service(None, |d| {
            d.sso_binding_location_ignoring_expiry(binding.as_ref())
        })
    }

    /// Returns the first `SingleLogoutService` location matching `binding` across all
    /// `IDPSSODescriptor`s that explicitly support SAML 2.0.
    /// Ignores expiry on the entity, its roles, and all enclosing aggregates.
    ///
    /// The returned `Location` is a raw, unvalidated URL from metadata.
    /// Validate the destination before redirecting (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_binding_location_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&str> {
        self.slo_endpoint_ignoring_expiry(binding)
            .map(|service| service.location.as_str())
    }

    /// Returns the first logout endpoint matching `binding` across IdP roles that support SAML 2.0.
    /// Ignores expiry on the entity, its roles, and all enclosing aggregates.
    ///
    /// [`Endpoint::location`] and [`Endpoint::response_location`] are raw, unvalidated URLs
    /// from metadata. Validate the destination before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_endpoint_ignoring_expiry(&self, binding: impl AsRef<str>) -> Option<&Endpoint> {
        self.find_idp_service(None, |d| d.slo_endpoint_ignoring_expiry(binding.as_ref()))
    }

    /// Returns the first `SingleSignOnService` location matching `binding`
    /// across IdP roles that support SAML 2.0.
    ///
    /// Checks `valid_until` only on the entity and its roles. Returns `None` if the entity
    /// expires at or before `now` and skips roles that expire at or before `now`.
    ///
    /// For `(entity, effective)` from [`EntitiesDescriptor::iter`], call this method on
    /// [`entity.with_effective_valid_until(effective)`](Self::with_effective_valid_until)
    /// to include the expiry of enclosing aggregates.
    ///
    /// `Location` is a raw, unvalidated URL from metadata. Validate it before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn sso_binding_location_at(
        &self,
        binding: impl AsRef<str>,
        now: Timestamp,
    ) -> Option<&str> {
        self.find_idp_service(Some(now), |d| {
            d.sso_binding_location_ignoring_expiry(binding.as_ref())
        })
    }

    /// Returns the first `SingleLogoutService` location matching `binding`
    /// across IdP roles that support SAML 2.0.
    ///
    /// Checks `valid_until` only on the entity and its roles. Returns `None` if the entity
    /// expires at or before `now` and skips roles that expire at or before `now`.
    ///
    /// For `(entity, effective)` from [`EntitiesDescriptor::iter`], call this method on
    /// [`entity.with_effective_valid_until(effective)`](Self::with_effective_valid_until)
    /// to include the expiry of enclosing aggregates.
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

    /// Returns the first logout endpoint matching `binding` across IdP roles that support SAML 2.0.
    ///
    /// Checks `valid_until` only on the entity and its roles. Returns `None` if the entity
    /// expires at or before `now` and skips roles that expire at or before `now`.
    ///
    /// For `(entity, effective)` from [`EntitiesDescriptor::iter`], call this method on
    /// [`entity.with_effective_valid_until(effective)`](Self::with_effective_valid_until)
    /// to include the expiry of enclosing aggregates.
    ///
    /// [`Endpoint::location`] and [`Endpoint::response_location`] are raw, unvalidated URLs
    /// from metadata. Validate the destination before redirecting
    /// (see [`samael_core::url::validate_http_url`]).
    #[must_use]
    pub fn slo_endpoint_at(&self, binding: impl AsRef<str>, now: Timestamp) -> Option<&Endpoint> {
        self.find_idp_service(Some(now), |d| {
            d.slo_endpoint_ignoring_expiry(binding.as_ref())
        })
    }
}

impl_xml_parse!(
    EntityDescriptor,
    "an `<EntityDescriptor>`",
    ["EntityDescriptor"],
    SAML_METADATA_NS
);

impl ToXmlDocument for EntityDescriptor {}

impl ToXml for EntityDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        check_entity_id(&self.entity_id)?;
        check_descriptor_id_and_signature(self.id.as_deref(), self.signature.as_deref())?;
        let has_roles = !self.idp_sso_descriptors.is_empty()
            || !self.sp_sso_descriptors.is_empty()
            || !self.authn_authority_descriptors.is_empty()
            || !self.attribute_authority_descriptors.is_empty()
            || !self.pdp_descriptors.is_empty();
        if has_roles == self.affiliation_descriptor.is_some() {
            return Err(XmlWriteError::UnsupportedContent(
                "md:EntityDescriptor requires either concrete roles or an affiliation, not both",
            ));
        }
        let mut root = BytesStart::new(ENTITY_DESCRIPTOR_NAME);
        root.push_attribute(("xmlns:md", SAML_METADATA_NS));
        root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));
        push_xml_attr(&mut root, "entityID", &self.entity_id);
        push_opt_attr(&mut root, "ID", self.id.as_deref());
        push_opt_timestamp_attr(&mut root, "validUntil", self.valid_until)?;
        push_opt_attr(&mut root, "cacheDuration", self.cache_duration.as_deref());

        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.signature.as_deref())?;
        write_all(writer, &self.role_descriptors)?;
        write_all(writer, &self.idp_sso_descriptors)?;
        write_all(writer, &self.sp_sso_descriptors)?;
        write_all(writer, &self.authn_authority_descriptors)?;
        write_all(writer, &self.attribute_authority_descriptors)?;
        write_all(writer, &self.pdp_descriptors)?;
        write_opt(writer, self.affiliation_descriptor.as_deref())?;
        write_opt(writer, self.organization.as_deref())?;
        write_all(writer, &self.contact_people)?;

        writer.write_event(Event::End(BytesEnd::new(ENTITY_DESCRIPTOR_NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        4096
    }
}

/// Depth-first (document-order) iterator over [`EntityDescriptor`] leaves paired with
/// their effective `validUntil` timestamp (the earliest `validUntil` among all enclosing
/// [`EntitiesDescriptor`] ancestors and the leaf itself, per SAML 2.0 Metadata §2.3.1).
#[derive(Clone, Debug)]
pub struct EntityDescriptorValidUntilIterator<'a> {
    current: slice::Iter<'a, EntityDescriptorType>,
    current_valid_until: Option<Timestamp>,
    stack: Vec<(slice::Iter<'a, EntityDescriptorType>, Option<Timestamp>)>,
}

impl<'a> EntityDescriptorValidUntilIterator<'a> {
    /// Creates an iterator starting from a single [`EntityDescriptorType`] root.
    #[must_use]
    pub fn new(root: &'a EntityDescriptorType) -> Self {
        Self {
            current: slice::from_ref(root).iter(),
            current_valid_until: None,
            stack: Vec::new(),
        }
    }

    /// Creates an iterator over the descendants of an [`EntitiesDescriptor`],
    /// propagating its `valid_until` to all nested descriptors.
    #[must_use]
    pub fn from_entities(root: &'a EntitiesDescriptor) -> Self {
        Self {
            current: root.descriptors.iter(),
            current_valid_until: root.valid_until,
            stack: Vec::new(),
        }
    }
}

impl<'a> Iterator for EntityDescriptorValidUntilIterator<'a> {
    type Item = (&'a EntityDescriptor, Option<Timestamp>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.current.next() {
                Some(EntityDescriptorType::EntitiesDescriptor(entities_descriptor)) => {
                    let effective =
                        min_valid_until(self.current_valid_until, entities_descriptor.valid_until);
                    let prev = std::mem::replace(
                        &mut self.current,
                        entities_descriptor.descriptors.iter(),
                    );
                    let prev_valid_until =
                        std::mem::replace(&mut self.current_valid_until, effective);
                    if !prev.as_slice().is_empty() {
                        self.stack.push((prev, prev_valid_until));
                    }
                }
                Some(EntityDescriptorType::EntityDescriptor(entity_descriptor)) => {
                    let effective =
                        min_valid_until(self.current_valid_until, entity_descriptor.valid_until);
                    return Some((entity_descriptor.as_ref(), effective));
                }
                None => {
                    let (parent, parent_valid_until) = self.stack.pop()?;
                    self.current = parent;
                    self.current_valid_until = parent_valid_until;
                }
            }
        }
    }
}

impl std::iter::FusedIterator for EntityDescriptorValidUntilIterator<'_> {}

#[cfg(test)]
mod test {
    use jiff::Timestamp;
    use samael_core::ns::MAX_ENTITY_ID_CHARS;
    use samael_core::traits::{
        ParseError, ToXml, ToXmlDocument, XmlWriteError, assert_strict_namespaces, deserialize_xml,
    };

    use crate::{
        AffiliationDescriptor, AttributeAuthorityDescriptor, AuthnAuthorityDescriptor, Binding,
        ContactPerson, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING, PdpDescriptor, SpSsoDescriptor,
        assert_unsupported, assert_unsupported_before_write, sp_entity,
    };

    use super::{
        EntitiesDescriptor, EntityDescriptor, EntityDescriptorType, MAX_CONTACT_PEOPLE_PER_ENTITY,
        MAX_ENTITIES_DESCRIPTOR_DEPTH, MAX_ROLE_DESCRIPTORS_PER_ENTITY, SAML_METADATA_NS,
    };

    fn ts(s: &str) -> Timestamp {
        s.parse().expect("valid RFC 3339 timestamp")
    }

    #[test]
    fn entity_id_limit_counts_characters_including_surrounding_whitespace() {
        let id = "é".repeat(MAX_ENTITY_ID_CHARS);
        sp_entity(&id).to_xml().unwrap();
        assert_unsupported_before_write(&sp_entity(&format!("{id} ")));
        let mut affiliation = AffiliationDescriptor {
            affiliation_owner_id: Some(id.clone()),
            affiliate_members: vec!["urn:member".to_owned(), id.clone()],
            ..AffiliationDescriptor::default()
        };
        affiliation.to_xml().unwrap();
        assert_unsupported_before_write(&AffiliationDescriptor {
            affiliation_owner_id: Some(format!("{id}x")),
            ..affiliation.clone()
        });
        affiliation.affiliate_members[1].push('x');
        assert_unsupported_before_write(&affiliation);
    }

    #[test]
    fn empty_aggregates_are_rejected_at_any_depth() {
        let empty = EntitiesDescriptor::default();
        assert_unsupported(&empty);
        let mut outer = EntitiesDescriptor::default();
        outer
            .descriptors
            .push(EntityDescriptorType::EntitiesDescriptor(Box::new(empty)));
        assert_unsupported(&outer);
    }

    #[test]
    fn entity_requires_id_and_either_roles_or_affiliation() {
        for entity_id in ["", " \t\n\r"] {
            assert_unsupported(&sp_entity(entity_id));
        }
        let mut entity = sp_entity("urn:sp");
        assert!(entity.to_xml().is_ok());
        entity.affiliation_descriptor = Some(Box::new(AffiliationDescriptor {
            affiliation_owner_id: Some("urn:owner".to_owned()),
            affiliate_members: vec!["urn:member".to_owned()],
            ..AffiliationDescriptor::default()
        }));
        assert_unsupported(&entity);
        entity.sp_sso_descriptors.clear();
        assert!(entity.to_xml().is_ok());
        entity.affiliation_descriptor = None;
        assert_unsupported(&entity);
    }

    #[test]
    fn year_zero_valid_until_rejected_before_writing() {
        let year_zero = ts("0000-12-31T23:59:59Z");
        let year_one = ts("0001-01-01T00:00:00Z");

        let mut entities = EntitiesDescriptor::default();
        entities
            .descriptors
            .push(EntityDescriptorType::EntityDescriptor(Box::new(sp_entity(
                "urn:sp",
            ))));
        entities.valid_until = Some(year_zero);
        assert_unsupported_before_write(&entities);
        entities.valid_until = Some(year_one);
        entities.to_xml().unwrap();

        let mut entity = sp_entity("urn:sp");
        entity.valid_until = Some(year_zero);
        assert_unsupported_before_write(&entity);
        entity.valid_until = Some(year_one);
        entity.to_xml().unwrap();

        let mut role = sp_entity("urn:sp").sp_sso_descriptors.remove(0);
        role.valid_until = Some(year_zero);
        assert_unsupported_before_write(&role);
        role.valid_until = Some(year_one);
        role.to_xml().unwrap();

        let mut affiliation = AffiliationDescriptor {
            affiliation_owner_id: Some("urn:owner".to_owned()),
            affiliate_members: vec!["urn:member".to_owned()],
            valid_until: Some(year_zero),
            ..AffiliationDescriptor::default()
        };
        assert_unsupported_before_write(&affiliation);
        affiliation.valid_until = Some(year_one);
        affiliation.to_xml().unwrap();
    }

    #[test]
    fn invalid_ncname_id_rejected_before_writing() {
        let invalid_ids = ["123", "", "a:b", " _id"];

        let mut entities = EntitiesDescriptor::default();
        entities
            .descriptors
            .push(EntityDescriptorType::EntityDescriptor(Box::new(sp_entity(
                "urn:sp",
            ))));
        for bad in invalid_ids {
            entities.id = Some(bad.to_owned());
            assert_unsupported_before_write(&entities);
        }
        entities.id = Some("_entities-1".to_owned());
        entities.to_xml().unwrap();

        let mut entity = sp_entity("urn:sp");
        for bad in invalid_ids {
            entity.id = Some(bad.to_owned());
            assert_unsupported_before_write(&entity);
        }
        entity.id = Some("_entity-1".to_owned());
        entity.to_xml().unwrap();

        let mut role = sp_entity("urn:sp").sp_sso_descriptors.remove(0);
        for bad in invalid_ids {
            role.id = Some(bad.to_owned());
            assert_unsupported_before_write(&role);
        }
        role.id = Some("_role-1".to_owned());
        role.to_xml().unwrap();

        let mut affiliation = AffiliationDescriptor {
            affiliation_owner_id: Some("urn:owner".to_owned()),
            affiliate_members: vec!["urn:member".to_owned()],
            ..AffiliationDescriptor::default()
        };
        for bad in invalid_ids {
            affiliation.id = Some(bad.to_owned());
            assert_unsupported_before_write(&affiliation);
        }
        affiliation.id = Some("_aff-1".to_owned());
        affiliation.to_xml().unwrap();
    }

    #[test]
    fn signed_descriptors_require_matching_id_and_single_reference_before_writing() {
        use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};
        use samael_core::signature::Signature;

        #[track_caller]
        fn assert_rejected(value: &impl ToXml, expected: &str) {
            let mut buf = Vec::new();
            let result = value.to_writer(&mut buf);
            assert!(
                matches!(result, Err(XmlWriteError::UnsupportedContent(msg)) if msg == expected),
                "expected UnsupportedContent({expected:?}), got {result:?}"
            );
            assert!(
                buf.is_empty(),
                "unexpected output: {}",
                String::from_utf8_lossy(&buf)
            );
        }

        fn template_sig(reference_id: &str) -> Signature {
            Signature::template(
                reference_id,
                b"cert",
                SignatureAlgorithm::RsaSha256,
                DigestAlgorithm::Sha256,
            )
        }

        const REQUIRE_ID: &str = "signed metadata descriptor requires an ID attribute";
        const BAD_REF: &str =
            "signed metadata descriptor signature must contain a single Reference targeting #<ID>";
        const BAD_NCNAME: &str = "metadata ID must be a valid XML NCName";

        fn check_cases<T: ToXml>(
            target_id: &str,
            mut build: impl FnMut(Option<&str>, Option<Signature>) -> T,
        ) -> T {
            let valid_sig = template_sig(target_id);

            // Dangling signature without ID attribute.
            assert_rejected(&build(None, Some(valid_sig.clone())), REQUIRE_ID);

            // Invalid NCName ID is still rejected even when the signature targets it.
            assert_rejected(&build(Some("123"), Some(template_sig("123"))), BAD_NCNAME);

            // Mismatched #other URI.
            assert_rejected(
                &build(Some(target_id), Some(template_sig("_other"))),
                BAD_REF,
            );

            // Empty URI="".
            let mut empty_uri = valid_sig.clone();
            empty_uri.signed_info.references[0].uri = Some(String::new());
            assert_rejected(&build(Some(target_id), Some(empty_uri)), BAD_REF);

            // Missing URI attribute and fragmentless URI.
            let mut missing_uri = valid_sig.clone();
            missing_uri.signed_info.references[0].uri = None;
            assert_rejected(&build(Some(target_id), Some(missing_uri)), BAD_REF);

            let mut bare_id_uri = valid_sig.clone();
            bare_id_uri.signed_info.references[0].uri = Some(target_id.to_owned());
            assert_rejected(&build(Some(target_id), Some(bare_id_uri)), BAD_REF);

            // 0 references (must fail before Event::Start, not in SignedInfo::write_xml).
            let mut zero_refs = valid_sig.clone();
            zero_refs.signed_info.references.clear();
            assert_rejected(&build(Some(target_id), Some(zero_refs)), BAD_REF);

            // 2 references (even when both target #<ID>).
            let mut two_refs = valid_sig.clone();
            let dup = two_refs.signed_info.references[0].clone();
            two_refs.signed_info.references.push(dup);
            assert_rejected(&build(Some(target_id), Some(two_refs)), BAD_REF);

            build(Some(target_id), Some(valid_sig))
        }

        let entity = check_cases("_entity", |id, sig| {
            let mut descriptor = sp_entity("urn:sp");
            descriptor.id = id.map(str::to_owned);
            descriptor.signature = sig.map(Box::new);
            descriptor
        });
        let entity_xml = entity.to_xml().expect("signed EntityDescriptor");
        assert_strict_namespaces(&entity_xml);
        assert_eq!(entity_xml.parse::<EntityDescriptor>().unwrap(), entity);

        let entities = check_cases("_entities", |id, sig| {
            let mut descriptor = EntitiesDescriptor::default();
            descriptor.id = id.map(str::to_owned);
            descriptor.signature = sig.map(Box::new);
            descriptor
                .descriptors
                .push(EntityDescriptorType::EntityDescriptor(Box::new(sp_entity(
                    "urn:sp",
                ))));
            descriptor
        });
        let entities_xml = entities.to_xml().expect("signed EntitiesDescriptor");
        assert_strict_namespaces(&entities_xml);
        assert_eq!(
            entities_xml.parse::<EntitiesDescriptor>().unwrap(),
            entities
        );

        let role = check_cases("_role", |id, sig| {
            let mut descriptor = sp_entity("urn:sp").sp_sso_descriptors.remove(0);
            descriptor.id = id.map(str::to_owned);
            descriptor.signature = sig.map(Box::new);
            descriptor
        });
        let role_xml = role.to_xml().expect("signed SpSsoDescriptor");
        let role_with_md =
            role_xml.replacen(' ', &format!(r#" xmlns:md="{SAML_METADATA_NS}" "#), 1);
        assert_strict_namespaces(&role_with_md);
        assert_eq!(
            deserialize_xml::<SpSsoDescriptor>(&role_with_md).unwrap(),
            role
        );

        let affiliation = check_cases("_aff", |id, sig| AffiliationDescriptor {
            affiliation_owner_id: Some("urn:owner".to_owned()),
            id: id.map(str::to_owned),
            signature: sig,
            affiliate_members: vec!["urn:member".to_owned()],
            ..AffiliationDescriptor::default()
        });
        let affiliation_xml = affiliation.to_xml().expect("signed AffiliationDescriptor");
        let affiliation_with_md =
            affiliation_xml.replacen(' ', &format!(r#" xmlns:md="{SAML_METADATA_NS}" "#), 1);
        assert_strict_namespaces(&affiliation_with_md);
        assert_eq!(
            deserialize_xml::<AffiliationDescriptor>(&affiliation_with_md).unwrap(),
            affiliation
        );
    }

    #[test]
    fn test_sp_entity_descriptor() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/sp_metadata.xml"
        ));
        let entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse sp_metadata.xml into an EntityDescriptor");
        let output_xml = entity_descriptor
            .to_xml()
            .expect("Failed to convert EntityDescriptor to xml");
        let reparsed_entity_descriptor: EntityDescriptor = output_xml
            .parse()
            .expect("Failed to parse EntityDescriptor");

        assert_eq!(reparsed_entity_descriptor, entity_descriptor);
    }

    #[test]
    fn test_idp_entity_descriptor() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata.xml"
        ));
        let entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptor");
        let org_urls = &entity_descriptor
            .organization
            .as_ref()
            .expect("Organization should be present")
            .organization_urls;
        assert!(!org_urls.is_empty());
        assert_eq!(org_urls[0].value, "https://www.example.org/");

        let output_xml = entity_descriptor
            .to_xml()
            .expect("Failed to convert EntityDescriptor to xml");
        let reparsed_entity_descriptor: EntityDescriptor = output_xml
            .parse()
            .expect("Failed to parse EntityDescriptor");

        assert_eq!(reparsed_entity_descriptor, entity_descriptor);
    }

    #[test]
    fn test_idp_entities_descriptor() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata_nested.xml"
        ));
        let entities_descriptor: EntitiesDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata_nested.xml into an EntitiesDescriptor");
        let output_xml = entities_descriptor
            .to_xml()
            .expect("Failed to convert EntitiesDescriptor to xml");
        let reparsed_entities_descriptor: EntitiesDescriptor = output_xml
            .parse()
            .expect("Failed to parse EntitiesDescriptor");

        assert_eq!(2, reparsed_entities_descriptor.descriptors.len());
        assert_eq!(reparsed_entities_descriptor, entities_descriptor);
    }

    #[test]
    fn test_idp_entity_descriptor_type() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata.xml"
        ));
        let entity_descriptor_type: EntityDescriptorType = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptorType");
        let output_xml = entity_descriptor_type
            .to_xml()
            .expect("Failed to convert EntityDescriptorType to xml");
        let reparsed_entity_descriptor_type: EntityDescriptorType = output_xml
            .parse()
            .expect("Failed to parse EntityDescriptorType");

        assert_eq!(reparsed_entity_descriptor_type, entity_descriptor_type);

        let expected_entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptor");
        let (entity_descriptor, _) = entity_descriptor_type
            .iter()
            .next()
            .expect("Failed to take first EntityDescriptor from EntityDescriptorType");

        assert_eq!(&expected_entity_descriptor, entity_descriptor);
    }

    #[test]
    fn test_idp_entity_descriptor_type_nested() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata_nested.xml"
        ));
        let entity_descriptor_type: EntityDescriptorType = input_xml
            .parse()
            .expect("Failed to parse idp_metadata_nested.xml into an EntityDescriptorType");
        let output_xml = entity_descriptor_type
            .to_xml()
            .expect("Failed to convert EntityDescriptorType to xml");
        let reparsed_entity_descriptor_type: EntityDescriptorType = output_xml
            .parse()
            .expect("Failed to parse EntityDescriptorType");

        assert_eq!(reparsed_entity_descriptor_type, entity_descriptor_type);

        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata.xml"
        ));
        let expected_entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptor");
        let (entity_descriptor, _) = entity_descriptor_type
            .iter()
            .next()
            .expect("Failed to take first EntityDescriptor from EntityDescriptorType");

        assert_eq!(&expected_entity_descriptor, entity_descriptor);
    }

    #[test]
    fn test_entities_descriptor_with_extensions() {
        let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi"
            Name="urn:mace:incommon">
          <md:Extensions>
            <mdrpi:PublicationInfo publisher="https://incommon.org" creationInstant="2025-01-01T00:00:00Z">
              <mdrpi:UsagePolicy xml:lang="en">https://incommon.org/policy</mdrpi:UsagePolicy>
            </mdrpi:PublicationInfo>
          </md:Extensions>
          <md:EntityDescriptor entityID="https://idp.example.org">
            <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
              <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
            </md:IDPSSODescriptor>
          </md:EntityDescriptor>
        </md:EntitiesDescriptor>"#;

        let parsed: EntitiesDescriptor = xml
            .parse()
            .expect("EntitiesDescriptor with top-level Extensions should parse");
        assert!(!parsed.to_xml().unwrap().contains("md:Extensions"));
        assert_eq!(parsed.descriptors.len(), 1);
    }

    #[test]
    fn test_idp_mdui_info_round_trip() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui"
            xmlns:shibmd="urn:mace:shibboleth:metadata:1.0"
            xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
            entityID="https://idp.example.org">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:Extensions>
              <shibmd:Scope regexp="false">example.org</shibmd:Scope>
              <mdui:UIInfo>
                <mdui:DisplayName xml:lang="en">Example IdP</mdui:DisplayName>
                <mdui:Description xml:lang="en">Example &amp; Test</mdui:Description>
                <mdui:Keywords xml:lang="en">example sso</mdui:Keywords>
                <mdui:Logo height="64" width="128" xml:lang="en">https://idp.example.org/logo.png</mdui:Logo>
                <mdui:InformationURL xml:lang="en">https://idp.example.org/info</mdui:InformationURL>
                <mdui:PrivacyStatementURL xml:lang="en">https://idp.example.org/privacy</mdui:PrivacyStatementURL>
                <mdui:UnknownChild>ignored</mdui:UnknownChild>
              </mdui:UIInfo>
            </md:Extensions>
            <md:KeyDescriptor><ds:KeyInfo>
              <ds:X509Data><ds:X509Certificate>Q0VSVA==</ds:X509Certificate></ds:X509Data>
            </ds:KeyInfo></md:KeyDescriptor>
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
          </md:IDPSSODescriptor>
        </md:EntityDescriptor>"#;

        let ed: EntityDescriptor = xml
            .parse()
            .expect("EntityDescriptor with mdui should parse");
        let ui_info = ed
            .idp_sso_descriptors
            .first()
            .and_then(|d| d.extensions.as_ref())
            .and_then(|e| e.ui_info.as_ref())
            .expect("UIInfo should be present");

        assert_eq!(ui_info.display_names.len(), 1);
        assert_eq!(ui_info.display_names[0].lang.as_deref(), Some("en"));
        assert_eq!(ui_info.display_names[0].value, "Example IdP");
        assert_eq!(ui_info.descriptions[0].value, "Example & Test");
        assert_eq!(ui_info.keywords[0].lang.as_deref(), Some("en"));
        assert_eq!(ui_info.keywords[0].value, "example sso");
        assert_eq!(ui_info.logos[0].height, 64);
        assert_eq!(ui_info.logos[0].width, 128);
        assert_eq!(ui_info.logos[0].lang.as_deref(), Some("en"));
        assert_eq!(ui_info.logos[0].value, "https://idp.example.org/logo.png");
        assert_eq!(
            ui_info.information_urls[0].value,
            "https://idp.example.org/info"
        );
        assert_eq!(
            ui_info.privacy_statement_urls[0].value,
            "https://idp.example.org/privacy"
        );

        let serialized = ed.to_xml_document().unwrap();
        assert_strict_namespaces(&serialized);
        assert!(
            serialized
                .contains(r#"<mdui:UIInfo xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui">"#)
        );
        assert!(
            serialized.find("</md:Extensions>").unwrap()
                < serialized.find("<md:KeyDescriptor").unwrap()
        );
        assert!(!serialized.contains("UnknownChild"));
        assert_eq!(EntityDescriptor::from_xml(&serialized).unwrap(), ed);

        let mut role = ed.idp_sso_descriptors.into_iter().next().unwrap();
        role.extensions.as_mut().unwrap().ui_info = None;
        assert!(!role.to_xml().unwrap().contains("md:Extensions"));
    }

    #[test]
    fn test_entities_descriptor_single_xml_decl() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/idp_metadata_nested.xml"
        ));
        let entities: EntitiesDescriptor = input_xml.parse().unwrap();
        let fragment = entities.to_xml().unwrap();
        assert_eq!(fragment.matches("<?xml").count(), 0);

        let doc = entities.to_xml_document().unwrap();
        assert!(doc.starts_with("<?xml"));
        assert_eq!(doc.matches("<?xml").count(), 1);

        let wrapped = EntityDescriptorType::EntitiesDescriptor(Box::new(entities));
        let wrapped_doc = wrapped.to_xml_document().unwrap();
        assert!(wrapped_doc.starts_with("<?xml"));
        assert_eq!(wrapped_doc.matches("<?xml").count(), 1);
    }

    #[test]
    fn test_entities_descriptor_max_depth() {
        let xml = nested_entities_xml(MAX_ENTITIES_DESCRIPTOR_DEPTH + 1, "");

        assert!(matches!(
            xml.parse::<EntitiesDescriptor>(),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
        assert!(matches!(
            xml.parse::<EntityDescriptorType>(),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
        assert!(matches!(
            EntitiesDescriptor::from_xml_with_max_bytes(&xml, xml.len()),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
    }

    #[test]
    fn from_xml_enforces_default_byte_limit() {
        let mut xml =
            format!(r#"<EntityDescriptor xmlns="{SAML_METADATA_NS}" entityID="urn:test"/>"#);
        assert_eq!(
            EntityDescriptor::from_xml(&xml).unwrap().entity_id,
            "urn:test"
        );
        xml.extend(std::iter::repeat_n(
            ' ',
            crate::DEFAULT_MAX_XML_BYTES + 1 - xml.len(),
        ));
        assert!(matches!(
            EntityDescriptor::from_xml(&xml),
            Err(ParseError::InputTooLarge { actual, max: crate::DEFAULT_MAX_XML_BYTES }) if actual == xml.len()
        ));
    }

    #[test]
    fn entity_id_is_required_and_xml_characters_are_checked() {
        let missing = format!(r#"<EntityDescriptor xmlns="{SAML_METADATA_NS}"/>"#);
        assert!(matches!(EntityDescriptor::from_xml(&missing),
            Err(ParseError::Xml(msg)) if msg.contains("missing") && msg.contains("@entityID")));
        let ed = sp_entity("urn:bad\0");
        assert!(matches!(ed.to_xml(), Err(XmlWriteError::InvalidChar('\0'))));
        let contact = ContactPerson {
            contact_type: Some("technical".to_owned()),
            given_name: Some("bad\u{1}".to_owned()),
            ..ContactPerson::default()
        };
        assert!(matches!(
            contact.to_xml(),
            Err(XmlWriteError::InvalidChar('\u{1}'))
        ));
    }

    #[test]
    fn service_indices_are_unsigned_shorts() {
        let metadata = |endpoint, service| {
            format!(
                r#"<EntityDescriptor xmlns="{SAML_METADATA_NS}" entityID="urn:sp">
            <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="urn:acs" index="{endpoint}"/>
                <AttributeConsumingService index="{service}">
                    <ServiceName xml:lang="en">Example</ServiceName>
                    <RequestedAttribute Name="mail"/>
                </AttributeConsumingService>
            </SPSSODescriptor>
        </EntityDescriptor>"#
            )
        };
        let ed = EntityDescriptor::from_xml(&metadata(65535, 65535)).unwrap();
        let sp = &ed.sp_sso_descriptors[0];
        assert_eq!(sp.assertion_consumer_services[0].index, u16::MAX);
        assert_eq!(sp.attribute_consuming_services[0].index, u16::MAX);
        assert_eq!(
            EntityDescriptor::from_xml(&ed.to_xml().unwrap()).unwrap(),
            ed
        );
        for invalid in [metadata(65536, 0), metadata(0, 65536)] {
            let err = EntityDescriptor::from_xml(&invalid).expect_err("index exceeds u16::MAX");
            assert!(
                matches!(err, ParseError::InvalidValue(_)),
                "unexpected index error: {err:?}"
            );
        }
    }

    #[test]
    fn test_from_xml_with_max_bytes() {
        let entity_xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.org"/>"#;
        assert!(EntityDescriptor::from_xml_with_max_bytes(entity_xml, entity_xml.len()).is_ok());
        assert!(matches!(
            EntityDescriptor::from_xml_with_max_bytes(entity_xml, entity_xml.len() - 1),
            Err(ParseError::InputTooLarge { actual, max })
                if actual == entity_xml.len() && max == entity_xml.len() - 1
        ));

        let entities_xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:EntityDescriptor entityID="urn:1"/></md:EntitiesDescriptor>"#;
        assert!(
            EntitiesDescriptor::from_xml_with_max_bytes(entities_xml, entities_xml.len()).is_ok()
        );
        assert!(matches!(
            EntitiesDescriptor::from_xml_with_max_bytes(entities_xml, entities_xml.len() - 1),
            Err(ParseError::InputTooLarge { actual, max })
                if actual == entities_xml.len() && max == entities_xml.len() - 1
        ));

        assert!(
            EntityDescriptorType::from_xml_with_max_bytes(entity_xml, entity_xml.len()).is_ok()
        );
        assert!(matches!(
            EntityDescriptorType::from_xml_with_max_bytes(entity_xml, 0),
            Err(ParseError::InputTooLarge { actual, max: 0 }) if actual == entity_xml.len()
        ));

        let with_dtd = format!("<!DOCTYPE foo>{entity_xml}");
        assert!(matches!(
            with_dtd.parse::<EntityDescriptor>(),
            Err(ParseError::DtdNotAllowed)
        ));
        let with_trailing = format!("{entity_xml}<extra/>");
        assert!(matches!(
            with_trailing.parse::<EntityDescriptor>(),
            Err(ParseError::TrailingContent)
        ));
    }

    #[test]
    fn test_binding_location_across_multiple_idp_descriptors() {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/sso/post"/>
              </md:IDPSSODescriptor>
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/slo/redirect"
                    ResponseLocation="https://idp.example.org/slo/response"/>
                <md:SingleSignOnService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/sso/redirect"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );

        let ed: EntityDescriptor = xml.parse().unwrap();
        let now = ts("2026-06-01T00:00:00Z");
        let role = &ed.idp_sso_descriptors[1];
        let endpoint = ed.slo_endpoint_at(Binding::HttpRedirect, now).unwrap();
        assert_eq!(
            endpoint.response_location.as_deref(),
            Some("https://idp.example.org/slo/response")
        );
        assert_eq!(
            ed.slo_endpoint_ignoring_expiry(HTTP_REDIRECT_BINDING),
            Some(endpoint)
        );
        assert_eq!(
            role.slo_endpoint_at(HTTP_REDIRECT_BINDING, now),
            Some(endpoint)
        );
        assert_eq!(
            role.slo_endpoint_ignoring_expiry(Binding::HttpRedirect),
            Some(endpoint)
        );
        assert_eq!(
            ed.sso_binding_location_ignoring_expiry(Binding::HttpRedirect),
            Some("https://idp.example.org/sso/redirect")
        );
        assert_eq!(
            ed.slo_binding_location_ignoring_expiry(HTTP_REDIRECT_BINDING),
            Some("https://idp.example.org/slo/redirect")
        );
        assert_eq!(
            ed.slo_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            None
        );
    }

    #[test]
    fn test_binding_location_at_respects_expiration() {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                entityID="https://idp.example.org"
                validUntil="2026-06-01T15:00:00Z">
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/saml1/sso"/>
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/saml1/slo"/>
              </md:IDPSSODescriptor>
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2026-06-01T11:00:00Z">
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/old/sso"/>
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/old/slo"/>
              </md:IDPSSODescriptor>
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2026-06-01T13:00:00Z">
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/new/sso"/>
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/new/slo"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );

        let ed: EntityDescriptor = xml.parse().unwrap();
        let before = ts("2026-06-01T10:59:59Z");
        let at_first = ts("2026-06-01T11:00:00Z");
        let mid = ts("2026-06-01T12:00:00Z");
        let at_second = ts("2026-06-01T13:00:00Z");
        let at_entity = ts("2026-06-01T15:00:00Z");

        assert_eq!(
            ed.sso_binding_location_at(Binding::HttpPost, before),
            Some("https://idp.example.org/old/sso")
        );
        assert_eq!(
            ed.slo_binding_location_at(Binding::HttpRedirect, before),
            Some("https://idp.example.org/old/slo")
        );

        // Exact `validUntil == now` is treated as expired (`v > now`).
        assert_eq!(
            ed.sso_binding_location_at(HTTP_POST_BINDING, at_first),
            Some("https://idp.example.org/new/sso")
        );
        assert_eq!(
            ed.slo_binding_location_at(HTTP_REDIRECT_BINDING, at_first),
            Some("https://idp.example.org/new/slo")
        );
        assert_eq!(
            ed.sso_binding_location_at(HTTP_POST_BINDING, mid),
            Some("https://idp.example.org/new/sso")
        );

        assert_eq!(
            ed.sso_binding_location_at(HTTP_POST_BINDING, at_second),
            None
        );
        assert_eq!(
            ed.slo_binding_location_at(HTTP_REDIRECT_BINDING, at_second),
            None
        );

        // Unbounded helpers ignore `validUntil`.
        assert_eq!(
            ed.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            Some("https://idp.example.org/old/sso")
        );

        // Expired entity rejects even an unexpired inner descriptor.
        let mut shorter_entity = ed.clone();
        shorter_entity.valid_until = Some(ts("2026-06-01T10:00:00Z"));
        assert_eq!(
            shorter_entity.sso_binding_location_at(HTTP_POST_BINDING, before),
            None
        );
        assert_eq!(
            shorter_entity.slo_binding_location_at(HTTP_REDIRECT_BINDING, before),
            None
        );
        assert_eq!(
            shorter_entity.sso_binding_location_at(HTTP_POST_BINDING, at_entity),
            None
        );

        // `None` entity `validUntil` still enforces inner descriptor `validUntil`.
        let mut no_entity_expiry = ed;
        no_entity_expiry.valid_until = None;
        assert_eq!(
            no_entity_expiry.sso_binding_location_at(HTTP_POST_BINDING, mid),
            Some("https://idp.example.org/new/sso")
        );
        assert_eq!(
            no_entity_expiry.sso_binding_location_at(HTTP_POST_BINDING, at_second),
            None
        );
    }

    fn nested_entities_xml(depth: usize, inner: &str) -> String {
        let mut xml = String::new();
        for level in 0..depth {
            if level == 0 {
                xml.push_str(
                    r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">"#,
                );
            } else {
                xml.push_str("<md:EntitiesDescriptor>");
            }
        }
        xml.push_str(inner);
        for _ in 0..depth {
            xml.push_str("</md:EntitiesDescriptor>");
        }
        xml
    }

    #[test]
    fn test_entities_descriptor_max_depth_boundary_and_direct_serde() {
        let exact = nested_entities_xml(
            MAX_ENTITIES_DESCRIPTOR_DEPTH,
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://leaf.example.org"/>"#,
        );
        assert!(exact.parse::<EntitiesDescriptor>().is_ok());
        assert!(exact.parse::<EntityDescriptorType>().is_ok());
        assert!(deserialize_xml::<EntitiesDescriptor>(&exact).is_ok());

        let exact_empty = nested_entities_xml(
            MAX_ENTITIES_DESCRIPTOR_DEPTH - 1,
            "<md:EntitiesDescriptor/>",
        );
        assert!(exact_empty.parse::<EntitiesDescriptor>().is_ok());

        let too_deep_empty =
            nested_entities_xml(MAX_ENTITIES_DESCRIPTOR_DEPTH, "<md:EntitiesDescriptor/>");
        assert!(matches!(
            too_deep_empty.parse::<EntitiesDescriptor>(),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
        assert!(matches!(
            too_deep_empty.parse::<EntityDescriptorType>(),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));

        let too_deep = nested_entities_xml(MAX_ENTITIES_DESCRIPTOR_DEPTH + 1, "");
        let direct_err = deserialize_xml::<EntitiesDescriptor>(&too_deep)
            .expect_err("direct serde deserialization must enforce max depth");
        assert!(matches!(
            direct_err,
            ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            }
        ));
        assert!(
            direct_err
                .to_string()
                .contains(&MAX_ENTITIES_DESCRIPTOR_DEPTH.to_string())
        );
        assert!(matches!(
            deserialize_xml::<EntityDescriptorType>(&too_deep),
            Err(ParseError::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));

        // Subsequent parse on the same thread must see depth restored and stale flag cleared.
        assert!(
            nested_entities_xml(1, "")
                .parse::<EntitiesDescriptor>()
                .is_ok()
        );
        assert!(matches!(
            r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">"#
                .parse::<EntitiesDescriptor>(),
            Err(ParseError::Xml(_))
        ));
    }

    #[test]
    fn test_entities_descriptor_iterative_drop() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut current = EntitiesDescriptor::default();
                for _ in 0..20_000 {
                    let mut next = EntitiesDescriptor::default();
                    next.descriptors
                        .push(EntityDescriptorType::EntitiesDescriptor(Box::new(current)));
                    current = next;
                }
                drop(current);
            })
            .expect("spawn thread")
            .join()
            .expect("dropping deeply nested EntitiesDescriptor must not overflow stack");
    }

    #[test]
    fn test_entities_descriptor_ignores_extensions() {
        let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
          <md:Extensions/>
          <md:Extensions/>
        </md:EntitiesDescriptor>"#;
        assert_eq!(
            EntitiesDescriptor::from_xml(xml).unwrap(),
            EntitiesDescriptor::default()
        );
    }

    #[test]
    fn test_entity_descriptor_iterator_dfs_document_order() {
        let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
          <md:EntityDescriptor entityID="urn:a"/>
          <md:EntitiesDescriptor>
            <md:EntityDescriptor entityID="urn:b"/>
            <md:EntitiesDescriptor>
              <md:EntityDescriptor entityID="urn:c"/>
            </md:EntitiesDescriptor>
            <md:EntityDescriptor entityID="urn:d"/>
          </md:EntitiesDescriptor>
          <md:EntitiesDescriptor/>
          <md:EntityDescriptor entityID="urn:e"/>
        </md:EntitiesDescriptor>"#;

        let parsed: EntityDescriptorType = xml.parse().expect("valid nested metadata");
        let ids: Vec<&str> = parsed.iter().map(|(ed, _)| ed.entity_id.as_str()).collect();
        assert_eq!(ids, vec!["urn:a", "urn:b", "urn:c", "urn:d", "urn:e"]);

        let mut iter = parsed.iter();
        assert_eq!(
            iter.next().map(|(e, _)| e.entity_id.as_str()),
            Some("urn:a")
        );
        let cloned = iter.clone();
        let rest: Vec<&str> = cloned.map(|(e, _)| e.entity_id.as_str()).collect();
        assert_eq!(rest, vec!["urn:b", "urn:c", "urn:d", "urn:e"]);

        let entities: EntitiesDescriptor = xml.parse().expect("valid EntitiesDescriptor");
        let entity_ids: Vec<&str> = entities
            .iter()
            .map(|(ed, _)| ed.entity_id.as_str())
            .collect();
        assert_eq!(entity_ids, ids);
    }

    #[test]
    fn test_iter_propagates_minimum() {
        let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2026-06-10T00:00:00Z">
          <md:EntityDescriptor entityID="urn:a"/>
          <md:EntityDescriptor entityID="urn:b" validUntil="2026-06-20T00:00:00Z"/>
          <md:EntityDescriptor entityID="urn:c" validUntil="2026-06-05T00:00:00Z"/>
          <md:EntitiesDescriptor validUntil="2026-06-08T00:00:00Z">
            <md:EntityDescriptor entityID="urn:d" validUntil="2026-06-12T00:00:00Z"/>
            <md:EntityDescriptor entityID="urn:e" validUntil="2026-06-03T00:00:00Z"/>
            <md:EntitiesDescriptor>
              <md:EntityDescriptor entityID="urn:f"/>
              <md:EntityDescriptor entityID="urn:g" validUntil="2026-06-15T00:00:00Z"/>
            </md:EntitiesDescriptor>
          </md:EntitiesDescriptor>
          <md:EntitiesDescriptor validUntil="2026-06-30T00:00:00Z">
            <md:EntityDescriptor entityID="urn:h"/>
          </md:EntitiesDescriptor>
          <md:EntitiesDescriptor validUntil="2026-06-01T00:00:00Z"/>
          <md:EntityDescriptor entityID="urn:i"/>
        </md:EntitiesDescriptor>"#;

        let expected = vec![
            ("urn:a", Some(ts("2026-06-10T00:00:00Z"))),
            ("urn:b", Some(ts("2026-06-10T00:00:00Z"))),
            ("urn:c", Some(ts("2026-06-05T00:00:00Z"))),
            ("urn:d", Some(ts("2026-06-08T00:00:00Z"))),
            ("urn:e", Some(ts("2026-06-03T00:00:00Z"))),
            ("urn:f", Some(ts("2026-06-08T00:00:00Z"))),
            ("urn:g", Some(ts("2026-06-08T00:00:00Z"))),
            ("urn:h", Some(ts("2026-06-10T00:00:00Z"))),
            ("urn:i", Some(ts("2026-06-10T00:00:00Z"))),
        ];

        let entities: EntitiesDescriptor = xml.parse().unwrap();
        let actual: Vec<(&str, Option<Timestamp>)> = entities
            .iter()
            .map(|(ed, v)| (ed.entity_id.as_str(), v))
            .collect();
        assert_eq!(actual, expected);

        let wrapped: EntityDescriptorType = xml.parse().unwrap();
        let wrapped_actual: Vec<(&str, Option<Timestamp>)> = wrapped
            .iter()
            .map(|(ed, v)| (ed.entity_id.as_str(), v))
            .collect();
        assert_eq!(wrapped_actual, expected);

        // Mid-iteration clone preserves inherited `validUntil`.
        let mut iter = (&entities).into_iter();
        for _ in 0..4 {
            iter.next();
        }
        let cloned_rest: Vec<(&str, Option<Timestamp>)> = iter
            .clone()
            .map(|(ed, v)| (ed.entity_id.as_str(), v))
            .collect();
        assert_eq!(cloned_rest, &expected[4..]);

        // Root without `validUntil`.
        let no_root_xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
          <md:EntityDescriptor entityID="urn:none"/>
          <md:EntityDescriptor entityID="urn:leaf" validUntil="2026-06-10T00:00:00Z"/>
          <md:EntitiesDescriptor validUntil="2026-06-04T00:00:00Z">
            <md:EntityDescriptor entityID="urn:nested"/>
          </md:EntitiesDescriptor>
        </md:EntitiesDescriptor>"#;
        let no_root: EntitiesDescriptor = no_root_xml.parse().unwrap();
        let no_root_actual: Vec<(&str, Option<Timestamp>)> = no_root
            .iter()
            .map(|(ed, v)| (ed.entity_id.as_str(), v))
            .collect();
        assert_eq!(
            no_root_actual,
            vec![
                ("urn:none", None),
                ("urn:leaf", Some(ts("2026-06-10T00:00:00Z"))),
                ("urn:nested", Some(ts("2026-06-04T00:00:00Z"))),
            ]
        );

        // Single-entity root via `EntityDescriptorType`.
        let single: EntityDescriptorType =
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:single" validUntil="2026-07-01T00:00:00Z"/>"#
                .parse()
                .unwrap();
        let single_actual: Vec<(&str, Option<Timestamp>)> = single
            .iter()
            .map(|(ed, v)| (ed.entity_id.as_str(), v))
            .collect();
        assert_eq!(
            single_actual,
            vec![("urn:single", Some(ts("2026-07-01T00:00:00Z")))]
        );

        // Empty `EntitiesDescriptor`.
        let empty = EntitiesDescriptor::default();
        assert!(empty.iter().next().is_none());
    }

    #[test]
    fn test_binding_location_skips_non_saml2_descriptors() {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/saml1/slo"/>
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/saml1/sso"/>
              </md:IDPSSODescriptor>
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol urn:oasis:names:tc:SAML:2.0:protocol">
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/saml2/slo"/>
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/saml2/sso"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );
        let ed: EntityDescriptor = xml.parse().unwrap();
        assert_eq!(
            ed.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            Some("https://idp.example.org/saml2/sso")
        );
        assert_eq!(
            ed.slo_binding_location_ignoring_expiry(HTTP_REDIRECT_BINDING),
            Some("https://idp.example.org/saml2/slo")
        );

        let saml1_only = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/saml1/sso"/>
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/saml1/slo"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );
        let ed_saml1: EntityDescriptor = saml1_only.parse().unwrap();
        assert_eq!(
            ed_saml1.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            None
        );
        assert_eq!(
            ed_saml1.slo_binding_location_ignoring_expiry(HTTP_REDIRECT_BINDING),
            None
        );

        let omitted_proto = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <md:IDPSSODescriptor>
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/default/sso"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );
        let ed_omitted: EntityDescriptor = omitted_proto.parse().unwrap();
        assert_eq!(
            ed_omitted.sso_binding_location_ignoring_expiry(HTTP_POST_BINDING),
            None
        );
    }

    #[test]
    fn test_empty_and_whitespace_localized_names() {
        let xml = concat!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" "#,
            r#"xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" "#,
            r#"entityID="https://idp.example.org">"#,
            r#"<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
            r#"<md:Extensions><mdui:UIInfo>"#,
            r#"<mdui:DisplayName xml:lang="en"/>"#,
            r#"<mdui:Description xml:lang="de"></mdui:Description>"#,
            r#"</mdui:UIInfo></md:Extensions>"#,
            r#"</md:IDPSSODescriptor>"#,
            r#"<md:Organization>"#,
            r#"<md:OrganizationName> </md:OrganizationName>"#,
            "<md:OrganizationDisplayName xml:lang=\"fr\">   \n\t  </md:OrganizationDisplayName>",
            r#"</md:Organization>"#,
            r#"</md:EntityDescriptor>"#,
        );

        let ed: EntityDescriptor = xml.parse().expect("empty LocalizedName should parse");
        let ui = ed.idp_sso_descriptors[0]
            .extensions
            .as_ref()
            .unwrap()
            .ui_info
            .as_ref()
            .unwrap();
        assert_eq!(ui.display_names[0].lang.as_deref(), Some("en"));
        assert_eq!(ui.display_names[0].value, "");
        assert_eq!(ui.descriptions[0].lang.as_deref(), Some("de"));
        assert_eq!(ui.descriptions[0].value, "");

        let org = ed.organization.as_ref().unwrap();
        assert_eq!(org.organization_names[0].lang, None);
        assert_eq!(org.organization_names[0].value, " ");
        assert_eq!(
            org.organization_display_names[0].lang.as_deref(),
            Some("fr")
        );
        assert_eq!(org.organization_display_names[0].value, "   \n\t  ");
    }

    #[test]
    fn metadata_round_trips_attribute_and_text_whitespace() {
        let ws = "&#x9;&#xD;&#xA;";
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="{SAML_METADATA_NS}" entityID="urn:{ws}sp&amp;test"
                xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" xmlns:remd="http://refeds.org/metadata">
              <md:SPSSODescriptor protocolSupportEnumeration="urn:a{ws}urn:b">
                <md:Extensions>
                  <mdui:UIInfo>
                    <mdui:DisplayName xml:lang="en{ws}">A&amp;B{ws}C</mdui:DisplayName>
                    <mdui:DisplayName xml:lang="de">{ws}</mdui:DisplayName>
                    <mdui:Keywords xml:lang="en">one{ws}two</mdui:Keywords>
                    <mdui:Logo height="1" width="2">urn:{ws}logo</mdui:Logo>
                  </mdui:UIInfo>
                </md:Extensions>
                <md:SingleLogoutService Binding="b{ws}" Location="l{ws}" ResponseLocation="r{ws}"/>
                <md:AssertionConsumerService Binding="a{ws}" Location="c{ws}" index="0"/>
                <md:AttributeConsumingService index="0">
                  <md:ServiceName xml:lang="en">S{ws}P</md:ServiceName>
                  <md:RequestedAttribute Name="mail{ws}"/>
                </md:AttributeConsumingService>
              </md:SPSSODescriptor>
              <md:ContactPerson contactType="other" remd:contactType="urn:{ws}security">
                <md:GivenName>A{ws}B</md:GivenName>
              </md:ContactPerson>
            </md:EntityDescriptor>"#
        );
        let ed = EntityDescriptor::from_xml(&xml).unwrap();
        assert_eq!(ed.entity_id, "urn:\t\r\nsp&test");
        let serialized = ed.to_xml().unwrap();
        assert!(serialized.contains("A&amp;B\t&#xD;\nC"));
        assert_eq!(EntityDescriptor::from_xml(&serialized).unwrap(), ed);
    }

    #[test]
    fn test_empty_vecs_and_renamed_fields_round_trip() {
        let minimal: EntityDescriptor =
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://empty.example.org"/>"#
                .parse()
                .expect("minimal EntityDescriptor");
        assert!(minimal.role_descriptors.is_empty());
        assert!(minimal.idp_sso_descriptors.is_empty());
        assert!(minimal.sp_sso_descriptors.is_empty());
        assert!(minimal.authn_authority_descriptors.is_empty());
        assert!(minimal.attribute_authority_descriptors.is_empty());
        assert!(minimal.pdp_descriptors.is_empty());
        assert!(minimal.affiliation_descriptor.is_none());
        assert!(minimal.contact_people.is_empty());
        assert!(minimal.organization.is_none());

        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
            entityID="https://full.example.org"
            validUntil="2030-01-01T00:00:00Z">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.org/ars" index="0"/>
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
          </md:IDPSSODescriptor>
          <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:KeyDescriptor><ds:KeyInfo>
              <ds:X509Data><ds:X509Certificate>Q0VSVA==</ds:X509Certificate></ds:X509Data>
            </ds:KeyInfo></md:KeyDescriptor>
            <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/acs" index="0"/>
            <md:AttributeConsumingService index="0">
              <md:ServiceName xml:lang="en">Example</md:ServiceName>
              <md:RequestedAttribute Name="mail"/>
            </md:AttributeConsumingService>
          </md:SPSSODescriptor>
          <md:AuthnAuthorityDescriptor validUntil="2030-02-01T00:00:00Z" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:AuthnQueryService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://example.org/authn"/>
          </md:AuthnAuthorityDescriptor>
          <md:AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://example.org/attributes"/>
          </md:AttributeAuthorityDescriptor>
          <md:PDPDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:AuthzService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://example.org/authz"/>
          </md:PDPDescriptor>
          <md:Organization>
            <md:OrganizationName xml:lang="en">Example Inc.</md:OrganizationName>
            <md:OrganizationDisplayName xml:lang="en">Example</md:OrganizationDisplayName>
            <md:OrganizationURL xml:lang="en">https://example.org/</md:OrganizationURL>
          </md:Organization>
          <md:ContactPerson contactType="technical"/>
        </md:EntityDescriptor>"#;

        let ed: EntityDescriptor = xml.parse().expect("full empty-vec EntityDescriptor");
        assert_eq!(
            ed.idp_sso_descriptors[0].artifact_resolution_services.len(),
            1
        );

        let sp = &ed.sp_sso_descriptors[0];
        assert_eq!(sp.key_descriptors.len(), 1);
        assert!(sp.key_descriptors[0].encryption_methods.is_empty());
        assert!(sp.contact_people.is_empty());
        assert!(sp.artifact_resolution_services.is_empty());
        assert!(sp.single_logout_services.is_empty());
        assert!(sp.manage_name_id_services.is_empty());
        assert!(sp.name_id_formats.is_empty());
        assert_eq!(sp.attribute_consuming_services.len(), 1);
        let acs = &sp.attribute_consuming_services[0];
        assert_eq!(acs.service_names[0].value, "Example");
        assert!(acs.service_descriptions.is_empty());
        assert_eq!(acs.requested_attributes.len(), 1);
        assert!(acs.requested_attributes[0].values.is_empty());

        let _: &[AuthnAuthorityDescriptor] = &ed.authn_authority_descriptors;
        let _: &[AttributeAuthorityDescriptor] = &ed.attribute_authority_descriptors;
        let _: &[PdpDescriptor] = &ed.pdp_descriptors;
        assert_eq!(ed.authn_authority_descriptors.len(), 1);
        assert_eq!(ed.attribute_authority_descriptors.len(), 1);
        assert_eq!(ed.pdp_descriptors.len(), 1);

        let org = ed.organization.as_ref().expect("Organization");
        assert_eq!(org.organization_names[0].value, "Example Inc.");
        assert_eq!(org.organization_display_names[0].value, "Example");
        assert_eq!(org.organization_urls[0].value, "https://example.org/");

        assert_eq!(ed.contact_people.len(), 1);
        assert!(ed.contact_people[0].email_addresses.is_empty());
        assert!(ed.contact_people[0].telephone_numbers.is_empty());

        let serialized = ed.to_xml().expect("serialize EntityDescriptor");
        assert_strict_namespaces(&serialized);
        let reparsed: EntityDescriptor = serialized.parse().expect("round-trip EntityDescriptor");
        assert_eq!(reparsed, ed);

        assert!(
            SpSsoDescriptor::default()
                .assertion_consumer_services
                .is_empty()
        );
    }

    #[test]
    fn affiliation_requires_owner_and_members() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:group">
          <md:AffiliationDescriptor affiliationOwnerID="https://owner.example.org" validUntil="2030-03-01T00:00:00Z">
            <md:AffiliateMember>https://member.example.org</md:AffiliateMember>
          </md:AffiliationDescriptor>
        </md:EntityDescriptor>"#;
        let ed = EntityDescriptor::from_xml(xml).unwrap();
        let serialized = ed.to_xml().unwrap();
        assert_strict_namespaces(&serialized);
        assert_eq!(EntityDescriptor::from_xml(&serialized).unwrap(), ed);
        let mut affiliation = *ed.affiliation_descriptor.unwrap();
        assert_eq!(
            affiliation.affiliation_owner_id.as_deref(),
            Some("https://owner.example.org")
        );
        assert_eq!(
            affiliation.affiliate_members,
            vec!["https://member.example.org"]
        );
        for owner in [None, Some(""), Some(" \t\r\n")] {
            assert_unsupported(&AffiliationDescriptor {
                affiliation_owner_id: owner.map(str::to_owned),
                ..affiliation.clone()
            });
        }
        affiliation.affiliate_members.push(" \t\r\n".to_owned());
        assert_unsupported(&affiliation);
        affiliation.affiliate_members.clear();
        assert_unsupported(&affiliation);
    }

    #[test]
    fn test_signature_with_and_without_key_info() {
        let with_ki = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_entity-with-ki" entityID="https://sig.example.org">
          <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:SignedInfo>
              <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
              <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
              <ds:Reference URI="#_entity-with-ki">
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue/>
              </ds:Reference>
            </ds:SignedInfo>
            <ds:SignatureValue/>
            <ds:KeyInfo>
              <ds:X509Data><ds:X509Certificate>CERT1</ds:X509Certificate></ds:X509Data>
              <ds:X509Data><ds:X509Certificate>CERT2</ds:X509Certificate></ds:X509Data>
            </ds:KeyInfo>
          </ds:Signature>
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
          </md:IDPSSODescriptor>
        </md:EntityDescriptor>"##;

        let ed: EntityDescriptor = with_ki.parse().expect("signed EntityDescriptor");
        let ki = ed
            .signature
            .as_ref()
            .and_then(|s| s.key_info.as_ref())
            .expect("Signature KeyInfo");
        assert_eq!(ki.x509_data.len(), 2);
        assert_eq!(ki.x509_data[0].certificates, vec!["CERT1"]);
        assert_eq!(ki.x509_data[1].certificates, vec!["CERT2"]);

        let xml = ed.to_xml().expect("serialize signed EntityDescriptor");
        assert_strict_namespaces(&xml);
        assert_eq!(xml.parse::<EntityDescriptor>().unwrap(), ed);

        let without_ki = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_entity-without-ki" entityID="https://sig.example.org">
          <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:SignedInfo>
              <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
              <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
              <ds:Reference URI="#_entity-without-ki">
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue/>
              </ds:Reference>
            </ds:SignedInfo>
            <ds:SignatureValue/>
          </ds:Signature>
        </md:EntityDescriptor>"##;

        let ed_no_ki: EntityDescriptor = without_ki.parse().expect("signed without KeyInfo");
        assert!(ed_no_ki.signature.as_ref().unwrap().key_info.is_none());

        let entities_sig = r##"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_entities-sig">
          <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:SignedInfo>
              <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
              <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
              <ds:Reference URI="#_entities-sig">
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue/>
              </ds:Reference>
            </ds:SignedInfo>
            <ds:SignatureValue/>
          </ds:Signature>
          <md:EntityDescriptor entityID="https://sig.example.org">
            <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
              <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
            </md:IDPSSODescriptor>
          </md:EntityDescriptor>
        </md:EntitiesDescriptor>"##;
        let entities: EntitiesDescriptor = entities_sig.parse().expect("signed EntitiesDescriptor");
        assert!(entities.signature.is_some());
        let entities_xml = entities
            .to_xml()
            .expect("serialize signed EntitiesDescriptor");
        assert_strict_namespaces(&entities_xml);
        assert_eq!(
            entities_xml.parse::<EntitiesDescriptor>().unwrap(),
            entities
        );
    }

    #[test]
    fn test_serialized_metadata_binds_saml2_and_remd_namespaces() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
            xmlns:xs="http://www.w3.org/2001/XMLSchema"
            xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
            xmlns:remd="http://refeds.org/metadata"
            entityID="https://entity.example.org">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
            <saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.3">
              <saml:AttributeValue xsi:type="xs:string">user@example.org</saml:AttributeValue>
            </saml:Attribute>
          </md:IDPSSODescriptor>
          <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/acs" index="0"/>
            <md:AttributeConsumingService index="0">
              <md:ServiceName xml:lang="en">Example</md:ServiceName>
              <md:RequestedAttribute Name="urn:oid:2.5.4.4" isRequired="true">
                <saml:AttributeValue xsi:type="xs:string">Lovelace</saml:AttributeValue>
              </md:RequestedAttribute>
            </md:AttributeConsumingService>
          </md:SPSSODescriptor>
          <md:AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://aa.example.org/attr"/>
            <saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6">
              <saml:AttributeValue>user@example.org</saml:AttributeValue>
            </saml:Attribute>
          </md:AttributeAuthorityDescriptor>
          <md:ContactPerson contactType="other" remd:contactType="http://refeds.org/metadata/contactType/security"/>
        </md:EntityDescriptor>"#;

        let ed: EntityDescriptor = xml.parse().expect("valid EntityDescriptor");
        assert_eq!(ed.idp_sso_descriptors[0].attributes.len(), 1);
        assert_eq!(ed.attribute_authority_descriptors[0].attributes.len(), 1);
        assert_eq!(
            ed.sp_sso_descriptors[0].attribute_consuming_services[0].requested_attributes[0]
                .values
                .len(),
            1
        );

        let entity_xml = ed.to_xml().expect("serialize EntityDescriptor");
        let entity_open_tag = &entity_xml[..entity_xml.find('>').unwrap()];
        assert!(entity_open_tag.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert!(!entity_open_tag.contains("xmlns:saml="));
        assert!(entity_xml.contains("<saml2:Attribute "));
        assert!(entity_xml.contains("<saml2:AttributeValue "));
        assert_strict_namespaces(&entity_xml);

        let mut entities = EntitiesDescriptor::default();
        entities
            .descriptors
            .push(EntityDescriptorType::EntityDescriptor(Box::new(ed)));
        let entities_xml = entities.to_xml().expect("serialize EntitiesDescriptor");
        let entities_open_tag = &entities_xml[..entities_xml.find('>').unwrap()];
        assert!(
            entities_open_tag.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#)
        );
        assert!(!entities_open_tag.contains("xmlns:saml="));
        assert_strict_namespaces(&entities_xml);
    }

    #[test]
    fn test_with_effective_valid_until() {
        let early = ts("2026-06-01T00:00:00Z");
        let late = ts("2026-06-10T00:00:00Z");

        let base = EntityDescriptor {
            entity_id: "https://idp.example.org".to_owned(),
            valid_until: None,
            ..EntityDescriptor::default()
        };
        assert_eq!(base.with_effective_valid_until(None).valid_until, None);
        assert_eq!(
            base.with_effective_valid_until(Some(early)).valid_until,
            Some(early)
        );
        assert_eq!(base.valid_until, None);

        let with_late = EntityDescriptor {
            valid_until: Some(late),
            ..base
        };
        assert_eq!(
            with_late.with_effective_valid_until(None).valid_until,
            Some(late)
        );
        assert_eq!(
            with_late
                .with_effective_valid_until(Some(early))
                .valid_until,
            Some(early)
        );
        assert_eq!(
            with_late.with_effective_valid_until(Some(late)).valid_until,
            Some(late)
        );

        let with_early = EntityDescriptor {
            valid_until: Some(early),
            ..with_late
        };
        assert_eq!(
            with_early
                .with_effective_valid_until(Some(late))
                .valid_until,
            Some(early)
        );
    }

    #[test]
    fn test_entities_descriptor_from_str_effective_valid_until() {
        use std::str::FromStr;

        let xml = format!(
            r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2026-06-10T00:00:00Z">
              <md:EntityDescriptor entityID="urn:omitted">
                <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                  <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://omitted.example.org/sso"/>
                </md:IDPSSODescriptor>
              </md:EntityDescriptor>
              <md:EntityDescriptor entityID="urn:later" validUntil="2026-06-20T00:00:00Z">
                <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                  <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://later.example.org/sso"/>
                </md:IDPSSODescriptor>
              </md:EntityDescriptor>
              <md:EntityDescriptor entityID="urn:earlier" validUntil="2026-06-05T00:00:00Z"/>
              <md:EntitiesDescriptor validUntil="2026-06-04T00:00:00Z">
                <md:EntityDescriptor entityID="urn:nested-omitted"/>
                <md:EntityDescriptor entityID="urn:nested-later" validUntil="2026-06-08T00:00:00Z"/>
                <md:EntityDescriptor entityID="urn:nested-earlier" validUntil="2026-06-02T00:00:00Z"/>
              </md:EntitiesDescriptor>
              <md:EntitiesDescriptor validUntil="2026-06-25T00:00:00Z">
                <md:EntityDescriptor entityID="urn:nested-looser"/>
              </md:EntitiesDescriptor>
              <md:EntityDescriptor entityID="urn:sibling-after"/>
            </md:EntitiesDescriptor>"#
        );

        let entities = EntitiesDescriptor::from_str(&xml).expect("valid EntitiesDescriptor");
        let applied: Vec<EntityDescriptor> = entities
            .iter()
            .map(|(entity, effective)| {
                let cloned = entity.with_effective_valid_until(effective);
                // Applying the effective bound must not alter unrelated metadata.
                assert_eq!(cloned.entity_id, entity.entity_id);
                assert_eq!(cloned.valid_until, effective);
                cloned
            })
            .collect();

        let summary: Vec<(&str, Option<Timestamp>)> = applied
            .iter()
            .map(|ed| (ed.entity_id.as_str(), ed.valid_until))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("urn:omitted", Some(ts("2026-06-10T00:00:00Z"))),
                ("urn:later", Some(ts("2026-06-10T00:00:00Z"))),
                ("urn:earlier", Some(ts("2026-06-05T00:00:00Z"))),
                ("urn:nested-omitted", Some(ts("2026-06-04T00:00:00Z"))),
                ("urn:nested-later", Some(ts("2026-06-04T00:00:00Z"))),
                ("urn:nested-earlier", Some(ts("2026-06-02T00:00:00Z"))),
                ("urn:nested-looser", Some(ts("2026-06-10T00:00:00Z"))),
                ("urn:sibling-after", Some(ts("2026-06-10T00:00:00Z"))),
            ]
        );

        // Borrowed leaves retain their original `valid_until` values.
        let (raw_later, effective) = entities.iter().nth(1).expect("urn:later leaf");
        assert_eq!(effective, entities.valid_until);
        assert_eq!(raw_later.valid_until, Some(ts("2026-06-20T00:00:00Z")));

        // Clamped effective `valid_until` enforces outer expiration on `sso_binding_location_at`.
        let before_outer = ts("2026-06-09T23:59:59Z");
        let after_outer = ts("2026-06-15T00:00:00Z");
        assert_eq!(
            applied[0].sso_binding_location_at(HTTP_POST_BINDING, before_outer),
            Some("https://omitted.example.org/sso")
        );
        assert_eq!(
            applied[0].sso_binding_location_at(HTTP_POST_BINDING, after_outer),
            None
        );
        assert_eq!(
            applied[1].sso_binding_location_at(HTTP_POST_BINDING, after_outer),
            None
        );
        assert_eq!(
            raw_later.sso_binding_location_at(HTTP_POST_BINDING, after_outer),
            Some("https://later.example.org/sso")
        );

        // Unbounded outer aggregate leaves unbounded child as `None` and preserves bounded child.
        let unbounded_xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
          <md:EntityDescriptor entityID="urn:none"/>
          <md:EntityDescriptor entityID="urn:own" validUntil="2026-06-12T00:00:00Z"/>
        </md:EntitiesDescriptor>"#;
        let unbounded = EntitiesDescriptor::from_str(unbounded_xml).expect("valid unbounded");
        let unbounded_effective: Vec<Option<Timestamp>> = unbounded
            .iter()
            .map(|(entity, effective)| entity.with_effective_valid_until(effective).valid_until)
            .collect();
        assert_eq!(
            unbounded_effective,
            vec![None, Some(ts("2026-06-12T00:00:00Z"))]
        );
    }

    #[test]
    fn test_interleaved_elements_and_validation() {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui"
                xmlns:ext="urn:example:ext"
                entityID="https://interleaved.example.org">
              <md:ContactPerson contactType="technical">
                <md:EmailAddress>mailto:a@example.org</md:EmailAddress>
                <md:TelephoneNumber>+1-1</md:TelephoneNumber>
                <md:EmailAddress>mailto:b@example.org</md:EmailAddress>
              </md:ContactPerson>
              <md:IDPSSODescriptor ID="idp-1" WantAuthnRequestsSigned="true">
                <md:Extensions>
                  <mdui:UIInfo>
                    <mdui:DisplayName xml:lang="en">En</mdui:DisplayName>
                    <mdui:Logo height="16" width="16">https://example.org/1.png</mdui:Logo>
                    <mdui:DisplayName xml:lang="fr">Fr</mdui:DisplayName>
                    <mdui:Logo height="32" width="32">https://example.org/2.png</mdui:Logo>
                  </mdui:UIInfo>
                </md:Extensions>
                <md:KeyDescriptor use="signing">
                  <md:EncryptionMethod Algorithm="urn:enc:1"/>
                  <ds:KeyInfo/>
                  <md:EncryptionMethod Algorithm="urn:enc:2"/>
                </md:KeyDescriptor>
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://example.org/sso/1"/>
                <md:NameIDFormat>urn:fmt:1</md:NameIDFormat>
                <ext:Ignored/>
                <md:SingleSignOnService Binding="{HTTP_REDIRECT_BINDING}" Location="https://example.org/sso/2"/>
                <md:NameIDFormat>urn:fmt:2</md:NameIDFormat>
                <md:KeyDescriptor use="encryption"><ds:KeyInfo/></md:KeyDescriptor>
              </md:IDPSSODescriptor>
              <md:SPSSODescriptor ID="sp-1" AuthnRequestsSigned="false" WantAssertionsSigned="true">
                <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://example.org/acs/1" index="0"/>
                <md:AttributeConsumingService index="0" isDefault="true">
                  <md:ServiceName xml:lang="en">Svc1</md:ServiceName>
                  <md:RequestedAttribute Name="mail" isRequired="true">
                    <saml:AttributeValue>v1</saml:AttributeValue>
                    <ext:Ignored/>
                    <saml:AttributeValue>v2</saml:AttributeValue>
                  </md:RequestedAttribute>
                  <md:ServiceName xml:lang="de">Svc2</md:ServiceName>
                </md:AttributeConsumingService>
                <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://example.org/acs/2" index="1"/>
              </md:SPSSODescriptor>
              <md:IDPSSODescriptor ID="idp-2"/>
              <md:Organization>
                <md:OrganizationName xml:lang="en">Org1</md:OrganizationName>
                <md:OrganizationURL xml:lang="en">https://example.org/1</md:OrganizationURL>
                <md:OrganizationName xml:lang="de">Org2</md:OrganizationName>
              </md:Organization>
              <md:ContactPerson contactType="support"/>
              <md:AffiliationDescriptor affiliationOwnerID="urn:owner">
                <md:AffiliateMember>urn:m1</md:AffiliateMember>
                <md:KeyDescriptor><ds:KeyInfo/></md:KeyDescriptor>
                <md:AffiliateMember>urn:m2</md:AffiliateMember>
              </md:AffiliationDescriptor>
            </md:EntityDescriptor>"#
        );

        let ed: EntityDescriptor = xml.parse().expect("interleaved metadata should parse");
        assert_eq!(ed.idp_sso_descriptors.len(), 2);
        assert_eq!(ed.idp_sso_descriptors[0].id.as_deref(), Some("idp-1"));
        assert_eq!(ed.idp_sso_descriptors[0].key_descriptors.len(), 2);
        assert_eq!(
            ed.idp_sso_descriptors[0].key_descriptors[0]
                .encryption_methods
                .len(),
            2
        );
        assert_eq!(ed.idp_sso_descriptors[0].single_sign_on_services.len(), 2);
        assert_eq!(
            ed.idp_sso_descriptors[0].name_id_formats,
            vec!["urn:fmt:1", "urn:fmt:2"]
        );
        let ui = ed.idp_sso_descriptors[0]
            .extensions
            .as_ref()
            .unwrap()
            .ui_info
            .as_ref()
            .unwrap();
        assert_eq!(ui.display_names.len(), 2);
        assert_eq!(ui.logos.len(), 2);

        assert_eq!(
            ed.sp_sso_descriptors[0].assertion_consumer_services.len(),
            2
        );
        let acs = &ed.sp_sso_descriptors[0].attribute_consuming_services[0];
        assert_eq!(acs.service_names.len(), 2);
        assert_eq!(acs.requested_attributes[0].values.len(), 2);

        assert_eq!(ed.contact_people.len(), 2);
        assert_eq!(
            ed.contact_people[0].email_addresses,
            vec!["mailto:a@example.org", "mailto:b@example.org"]
        );
        assert_eq!(
            ed.organization.as_ref().unwrap().organization_names.len(),
            2
        );
        assert_eq!(
            ed.affiliation_descriptor
                .as_ref()
                .unwrap()
                .affiliate_members,
            vec!["urn:m1", "urn:m2"]
        );

        // Reject duplicate singular fields and missing required fields.
        for (bad, kind, field) in [
            (
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><Organization/><Organization/></EntityDescriptor>"#,
                "duplicate",
                "Organization",
            ),
            (
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><IDPSSODescriptor><Organization/><Organization/></IDPSSODescriptor></EntityDescriptor>"#,
                "duplicate",
                "Organization",
            ),
            (
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><SPSSODescriptor><KeyDescriptor/></SPSSODescriptor></EntityDescriptor>"#,
                "missing",
                "KeyInfo",
            ),
            (
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><SPSSODescriptor><AttributeConsumingService/></SPSSODescriptor></EntityDescriptor>"#,
                "missing",
                "@index",
            ),
            (
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><SPSSODescriptor><AttributeConsumingService index="0"><RequestedAttribute/></AttributeConsumingService></SPSSODescriptor></EntityDescriptor>"#,
                "missing",
                "@Name",
            ),
        ] {
            let err = bad
                .parse::<EntityDescriptor>()
                .expect_err("expected error for invalid metadata");
            assert!(
                matches!(err, ParseError::Xml(ref msg) if msg.contains(kind) && msg.contains(field)),
                "expected {kind} {field} ParseError::Xml for {bad}, got: {err:?}"
            );
        }
    }

    #[test]
    fn test_entities_descriptor_iterative_write_xml() {
        const DEPTH: usize = 2_000;
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut current = EntitiesDescriptor::default();
                current
                    .descriptors
                    .push(EntityDescriptorType::EntityDescriptor(Box::new(sp_entity(
                        "https://deep.example.org",
                    ))));
                for _ in 1..DEPTH {
                    let mut next = EntitiesDescriptor::default();
                    next.descriptors
                        .push(EntityDescriptorType::EntitiesDescriptor(Box::new(current)));
                    current = next;
                }
                let xml = current.to_xml().expect("deep write_xml must succeed");
                assert_eq!(xml.matches("<md:EntitiesDescriptor ").count(), DEPTH);
                assert_eq!(xml.matches("</md:EntitiesDescriptor>").count(), DEPTH);
                assert!(xml.contains(r#"entityID="https://deep.example.org""#));
                drop(current);
            })
            .expect("spawn thread")
            .join()
            .expect("writing deeply nested EntitiesDescriptor must not overflow stack");
    }

    #[test]
    fn test_xml_size_hint_and_flat_iterator_zero_alloc() {
        let ed = EntityDescriptor::default();
        assert_eq!(ed.xml_size_hint(), 4096);

        let empty = EntitiesDescriptor::default();
        assert_eq!(empty.xml_size_hint(), 256);

        let mut two = EntitiesDescriptor::default();
        two.descriptors
            .push(EntityDescriptorType::EntityDescriptor(Box::new(ed.clone())));
        two.descriptors
            .push(EntityDescriptorType::EntityDescriptor(Box::new(ed)));
        assert_eq!(two.xml_size_hint(), 4096);

        let mut flat_iter = two.iter();
        assert_eq!(flat_iter.by_ref().count(), 2);
        assert_eq!(flat_iter.next(), None);
        assert_eq!(flat_iter.stack.capacity(), 0);

        let wrapped = EntityDescriptorType::EntitiesDescriptor(Box::new(two));
        assert_eq!(wrapped.xml_size_hint(), 4096);
        let mut wrapped_iter = wrapped.iter();
        assert_eq!(wrapped_iter.by_ref().count(), 2);
        assert_eq!(wrapped_iter.next(), None);
        assert_eq!(wrapped_iter.stack.capacity(), 0);

        let single = EntityDescriptorType::EntityDescriptor(Box::default());
        assert_eq!(single.xml_size_hint(), 4096);
        let mut single_iter = single.iter();
        assert!(single_iter.next().is_some());
        assert!(single_iter.next().is_none());
        assert_eq!(single_iter.stack.capacity(), 0);
    }

    #[test]
    fn deserialize_multiple_contact_persons() {
        let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://test.example.org">
  <ContactPerson contactType="technical">
    <GivenName>Test</GivenName>
  </ContactPerson>
  <ContactPerson contactType="support">
    <GivenName>Test2</GivenName>
  </ContactPerson>
</EntityDescriptor>"#;

        let ed: EntityDescriptor = deserialize_xml(xml).unwrap();
        assert_eq!(ed.contact_people.len(), 2);
    }

    #[test]
    fn serialize_contact_person_given_name_before_sur_name() {
        let contact = ContactPerson {
            contact_type: Some("technical".to_owned()),
            company: Some("Acme & Co".to_owned()),
            given_name: Some("Ada".to_owned()),
            sur_name: Some("Lovelace".to_owned()),
            ..ContactPerson::default()
        };
        let xml = contact.to_xml().unwrap();
        let company_pos = xml.find("<md:Company>Acme &amp; Co</md:Company>").unwrap();
        let given_pos = xml.find("<md:GivenName>Ada</md:GivenName>").unwrap();
        let sur_pos = xml.find("<md:SurName>Lovelace</md:SurName>").unwrap();
        assert!(company_pos < given_pos);
        assert!(given_pos < sur_pos);
    }

    #[test]
    fn deserialize_contact_person_with_namespaced_attribute() {
        let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://test.example.org">
  <ContactPerson contactType="technical">
    <GivenName>Test</GivenName>
  </ContactPerson>
  <ContactPerson xmlns:remd="http://refeds.org/metadata" contactType="other" remd:contactType="http://refeds.org/metadata/contactType/security">
    <GivenName>Test2</GivenName>
  </ContactPerson>
  <ContactPerson xmlns:remd="http://refeds.org/metadata" remd:contactType="http://refeds.org/metadata/contactType/security" contactType="other">
    <GivenName>Test3</GivenName>
  </ContactPerson>
</EntityDescriptor>"#;

        let ed: EntityDescriptor = deserialize_xml(xml).unwrap();
        let contacts = &ed.contact_people;
        assert_eq!(contacts.len(), 3);
        assert_eq!(contacts[0].contact_type.as_deref(), Some("technical"));
        assert_eq!(contacts[0].remd_contact_type, None);
        assert_eq!(contacts[1].contact_type.as_deref(), Some("other"));
        assert_eq!(
            contacts[1].remd_contact_type.as_deref(),
            Some("http://refeds.org/metadata/contactType/security")
        );
        assert_eq!(contacts[2].contact_type.as_deref(), Some("other"));
        assert_eq!(
            contacts[2].remd_contact_type.as_deref(),
            Some("http://refeds.org/metadata/contactType/security")
        );
    }

    #[test]
    fn test_rejects_mismatched_root_element_and_namespace() {
        for xml in [
            r#"<md:EntityDescriptor entityID="urn:test"/>"#,
            r#"<EntityDescriptor entityID="urn:test"/>"#,
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><ext:Unknown/></EntityDescriptor>"#,
        ] {
            assert!(EntityDescriptor::from_xml(xml).is_err(), "accepted {xml}");
        }
        for xml in [
            "<Arbitrary/>",
            "<EntitiesDescriptor/>",
            r#"<EntityDescriptor xmlns="urn:wrong"/>"#,
            r#"<EntityDescriptor xmlns=""/>"#,
        ] {
            let res = xml.parse::<EntityDescriptor>();
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue parsing {xml} as EntityDescriptor, got {res:?}"
            );
        }

        for xml in [
            "<Arbitrary/>",
            "<EntityDescriptor/>",
            r#"<EntitiesDescriptor xmlns="urn:wrong"/>"#,
            r#"<EntitiesDescriptor xmlns=""/>"#,
        ] {
            let res = xml.parse::<EntitiesDescriptor>();
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue parsing {xml} as EntitiesDescriptor, got {res:?}"
            );
        }

        for xml in [
            "<Arbitrary/>",
            r#"<EntityDescriptor xmlns="urn:wrong"/>"#,
            r#"<EntityDescriptor xmlns=""/>"#,
        ] {
            let res = xml.parse::<EntityDescriptorType>();
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue parsing {xml} as EntityDescriptorType, got {res:?}"
            );
        }
    }

    #[test]
    fn test_role_descriptor_limit_and_strict_valid_until() {
        let mut at_limit =
            format!(r#"<md:EntityDescriptor xmlns:md="{SAML_METADATA_NS}" entityID="urn:test">"#);
        for _ in 0..MAX_ROLE_DESCRIPTORS_PER_ENTITY {
            at_limit.push_str("<md:IDPSSODescriptor/>");
        }
        at_limit.push_str("</md:EntityDescriptor>");
        let parsed: EntityDescriptor = at_limit.parse().unwrap();
        assert_eq!(
            parsed.idp_sso_descriptors.len(),
            MAX_ROLE_DESCRIPTORS_PER_ENTITY
        );

        let over_limit = at_limit.replacen(
            "</md:EntityDescriptor>",
            "<md:IDPSSODescriptor/></md:EntityDescriptor>",
            1,
        );
        assert!(matches!(
            over_limit.parse::<EntityDescriptor>(),
            Err(ParseError::Xml(ref msg)) if msg.contains("IDPSSODescriptor")
        ));

        for bad in [
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test" validUntil="2026-01-01T00:00:00+00:00"/>"#,
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><md:IDPSSODescriptor validUntil="2026-01-01T23:59:60Z"/></md:EntityDescriptor>"#,
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:test"><md:AffiliationDescriptor validUntil="0000-01-01T00:00:00Z"/></md:EntityDescriptor>"#,
        ] {
            assert!(
                matches!(bad.parse::<EntityDescriptor>(), Err(ParseError::Xml(_))),
                "expected strict validUntil error for {bad}"
            );
        }
        assert!(matches!(
            r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2026-01-01T00:00:00-05:00"/>"#
                .parse::<EntitiesDescriptor>(),
            Err(ParseError::Xml(_))
        ));
    }

    #[test]
    fn test_contact_people_limit() {
        let ok_contacts = "<md:ContactPerson/>".repeat(MAX_CONTACT_PEOPLE_PER_ENTITY);
        let at_limit = format!(
            r#"<md:EntityDescriptor xmlns:md="{SAML_METADATA_NS}" entityID="urn:test">{ok_contacts}</md:EntityDescriptor>"#
        );
        let parsed: EntityDescriptor = at_limit.parse().unwrap();
        assert_eq!(parsed.contact_people.len(), MAX_CONTACT_PEOPLE_PER_ENTITY);

        let over_contacts = "<md:ContactPerson/>".repeat(MAX_CONTACT_PEOPLE_PER_ENTITY + 1);
        let over_limit = format!(
            r#"<md:EntityDescriptor xmlns:md="{SAML_METADATA_NS}" entityID="urn:test">{over_contacts}</md:EntityDescriptor>"#
        );
        assert!(matches!(
            over_limit.parse::<EntityDescriptor>(),
            Err(ParseError::Xml(ref msg)) if msg.contains("ContactPerson")
        ));
    }

    mod props {
        use hegel::TestCase;
        use hegel::generators as gs;
        use jiff::Timestamp;

        use super::super::{EntitiesDescriptor, EntityDescriptor, EntityDescriptorType};

        const TS_POOL: &[Timestamp] = &[
            Timestamp::MIN,
            Timestamp::constant(1_700_000_000, 0),
            Timestamp::constant(1_700_001_000, 0),
            Timestamp::constant(1_700_002_000, 0),
            Timestamp::constant(1_700_003_000, 0),
            Timestamp::constant(1_700_004_000, 0),
            Timestamp::MAX,
        ];

        fn draw_opt_ts(tc: &TestCase) -> Option<Timestamp> {
            tc.draw_silent(gs::booleans())
                .then(|| tc.draw_silent(gs::sampled_from(TS_POOL)))
        }

        fn draw_entities(
            tc: &TestCase,
            depth: usize,
            max_depth: usize,
            budget: &mut usize,
            next_id: &mut usize,
        ) -> EntitiesDescriptor {
            let valid_until = draw_opt_ts(tc);
            if *budget == 0 {
                let mut ed = EntitiesDescriptor::default();
                ed.valid_until = valid_until;
                return ed;
            }
            let max_children = (*budget).min(5);
            let count =
                tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(max_children));
            let mut descriptors = Vec::with_capacity(count);
            for _ in 0..count {
                if *budget == 0 {
                    break;
                }
                *budget -= 1;
                if depth < max_depth && tc.draw_silent(gs::weighted_booleans(0.4)) {
                    let nested = draw_entities(tc, depth + 1, max_depth, budget, next_id);
                    descriptors.push(EntityDescriptorType::EntitiesDescriptor(Box::new(nested)));
                } else {
                    let id = *next_id;
                    *next_id += 1;
                    descriptors.push(EntityDescriptorType::EntityDescriptor(Box::new(
                        EntityDescriptor {
                            entity_id: format!("urn:entity:{id}"),
                            valid_until: draw_opt_ts(tc),
                            ..EntityDescriptor::default()
                        },
                    )));
                }
            }
            let mut ed = EntitiesDescriptor::default();
            ed.valid_until = valid_until;
            ed.descriptors = descriptors;
            ed
        }

        fn earlier(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        }

        fn oracle_entities(
            node: &EntitiesDescriptor,
            inherited: Option<Timestamp>,
            out: &mut Vec<(String, Option<Timestamp>)>,
        ) {
            let effective = earlier(inherited, node.valid_until);
            for child in &node.descriptors {
                match child {
                    EntityDescriptorType::EntitiesDescriptor(nested) => {
                        oracle_entities(nested, effective, out);
                    }
                    EntityDescriptorType::EntityDescriptor(ed) => {
                        out.push((ed.entity_id.clone(), earlier(effective, ed.valid_until)));
                    }
                }
            }
        }

        #[hegel::test]
        fn entities_descriptor_iter_matches_recursive_oracle(tc: TestCase) {
            let mut budget = 40;
            let mut next_id = 0;
            let root = draw_entities(&tc, 0, 10, &mut budget, &mut next_id);

            let mut expected = Vec::new();
            oracle_entities(&root, None, &mut expected);

            let mut iter = root.iter();
            let actual: Vec<(String, Option<Timestamp>)> = iter
                .by_ref()
                .map(|(ed, v)| (ed.entity_id.clone(), v))
                .collect();
            assert_eq!(actual, expected, "root: {root:?}");
            assert_eq!(iter.next(), None);
            assert_eq!(iter.next(), None);

            let wrapped = EntityDescriptorType::EntitiesDescriptor(Box::new(root));
            let mut wrapped_iter = (&wrapped).into_iter();
            let wrapped_actual: Vec<(String, Option<Timestamp>)> = wrapped_iter
                .by_ref()
                .map(|(ed, v)| (ed.entity_id.clone(), v))
                .collect();
            assert_eq!(wrapped_actual, expected, "root: {wrapped:?}");
            assert_eq!(wrapped_iter.next(), None);
        }

        #[hegel::test]
        fn entity_descriptor_from_xml_never_panics(tc: TestCase) {
            let input = tc.draw(gs::text().max_size(256));
            let _ = EntityDescriptor::from_xml_with_max_bytes(&input, input.len());
            let _ = EntitiesDescriptor::from_xml_with_max_bytes(&input, input.len());
        }
    }
}
