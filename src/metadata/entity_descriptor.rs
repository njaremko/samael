use crate::crypto::{SAML_ASSERTION_NS, XML_DSIG_NS};
use crate::metadata::{
    AffiliationDescriptor, AttributeAuthorityDescriptors, AuthnAuthorityDescriptors, ContactPerson,
    IdpSsoDescriptor, IgnoredElement, Organization, PdpDescriptors, RoleDescriptor,
    SpSsoDescriptor,
};
use crate::signature::Signature;
use crate::traits::{
    deserialize_xml, format_timestamp, supports_saml2_protocol, ToXml, XmlWriteError,
};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::de::{self, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::cell::Cell;
use std::fmt;
use std::io::Write;
use std::slice;
use std::str::FromStr;
use thiserror::Error;

const SAML_METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";

/// Maximum permitted nesting depth of `<EntitiesDescriptor>` elements.
///
/// Guards recursive `serde` deserialization against stack overflow on
/// maliciously nested metadata aggregates.
pub const MAX_ENTITIES_DESCRIPTOR_DEPTH: usize = 64;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("Failed to deserialize SAML metadata: {source}")]
    ParseError {
        #[from]
        source: quick_xml::DeError,
    },
    #[error("EntitiesDescriptor nesting depth exceeds maximum allowed ({max})")]
    MaxDepthExceeded { max: usize },
}

thread_local! {
    static ENTITIES_DESCRIPTOR_DEPTH: Cell<usize> = const { Cell::new(0) };
    static ENTITIES_DESCRIPTOR_DEPTH_EXCEEDED: Cell<bool> = const { Cell::new(false) };
}

struct DepthGuard;

impl DepthGuard {
    fn enter<E: de::Error>() -> Result<Self, E> {
        ENTITIES_DESCRIPTOR_DEPTH.with(|depth| {
            let current = depth.get();
            if current >= MAX_ENTITIES_DESCRIPTOR_DEPTH {
                ENTITIES_DESCRIPTOR_DEPTH_EXCEEDED.with(|flag| flag.set(true));
                return Err(E::custom(format!(
                    "EntitiesDescriptor nesting depth exceeds maximum allowed ({MAX_ENTITIES_DESCRIPTOR_DEPTH})"
                )));
            }
            depth.set(current + 1);
            Ok(Self)
        })
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        ENTITIES_DESCRIPTOR_DEPTH.with(|depth| {
            depth.set(depth.get().saturating_sub(1));
        });
    }
}

fn parse_with_depth_error<T: DeserializeOwned>(s: &str) -> Result<T, Error> {
    ENTITIES_DESCRIPTOR_DEPTH_EXCEEDED.with(|flag| flag.set(false));
    let result = deserialize_xml(s);
    let depth_exceeded = ENTITIES_DESCRIPTOR_DEPTH_EXCEEDED.with(|flag| flag.replace(false));
    result.map_err(|source| {
        if depth_exceeded {
            Error::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH,
            }
        } else {
            Error::ParseError { source }
        }
    })
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[allow(clippy::large_enum_variant)]
pub enum EntityDescriptorType {
    #[serde(rename = "EntitiesDescriptor")]
    EntitiesDescriptor(Box<EntitiesDescriptor>),
    #[serde(rename = "EntityDescriptor")]
    EntityDescriptor(EntityDescriptor),
}

impl EntityDescriptorType {
    /// Iterates over all [`EntityDescriptor`] leaves in depth-first document order.
    pub fn iter(&self) -> EntityDescriptorIterator<'_> {
        EntityDescriptorIterator::new(self)
    }
}

impl FromStr for EntityDescriptorType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_with_depth_error(s)
    }
}

impl ToXml for EntityDescriptorType {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        match self {
            EntityDescriptorType::EntitiesDescriptor(descriptor) => descriptor.write_xml(writer),
            EntityDescriptorType::EntityDescriptor(descriptor) => descriptor.write_xml(writer),
        }
    }
}

const ENTITIES_DESCRIPTOR_NAME: &str = "md:EntitiesDescriptor";

#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EntitiesDescriptor {
    pub id: Option<String>,
    pub name: Option<String>,
    pub valid_until: Option<Timestamp>,
    pub cache_duration: Option<String>,
    pub signature: Option<Signature>,
    /// Presence marker for `<md:Extensions>` (parsed and discarded; not emitted by [`ToXml`]).
    pub extensions: Option<IgnoredElement>,
    pub descriptors: Vec<EntityDescriptorType>,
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
        enum Field {
            Id,
            Name,
            ValidUntil,
            CacheDuration,
            Signature,
            Extensions,
            EntitiesDescriptor,
            EntityDescriptor,
            Ignore,
        }

        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("an EntitiesDescriptor attribute or child element")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        Ok(match value {
                            "@ID" => Field::Id,
                            "@Name" => Field::Name,
                            "@validUntil" => Field::ValidUntil,
                            "@cacheDuration" => Field::CacheDuration,
                            "Signature" => Field::Signature,
                            "Extensions" => Field::Extensions,
                            "EntitiesDescriptor" => Field::EntitiesDescriptor,
                            "EntityDescriptor" => Field::EntityDescriptor,
                            _ => Field::Ignore,
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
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
                let mut extensions = None;
                let mut descriptors = Vec::new();

                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::Id => {
                            if id.is_some() {
                                return Err(de::Error::duplicate_field("@ID"));
                            }
                            id = Some(map.next_value()?);
                        }
                        Field::Name => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("@Name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        Field::ValidUntil => {
                            if valid_until.is_some() {
                                return Err(de::Error::duplicate_field("@validUntil"));
                            }
                            valid_until = Some(map.next_value()?);
                        }
                        Field::CacheDuration => {
                            if cache_duration.is_some() {
                                return Err(de::Error::duplicate_field("@cacheDuration"));
                            }
                            cache_duration = Some(map.next_value()?);
                        }
                        Field::Signature => {
                            if signature.is_some() {
                                return Err(de::Error::duplicate_field("Signature"));
                            }
                            signature = Some(map.next_value()?);
                        }
                        Field::Extensions => {
                            if extensions.is_some() {
                                return Err(de::Error::duplicate_field("Extensions"));
                            }
                            extensions = Some(map.next_value()?);
                        }
                        Field::EntitiesDescriptor => {
                            descriptors.push(EntityDescriptorType::EntitiesDescriptor(Box::new(
                                map.next_value()?,
                            )));
                        }
                        Field::EntityDescriptor => {
                            descriptors
                                .push(EntityDescriptorType::EntityDescriptor(map.next_value()?));
                        }
                        Field::Ignore => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(EntitiesDescriptor {
                    id,
                    name,
                    valid_until,
                    cache_duration,
                    signature,
                    extensions,
                    descriptors,
                })
            }
        }

        let _guard = DepthGuard::enter::<D::Error>()?;
        deserializer.deserialize_map(EntitiesDescriptorVisitor)
    }
}

impl FromStr for EntitiesDescriptor {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_with_depth_error(s)
    }
}

impl ToXml for EntitiesDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ENTITIES_DESCRIPTOR_NAME);
        root.push_attribute(("xmlns:md", SAML_METADATA_NS));
        root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        if let Some(id) = &self.id {
            root.push_attribute(("ID", id.as_str()));
        }
        if let Some(name) = &self.name {
            root.push_attribute(("Name", name.as_str()));
        }
        if let Some(valid_until) = self.valid_until {
            let formatted = format_timestamp(valid_until);
            root.push_attribute(("validUntil", formatted.as_str()));
        }
        if let Some(cache_duration) = &self.cache_duration {
            root.push_attribute(("cacheDuration", cache_duration.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        for descriptor in &self.descriptors {
            descriptor.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(ENTITIES_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}

const ENTITY_DESCRIPTOR_NAME: &str = "md:EntityDescriptor";

#[derive(Clone, Debug, Deserialize, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EntityDescriptor {
    #[serde(rename = "@entityID")]
    pub entity_id: Option<String>,
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    #[serde(rename = "Signature")]
    pub signature: Option<Box<Signature>>,
    #[serde(rename = "@validUntil")]
    pub valid_until: Option<Timestamp>,
    #[serde(rename = "@cacheDuration")]
    pub cache_duration: Option<String>,
    #[serde(rename = "RoleDescriptor")]
    pub role_descriptors: Option<Vec<RoleDescriptor>>,
    #[serde(rename = "IDPSSODescriptor")]
    pub idp_sso_descriptors: Option<Vec<IdpSsoDescriptor>>,
    #[serde(rename = "SPSSODescriptor")]
    pub sp_sso_descriptors: Option<Vec<SpSsoDescriptor>>,
    #[serde(rename = "AuthnAuthorityDescriptor")]
    pub authn_authority_descriptors: Option<Vec<AuthnAuthorityDescriptors>>,
    #[serde(rename = "AttributeAuthorityDescriptor")]
    pub attribute_authority_descriptors: Option<Vec<AttributeAuthorityDescriptors>>,
    #[serde(rename = "PDPDescriptor")]
    pub pdp_descriptors: Option<Vec<PdpDescriptors>>,
    #[serde(rename = "AffiliationDescriptor")]
    pub affiliation_descriptors: Option<Box<AffiliationDescriptor>>,
    #[serde(rename = "ContactPerson")]
    pub contact_person: Option<Vec<ContactPerson>>,
    #[serde(rename = "Organization")]
    pub organization: Option<Organization>,
}

impl EntityDescriptor {
    /// Returns the first `SingleSignOnService` location matching `binding` across all
    /// SAML 2.0 `IDPSSODescriptor`s (skipping descriptors whose
    /// `protocolSupportEnumeration` is present and excludes SAML 2.0).
    ///
    /// Does not check `validUntil` expiration; callers enforcing metadata expiration
    /// should validate `valid_until` on the entity and role descriptors separately.
    pub fn sso_binding_location(&self, binding: &str) -> Option<&str> {
        self.idp_sso_descriptors
            .iter()
            .flatten()
            .filter(|descriptor| {
                supports_saml2_protocol(descriptor.protocol_support_enumeration.as_deref())
            })
            .find_map(|descriptor| descriptor.sso_binding_location(binding))
    }

    /// Returns the first `SingleLogoutService` location matching `binding` across all
    /// SAML 2.0 `IDPSSODescriptor`s (skipping descriptors whose
    /// `protocolSupportEnumeration` is present and excludes SAML 2.0).
    ///
    /// Does not check `validUntil` expiration; callers enforcing metadata expiration
    /// should validate `valid_until` on the entity and role descriptors separately.
    pub fn slo_binding_location(&self, binding: &str) -> Option<&str> {
        self.idp_sso_descriptors
            .iter()
            .flatten()
            .filter(|descriptor| {
                supports_saml2_protocol(descriptor.protocol_support_enumeration.as_deref())
            })
            .find_map(|descriptor| descriptor.slo_binding_location(binding))
    }
}

impl FromStr for EntityDescriptor {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(deserialize_xml(s)?)
    }
}

impl ToXml for EntityDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ENTITY_DESCRIPTOR_NAME);
        root.push_attribute(("xmlns:md", SAML_METADATA_NS));
        root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        if let Some(entity_id) = &self.entity_id {
            root.push_attribute(("entityID", entity_id.as_str()));
        }
        if let Some(id) = &self.id {
            root.push_attribute(("ID", id.as_str()));
        }
        if let Some(valid_until) = self.valid_until {
            let formatted = format_timestamp(valid_until);
            root.push_attribute(("validUntil", formatted.as_str()));
        }
        if let Some(cache_duration) = &self.cache_duration {
            root.push_attribute(("cacheDuration", cache_duration.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        for descriptor in self.role_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        for descriptor in self.idp_sso_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        for descriptor in self.sp_sso_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        for descriptor in self.authn_authority_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        for descriptor in self.attribute_authority_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        for descriptor in self.pdp_descriptors.iter().flatten() {
            descriptor.write_xml(writer)?;
        }
        if let Some(affiliation) = &self.affiliation_descriptors {
            affiliation.write_xml(writer)?;
        }
        if let Some(organization) = &self.organization {
            organization.write_xml(writer)?;
        }
        for contact_person in self.contact_person.iter().flatten() {
            contact_person.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(ENTITY_DESCRIPTOR_NAME)))?;
        Ok(())
    }
}

/// Depth-first (document-order) iterator over [`EntityDescriptor`] leaves within an
/// [`EntityDescriptorType`].
#[derive(Clone)]
pub struct EntityDescriptorIterator<'a> {
    stack: Vec<slice::Iter<'a, EntityDescriptorType>>,
}

impl<'a> EntityDescriptorIterator<'a> {
    pub fn new(root: &'a EntityDescriptorType) -> Self {
        EntityDescriptorIterator {
            stack: vec![slice::from_ref(root).iter()],
        }
    }
}

impl<'a> Iterator for EntityDescriptorIterator<'a> {
    type Item = &'a EntityDescriptor;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(iter) = self.stack.last_mut() {
            match iter.next() {
                Some(EntityDescriptorType::EntitiesDescriptor(entities_descriptor)) => {
                    self.stack.push(entities_descriptor.descriptors.iter());
                }
                Some(EntityDescriptorType::EntityDescriptor(entity_descriptor)) => {
                    return Some(entity_descriptor);
                }
                None => {
                    self.stack.pop();
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod test {
    use crate::metadata::{HTTP_POST_BINDING, HTTP_REDIRECT_BINDING};
    use crate::traits::ToXml;

    use super::{
        EntitiesDescriptor, EntityDescriptor, EntityDescriptorType, Error,
        MAX_ENTITIES_DESCRIPTOR_DEPTH,
    };

    #[test]
    fn test_sp_entity_descriptor() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/sp_metadata.xml"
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
            "/test_vectors/idp_metadata.xml"
        ));
        let entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptor");
        let org_urls = entity_descriptor
            .organization
            .as_ref()
            .and_then(|org| org.organization_urls.as_ref());
        assert!(org_urls.is_some());
        assert_eq!(org_urls.unwrap()[0].value, "https://www.example.org/");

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
            "/test_vectors/idp_metadata_nested.xml"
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
            "/test_vectors/idp_metadata.xml"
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
        let entity_descriptor = entity_descriptor_type
            .iter()
            .next()
            .expect("Failed to take first EntityDescriptor from EntityDescriptorType");

        assert_eq!(&expected_entity_descriptor, entity_descriptor);
    }

    #[test]
    fn test_idp_entity_descriptor_type_nested() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/idp_metadata_nested.xml"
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
            "/test_vectors/idp_metadata.xml"
        ));
        let expected_entity_descriptor: EntityDescriptor = input_xml
            .parse()
            .expect("Failed to parse idp_metadata.xml into an EntityDescriptor");
        let entity_descriptor = entity_descriptor_type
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
          <md:EntityDescriptor entityID="https://idp.example.org"/>
        </md:EntitiesDescriptor>"#;

        let parsed: EntitiesDescriptor = xml
            .parse()
            .expect("EntitiesDescriptor with top-level Extensions should parse");
        assert!(parsed.extensions.is_some());
        assert_eq!(parsed.descriptors.len(), 1);
    }

    #[test]
    fn test_idp_mdui_info() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui"
            xmlns:shibmd="urn:mace:shibboleth:metadata:1.0"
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
          </md:IDPSSODescriptor>
        </md:EntityDescriptor>"#;

        let ed: EntityDescriptor = xml
            .parse()
            .expect("EntityDescriptor with mdui should parse");
        let ui_info = ed
            .idp_sso_descriptors
            .as_ref()
            .and_then(|d| d.first())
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
    }

    #[test]
    fn test_entities_descriptor_single_xml_decl() {
        let input_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/idp_metadata_nested.xml"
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
        let too_deep = MAX_ENTITIES_DESCRIPTOR_DEPTH + 1;
        let mut xml = String::new();
        for _ in 0..too_deep {
            xml.push_str("<md:EntitiesDescriptor>");
        }
        for _ in 0..too_deep {
            xml.push_str("</md:EntitiesDescriptor>");
        }

        assert!(matches!(
            xml.parse::<EntitiesDescriptor>(),
            Err(Error::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
        assert!(matches!(
            xml.parse::<EntityDescriptorType>(),
            Err(Error::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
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
                <md:SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/slo/redirect"/>
                <md:SingleSignOnService Binding="{HTTP_REDIRECT_BINDING}" Location="https://idp.example.org/sso/redirect"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );

        let ed: EntityDescriptor = xml.parse().unwrap();
        assert_eq!(
            ed.sso_binding_location(HTTP_REDIRECT_BINDING),
            Some("https://idp.example.org/sso/redirect")
        );
        assert_eq!(
            ed.slo_binding_location(HTTP_REDIRECT_BINDING),
            Some("https://idp.example.org/slo/redirect")
        );
        assert_eq!(ed.slo_binding_location(HTTP_POST_BINDING), None);
    }

    fn nested_entities_xml(depth: usize, inner: &str) -> String {
        let mut xml = String::new();
        for _ in 0..depth {
            xml.push_str("<md:EntitiesDescriptor>");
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
            r#"<md:EntityDescriptor entityID="https://leaf.example.org"/>"#,
        );
        assert!(exact.parse::<EntitiesDescriptor>().is_ok());
        assert!(exact.parse::<EntityDescriptorType>().is_ok());
        assert!(quick_xml::de::from_str::<EntitiesDescriptor>(&exact).is_ok());

        let exact_empty = nested_entities_xml(
            MAX_ENTITIES_DESCRIPTOR_DEPTH - 1,
            "<md:EntitiesDescriptor/>",
        );
        assert!(exact_empty.parse::<EntitiesDescriptor>().is_ok());

        let too_deep_empty =
            nested_entities_xml(MAX_ENTITIES_DESCRIPTOR_DEPTH, "<md:EntitiesDescriptor/>");
        assert!(matches!(
            too_deep_empty.parse::<EntitiesDescriptor>(),
            Err(Error::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));
        assert!(matches!(
            too_deep_empty.parse::<EntityDescriptorType>(),
            Err(Error::MaxDepthExceeded {
                max: MAX_ENTITIES_DESCRIPTOR_DEPTH
            })
        ));

        let too_deep = nested_entities_xml(MAX_ENTITIES_DESCRIPTOR_DEPTH + 1, "");
        let direct_err = quick_xml::de::from_str::<EntitiesDescriptor>(&too_deep)
            .expect_err("direct serde deserialization must enforce max depth");
        assert!(direct_err
            .to_string()
            .contains(&MAX_ENTITIES_DESCRIPTOR_DEPTH.to_string()));
        assert!(quick_xml::de::from_str::<EntityDescriptorType>(&too_deep).is_err());

        // Subsequent parse on the same thread must see depth restored and stale flag cleared.
        assert!(nested_entities_xml(1, "")
            .parse::<EntitiesDescriptor>()
            .is_ok());
        assert!(matches!(
            "<md:EntitiesDescriptor>".parse::<EntitiesDescriptor>(),
            Err(Error::ParseError { .. })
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
    fn test_entities_descriptor_rejects_duplicate_scalar_fields() {
        let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
          <md:Extensions/>
          <md:Extensions/>
        </md:EntitiesDescriptor>"#;
        assert!(matches!(
            xml.parse::<EntitiesDescriptor>(),
            Err(Error::ParseError { .. })
        ));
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
        let ids: Vec<&str> = parsed
            .iter()
            .map(|ed| ed.entity_id.as_deref().unwrap())
            .collect();
        assert_eq!(ids, vec!["urn:a", "urn:b", "urn:c", "urn:d", "urn:e"]);

        let mut iter = parsed.iter();
        assert_eq!(
            iter.next().and_then(|e| e.entity_id.as_deref()),
            Some("urn:a")
        );
        let cloned = iter.clone();
        let rest: Vec<&str> = cloned.map(|e| e.entity_id.as_deref().unwrap()).collect();
        assert_eq!(rest, vec!["urn:b", "urn:c", "urn:d", "urn:e"]);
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
            ed.sso_binding_location(HTTP_POST_BINDING),
            Some("https://idp.example.org/saml2/sso")
        );
        assert_eq!(
            ed.slo_binding_location(HTTP_REDIRECT_BINDING),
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
        assert_eq!(ed_saml1.sso_binding_location(HTTP_POST_BINDING), None);
        assert_eq!(ed_saml1.slo_binding_location(HTTP_REDIRECT_BINDING), None);

        let omitted_proto = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <md:IDPSSODescriptor>
                <md:SingleSignOnService Binding="{HTTP_POST_BINDING}" Location="https://idp.example.org/default/sso"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );
        let ed_omitted: EntityDescriptor = omitted_proto.parse().unwrap();
        assert_eq!(
            ed_omitted.sso_binding_location(HTTP_POST_BINDING),
            Some("https://idp.example.org/default/sso")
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
        let ui = ed.idp_sso_descriptors.as_ref().unwrap()[0]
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
        let names = org.organization_names.as_ref().unwrap();
        assert_eq!(names[0].lang, None);
        assert_eq!(names[0].value, "");
        let display_names = org.organization_display_names.as_ref().unwrap();
        assert_eq!(display_names[0].lang.as_deref(), Some("fr"));
        assert_eq!(display_names[0].value, "");
    }

    #[test]
    fn test_serialized_metadata_binds_saml2_and_remd_namespaces() {
        let xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
            xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
            xmlns:remd="http://refeds.org/metadata"
            entityID="https://entity.example.org">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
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
        assert_eq!(
            ed.idp_sso_descriptors.as_ref().unwrap()[0].attributes.len(),
            1
        );
        assert_eq!(
            ed.attribute_authority_descriptors.as_ref().unwrap()[0]
                .attributes
                .len(),
            1
        );
        assert_eq!(
            ed.sp_sso_descriptors.as_ref().unwrap()[0]
                .attribute_consuming_services
                .as_ref()
                .unwrap()[0]
                .request_attributes[0]
                .values
                .as_ref()
                .unwrap()
                .len(),
            1
        );

        let entity_xml = ed.to_xml().expect("serialize EntityDescriptor");
        let entity_open_tag = &entity_xml[..entity_xml.find('>').unwrap()];
        assert!(entity_open_tag.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert!(!entity_open_tag.contains("xmlns:saml="));
        assert!(entity_xml.contains("<saml2:Attribute "));
        assert!(entity_xml.contains("<saml2:AttributeValue "));
        crate::traits::assert_strict_namespaces(&entity_xml);

        let mut entities = EntitiesDescriptor::default();
        entities
            .descriptors
            .push(EntityDescriptorType::EntityDescriptor(ed));
        let entities_xml = entities.to_xml().expect("serialize EntitiesDescriptor");
        let entities_open_tag = &entities_xml[..entities_xml.find('>').unwrap()];
        assert!(
            entities_open_tag.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#)
        );
        assert!(!entities_open_tag.contains("xmlns:saml="));
        crate::traits::assert_strict_namespaces(&entities_xml);
    }
}

#[cfg(test)]
mod contact_person_tests {
    use super::*;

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

        let ed: EntityDescriptor = quick_xml::de::from_str(xml).unwrap();
        let contacts = ed.contact_person.expect("contact_person should be Some");
        assert_eq!(contacts.len(), 2);
    }

    #[test]
    fn serialize_contact_person_given_name_before_sur_name() {
        let contact = ContactPerson {
            contact_type: Some("technical".to_string()),
            company: Some("Acme & Co".to_string()),
            given_name: Some("Ada".to_string()),
            sur_name: Some("Lovelace".to_string()),
            ..ContactPerson::default()
        };
        let xml = contact.to_xml().unwrap();
        let company_pos = xml.find("<md:Company>Acme &amp; Co</md:Company>").unwrap();
        let given_pos = xml.find("<md:GivenName>Ada</md:GivenName>").unwrap();
        let sur_pos = xml.find("<md:SurName>Lovelace</md:SurName>").unwrap();
        assert!(company_pos < given_pos);
        assert!(given_pos < sur_pos);
    }
}

#[cfg(test)]
mod contact_person_ns_tests {
    use super::*;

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

        let ed: EntityDescriptor = quick_xml::de::from_str(xml).unwrap();
        let contacts = ed.contact_person.expect("contact_person should be Some");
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
}
