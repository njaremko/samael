use jiff::Timestamp;

use crate::crypto::{self, CertificateDer};
use crate::metadata::{
    AttributeConsumingService, Endpoint, EntityDescriptor, IndexedEndpoint, SpSsoDescriptor,
    HTTP_POST_BINDING,
};
use crate::traits::{non_empty_trimmed, supports_saml2_protocol};

use super::error::Error;

pub struct SPMetadataExtractor(EntityDescriptor);

impl From<EntityDescriptor> for SPMetadataExtractor {
    fn from(descriptor: EntityDescriptor) -> Self {
        Self(descriptor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredAttribute {
    pub name: String,
    pub format: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acs {
    pub bind_type: BindType,
    pub url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindType {
    Post,
}

/// Returns all unexpired SAML 2.0 `SPSSODescriptor`s in `metadata` at `now`.
///
/// Returns [`Error::MetadataExpired`] when `metadata.valid_until` is at or before `now`,
/// or when at least one SAML 2.0 `SPSSODescriptor` exists and all of them are expired at
/// `now`. Expired sibling descriptors are skipped while at least one valid descriptor
/// remains.
pub(crate) fn active_saml2_sp_descriptors_at(
    metadata: &EntityDescriptor,
    now: Timestamp,
) -> Result<Vec<&SpSsoDescriptor>, Error> {
    if let Some(valid_until) = metadata.valid_until {
        if valid_until <= now {
            return Err(Error::MetadataExpired);
        }
    }

    let mut active = Vec::new();
    let mut saw_expired = false;
    for sd in metadata
        .sp_sso_descriptors
        .iter()
        .flatten()
        .filter(|sd| supports_saml2_protocol(sd.protocol_support_enumeration.as_deref()))
    {
        if sd.valid_until.is_some_and(|v| v <= now) {
            saw_expired = true;
        } else {
            active.push(sd);
        }
    }

    if active.is_empty() && saw_expired {
        return Err(Error::MetadataExpired);
    }

    Ok(active)
}

fn indexed_to_endpoint(indexed: &IndexedEndpoint) -> Endpoint {
    Endpoint {
        binding: indexed.binding.clone(),
        location: indexed.location.clone(),
        response_location: indexed.response_location.clone(),
    }
}

fn default_http_post_acs<'a>(
    descriptors: &[&'a SpSsoDescriptor],
) -> Result<&'a IndexedEndpoint, Error> {
    let mut any_acs = false;
    let mut first_post: Option<&IndexedEndpoint> = None;

    for sp_descriptor in descriptors {
        for acs in &sp_descriptor.assertion_consumer_services {
            any_acs = true;
            if acs.binding == HTTP_POST_BINDING {
                if acs.is_default == Some(true) {
                    return Ok(acs);
                }
                if first_post.is_none() {
                    first_post = Some(acs);
                }
            }
        }
    }

    if let Some(acs) = first_post {
        Ok(acs)
    } else if any_acs {
        Err(Error::NonHttpPostBindingUnsupported)
    } else {
        Err(Error::MissingAcsUrl)
    }
}

/// Resolves and validates the `AssertionConsumerService` across pre-filtered active
/// `SPSSODescriptor`s for an incoming `AuthnRequest`.
///
/// Enforces SAML 2.0 Core §3.4.1 mutual exclusion:
/// - `index` MUST NOT be combined with `url` or `binding`.
/// - `binding` MUST NOT be supplied without `url`.
/// - If `index` is `Some`, looks up the endpoint with that `index`.
/// - Else if `url` is `Some`, requires an exact `(url, binding)` match (defaulting
///   `binding` to `HTTP-POST` when omitted).
/// - Otherwise returns the default (or first) `HTTP-POST` endpoint.
pub(crate) fn acs_for_request_from_descriptors(
    descriptors: &[&SpSsoDescriptor],
    index: Option<usize>,
    url: Option<&str>,
    binding: Option<&str>,
) -> Result<Endpoint, Error> {
    match (index, url, binding) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) | (None, None, Some(_)) => {
            Err(Error::InvalidAcsUrl)
        }
        (Some(idx), None, None) => {
            let matched = descriptors
                .iter()
                .flat_map(|sd| sd.assertion_consumer_services.iter())
                .find(|acs| acs.index == idx)
                .ok_or(Error::InvalidAcsUrl)?;
            Ok(indexed_to_endpoint(matched))
        }
        (None, Some(url), binding) => {
            let expected_binding = binding.unwrap_or(HTTP_POST_BINDING);
            let matched = descriptors
                .iter()
                .flat_map(|sd| sd.assertion_consumer_services.iter())
                .find(|acs| acs.location == url && acs.binding == expected_binding)
                .ok_or(Error::InvalidAcsUrl)?;
            Ok(indexed_to_endpoint(matched))
        }
        (None, None, None) => Ok(indexed_to_endpoint(default_http_post_acs(descriptors)?)),
    }
}

/// Resolves and validates the `AssertionConsumerService` for an incoming `AuthnRequest`
/// against unexpired SAML 2.0 `SPSSODescriptor`s in `metadata` at `now`.
///
/// Enforces SAML 2.0 Core §3.4.1 mutual exclusion: `index` cannot be combined with `url`
/// or `binding`, and `binding` cannot be supplied without `url`. Returns
/// [`Error::MetadataExpired`] if `metadata` (or all of its SAML 2.0 `SPSSODescriptor`s)
/// has expired at `now`.
pub(crate) fn acs_for_request_from_metadata(
    metadata: &EntityDescriptor,
    index: Option<usize>,
    url: Option<&str>,
    binding: Option<&str>,
    now: Timestamp,
) -> Result<Endpoint, Error> {
    let descriptors = active_saml2_sp_descriptors_at(metadata, now)?;
    acs_for_request_from_descriptors(&descriptors, index, url, binding)
}

fn extract_required_attributes(service: &AttributeConsumingService) -> Vec<RequiredAttribute> {
    service
        .request_attributes
        .iter()
        .filter(|ra| ra.is_required == Some(true))
        .map(|ra| RequiredAttribute {
            name: ra.name.clone(),
            format: ra.name_format.clone(),
        })
        .collect()
}

impl SPMetadataExtractor {
    pub fn try_from_xml(xml: &str) -> Result<Self, Error> {
        Ok(Self(xml.parse()?))
    }

    pub fn entity_descriptor(&self) -> &EntityDescriptor {
        &self.0
    }

    pub fn issuer(&self) -> Result<String, Error> {
        non_empty_trimmed(self.0.entity_id.as_deref())
            .map(str::to_owned)
            .ok_or(Error::MissingEntityId)
    }

    /// Selects the default `HTTP-POST` `AssertionConsumerService` across unexpired SAML 2.0
    /// `SPSSODescriptor`s at the current system timestamp, falling back to the first
    /// `HTTP-POST` endpoint.
    pub fn acs(&self) -> Result<Acs, Error> {
        self.acs_at(Timestamp::now())
    }

    /// Selects the default `HTTP-POST` `AssertionConsumerService` across unexpired SAML 2.0
    /// `SPSSODescriptor`s at `now`, falling back to the first `HTTP-POST` endpoint.
    pub fn acs_at(&self, now: Timestamp) -> Result<Acs, Error> {
        let descriptors = active_saml2_sp_descriptors_at(&self.0, now)?;
        let endpoint = default_http_post_acs(&descriptors)?;
        Ok(Acs {
            bind_type: BindType::Post,
            url: endpoint.location.clone(),
        })
    }

    /// Resolves and validates the `AssertionConsumerService` for an incoming `AuthnRequest`
    /// at the current system timestamp.
    ///
    /// Enforces SAML 2.0 Core §3.4.1 mutual exclusion:
    /// - Returns [`Error::InvalidAcsUrl`] if `index` is combined with `url` or `binding`,
    ///   or if `binding` is supplied without `url`.
    /// - If `index` is `Some`, looks up the endpoint with that `index`.
    /// - Else if `url` is `Some`, requires an exact `(url, binding)` match in metadata
    ///   (defaulting `binding` to `HTTP-POST` when omitted).
    /// - Otherwise returns the default (or first) `HTTP-POST` endpoint.
    /// - Returns [`Error::MetadataExpired`] when the metadata or all of its SAML 2.0
    ///   `SPSSODescriptor`s have expired.
    pub fn acs_for_request(
        &self,
        index: Option<usize>,
        url: Option<&str>,
        binding: Option<&str>,
    ) -> Result<Endpoint, Error> {
        self.acs_for_request_at(index, url, binding, Timestamp::now())
    }

    /// Resolves and validates the `AssertionConsumerService` for an incoming `AuthnRequest`
    /// at `now`. See [`Self::acs_for_request`] for the matching and mutual-exclusion rules.
    pub fn acs_for_request_at(
        &self,
        index: Option<usize>,
        url: Option<&str>,
        binding: Option<&str>,
        now: Timestamp,
    ) -> Result<Endpoint, Error> {
        acs_for_request_from_metadata(&self.0, index, url, binding, now)
    }

    /// Returns required attributes from the default `AttributeConsumingService` across
    /// unexpired SAML 2.0 `SPSSODescriptor`s at the current system timestamp, falling back
    /// to the first one (or an empty vector if the metadata is expired).
    pub fn required_attributes(&self) -> Vec<RequiredAttribute> {
        self.required_attributes_at(Timestamp::now())
            .unwrap_or_default()
    }

    /// Returns required attributes from the default `AttributeConsumingService` across
    /// unexpired SAML 2.0 `SPSSODescriptor`s at `now`, falling back to the first one.
    pub fn required_attributes_at(&self, now: Timestamp) -> Result<Vec<RequiredAttribute>, Error> {
        let mut first_service = None;

        for sp_descriptor in active_saml2_sp_descriptors_at(&self.0, now)? {
            let Some(services) = sp_descriptor.attribute_consuming_services.as_ref() else {
                continue;
            };
            for service in services {
                if service.is_default == Some(true) {
                    return Ok(extract_required_attributes(service));
                }
                if first_service.is_none() {
                    first_service = Some(service);
                }
            }
        }

        Ok(first_service
            .map(extract_required_attributes)
            .unwrap_or_default())
    }

    /// Collects all signing-capable X.509 certificates (including descriptors with omitted `use`)
    /// across all unexpired SAML 2.0 `SPSSODescriptor`s at the current system timestamp.
    pub fn verification_certs(&self) -> Result<Vec<CertificateDer>, Error> {
        self.verification_certs_at(Timestamp::now())
    }

    /// Collects all signing-capable X.509 certificates (including descriptors with omitted `use`)
    /// across all unexpired SAML 2.0 `SPSSODescriptor`s at `now`.
    pub fn verification_certs_at(&self, now: Timestamp) -> Result<Vec<CertificateDer>, Error> {
        let descriptors = active_saml2_sp_descriptors_at(&self.0, now)?;
        if descriptors.is_empty() {
            return Err(Error::NoSPSsoDescriptors);
        }

        let mut certs = Vec::new();
        for sp_descriptor in descriptors {
            let Some(key_descriptors) = sp_descriptor.key_descriptors.as_ref() else {
                continue;
            };

            for kd in key_descriptors.iter().filter(|d| d.is_signing()) {
                let Some(x509_data) = kd.key_info.x509_data.as_ref() else {
                    continue;
                };
                for data in &x509_data.certificates {
                    let cert = crypto::decode_x509_cert(data.as_str())
                        .map_err(|_| Error::InvalidCertificateEncoding)?;
                    certs.push(cert);
                }
            }
        }

        if certs.is_empty() {
            return Err(Error::NoCertificate);
        }

        Ok(certs)
    }

    /// Returns the first signing-capable X.509 certificate across all unexpired SAML 2.0
    /// `SPSSODescriptor`s at the current system timestamp.
    pub fn verification_cert(&self) -> Result<CertificateDer, Error> {
        self.verification_cert_at(Timestamp::now())
    }

    /// Returns the first signing-capable X.509 certificate across all unexpired SAML 2.0
    /// `SPSSODescriptor`s at `now`.
    pub fn verification_cert_at(&self, now: Timestamp) -> Result<CertificateDer, Error> {
        self.verification_certs_at(now)?
            .into_iter()
            .next()
            .ok_or(Error::NoCertificate)
    }
}
