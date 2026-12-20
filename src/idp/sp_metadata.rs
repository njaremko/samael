use std::sync::Arc;

use jiff::Timestamp;
use samael_core::ns::DEFAULT_MAX_XML_BYTES;
use samael_core::traits::{non_empty_trimmed, supports_saml2_protocol, trim_xml_ws};
use samael_core::url::validate_http_endpoint_url;
use samael_crypto::{Certificate, CryptoError};
use samael_metadata::{
    AttributeConsumingService, EntityDescriptor, HTTP_POST_BINDING, IndexedEndpoint,
    SpSsoDescriptor,
};
use samael_schema::AuthnRequest;

use crate::cert_cache::{ActiveCerts, MetadataCertCache, for_each_active_descriptor};

use super::error::Error;

/// A required attribute declared in an SP's `<md:AttributeConsumingService>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RequiredAttribute {
    /// The attribute's `Name` from `<md:RequestedAttribute>`.
    pub name: String,
    /// The optional `NameFormat` URI from `<md:RequestedAttribute>`.
    pub format: Option<String>,
    /// Human-readable `FriendlyName` from `<md:RequestedAttribute>`.
    pub friendly_name: Option<String>,
}

#[derive(Debug)]
struct SpMetadataInner {
    entity_id: String,
    descriptor: EntityDescriptor,
    cert_cache: MetadataCertCache,
}

/// Validated, `O(1)`-cloneable Service Provider metadata with a pre-decoded signing
/// certificate cache.
///
/// Construction requires a trimmed `entityID` of 1 to 1,024 characters and at least one
/// SAML 2.0 `SPSSODescriptor`. Signing certificates are parsed eagerly. Zero signing certificates
/// are permitted at construction time (for example, when issuing responses for unsigned
/// requests or IdP-initiated SSO).
///
/// By default (matching SAML2Int), only metadata `validUntil` timestamps are enforced
/// and X.509 `notBefore`/`notAfter` windows on signing certificates are ignored. Call
/// [`Self::with_certificate_validity_enforced`] to also filter signing certificates by
/// their X.509 validity window.
#[derive(Clone, Debug)]
pub struct SpMetadata {
    inner: Arc<SpMetadataInner>,
    enforce_certificate_validity: bool,
}

impl TryFrom<EntityDescriptor> for SpMetadata {
    type Error = Error;

    fn try_from(descriptor: EntityDescriptor) -> Result<Self, Self::Error> {
        Self::from_descriptor(descriptor)
    }
}

/// Visits all unexpired SAML 2.0 `SPSSODescriptor`s in `metadata` at `now` without
/// allocating an intermediate list.
///
/// Returns [`Error::MetadataExpired`] when `metadata.valid_until` is at or before `now`
/// (taking precedence over missing descriptors and descriptor-level expiry), or when at
/// least one SAML 2.0 `SPSSODescriptor` exists and all of them are expired at `now`
/// (reporting the latest `validUntil`). Expired sibling descriptors are skipped while at
/// least one valid descriptor remains.
fn for_each_active_saml2_sp_descriptor_at<'a>(
    metadata: &'a EntityDescriptor,
    now: Timestamp,
    on_active: impl FnMut(&'a SpSsoDescriptor),
) -> Result<(), Error> {
    for_each_active_descriptor(
        metadata.valid_until,
        now,
        metadata
            .sp_sso_descriptors
            .iter()
            .filter(|sd| supports_saml2_protocol(sd.protocol_support_enumeration.as_deref()))
            .map(|sd| (sd.valid_until, sd)),
        on_active,
    )
    .map_err(|valid_until| Error::MetadataExpired { valid_until })
}

/// Streaming selector implementing SAML 2.0 Metadata §2.2.3 `isDefault` precedence:
/// first `isDefault="true"`, else first with `isDefault` omitted, else first
/// `isDefault="false"`.
struct DefaultSelector<'a, T> {
    first_true: Option<&'a T>,
    first_omitted: Option<&'a T>,
    first_false: Option<&'a T>,
}

impl<'a, T> DefaultSelector<'a, T> {
    const fn new() -> Self {
        Self {
            first_true: None,
            first_omitted: None,
            first_false: None,
        }
    }

    fn push(&mut self, item: &'a T, is_default: Option<bool>) {
        match is_default {
            Some(true) if self.first_true.is_none() => self.first_true = Some(item),
            None if self.first_omitted.is_none() => self.first_omitted = Some(item),
            Some(false) if self.first_false.is_none() => self.first_false = Some(item),
            Some(true) | None | Some(false) => {}
        }
    }

    fn finish(self) -> Option<&'a T> {
        self.first_true.or(self.first_omitted).or(self.first_false)
    }
}

fn extract_required_attributes(service: &AttributeConsumingService) -> Vec<RequiredAttribute> {
    service
        .requested_attributes
        .iter()
        .filter(|ra| ra.is_required == Some(true))
        .map(|ra| RequiredAttribute {
            name: ra.name.clone(),
            format: ra.name_format.clone(),
            friendly_name: ra.friendly_name.clone(),
        })
        .collect()
}

impl SpMetadata {
    /// Parses SP `<md:EntityDescriptor>` XML bounded by [`DEFAULT_MAX_XML_BYTES`] and
    /// constructs validated [`SpMetadata`].
    ///
    /// Rejects inputs whose UTF-8 byte length exceeds [`DEFAULT_MAX_XML_BYTES`] with
    /// [`Error::ParseMetadata`]. Use [`Self::from_xml_with_max_bytes`] to supply a custom
    /// byte-length limit.
    pub fn from_xml(xml: &str) -> Result<Self, Error> {
        Self::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES)
    }

    /// Parses SP `<md:EntityDescriptor>` XML, rejecting inputs whose UTF-8 byte length
    /// exceeds `max_bytes` with [`Error::ParseMetadata`], and constructs validated
    /// [`SpMetadata`].
    pub fn from_xml_with_max_bytes(xml: &str, max_bytes: usize) -> Result<Self, Error> {
        let descriptor = EntityDescriptor::from_xml_with_max_bytes(xml, max_bytes)
            .map_err(Error::ParseMetadata)?;
        Self::from_descriptor(descriptor)
    }

    /// Validates `descriptor`, extracts its trimmed `entityID`, and pre-decodes its
    /// signing-capable X.509 certificates.
    ///
    /// SP metadata containing zero signing certificates is accepted. At most
    /// [`crate::MAX_METADATA_SIGNING_CERTS`] (128) signing-capable `<ds:X509Certificate>`
    /// entries are examined across all SAML 2.0 `SPSSODescriptor`s (returning
    /// [`Error::TooManyCertificates`] if exceeded); identical certificates within the same
    /// descriptor are deduplicated.
    pub fn from_descriptor(descriptor: EntityDescriptor) -> Result<Self, Error> {
        let entity_id =
            non_empty_trimmed(Some(&descriptor.entity_id)).ok_or(Error::MissingEntityId)?;
        super::check_entity_id_length(entity_id)?;
        let cert_cache =
            MetadataCertCache::from_sp_metadata(&descriptor).map_err(|err| match err {
                CryptoError::InvalidCertificate { .. } => Error::InvalidCertificateEncoding(err),
                CryptoError::TooManyCertificates { actual, max } => {
                    Error::TooManyCertificates { actual, max }
                }
                other => Error::Crypto(other),
            })?;
        if !cert_cache.has_descriptors() {
            return Err(Error::NoSpSsoDescriptors);
        }
        Ok(Self {
            inner: Arc::new(SpMetadataInner {
                entity_id: entity_id.to_owned(),
                descriptor,
                cert_cache,
            }),
            enforce_certificate_validity: false,
        })
    }

    /// Controls whether signing X.509 certificates are filtered by their `notBefore` and
    /// `notAfter` validity timestamps in addition to metadata `validUntil`.
    ///
    /// Defaults to `false` per SAML2Int, which ignores X.509 `notBefore`/`notAfter` dates
    /// and enforces only metadata `validUntil`. The flag is local to this handle;
    /// clones share the descriptor and certificate cache regardless of this setting.
    #[must_use]
    pub fn with_certificate_validity_enforced(mut self, enforce: bool) -> Self {
        self.enforce_certificate_validity = enforce;
        self
    }

    /// Returns `true` when X.509 `notBefore`/`notAfter` validity windows are enforced for
    /// signing certificates.
    ///
    /// Defaults to `false` per SAML2Int (only metadata `validUntil` is enforced).
    #[must_use]
    pub fn enforces_certificate_validity(&self) -> bool {
        self.enforce_certificate_validity
    }

    /// Returns the trimmed, non-empty `entityID` of this Service Provider.
    #[must_use]
    pub fn entity_id(&self) -> &str {
        &self.inner.entity_id
    }

    /// Returns the underlying parsed [`EntityDescriptor`].
    #[must_use]
    pub fn entity_descriptor(&self) -> &EntityDescriptor {
        &self.inner.descriptor
    }

    /// Verifies that the metadata has not expired at the current system timestamp.
    pub fn validate_not_expired(&self) -> Result<(), Error> {
        self.validate_not_expired_at(Timestamp::now())
    }

    /// Verifies that neither the enclosing entity nor all of its SAML 2.0
    /// `SPSSODescriptor`s have expired at `now`.
    pub fn validate_not_expired_at(&self, now: Timestamp) -> Result<(), Error> {
        self.inner
            .cert_cache
            .validate_not_expired_at(now)
            .map_err(|valid_until| Error::MetadataExpired { valid_until })
    }

    /// Whether any active SAML 2.0 SP descriptor requests signed assertions.
    pub fn wants_assertions_signed(&self) -> Result<bool, Error> {
        self.wants_assertions_signed_at(Timestamp::now())
    }

    /// Whether any active SAML 2.0 SP descriptor sets `WantAssertionsSigned` at `now`.
    pub fn wants_assertions_signed_at(&self, now: Timestamp) -> Result<bool, Error> {
        let mut wanted = false;
        for_each_active_saml2_sp_descriptor_at(self.entity_descriptor(), now, |sd| {
            wanted |= sd.want_assertions_signed == Some(true);
        })?;
        Ok(wanted)
    }

    /// Whether any active SAML 2.0 SP descriptor declares that requests are signed.
    pub fn authn_requests_signed(&self) -> Result<bool, Error> {
        self.authn_requests_signed_at(Timestamp::now())
    }

    /// Whether any active SAML 2.0 SP descriptor sets `AuthnRequestsSigned` at `now`.
    pub fn authn_requests_signed_at(&self, now: Timestamp) -> Result<bool, Error> {
        let mut signed = false;
        for_each_active_saml2_sp_descriptor_at(self.entity_descriptor(), now, |sd| {
            signed |= sd.authn_requests_signed == Some(true);
        })?;
        Ok(signed)
    }

    /// Selects the default `HTTP-POST` `AssertionConsumerService` across unexpired SAML 2.0
    /// `SPSSODescriptor`s at the current system timestamp using SAML 2.0 Metadata §2.2.3
    /// `isDefault` precedence (`true`, then omitted, then `false`).
    ///
    /// Returns [`Error::MissingAcsUrl`] if no `AssertionConsumerService` exists in unexpired
    /// SAML 2.0 descriptors, [`Error::NonHttpPostBindingUnsupported`] if endpoints exist only for
    /// other bindings, or [`Error::InvalidAcsUrl`] if the selected endpoint's `Location` is not a
    /// valid `http://` or `https://` endpoint URL (fragments are rejected).
    pub fn acs(&self) -> Result<&IndexedEndpoint, Error> {
        self.acs_at(Timestamp::now())
    }

    /// Selects the default `HTTP-POST` `AssertionConsumerService` across unexpired SAML 2.0
    /// `SPSSODescriptor`s at `now` using SAML 2.0 Metadata §2.2.3 `isDefault` precedence
    /// (`true`, then omitted, then `false`).
    ///
    /// Returns [`Error::MissingAcsUrl`] if no `AssertionConsumerService` exists in unexpired
    /// SAML 2.0 descriptors, [`Error::NonHttpPostBindingUnsupported`] if endpoints exist only for
    /// other bindings, or [`Error::InvalidAcsUrl`] if the selected endpoint's `Location` is not a
    /// valid `http://` or `https://` endpoint URL (fragments are rejected).
    pub fn acs_at(&self, now: Timestamp) -> Result<&IndexedEndpoint, Error> {
        self.acs_for_request_params_at(None, None, None, now)
    }

    /// Resolves and validates the `AssertionConsumerService` requested by `request` at the
    /// current system timestamp. See [`Self::acs_for_request_params`] for the matching and
    /// SAML 2.0 Core §3.4.1 mutual-exclusion rules.
    pub fn acs_for_request(&self, request: &AuthnRequest) -> Result<&IndexedEndpoint, Error> {
        self.acs_for_request_at(request, Timestamp::now())
    }

    /// Resolves and validates the `AssertionConsumerService` requested by `request` at `now`.
    /// See [`Self::acs_for_request_params`] for the matching and SAML 2.0 Core §3.4.1
    /// mutual-exclusion rules.
    pub fn acs_for_request_at(
        &self,
        request: &AuthnRequest,
        now: Timestamp,
    ) -> Result<&IndexedEndpoint, Error> {
        self.acs_for_request_params_at(
            request.assertion_consumer_service_index,
            request.assertion_consumer_service_url.as_deref(),
            request.protocol_binding.as_deref(),
            now,
        )
    }

    /// Resolves and validates the `AssertionConsumerService` for an incoming `AuthnRequest`
    /// at the current system timestamp.
    ///
    /// Enforces SAML 2.0 Core §3.4.1 mutual exclusion (`ProtocolBinding` is mutually
    /// exclusive only with `AssertionConsumerServiceIndex`, not required to accompany
    /// `AssertionConsumerServiceURL`):
    /// - Returns [`Error::InvalidAcsUrl`] if `index` is combined with `url` or `binding`.
    /// - If `index` is `Some`, looks up the endpoint with that `index`.
    /// - Else if `url` is `Some`, requires an exact `(url, binding)` match in metadata
    ///   after trimming XML whitespace (defaulting `binding` to `HTTP-POST` when omitted).
    /// - Else if `binding` is `Some`, returns the default endpoint for `binding` using
    ///   SAML 2.0 Metadata §2.2.3 `isDefault` precedence (`true`, then omitted, then
    ///   `false`), or [`Error::InvalidAcsUrl`] when none matches.
    /// - Otherwise returns the default `HTTP-POST` endpoint using the same `isDefault`
    ///   precedence, returning [`Error::NonHttpPostBindingUnsupported`] if endpoints exist only
    ///   for other bindings or [`Error::MissingAcsUrl`] when no `AssertionConsumerService` is
    ///   present.
    /// - Returns [`Error::InvalidAcsUrl`] if the selected endpoint's `Location` is not a
    ///   valid `http://` or `https://` endpoint URL (fragments are rejected).
    /// - Returns [`Error::MetadataExpired`] when the metadata or all of its SAML 2.0
    ///   `SPSSODescriptor`s have expired.
    pub fn acs_for_request_params(
        &self,
        index: Option<u16>,
        url: Option<&str>,
        binding: Option<&str>,
    ) -> Result<&IndexedEndpoint, Error> {
        self.acs_for_request_params_at(index, url, binding, Timestamp::now())
    }

    /// Resolves and validates the `AssertionConsumerService` for an incoming `AuthnRequest`
    /// at `now`. See [`Self::acs_for_request_params`] for the matching and mutual-exclusion
    /// rules.
    pub fn acs_for_request_params_at(
        &self,
        index: Option<u16>,
        url: Option<&str>,
        binding: Option<&str>,
        now: Timestamp,
    ) -> Result<&IndexedEndpoint, Error> {
        let url = url.map(trim_xml_ws);
        let binding = binding.map(trim_xml_ws);
        let mut matched: Option<&IndexedEndpoint> = None;
        let mut selector = DefaultSelector::new();
        let mut saw_any_acs = false;

        for_each_active_saml2_sp_descriptor_at(&self.inner.descriptor, now, |sd| {
            match (index, url, binding) {
                (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {}
                (Some(idx), None, None) => {
                    if matched.is_none() {
                        matched = sd
                            .assertion_consumer_services
                            .iter()
                            .find(|acs| acs.index == idx);
                    }
                }
                (None, Some(url), binding) => {
                    if matched.is_none() {
                        let expected_binding = binding.unwrap_or(HTTP_POST_BINDING);
                        matched = sd.assertion_consumer_services.iter().find(|acs| {
                            trim_xml_ws(&acs.location) == url
                                && trim_xml_ws(&acs.binding) == expected_binding
                        });
                    }
                }
                (None, None, binding) => {
                    let expected_binding = binding.unwrap_or(HTTP_POST_BINDING);
                    for acs in &sd.assertion_consumer_services {
                        saw_any_acs = true;
                        if trim_xml_ws(&acs.binding) == expected_binding {
                            selector.push(acs, acs.is_default);
                        }
                    }
                }
            }
        })?;

        let acs = match (index, url, binding) {
            // SAML 2.0 Core §3.4.1: AssertionConsumerServiceIndex is mutually exclusive with
            // AssertionConsumerServiceURL and ProtocolBinding; ProtocolBinding may appear alone.
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => return Err(Error::InvalidAcsUrl),
            (Some(_), None, None) | (None, Some(_), _) => matched.ok_or(Error::InvalidAcsUrl)?,
            (None, None, Some(_)) => selector.finish().ok_or(Error::InvalidAcsUrl)?,
            (None, None, None) => {
                if let Some(acs) = selector.finish() {
                    acs
                } else if saw_any_acs {
                    return Err(Error::NonHttpPostBindingUnsupported);
                } else {
                    return Err(Error::MissingAcsUrl);
                }
            }
        };
        validate_http_endpoint_url(trim_xml_ws(&acs.location)).map_err(|_| Error::InvalidAcsUrl)?;
        Ok(acs)
    }

    /// Selects the indexed `AttributeConsumingService`, or the default if `index` is absent.
    pub fn attribute_consuming_service(
        &self,
        index: Option<u16>,
    ) -> Result<Option<&AttributeConsumingService>, Error> {
        self.attribute_consuming_service_at(index, Timestamp::now())
    }

    /// Selects the first active service matching `index` at `now`. An unknown index
    /// returns `None`; only an omitted index uses Metadata §2.2.3 default precedence
    /// (`true`, then omitted, then `false`).
    pub fn attribute_consuming_service_at(
        &self,
        index: Option<u16>,
        now: Timestamp,
    ) -> Result<Option<&AttributeConsumingService>, Error> {
        let mut selector = DefaultSelector::new();
        for_each_active_saml2_sp_descriptor_at(self.entity_descriptor(), now, |sd| {
            for service in &sd.attribute_consuming_services {
                match index {
                    Some(idx) if service.index == idx => selector.push(service, None),
                    Some(_) => continue,
                    None => selector.push(service, service.is_default),
                }
            }
        })?;
        Ok(selector.finish())
    }

    /// Returns required attributes from the default active `AttributeConsumingService`.
    pub fn required_attributes(&self) -> Result<Vec<RequiredAttribute>, Error> {
        self.required_attributes_at(Timestamp::now())
    }

    /// Returns required attributes from the default active `AttributeConsumingService` at `now`.
    pub fn required_attributes_at(&self, now: Timestamp) -> Result<Vec<RequiredAttribute>, Error> {
        Ok(self
            .attribute_consuming_service_at(None, now)?
            .map(extract_required_attributes)
            .unwrap_or_default())
    }

    /// Returns required attributes for the requested service, defaulting only if omitted.
    pub fn required_attributes_for_request(
        &self,
        request: &AuthnRequest,
    ) -> Result<Vec<RequiredAttribute>, Error> {
        self.required_attributes_for_request_at(request, Timestamp::now())
    }

    /// Returns required attributes for the requested service at `now`, or an empty list
    /// if no service matches. An omitted index selects the default service.
    pub fn required_attributes_for_request_at(
        &self,
        request: &AuthnRequest,
        now: Timestamp,
    ) -> Result<Vec<RequiredAttribute>, Error> {
        Ok(self
            .attribute_consuming_service_at(request.attribute_consuming_service_index, now)?
            .map(extract_required_attributes)
            .unwrap_or_default())
    }

    /// Returns all signing-capable X.509 certificates (including descriptors with omitted
    /// `use`) across all unexpired SAML 2.0 `SPSSODescriptor`s at the current system timestamp.
    pub fn signing_certs(&self) -> Result<Vec<Certificate>, Error> {
        self.signing_certs_at(Timestamp::now())
    }

    /// Returns all signing-capable X.509 certificates (including descriptors with omitted
    /// `use`) across all unexpired SAML 2.0 `SPSSODescriptor`s at `now`.
    ///
    /// When [`Self::enforces_certificate_validity`] is `true`, certificates outside their
    /// X.509 `notBefore`/`notAfter` validity window at `now` are excluded.
    ///
    /// Returns [`Error::MetadataExpired`] when the enclosing `EntityDescriptor` is expired
    /// at `now` or all SAML 2.0 `SPSSODescriptor`s are expired at `now`, or
    /// [`Error::NoCertificate`] when no active signing-capable
    /// certificate remains.
    pub fn signing_certs_at(&self, now: Timestamp) -> Result<Vec<Certificate>, Error> {
        Ok(self.active_signing_certs_at(now)?.into_vec())
    }

    /// Looks up a cached SP signing certificate by its index within this [`SpMetadata`]
    /// snapshot (across its SAML 2.0 `SPSSODescriptor`s, matching
    /// [`VerifiedAuthnRequest::signing_cert_index`](super::VerifiedAuthnRequest::signing_cert_index)),
    /// or `None` if `index` is out of bounds.
    ///
    /// Indices are stable only within this [`SpMetadata`] snapshot and may shift across metadata
    /// refreshes. Prefer
    /// [`VerifiedAuthnRequest::signing_cert`](super::VerifiedAuthnRequest::signing_cert) or
    /// [`ValidatedAuthnRequest::signing_cert`](super::ValidatedAuthnRequest::signing_cert) to
    /// identify the verifying certificate across metadata refreshes.
    #[must_use]
    pub fn signing_cert(&self, index: usize) -> Option<&Certificate> {
        self.inner.cert_cache.get(index)
    }

    pub(crate) fn active_signing_certs_at(&self, now: Timestamp) -> Result<ActiveCerts<'_>, Error> {
        let active = self
            .inner
            .cert_cache
            .active_at(now, self.enforce_certificate_validity)
            .map_err(|valid_until| Error::MetadataExpired { valid_until })?;
        if active.is_empty() {
            return Err(Error::NoCertificate);
        }
        Ok(active)
    }
}
