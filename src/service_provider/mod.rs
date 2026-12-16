mod authn_request;
mod builder;
mod error;
mod response;

#[cfg(test)]
mod tests;

pub use builder::ServiceProviderBuilder;
pub use error::Error;

use crate::crypto::{
    self, CertificateDer, SignaturePolicy, SAML_PROTOCOL_NS, SUPPORTED_ENCRYPTION_METHODS,
};
use crate::key_info::{KeyInfo, X509Data};
use crate::metadata::{
    ContactPerson, EncryptionMethod, Endpoint, EntityDescriptor, IdpSsoDescriptor, IndexedEndpoint,
    KeyDescriptor, NameIdFormat, SpSsoDescriptor, HTTP_POST_BINDING,
};
use crate::schema::{AuthnRequest, Issuer, NameIdPolicy};
use crate::traits::{format_timestamp_secs, non_empty_trimmed, supports_saml2_protocol};
use base64::{engine::general_purpose, Engine as _};
use jiff::{SignedDuration, Timestamp};
use openssl::pkey::{PKey, Private};

pub(super) const NAMEID_FORMAT_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const DEFAULT_METADATA_VALID_DURATION: SignedDuration = SignedDuration::from_hours(48);

#[derive(Clone)]
pub struct ServiceProvider {
    pub entity_id: Option<String>,
    pub key: Option<PKey<Private>>,
    pub certificate: Option<CertificateDer>,
    pub intermediates: Option<Vec<CertificateDer>>,
    pub metadata_url: Option<String>,
    pub acs_url: Option<String>,
    pub slo_url: Option<String>,
    pub idp_metadata: EntityDescriptor,
    pub authn_name_id_format: Option<String>,
    pub metadata_valid_duration: Option<SignedDuration>,
    pub force_authn: bool,
    pub allow_idp_initiated: bool,
    /// Whether deprecated `xmlenc#rsa-1_5` (PKCS#1 v1.5) key transport is permitted when
    /// decrypting encrypted assertions. Defaults to `false`.
    pub allow_rsa_1_5: bool,
    /// Whether unauthenticated AES-CBC content encryption (`xmlenc#aes{128,192,256}-cbc`)
    /// is permitted on encrypted assertions inside an unsigned outer `Response`. Defaults
    /// to `false`.
    ///
    /// When the outer `Response` is cryptographically signed by the IdP, AES-CBC remains
    /// accepted regardless of this setting because the ciphertext is authenticated by the
    /// outer signature.
    pub allow_unsigned_cbc: bool,
    /// Controls the `AuthnRequestsSigned` attribute advertised in generated SP metadata.
    pub authn_requests_signed: bool,
    /// Controls the `WantAssertionsSigned` attribute advertised in generated SP metadata.
    ///
    /// During response validation, a cryptographically verified `Response` may wrap an
    /// unsigned `Assertion`; an assertion signature is strictly required whenever the outer
    /// `Response` is unsigned (including sign-then-encrypt) or when a decrypted assertion
    /// carries a direct-child `<ds:Signature>` element.
    pub want_assertions_signed: bool,
    pub contact_person: Option<ContactPerson>,
    /// Maximum permitted age of a `Response` or `Assertion` `IssueInstant` before adding
    /// [`Self::max_clock_skew`] tolerance. An `IssueInstant` is considered expired when
    /// `issue_instant + max_issue_delay + max_clock_skew < now`. Defaults to 90 seconds.
    pub max_issue_delay: SignedDuration,
    /// Symmetric clock-skew tolerance applied to `IssueInstant` (both past and future),
    /// `NotBefore`, `NotOnOrAfter`, and `SessionNotOnOrAfter`. Defaults to 180 seconds.
    pub max_clock_skew: SignedDuration,
    pub signature_policy: SignaturePolicy,
}

impl Default for ServiceProvider {
    fn default() -> Self {
        ServiceProvider {
            entity_id: None,
            key: None,
            certificate: None,
            intermediates: None,
            metadata_url: None,
            acs_url: None,
            slo_url: None,
            idp_metadata: EntityDescriptor::default(),
            authn_name_id_format: None,
            metadata_valid_duration: None,
            force_authn: false,
            allow_idp_initiated: false,
            allow_rsa_1_5: false,
            allow_unsigned_cbc: false,
            authn_requests_signed: false,
            want_assertions_signed: true,
            contact_person: None,
            max_issue_delay: SignedDuration::from_secs(90),
            max_clock_skew: SignedDuration::from_secs(180),
            signature_policy: SignaturePolicy::default(),
        }
    }
}

impl ServiceProvider {
    /// Creates a [`ServiceProviderBuilder`] initialized with [`Self::default`].
    pub fn builder() -> ServiceProviderBuilder {
        ServiceProviderBuilder::new()
    }

    pub fn metadata(&self) -> Result<EntityDescriptor, Error> {
        self.metadata_at(Timestamp::now())
    }

    pub fn metadata_at(&self, now: Timestamp) -> Result<EntityDescriptor, Error> {
        let valid_duration = self
            .metadata_valid_duration
            .unwrap_or(DEFAULT_METADATA_VALID_DURATION);
        if valid_duration < SignedDuration::ZERO {
            return Err(Error::InvalidConfiguration(
                "metadata_valid_duration must not be negative".to_string(),
            ));
        }

        let valid_until = Some(now.checked_add(valid_duration).map_err(|_| {
            Error::InvalidConfiguration("metadata validUntil overflows timestamp range".to_string())
        })?);

        let acs_url = non_empty_trimmed(self.acs_url.as_deref())
            .ok_or(Error::MissingAcsUrl)?
            .to_string();
        let entity_id = self.configured_entity_id().map(str::to_owned);

        let mut key_descriptors = Vec::new();
        if let Some(cert) = &self.certificate {
            let mut certificates = Vec::new();
            certificates.push(general_purpose::STANDARD.encode(cert.der_data()));
            if let Some(intermediates) = &self.intermediates {
                for intermediate in intermediates {
                    certificates.push(general_purpose::STANDARD.encode(intermediate.der_data()));
                }
            }
            key_descriptors.push(KeyDescriptor {
                encryption_methods: None,
                key_use: Some("signing".to_string()),
                key_info: KeyInfo {
                    id: None,
                    x509_data: Some(X509Data {
                        certificates: certificates.clone(),
                    }),
                },
            });
            key_descriptors.push(KeyDescriptor {
                key_use: Some("encryption".to_string()),
                key_info: KeyInfo {
                    id: None,
                    x509_data: Some(X509Data { certificates }),
                },
                encryption_methods: Some(
                    SUPPORTED_ENCRYPTION_METHODS
                        .iter()
                        .map(|algorithm| EncryptionMethod {
                            algorithm: (*algorithm).to_string(),
                        })
                        .collect(),
                ),
            });
        }

        let single_logout_services = non_empty_trimmed(self.slo_url.as_deref()).map(|slo_url| {
            vec![Endpoint {
                binding: HTTP_POST_BINDING.to_string(),
                location: slo_url.to_string(),
                response_location: Some(slo_url.to_string()),
            }]
        });

        let sso_sp_descriptor = SpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_string()),
            key_descriptors: (!key_descriptors.is_empty()).then_some(key_descriptors),
            valid_until,
            single_logout_services,
            authn_requests_signed: Some(self.authn_requests_signed),
            want_assertions_signed: Some(self.want_assertions_signed),
            assertion_consumer_services: vec![IndexedEndpoint {
                binding: HTTP_POST_BINDING.to_string(),
                location: acs_url,
                ..IndexedEndpoint::default()
            }],
            ..SpSsoDescriptor::default()
        };

        Ok(EntityDescriptor {
            entity_id,
            valid_until,
            sp_sso_descriptors: Some(vec![sso_sp_descriptor]),
            contact_person: self
                .contact_person
                .as_ref()
                .map(|contact_person| vec![contact_person.clone()]),
            ..EntityDescriptor::default()
        })
    }

    pub(super) fn configured_entity_id(&self) -> Option<&str> {
        non_empty_trimmed(self.entity_id.as_deref())
            .or_else(|| non_empty_trimmed(self.metadata_url.as_deref()))
    }

    fn name_id_format(&self) -> Option<String> {
        self.authn_name_id_format.as_ref().map(|v| {
            if v.is_empty() {
                NameIdFormat::TransientNameIDFormat.value().to_string()
            } else {
                v.clone()
            }
        })
    }

    pub fn sso_binding_location(&self, binding: &str) -> Option<String> {
        self.idp_metadata
            .sso_binding_location(binding)
            .map(str::to_owned)
    }

    pub fn slo_binding_location(&self, binding: &str) -> Option<String> {
        self.idp_metadata
            .slo_binding_location(binding)
            .map(str::to_owned)
    }

    /// Returns all signing-capable X.509 certificates from unexpired SAML 2.0
    /// `IDPSSODescriptor`s at the current system timestamp.
    pub fn idp_signing_certs(&self) -> Result<Vec<CertificateDer>, Error> {
        self.idp_signing_certs_at(Timestamp::now())
    }

    /// Returns all signing-capable X.509 certificates from unexpired SAML 2.0
    /// `IDPSSODescriptor`s at `now`.
    ///
    /// Returns [`Error::MetadataExpired`] when the outer `EntityDescriptor` is expired
    /// at `now`, or when at least one SAML 2.0 `IDPSSODescriptor` is present and all of
    /// them are expired at `now`. Expired sibling descriptors are skipped when at least
    /// one valid SAML 2.0 `IDPSSODescriptor` remains.
    pub fn idp_signing_certs_at(&self, now: Timestamp) -> Result<Vec<CertificateDer>, Error> {
        let mut result = Vec::new();
        for idp_sso_descriptor in self.active_idp_sso_descriptors_at(now)? {
            for key_descriptor in &idp_sso_descriptor.key_descriptors {
                if key_descriptor.is_signing() {
                    result.extend(parse_certificates(key_descriptor)?);
                }
            }
        }
        Ok(result)
    }

    fn active_idp_sso_descriptors_at(
        &self,
        now: Timestamp,
    ) -> Result<Vec<&IdpSsoDescriptor>, Error> {
        if let Some(valid_until) = self.idp_metadata.valid_until {
            if valid_until <= now {
                return Err(Error::MetadataExpired {
                    time: format_timestamp_secs(valid_until),
                });
            }
        }

        let mut active = Vec::new();
        let mut latest_expired: Option<Timestamp> = None;
        for descriptor in self
            .idp_metadata
            .idp_sso_descriptors
            .iter()
            .flatten()
            .filter(|d| supports_saml2_protocol(d.protocol_support_enumeration.as_deref()))
        {
            match descriptor.valid_until {
                Some(valid_until) if valid_until <= now => {
                    latest_expired =
                        Some(latest_expired.map_or(valid_until, |prev| prev.max(valid_until)));
                }
                _ => active.push(descriptor),
            }
        }

        if active.is_empty() {
            if let Some(valid_until) = latest_expired {
                return Err(Error::MetadataExpired {
                    time: format_timestamp_secs(valid_until),
                });
            }
        }

        Ok(active)
    }

    pub fn make_authentication_request(&self, idp_url: &str) -> Result<AuthnRequest, Error> {
        self.make_authentication_request_at(idp_url, Timestamp::now())
    }

    pub fn make_authentication_request_at(
        &self,
        idp_url: &str,
        now: Timestamp,
    ) -> Result<AuthnRequest, Error> {
        let entity_id = self.configured_entity_id().map(str::to_owned);
        let id = crypto::gen_saml_request_id()?;

        Ok(AuthnRequest {
            assertion_consumer_service_url: self.acs_url.clone(),
            destination: Some(idp_url.to_string()),
            protocol_binding: Some(HTTP_POST_BINDING.to_string()),
            id,
            issue_instant: now,
            version: "2.0".to_string(),
            issuer: entity_id.map(|value| Issuer {
                format: Some(NAMEID_FORMAT_ENTITY.to_string()),
                value: Some(value),
                ..Issuer::default()
            }),
            name_id_policy: self.name_id_format().map(|format| NameIdPolicy {
                allow_create: Some(true),
                format: Some(format),
                ..NameIdPolicy::default()
            }),
            force_authn: Some(self.force_authn),
            ..AuthnRequest::default()
        })
    }
}

fn parse_certificates(key_descriptor: &KeyDescriptor) -> Result<Vec<CertificateDer>, Error> {
    key_descriptor
        .key_info
        .x509_data
        .as_ref()
        .map(|data| {
            data.certificates
                .iter()
                .map(|cert| crypto::decode_x509_cert(cert).map_err(|_| Error::FailedToParseCert))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}
