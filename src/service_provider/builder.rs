use super::ServiceProvider;
use crate::crypto::{CertificateDer, SignaturePolicy};
use crate::metadata::{ContactPerson, EntityDescriptor};
use jiff::SignedDuration;
use openssl::pkey::{PKey, Private};

/// Builder for constructing a [`ServiceProvider`] starting from [`ServiceProvider::default`].
#[derive(Clone, Default)]
pub struct ServiceProviderBuilder {
    inner: ServiceProvider,
}

impl ServiceProviderBuilder {
    /// Creates a new builder initialized with [`ServiceProvider::default`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes the builder and returns the configured [`ServiceProvider`].
    pub fn build(self) -> ServiceProvider {
        self.inner
    }

    pub fn entity_id(mut self, value: impl Into<String>) -> Self {
        self.inner.entity_id = Some(value.into());
        self
    }

    pub fn key(mut self, value: impl Into<Option<PKey<Private>>>) -> Self {
        self.inner.key = value.into();
        self
    }

    pub fn certificate(mut self, value: impl Into<Option<CertificateDer>>) -> Self {
        self.inner.certificate = value.into();
        self
    }

    pub fn intermediates(mut self, value: impl Into<Option<Vec<CertificateDer>>>) -> Self {
        self.inner.intermediates = value.into();
        self
    }

    pub fn metadata_url(mut self, value: impl Into<String>) -> Self {
        self.inner.metadata_url = Some(value.into());
        self
    }

    pub fn acs_url(mut self, value: impl Into<String>) -> Self {
        self.inner.acs_url = Some(value.into());
        self
    }

    pub fn slo_url(mut self, value: impl Into<String>) -> Self {
        self.inner.slo_url = Some(value.into());
        self
    }

    pub fn idp_metadata(mut self, value: EntityDescriptor) -> Self {
        self.inner.idp_metadata = value;
        self
    }

    pub fn authn_name_id_format(mut self, value: impl Into<String>) -> Self {
        self.inner.authn_name_id_format = Some(value.into());
        self
    }

    pub fn metadata_valid_duration(mut self, value: impl Into<Option<SignedDuration>>) -> Self {
        self.inner.metadata_valid_duration = value.into();
        self
    }

    pub fn force_authn(mut self, value: bool) -> Self {
        self.inner.force_authn = value;
        self
    }

    pub fn allow_idp_initiated(mut self, value: bool) -> Self {
        self.inner.allow_idp_initiated = value;
        self
    }

    pub fn allow_rsa_1_5(mut self, value: bool) -> Self {
        self.inner.allow_rsa_1_5 = value;
        self
    }

    pub fn allow_unsigned_cbc(mut self, value: bool) -> Self {
        self.inner.allow_unsigned_cbc = value;
        self
    }

    pub fn authn_requests_signed(mut self, value: bool) -> Self {
        self.inner.authn_requests_signed = value;
        self
    }

    pub fn want_assertions_signed(mut self, value: bool) -> Self {
        self.inner.want_assertions_signed = value;
        self
    }

    pub fn contact_person(mut self, value: impl Into<Option<ContactPerson>>) -> Self {
        self.inner.contact_person = value.into();
        self
    }

    pub fn max_issue_delay(mut self, value: SignedDuration) -> Self {
        self.inner.max_issue_delay = value;
        self
    }

    pub fn max_clock_skew(mut self, value: SignedDuration) -> Self {
        self.inner.max_clock_skew = value;
        self
    }

    pub fn signature_policy(mut self, value: SignaturePolicy) -> Self {
        self.inner.signature_policy = value;
        self
    }
}
