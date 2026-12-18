//! Pre-decoded metadata signing certificate cache with expiration filtering and
//! stable global index mapping.

use std::ops::Range;

use jiff::Timestamp;
use samael_core::traits::supports_saml2_protocol;
use samael_crypto::{Certificate, CryptoError};
use samael_metadata::{EntityDescriptor, KeyDescriptor};

/// Maximum number of signing-capable `<ds:X509Certificate>` entries examined across all
/// SAML 2.0 role descriptors in a single metadata `EntityDescriptor`.
pub(crate) const MAX_METADATA_SIGNING_CERTS: usize = 128;

/// Invokes `on_active` for every descriptor item whose `valid_until` is either `None` or
/// strictly greater than `now`.
///
/// Returns `Err(valid_until)` if `entity_valid_until <= now`, or if no descriptor was active
/// and at least one descriptor was expired (reporting the latest expired `valid_until`).
pub(crate) fn for_each_active_descriptor<T>(
    entity_valid_until: Option<Timestamp>,
    now: Timestamp,
    iter: impl IntoIterator<Item = (Option<Timestamp>, T)>,
    mut on_active: impl FnMut(T),
) -> Result<(), Timestamp> {
    if let Some(valid_until) = entity_valid_until
        && valid_until <= now
    {
        return Err(valid_until);
    }

    let mut active = false;
    let mut latest_expired: Option<Timestamp> = None;

    for (valid_until, item) in iter {
        if let Some(valid_until) = valid_until
            && valid_until <= now
        {
            latest_expired = Some(latest_expired.map_or(valid_until, |prev| prev.max(valid_until)));
            continue;
        }
        active = true;
        on_active(item);
    }

    if !active && let Some(valid_until) = latest_expired {
        return Err(valid_until);
    }

    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct DescriptorCertRange {
    pub(crate) valid_until: Option<Timestamp>,
    pub(crate) range: Range<usize>,
}

/// Pre-decoded signing-capable X.509 certificates from a metadata `EntityDescriptor`,
/// indexed by their original document order across SAML 2.0 role descriptors.
#[derive(Clone, Debug)]
pub(crate) struct MetadataCertCache {
    entity_valid_until: Option<Timestamp>,
    descriptors: Vec<DescriptorCertRange>,
    all_certs: Vec<Certificate>,
}

/// Active (unexpired) signing certificates selected from a [`MetadataCertCache`],
/// preserving stable mapping back to indices in `all_certs`.
#[derive(Debug)]
pub(crate) enum ActiveCerts<'a> {
    Contiguous {
        slice: &'a [Certificate],
        offset: usize,
    },
    Filtered {
        certs: Vec<Certificate>,
        indices: Vec<usize>,
    },
}

impl ActiveCerts<'_> {
    pub(crate) fn as_slice(&self) -> &[Certificate] {
        match self {
            Self::Contiguous { slice, .. } => slice,
            Self::Filtered { certs, .. } => certs,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    pub(crate) fn global_index(&self, local: usize) -> usize {
        match self {
            Self::Contiguous { offset, .. } => *offset + local,
            Self::Filtered { indices, .. } => indices[local],
        }
    }

    pub(crate) fn into_vec(self) -> Vec<Certificate> {
        match self {
            Self::Contiguous { slice, .. } => slice.to_vec(),
            Self::Filtered { certs, .. } => certs,
        }
    }

    pub(crate) fn cert_with_global_index(&self, local: usize) -> (usize, Certificate) {
        (self.global_index(local), self.as_slice()[local].clone())
    }
}

fn is_cert_valid_at(cert: &Certificate, now: Timestamp) -> bool {
    cert.not_before() <= now && now <= cert.not_after()
}

enum ActiveSpan {
    Empty,
    Single(Range<usize>),
    Multiple(usize),
}

impl MetadataCertCache {
    #[cfg(feature = "sp")]
    pub(crate) fn from_idp_metadata(entity: &EntityDescriptor) -> Result<Self, CryptoError> {
        Self::from_descriptors(
            entity.valid_until,
            entity.idp_sso_descriptors.iter().map(|desc| {
                (
                    desc.protocol_support_enumeration.as_deref(),
                    desc.valid_until,
                    desc.key_descriptors.as_slice(),
                )
            }),
        )
    }

    #[cfg(feature = "idp")]
    pub(crate) fn from_sp_metadata(entity: &EntityDescriptor) -> Result<Self, CryptoError> {
        Self::from_descriptors(
            entity.valid_until,
            entity.sp_sso_descriptors.iter().map(|desc| {
                (
                    desc.protocol_support_enumeration.as_deref(),
                    desc.valid_until,
                    desc.key_descriptors.as_slice(),
                )
            }),
        )
    }

    fn from_descriptors<'a>(
        entity_valid_until: Option<Timestamp>,
        iter: impl Iterator<Item = (Option<&'a str>, Option<Timestamp>, &'a [KeyDescriptor])>,
    ) -> Result<Self, CryptoError> {
        let mut descriptors = Vec::new();
        let mut all_certs = Vec::new();
        let mut seen_certs = 0usize;

        for (protocol_enum, valid_until, key_descriptors) in iter {
            if !supports_saml2_protocol(protocol_enum) {
                continue;
            }
            let start = all_certs.len();
            for kd in key_descriptors {
                if !kd.is_signing() {
                    continue;
                }
                let kd_start = all_certs.len();
                let mut has_leaf = false;
                let mut has_ca = false;
                for cert_b64 in kd
                    .key_info
                    .x509_data
                    .iter()
                    .flat_map(|x509_data| x509_data.certificates.iter())
                {
                    seen_certs += 1;
                    if seen_certs > MAX_METADATA_SIGNING_CERTS {
                        return Err(CryptoError::TooManyCertificates {
                            actual: seen_certs,
                            max: MAX_METADATA_SIGNING_CERTS,
                        });
                    }
                    let cert = Certificate::from_base64(cert_b64)?;
                    if cert.is_ca() {
                        has_ca = true;
                    } else {
                        has_leaf = true;
                    }
                    if !all_certs[start..].contains(&cert) {
                        all_certs.push(cert);
                    }
                }
                if has_leaf && has_ca {
                    let mut write = kd_start;
                    for read in kd_start..all_certs.len() {
                        if !all_certs[read].is_ca() {
                            if write != read {
                                all_certs.swap(write, read);
                            }
                            write += 1;
                        }
                    }
                    all_certs.truncate(write);
                }
            }
            let end = all_certs.len();
            descriptors.push(DescriptorCertRange {
                valid_until,
                range: start..end,
            });
        }

        Ok(Self {
            entity_valid_until,
            descriptors,
            all_certs,
        })
    }

    #[cfg(feature = "idp")]
    pub(crate) fn has_descriptors(&self) -> bool {
        !self.descriptors.is_empty()
    }

    #[cfg(feature = "sp")]
    pub(crate) fn total_certs(&self) -> usize {
        self.all_certs.len()
    }

    pub(crate) fn get(&self, index: usize) -> Option<&Certificate> {
        self.all_certs.get(index)
    }

    fn active_span_at(&self, now: Timestamp) -> Result<ActiveSpan, Timestamp> {
        let mut span = ActiveSpan::Empty;
        let mut active_cert_count = 0usize;

        for_each_active_descriptor(
            self.entity_valid_until,
            now,
            self.descriptors.iter().map(|desc| (desc.valid_until, desc)),
            |desc| {
                if desc.range.is_empty() {
                    return;
                }
                active_cert_count += desc.range.len();
                match &mut span {
                    ActiveSpan::Empty => span = ActiveSpan::Single(desc.range.clone()),
                    ActiveSpan::Single(current) if current.end == desc.range.start => {
                        current.end = desc.range.end;
                    }
                    ActiveSpan::Single(_) => span = ActiveSpan::Multiple(active_cert_count),
                    ActiveSpan::Multiple(count) => *count = active_cert_count,
                }
            },
        )?;

        Ok(span)
    }

    /// Returns `Err(valid_until)` if `entity_valid_until <= now`, or if `has_descriptors()` is true
    /// and all SAML 2.0 descriptors are expired (`<= now`, reporting the latest `valid_until`).
    #[cfg(feature = "idp")]
    pub(crate) fn validate_not_expired_at(&self, now: Timestamp) -> Result<(), Timestamp> {
        self.active_span_at(now).map(|_| ())
    }

    /// Returns `Err(valid_until)` if `entity_valid_until <= now`, or if `has_descriptors()` is true
    /// and all SAML 2.0 descriptors are expired (`<= now`, reporting the latest `valid_until`).
    ///
    /// When `enforce_validity` is `true`, only certificates satisfying
    /// `not_before() <= now && now <= not_after()` are included, preserving stable global indices.
    pub(crate) fn active_at(
        &self,
        now: Timestamp,
        enforce_validity: bool,
    ) -> Result<ActiveCerts<'_>, Timestamp> {
        match self.active_span_at(now)? {
            ActiveSpan::Empty => Ok(ActiveCerts::Contiguous {
                slice: &[],
                offset: 0,
            }),
            ActiveSpan::Single(range) => {
                let offset = range.start;
                let slice = &self.all_certs[range.clone()];
                if !enforce_validity || slice.iter().all(|cert| is_cert_valid_at(cert, now)) {
                    return Ok(ActiveCerts::Contiguous { slice, offset });
                }
                let mut certs = Vec::with_capacity(slice.len());
                let mut indices = Vec::with_capacity(slice.len());
                for idx in range {
                    let cert = &self.all_certs[idx];
                    if is_cert_valid_at(cert, now) {
                        certs.push(cert.clone());
                        indices.push(idx);
                    }
                }
                Ok(ActiveCerts::Filtered { certs, indices })
            }
            ActiveSpan::Multiple(count) => {
                let mut certs = Vec::with_capacity(count);
                let mut indices = Vec::with_capacity(count);
                for_each_active_descriptor(
                    self.entity_valid_until,
                    now,
                    self.descriptors.iter().map(|desc| (desc.valid_until, desc)),
                    |desc| {
                        for idx in desc.range.clone() {
                            let cert = &self.all_certs[idx];
                            if !enforce_validity || is_cert_valid_at(cert, now) {
                                certs.push(cert.clone());
                                indices.push(idx);
                            }
                        }
                    },
                )?;
                Ok(ActiveCerts::Filtered { certs, indices })
            }
        }
    }
}
