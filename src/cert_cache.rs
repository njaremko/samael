//! Pre-decoded metadata signing certificate cache with expiration filtering and
//! stable global index mapping.

use std::ops::Range;

use jiff::Timestamp;
use samael_core::traits::supports_saml2_protocol;
use samael_crypto::{Certificate, CryptoError};
use samael_metadata::{EntityDescriptor, KeyDescriptor};

/// Maximum number of signing-capable `<ds:X509Certificate>` entries examined across all
/// SAML 2.0 role descriptors in a single metadata `EntityDescriptor`.
///
/// Entries are counted before per-descriptor deduplication and CA filtering; exceeding this
/// limit fails eagerly during `ServiceProvider` or `SpMetadata` construction.
pub const MAX_METADATA_SIGNING_CERTS: usize = 128;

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

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use hegel::TestCase;
    use hegel::generators as gs;
    use jiff::{SignedDuration, Timestamp};
    use samael_core::key_info::{KeyInfo, X509Data};
    use samael_core::ns::SAML_PROTOCOL_NS;
    use samael_core::traits::supports_saml2_protocol;
    use samael_crypto::{Certificate, CryptoError};
    use samael_metadata::KeyDescriptor;

    use super::{MAX_METADATA_SIGNING_CERTS, MetadataCertCache};

    struct CertFixture {
        cert: Certificate,
        b64: String,
        is_ca: bool,
    }

    fn fixtures() -> &'static [CertFixture; 4] {
        static FIXTURES: OnceLock<[CertFixture; 4]> = OnceLock::new();
        FIXTURES.get_or_init(|| {
            let load = |cert: Certificate| CertFixture {
                b64: cert.to_base64(),
                is_ca: cert.is_ca(),
                cert,
            };
            [
                load(
                    Certificate::from_der(
                        include_bytes!("../test_vectors/idp_cert.der").as_slice(),
                    )
                    .unwrap(),
                ),
                load(
                    Certificate::from_der(include_bytes!("../test_vectors/ec_cert.der").as_slice())
                        .unwrap(),
                ),
                load(
                    Certificate::from_der(include_bytes!("../test_vectors/sp_cert.der").as_slice())
                        .unwrap(),
                ),
                load(Certificate::from_pem(include_bytes!("../test_vectors/cert.pem")).unwrap()),
            ]
        })
    }

    fn make_key_descriptor(key_use: Option<&str>, groups: Vec<Vec<String>>) -> KeyDescriptor {
        KeyDescriptor {
            key_use: key_use.map(str::to_owned),
            key_info: KeyInfo {
                id: None,
                x509_data: groups
                    .into_iter()
                    .map(|certificates| X509Data { certificates })
                    .collect(),
            },
            encryption_methods: Vec::new(),
        }
    }

    fn push_boundary_timestamps(out: &mut Vec<Timestamp>, ts: Timestamp) {
        let one_sec = SignedDuration::from_secs(1);
        if let Ok(prev) = ts.checked_sub(one_sec) {
            out.push(prev);
        }
        out.push(ts);
        if let Ok(next) = ts.checked_add(one_sec) {
            out.push(next);
        }
    }

    #[hegel::test(test_cases = 48)]
    fn metadata_cert_cache_matches_reference_oracle(tc: TestCase) {
        const PROTOCOLS: &[Option<&str>] = &[
            None,
            Some(SAML_PROTOCOL_NS),
            Some("urn:other"),
            Some("urn:other urn:oasis:names:tc:SAML:2.0:protocol"),
        ];
        const KEY_USES: &[Option<&str>] =
            &[None, Some("signing"), Some("encryption"), Some("other")];

        let fix = fixtures();
        let mut valid_until_pool: Vec<Option<Timestamp>> = vec![
            None,
            Some("2026-06-01T00:00:00Z".parse::<Timestamp>().unwrap()),
        ];
        for f in fix {
            valid_until_pool.push(Some(f.cert.not_before()));
            valid_until_pool.push(Some(f.cert.not_after()));
        }

        let entity_valid_until = tc.draw(gs::sampled_from(valid_until_pool.as_slice()));
        let role_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));

        let mut roles: Vec<(Option<&'static str>, Option<Timestamp>, Vec<KeyDescriptor>)> =
            Vec::with_capacity(role_count);
        for _ in 0..role_count {
            let proto = tc.draw(gs::sampled_from(PROTOCOLS));
            let valid_until = tc.draw(gs::sampled_from(valid_until_pool.as_slice()));
            let kd_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
            let mut kds = Vec::with_capacity(kd_count);
            for _ in 0..kd_count {
                let key_use = tc.draw(gs::sampled_from(KEY_USES));
                let x509_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));
                let mut groups = Vec::with_capacity(x509_count);
                for _ in 0..x509_count {
                    let indices = tc.draw(
                        gs::vecs(gs::integers::<usize>().min_value(0).max_value(3)).max_size(4),
                    );
                    groups.push(indices.into_iter().map(|i| fix[i].b64.clone()).collect());
                }
                kds.push(make_key_descriptor(key_use, groups));
            }
            roles.push((proto, valid_until, kds));
        }

        let result = MetadataCertCache::from_descriptors(
            entity_valid_until,
            roles
                .iter()
                .map(|(proto, vu, kds)| (*proto, *vu, kds.as_slice())),
        );

        type OracleRole = (Option<Timestamp>, Vec<(usize, Certificate)>);

        let mut raw_seen = 0usize;
        let mut expected_all: Vec<Certificate> = Vec::new();
        let mut expected_roles: Vec<OracleRole> = Vec::new();
        let mut exceeded = false;

        for (proto, vu, kds) in &roles {
            if !supports_saml2_protocol(*proto) {
                continue;
            }
            let mut role_certs: Vec<Certificate> = Vec::new();
            for kd in kds {
                if !kd.is_signing() {
                    continue;
                }
                let mut kd_all: Vec<&CertFixture> = Vec::new();
                for x509 in &kd.key_info.x509_data {
                    for b64 in &x509.certificates {
                        raw_seen += 1;
                        if raw_seen > MAX_METADATA_SIGNING_CERTS {
                            exceeded = true;
                            break;
                        }
                        let entry = fix.iter().find(|f| &f.b64 == b64).unwrap();
                        kd_all.push(entry);
                    }
                    if exceeded {
                        break;
                    }
                }
                if exceeded {
                    break;
                }
                let drop_ca = kd_all.iter().any(|f| !f.is_ca) && kd_all.iter().any(|f| f.is_ca);
                let mut kd_added: Vec<Certificate> = Vec::new();
                for entry in kd_all {
                    if !role_certs.contains(&entry.cert) && !kd_added.contains(&entry.cert) {
                        kd_added.push(entry.cert.clone());
                    }
                }
                if drop_ca {
                    kd_added.retain(|c| !c.is_ca());
                }
                role_certs.extend(kd_added);
            }
            if exceeded {
                break;
            }
            let start = expected_all.len();
            expected_all.extend(role_certs.iter().cloned());
            let indexed = role_certs
                .into_iter()
                .enumerate()
                .map(|(offset, cert)| (start + offset, cert))
                .collect();
            expected_roles.push((*vu, indexed));
        }

        if exceeded {
            assert!(matches!(
                result,
                Err(CryptoError::TooManyCertificates {
                    actual,
                    max,
                }) if actual == MAX_METADATA_SIGNING_CERTS + 1 && max == MAX_METADATA_SIGNING_CERTS
            ));
            return;
        }

        let cache = result.expect("within MAX_METADATA_SIGNING_CERTS");
        assert_eq!(cache.all_certs, expected_all);

        let mut now_pool: Vec<Timestamp> =
            vec!["2026-06-01T00:00:00Z".parse::<Timestamp>().unwrap()];
        for f in fix {
            push_boundary_timestamps(&mut now_pool, f.cert.not_before());
            push_boundary_timestamps(&mut now_pool, f.cert.not_after());
        }
        if let Some(vu) = entity_valid_until {
            push_boundary_timestamps(&mut now_pool, vu);
        }
        for (_, vu, _) in &roles {
            if let Some(vu) = vu {
                push_boundary_timestamps(&mut now_pool, *vu);
            }
        }

        let now = tc.draw(gs::sampled_from(now_pool.as_slice()));
        let enforce_validity = tc.draw(gs::booleans());

        let actual = cache.active_at(now, enforce_validity);
        let expected: Result<Vec<(usize, Certificate)>, Timestamp> = (|| {
            if let Some(vu) = entity_valid_until
                && vu <= now
            {
                return Err(vu);
            }
            let mut saw_active = false;
            let mut latest_expired: Option<Timestamp> = None;
            let mut out = Vec::new();
            for (vu, indexed) in &expected_roles {
                if let Some(vu) = vu
                    && *vu <= now
                {
                    latest_expired = Some(latest_expired.map_or(*vu, |prev| prev.max(*vu)));
                    continue;
                }
                saw_active = true;
                for (idx, cert) in indexed {
                    if !enforce_validity || (cert.not_before() <= now && now <= cert.not_after()) {
                        out.push((*idx, cert.clone()));
                    }
                }
            }
            if !saw_active && let Some(vu) = latest_expired {
                return Err(vu);
            }
            Ok(out)
        })();

        match (actual, expected) {
            (Ok(active), Ok(exp)) => {
                let slice = active.as_slice();
                assert_eq!(active.is_empty(), exp.is_empty());
                assert_eq!(slice.len(), exp.len());
                for (local, (exp_idx, exp_cert)) in exp.iter().enumerate() {
                    assert_eq!(&slice[local], exp_cert);
                    let global = active.global_index(local);
                    assert_eq!(global, *exp_idx);
                    assert_eq!(cache.get(global), Some(exp_cert));
                }
            }
            (Err(a), Err(e)) => assert_eq!(a, e),
            (a, e) => panic!("active_at mismatch: got {a:?}, expected {e:?}"),
        }
    }

    #[hegel::test(test_cases = 32)]
    fn metadata_cert_cache_enforces_max_certs_cap(tc: TestCase) {
        let fix = fixtures();
        let role_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
        let mut roles: Vec<(&'static str, Vec<KeyDescriptor>)> = (0..role_count)
            .map(|_| {
                (
                    SAML_PROTOCOL_NS,
                    vec![make_key_descriptor(Some("signing"), vec![Vec::new()])],
                )
            })
            .collect();

        // Non-signing and non-SAML2 entries must not count toward MAX_METADATA_SIGNING_CERTS.
        let ignored_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
        let ignored_certs = vec![fix[0].b64.clone(); ignored_count];
        if !ignored_certs.is_empty() {
            roles[0].1.push(make_key_descriptor(
                Some("encryption"),
                vec![ignored_certs.clone()],
            ));
            roles.push((
                "urn:other",
                vec![make_key_descriptor(None, vec![ignored_certs])],
            ));
        }

        let choices = tc.draw(
            gs::binary()
                .min_size(MAX_METADATA_SIGNING_CERTS + 1)
                .max_size(MAX_METADATA_SIGNING_CERTS + 1),
        );
        let push_signing = |roles: &mut [(&'static str, Vec<KeyDescriptor>)], choice: u8| {
            let role_idx = usize::from(choice >> 2) % role_count;
            let cert_idx = usize::from(choice & 0b11);
            roles[role_idx].1[0].key_info.x509_data[0]
                .certificates
                .push(fix[cert_idx].b64.clone());
        };

        for &choice in &choices[..MAX_METADATA_SIGNING_CERTS] {
            push_signing(&mut roles, choice);
        }
        assert!(
            MetadataCertCache::from_descriptors(
                None,
                roles
                    .iter()
                    .map(|(proto, kds)| (Some(*proto), None, kds.as_slice())),
            )
            .is_ok()
        );

        push_signing(&mut roles, choices[MAX_METADATA_SIGNING_CERTS]);
        let err = MetadataCertCache::from_descriptors(
            None,
            roles
                .iter()
                .map(|(proto, kds)| (Some(*proto), None, kds.as_slice())),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CryptoError::TooManyCertificates {
                actual: 129,
                max: 128,
            }
        ));
    }
}
