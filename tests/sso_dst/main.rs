//! FDB-inspired deterministic SAML 2.0 / SSO simulation test suite (`sso_dst`).

mod attacker;
#[path = "../common/mod.rs"]
mod common;
mod fixtures;
mod hegel_dst;
mod oracle;
mod sim;
mod world;

use std::collections::{BTreeMap, BTreeSet};

use samael::crypto::{
    Certificate, CertificateParams, ContentEncryptionAlgorithm, CryptoError, DigestAlgorithm,
    KeySpec, KeyTransportParams, PrivateKey, SignatureAlgorithm, SignaturePolicy,
    SigningCredentials, UrlVerifierError, XMLENC_RSA_OAEP_MGF1P,
    decrypt_assertion_key_info_with_rng, decrypt_assertion_value_bytes_with_rng,
    gen_saml_request_id_with_rng, sign_url_with_alg_policy_and_rng, sign_xml_with_rng,
    verify_and_extract_signed,
};
use samael::idp::{
    AuthnResponseParams, DEFAULT_AUTHN_CONTEXT_CLASS_REF, Error as IdpError, IdentityProvider,
    ResponseAttribute, ResponseSigning, SpMetadata, UnverifiedAuthnRequest,
};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{
    EntityDescriptor, HTTP_POST_BINDING, KeyDescriptor, MAX_ROLE_DESCRIPTORS_PER_ENTITY,
    NameIdFormat, SpSsoDescriptor,
};
use samael::ns::{
    REMD_NAMESPACE, SAML_ASSERTION_NS, SAML_METADATA_NS, SAML_PROTOCOL_NS, SAML_STATUS_SUCCESS,
    SUBJECT_CONFIRMATION_METHOD_BEARER, TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N, XML_DSIG_NS,
};
use samael::schema::{
    Assertion, AuthnRequest, MAX_ENCRYPTED_KEYS, MAX_SUBJECT_CONFIRMATIONS, Response,
};
use samael::service_provider::{
    AuthnRequestBindingExt as _, ConfigError, DecryptionConfig, Error as SpError, ExpectedRequest,
    ServiceProvider,
};
use samael::signature::Signature;
use samael::timing::{TimingPolicy, truncate_millis};
use samael::traits::{ParseError, ToXml as _, ToXmlDocument as _};
use samael::{SignedDuration, Timestamp};

use crate::attacker::ResponseAttackKind;
use crate::fixtures::{
    EncOpts, KeyBank, KeyWrapSpec, ResponseBuildOpts, ResponseMode, build_encrypted_key_with_rng,
    build_idp_entity_descriptor, build_response_at_with_rng, encrypt_content_with_rng,
    make_sig_template, wrap_encrypted_assertion, wrap_in_entities_descriptor,
};
use crate::oracle::{
    DeliveryOrigin, IdpAcceptContext, IssuedAssertion, IssuedRequest, Oracle, SpAcceptContext,
};
use crate::sim::{
    EPOCH_MS, FaultSchedule, FaultyEntropy, Probe, Probes, SimRng, StreamTag, ts_from_ms,
};
use crate::world::{FaultProfile, RunConfig, SeedReport, SimWorld, take_last_repro_context};

fn parse_u64_env(name: &str) -> Option<u64> {
    let raw = std::env::var(name).ok()?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(
            u64::from_str_radix(hex, 16)
                .unwrap_or_else(|e| panic!("invalid hex {name}={raw:?}: {e}")),
        )
    } else {
        Some(
            trimmed
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("invalid {name}={raw:?}: {e}")),
        )
    }
}

fn parse_usize_env(name: &str, default: usize) -> usize {
    parse_u64_env(name).map_or(default, |v| {
        usize::try_from(v).unwrap_or_else(|e| panic!("{name}={v} exceeds usize: {e}"))
    })
}

fn run_seed_capture(cfg: RunConfig) -> Result<SeedReport, String> {
    let caught = std::panic::catch_unwind(|| SimWorld::run(cfg));
    match caught {
        Ok(Ok(report)) => {
            let never = report.probes.never_violations();
            if !never.is_empty() {
                let ctx = take_last_repro_context();
                return Err(ctx.format_failure(&format!("Never probe violations: {never:?}")));
            }
            Ok(report)
        }
        Ok(Err(msg)) => {
            let ctx = take_last_repro_context();
            Err(ctx.format_failure(&msg))
        }
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_owned()
            };
            let ctx = take_last_repro_context();
            Err(ctx.format_failure(&format!("panic: {msg}")))
        }
    }
}

fn run_seed_or_panic(cfg: RunConfig) -> SeedReport {
    run_seed_capture(cfg).unwrap_or_else(|formatted| panic!("{formatted}"))
}

/// Runs `seeds` independent seeds (`0..seeds`) in parallel and merges probes in canonical seed
/// order, reporting the lowest-numbered failing seed if any fails.
fn run_campaign(seeds: usize, steps: usize) -> Probes {
    let make_cfg = |seed: u64| RunConfig {
        seed,
        steps,
        profile_override: None,
        force_disable_buggify: false,
        require_all_honest_succeed: false,
    };
    if seeds <= 1 {
        let mut totals = Probes::default();
        if seeds == 1 {
            totals.merge(&run_seed_or_panic(make_cfg(0)).probes);
        }
        return totals;
    }

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, 8)
        .min(seeds);
    if workers == 1 {
        let mut totals = Probes::default();
        for seed in 0..seeds as u64 {
            totals.merge(&run_seed_or_panic(make_cfg(seed)).probes);
        }
        return totals;
    }

    let mut per_worker: Vec<Vec<(u64, Result<SeedReport, String>)>> = vec![Vec::new(); workers];
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for (worker_idx, out) in per_worker.iter_mut().enumerate() {
            handles.push(scope.spawn(move || {
                let mut seed = worker_idx;
                while seed < seeds {
                    let s = seed as u64;
                    out.push((s, run_seed_capture(make_cfg(s))));
                    seed += workers;
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .expect("campaign worker thread panicked unexpectedly");
        }
    });

    let mut ordered: BTreeMap<u64, Result<SeedReport, String>> = BTreeMap::new();
    for chunk in per_worker {
        for (seed, res) in chunk {
            let _ = ordered.insert(seed, res);
        }
    }
    let mut totals = Probes::default();
    for (_, res) in ordered {
        let report = res.unwrap_or_else(|formatted| panic!("{formatted}"));
        totals.merge(&report.probes);
    }
    totals
}

macro_rules! pin_seed {
    ($name:ident, $seed:expr, $steps:expr) => {
        #[test]
        fn $name() {
            let _ = run_seed_or_panic(RunConfig {
                seed: $seed,
                steps: $steps,
                profile_override: None,
                force_disable_buggify: false,
                require_all_honest_succeed: false,
            });
        }
    };
}

pin_seed!(sso_dst_seed_0, 0, 96);

#[test]
fn sso_dst_campaign() {
    let steps = parse_usize_env("SAMAEL_DST_STEPS", 96);
    if let Some(seed) = parse_u64_env("SAMAEL_DST_SEED") {
        let _ = run_seed_or_panic(RunConfig {
            seed,
            steps,
            profile_override: None,
            force_disable_buggify: false,
            require_all_honest_succeed: false,
        });
        return;
    }

    let seeds = parse_usize_env("SAMAEL_DST_SEEDS", 24);
    let totals = run_campaign(seeds, steps);

    let unhit = totals.unhit_sometimes();
    if !unhit.is_empty() {
        panic!(
            "sso_dst_campaign ({seeds} seeds x {steps} steps) missed {}/{} Sometimes probes:\n{unhit:#?}",
            unhit.len(),
            Probe::ALL_SOMETIMES.len()
        );
    }
    eprintln!(
        "sso_dst_campaign: {seeds} seeds x {steps} steps, all {}/{} Sometimes probes hit",
        Probe::ALL_SOMETIMES.len(),
        Probe::ALL_SOMETIMES.len()
    );
    if std::env::var_os("SAMAEL_DST_DUMP_PROBES").is_some() {
        for (probe, count) in totals.map() {
            eprintln!("  {probe:?}: {count}");
        }
    }
}

#[test]
fn sso_dst_determinism() {
    // Pick 6 seeds spanning all 6 fault profiles (including RSA+EC+XML-Enc+faults+attacker).
    for seed in [0u64, 1, 2, 3, 4, 5] {
        let cfg = RunConfig {
            seed,
            steps: 48,
            profile_override: None,
            force_disable_buggify: false,
            require_all_honest_succeed: false,
        };
        let r1 = run_seed_or_panic(cfg);
        let r2 = run_seed_or_panic(cfg);
        assert_eq!(
            r1.transcript_hash, r2.transcript_hash,
            "nondeterministic transcript hash for seed {seed}"
        );
        assert_eq!(
            r1.probes.map(),
            r2.probes.map(),
            "nondeterministic probe counts for seed {seed}"
        );
    }
}

#[test]
fn sso_dst_clean_baseline() {
    for seed in [10u64, 20] {
        let report = run_seed_or_panic(RunConfig {
            seed,
            steps: 48,
            profile_override: Some(FaultProfile::Clean),
            force_disable_buggify: true,
            require_all_honest_succeed: true,
        });
        assert!(
            report.honest_attempted > 0,
            "clean baseline seed {seed} attempted 0 honest flows"
        );
        assert_eq!(
            report.honest_accepted, report.honest_attempted,
            "clean baseline seed {seed} dropped honest flows"
        );
    }
}

fn der_read_tlv(buf: &[u8], offset: usize) -> (u8, usize, usize) {
    let tag = buf[offset];
    let first = buf[offset + 1];
    if first & 0x80 == 0 {
        let len = usize::from(first);
        let start = offset + 2;
        (tag, start, start + len)
    } else {
        let n = usize::from(first & 0x7f);
        assert!((1..=4).contains(&n), "unsupported DER length width {n}");
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(buf[offset + 2 + i]);
        }
        let start = offset + 2 + n;
        (tag, start, start + len)
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn replace_x509_validity(cert_der: &[u8], not_before: &[u8], not_after: &[u8]) -> Vec<u8> {
    let (cert_tag, cert_start, cert_end) = der_read_tlv(cert_der, 0);
    assert_eq!(cert_tag, 0x30);
    let (tbs_tag, tbs_start, tbs_end) = der_read_tlv(cert_der, cert_start);
    assert_eq!(tbs_tag, 0x30);
    let mut cur = tbs_start;
    let (first_tag, _, first_end) = der_read_tlv(cert_der, cur);
    if first_tag == 0xa0 {
        cur = first_end;
    }
    for _ in 0..3 {
        let (_, _, next) = der_read_tlv(cert_der, cur);
        cur = next;
    }
    let (val_tag, _, val_end) = der_read_tlv(cert_der, cur);
    assert_eq!(val_tag, 0x30);

    let mut new_val_body = Vec::with_capacity(not_before.len() + not_after.len());
    new_val_body.extend_from_slice(not_before);
    new_val_body.extend_from_slice(not_after);
    let new_val = der_wrap(0x30, &new_val_body);

    let mut new_tbs_body = Vec::new();
    new_tbs_body.extend_from_slice(&cert_der[tbs_start..cur]);
    new_tbs_body.extend_from_slice(&new_val);
    new_tbs_body.extend_from_slice(&cert_der[val_end..tbs_end]);
    let new_tbs = der_wrap(0x30, &new_tbs_body);

    let mut new_cert_body = Vec::new();
    new_cert_body.extend_from_slice(&new_tbs);
    new_cert_body.extend_from_slice(&cert_der[tbs_end..cert_end]);
    der_wrap(0x30, &new_cert_body)
}

fn sign_raw_assertion_in_response(
    idp: &IdentityProvider,
    creds: &SigningCredentials,
    issue_instant: Timestamp,
    not_before: Option<Timestamp>,
    not_on_or_after: Timestamp,
    rng: &mut SimRng,
) -> String {
    let initial_validity = not_on_or_after
        .duration_since(issue_instant)
        .clamp(SignedDuration::from_secs(1), SignedDuration::from_secs(60));
    let mut template = idp
        .build_response_template_at_with_rng(
            &AuthnResponseParams::new(
                "https://idp.example",
                "https://sp.example",
                "https://sp.example/acs",
                "alice@example.com",
            )
            .validity(initial_validity),
            issue_instant,
            rng,
        )
        .expect("template");
    let assertion: &mut Assertion = template.assertion.as_mut().expect("assertion");
    assertion.issue_instant = issue_instant;
    let cond = assertion.conditions.as_mut().expect("conditions");
    cond.not_before = not_before;
    cond.not_on_or_after = Some(not_on_or_after);
    assertion
        .subject
        .as_mut()
        .expect("subject")
        .subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .expect("scd")
        .not_on_or_after = Some(not_on_or_after);
    template.signature = Some(Signature::template_with_encoded_cert(
        &template.id,
        creds.certificate_mime_base64().to_owned(),
        creds.default_signature_algorithm(),
        creds.default_signature_algorithm().digest(),
    ));
    let unsigned = template.to_xml_document().expect("to_xml");
    sign_xml_with_rng(
        &unsigned,
        creds.private_key(),
        &SignaturePolicy::default(),
        rng,
    )
    .expect("sign_xml")
}

#[test]
fn sso_dst_boundary_timestamps() {
    let mut rng = SimRng::seed_from_u64(0xB000_0001);
    let keys = KeyBank::new(0xB000_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let base = ts_from_ms(EPOCH_MS);
    let skew = SignedDuration::from_secs(10);
    let delay = SignedDuration::from_secs(20);
    let idp = IdentityProvider::new(ec.creds.clone());

    let make_sp = |ed, enforce_cert: bool| {
        ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
            .max_clock_skew(skew)
            .max_issue_delay(delay)
            .enforce_certificate_validity(enforce_cert)
            .build_with_idp(ed)
            .expect("build SP")
    };

    // 1. Metadata `validUntil` {-1ms, 0, +1ms}.
    let vu = base.checked_add(SignedDuration::from_secs(60)).expect("vu");
    let ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone()]],
        Some(vu),
        Some(vu.checked_add(SignedDuration::from_secs(600)).expect("dvu")),
    );
    let sp = make_sp(ed, false);
    assert!(
        sp.idp_signing_certs_at(
            vu.checked_sub(SignedDuration::from_millis(1))
                .expect("-1ms")
        )
        .is_ok()
    );
    assert!(matches!(
        sp.idp_signing_certs_at(vu),
        Err(SpError::MetadataExpired { .. })
    ));
    assert!(matches!(
        sp.idp_signing_certs_at(
            vu.checked_add(SignedDuration::from_millis(1))
                .expect("+1ms")
        ),
        Err(SpError::MetadataExpired { .. })
    ));

    // 2. `EntitiesDescriptor` tighter outer `validUntil`.
    let inner_vu = base
        .checked_add(SignedDuration::from_secs(600))
        .expect("inner");
    let outer_vu = base
        .checked_add(SignedDuration::from_secs(30))
        .expect("outer");
    let raw_ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone()]],
        Some(inner_vu),
        Some(inner_vu),
    );
    let agg = wrap_in_entities_descriptor(vec![raw_ed], Some(outer_vu));
    let (leaf, eff) = agg.iter().next().expect("leaf");
    assert_eq!(eff, Some(outer_vu));
    let sp_agg = make_sp(leaf.with_effective_valid_until(eff), false);
    assert!(
        sp_agg
            .idp_signing_certs_at(
                outer_vu
                    .checked_sub(SignedDuration::from_millis(1))
                    .expect("-1ms")
            )
            .is_ok()
    );
    assert!(matches!(
        sp_agg.idp_signing_certs_at(outer_vu),
        Err(SpError::MetadataExpired { .. })
    ));

    // 3. `NotOnOrAfter + skew` {-1ms, 0, +1ms} (with wide IssueInstant so only NotOnOrAfter fires).
    let long_ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone()]],
        None,
        None,
    );
    let sp_wide_delay = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .max_clock_skew(skew)
        .max_issue_delay(SignedDuration::from_secs(3600))
        .build_with_idp(long_ed.clone())
        .expect("sp");
    let noa = base
        .checked_add(SignedDuration::from_secs(100))
        .expect("noa");
    let xml = sign_raw_assertion_in_response(&idp, &ec.creds, base, Some(base), noa, &mut rng);
    let deadline = noa.checked_add(skew).expect("deadline");
    assert!(
        sp_wide_delay
            .parse_xml_response_at(
                &xml,
                ExpectedRequest::IdpInitiated,
                deadline
                    .checked_sub(SignedDuration::from_millis(1))
                    .expect("-1ms"),
            )
            .is_ok()
    );
    assert!(
        sp_wide_delay
            .parse_xml_response_at(&xml, ExpectedRequest::IdpInitiated, deadline)
            .is_err()
    );
    assert!(
        sp_wide_delay
            .parse_xml_response_at(
                &xml,
                ExpectedRequest::IdpInitiated,
                deadline
                    .checked_add(SignedDuration::from_millis(1))
                    .expect("+1ms"),
            )
            .is_err()
    );

    // 4. `NotBefore - skew` {-1ms, 0}.
    let nb = base.checked_add(SignedDuration::from_secs(50)).expect("nb");
    let noa_nb = base
        .checked_add(SignedDuration::from_secs(500))
        .expect("noa_nb");
    let sp_nb = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .max_clock_skew(skew)
        .max_issue_delay(SignedDuration::from_secs(3600))
        .build_with_idp(long_ed.clone())
        .expect("sp_nb");
    let xml_nb = sign_raw_assertion_in_response(&idp, &ec.creds, base, Some(nb), noa_nb, &mut rng);
    let earliest = nb.checked_sub(skew).expect("earliest");
    assert!(matches!(
        sp_nb.parse_xml_response_at(
            &xml_nb,
            ExpectedRequest::IdpInitiated,
            earliest
                .checked_sub(SignedDuration::from_millis(1))
                .expect("-1ms"),
        ),
        Err(SpError::AssertionConditionNotYetValid { .. })
    ));
    assert!(
        sp_nb
            .parse_xml_response_at(&xml_nb, ExpectedRequest::IdpInitiated, earliest)
            .is_ok()
    );

    // 5. `IssueInstant` edges: `now = issue - skew - 1ms` (InFuture), `issue - skew` (ok),
    //    `issue + delay + skew` (ok), `issue + delay + skew + 1ms` (Expired).
    let sp_ii = make_sp(long_ed, false);
    let xml_ii = sign_raw_assertion_in_response(
        &idp,
        &ec.creds,
        base,
        Some(base.checked_sub(SignedDuration::from_secs(60)).expect("nb")),
        base.checked_add(SignedDuration::from_secs(600))
            .expect("noa"),
        &mut rng,
    );
    assert!(matches!(
        sp_ii.parse_xml_response_at(
            &xml_ii,
            ExpectedRequest::IdpInitiated,
            base.checked_sub(skew)
                .expect("s")
                .checked_sub(SignedDuration::from_millis(1))
                .expect("-1ms"),
        ),
        Err(SpError::ResponseIssuedInFuture { .. })
    ));
    assert!(
        sp_ii
            .parse_xml_response_at(
                &xml_ii,
                ExpectedRequest::IdpInitiated,
                base.checked_sub(skew).expect("s"),
            )
            .is_ok()
    );
    let max_valid = base
        .checked_add(delay)
        .expect("d")
        .checked_add(skew)
        .expect("s");
    assert!(
        sp_ii
            .parse_xml_response_at(&xml_ii, ExpectedRequest::IdpInitiated, max_valid)
            .is_ok()
    );
    assert!(matches!(
        sp_ii.parse_xml_response_at(
            &xml_ii,
            ExpectedRequest::IdpInitiated,
            max_valid
                .checked_add(SignedDuration::from_millis(1))
                .expect("+1ms"),
        ),
        Err(SpError::ResponseExpired { .. })
    ));

    // 6. X.509 `notBefore`/`notAfter` {-1s, 0, +1s} floored to whole seconds.
    let subsec_start = Timestamp::new(base.as_second(), 789_123_456).expect("subsec");
    let cert = Certificate::self_signed_at_with_rng(
        &ec.private_key,
        &CertificateParams::new("boundary.example", 1),
        subsec_start,
        &mut rng,
    )
    .expect("self_signed");
    let floored = Timestamp::new(base.as_second(), 0).expect("floored");
    assert_eq!(cert.not_before(), floored);
    let cert_ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![cert.clone()]],
        None,
        None,
    );
    let sp_cert = make_sp(cert_ed, true);
    assert!(
        sp_cert
            .idp_signing_certs_at(
                floored
                    .checked_sub(SignedDuration::from_secs(1))
                    .expect("-1s")
            )
            .is_err()
    );
    assert!(sp_cert.idp_signing_certs_at(floored).is_ok());
    assert!(
        sp_cert
            .idp_signing_certs_at(
                floored
                    .checked_add(SignedDuration::from_secs(1))
                    .expect("+1s")
            )
            .is_ok()
    );
    let na = cert.not_after();
    assert!(
        sp_cert
            .idp_signing_certs_at(na.checked_sub(SignedDuration::from_secs(1)).expect("-1s"))
            .is_ok()
    );
    assert!(sp_cert.idp_signing_certs_at(na).is_ok());
    assert!(
        sp_cert
            .idp_signing_certs_at(na.checked_add(SignedDuration::from_secs(1)).expect("+1s"))
            .is_err()
    );

    // 7. `truncate_millis` sub-ms vs exact ms.
    let with_subms = Timestamp::new(base.as_second(), 123_456_789).expect("ts");
    let exact_ms = Timestamp::new(base.as_second(), 123_000_000).expect("ms");
    assert_eq!(truncate_millis(with_subms), exact_ms);
    assert_eq!(truncate_millis(exact_ms), exact_ms);

    // 8. `Timestamp::MAX` overflow saturation on `NotOnOrAfter + skew` and `replay_until`.
    let near_max = Timestamp::MAX
        .checked_sub(SignedDuration::from_secs(1))
        .expect("near_max");
    let xml_max = sign_raw_assertion_in_response(
        &idp,
        &ec.creds,
        near_max
            .checked_sub(SignedDuration::from_secs(5))
            .expect("ii"),
        None,
        near_max,
        &mut rng,
    );
    let sp_max = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .max_clock_skew(SignedDuration::from_secs(60))
        .max_issue_delay(SignedDuration::from_secs(60))
        .build_with_idp(build_idp_entity_descriptor(
            "https://idp.example",
            "https://idp.example/post",
            "https://idp.example/redirect",
            &[vec![ec.cert.clone()]],
            None,
            None,
        ))
        .expect("sp_max");
    let va_max = sp_max
        .parse_xml_response_at(
            &xml_max,
            ExpectedRequest::IdpInitiated,
            Timestamp::MAX
                .checked_sub(SignedDuration::from_millis(1))
                .expect("max-1ms"),
        )
        .expect("near Timestamp::MAX valid before MAX");
    assert_eq!(va_max.replay_until(), Timestamp::MAX);
    assert!(
        sp_max
            .parse_xml_response_at(&xml_max, ExpectedRequest::IdpInitiated, Timestamp::MAX)
            .is_err(),
        "saturated expiry == Timestamp::MAX must expire at Timestamp::MAX"
    );

    // 9. Non-UTC `IssueInstant` / `NotOnOrAfter` formats rejected in signed `Response` and `AuthnRequest`.
    let base_str = format!("{base}");
    let base_stem = base_str.strip_suffix('Z').expect("UTC Z suffix");
    let noa_str = format!(
        "{}",
        base.checked_add(SignedDuration::from_secs(600))
            .expect("noa")
    );
    let noa_stem = noa_str.strip_suffix('Z').expect("UTC Z suffix");
    let (sig_tmpl, _) = make_sig_template("_ts_resp", &ec.creds, false, false);
    let sig_xml = sig_tmpl.to_xml().expect("sig xml");
    let build_ts_resp = |resp_ii: &str, cond_noa: &str, rng: &mut SimRng| -> String {
        let raw = format!(
            r#"<saml2p:Response xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:saml2="{SAML_ASSERTION_NS}" ID="_ts_resp" Version="2.0" IssueInstant="{resp_ii}" Destination="https://sp.example/acs"><saml2:Issuer>https://idp.example</saml2:Issuer>{sig_xml}<saml2p:Status><saml2p:StatusCode Value="{SAML_STATUS_SUCCESS}"/></saml2p:Status><saml2:Assertion ID="_ts_a" Version="2.0" IssueInstant="{base_str}"><saml2:Issuer>https://idp.example</saml2:Issuer><saml2:Subject><saml2:NameID>alice@example.com</saml2:NameID><saml2:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml2:SubjectConfirmationData NotOnOrAfter="{noa_str}" Recipient="https://sp.example/acs"/></saml2:SubjectConfirmation></saml2:Subject><saml2:Conditions NotOnOrAfter="{cond_noa}"><saml2:AudienceRestriction><saml2:Audience>https://sp.example</saml2:Audience></saml2:AudienceRestriction></saml2:Conditions><saml2:AuthnStatement AuthnInstant="{base_str}"><saml2:AuthnContext><saml2:AuthnContextClassRef>{DEFAULT_AUTHN_CONTEXT_CLASS_REF}</saml2:AuthnContextClassRef></saml2:AuthnContext></saml2:AuthnStatement></saml2:Assertion></saml2p:Response>"#
        );
        sign_xml_with_rng(&raw, &ec.private_key, &SignaturePolicy::default(), rng)
            .expect("sign timestamp response")
    };
    let ok_ts_resp = build_ts_resp(&base_str, &noa_str, &mut rng);
    assert!(
        sp_ii
            .parse_xml_response_at(&ok_ts_resp, ExpectedRequest::IdpInitiated, base)
            .is_ok(),
        "valid UTC response baseline must succeed"
    );
    for bad_suffix in ["+00:00", "+02:00", "-05:00", "z", ",123Z"] {
        let bad_ii = format!("{base_stem}{bad_suffix}");
        let bad_noa = format!("{noa_stem}{bad_suffix}");
        let signed_bad_ii = build_ts_resp(&bad_ii, &noa_str, &mut rng);
        assert!(
            matches!(
                sp_ii.parse_xml_response_at(&signed_bad_ii, ExpectedRequest::IdpInitiated, base),
                Err(SpError::ParseSamlResponse(_))
            ),
            "expected Response IssueInstant rejection for {bad_ii}"
        );
        let signed_bad_noa = build_ts_resp(&base_str, &bad_noa, &mut rng);
        assert!(
            matches!(
                sp_ii.parse_xml_response_at(&signed_bad_noa, ExpectedRequest::IdpInitiated, base),
                Err(SpError::ParseSamlResponse(_))
            ),
            "expected Response NotOnOrAfter rejection for {bad_noa}"
        );
        let bad_req = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:saml2="{SAML_ASSERTION_NS}" ID="_ts_req" Version="2.0" IssueInstant="{bad_ii}"><saml2:Issuer>https://sp.example</saml2:Issuer></saml2p:AuthnRequest>"#
        );
        assert!(
            bad_req.parse::<AuthnRequest>().is_err(),
            "expected AuthnRequest parse rejection for {bad_ii}"
        );
        assert!(
            UnverifiedAuthnRequest::from_xml(&bad_req).is_err(),
            "expected UnverifiedAuthnRequest rejection for {bad_ii}"
        );
    }

    // 10. Inverted X.509 `notBefore > notAfter` (normal UTCTime and both clamped above `Timestamp::MAX`).
    let t_early = der_wrap(0x17, b"260601120000Z");
    let t_late = der_wrap(0x17, b"260602120000Z");
    assert!(
        Certificate::from_der(replace_x509_validity(ec.cert.as_der(), &t_early, &t_late)).is_ok(),
        "valid patched X.509 DER control must parse"
    );
    assert!(matches!(
        Certificate::from_der(replace_x509_validity(ec.cert.as_der(), &t_late, &t_early)),
        Err(CryptoError::InvalidCertificate {
            reason: "certificate notBefore is after notAfter",
        })
    ));
    let t_inf = der_wrap(0x18, b"99991231235959Z");
    let t_after_max = der_wrap(0x18, b"99991231120000Z");
    assert!(matches!(
        Certificate::from_der(replace_x509_validity(
            ec.cert.as_der(),
            &t_inf,
            &t_after_max
        )),
        Err(CryptoError::InvalidCertificate {
            reason: "certificate notBefore is after notAfter",
        })
    ));
}

fn sweep_entropy<T, E, F, Check>(
    label: &str,
    allow_ok_on_single_fault: bool,
    mut op: F,
    check_err: Check,
) where
    F: FnMut(&mut FaultyEntropy) -> Result<T, E>,
    Check: Fn(&E) -> bool,
    E: std::fmt::Debug,
{
    let mut healthy = FaultyEntropy::new(
        SimRng::seed_from_u64(0xE000_0001),
        SimRng::seed_from_u64(0xF000_0001),
        FaultSchedule::Healthy,
    );
    if let Err(err) = op(&mut healthy) {
        panic!("entropy sweep {label}: healthy baseline failed: {err:?}");
    }
    let baseline_calls = healthy.calls();
    assert!(
        baseline_calls > 0,
        "entropy sweep {label}: expected at least 1 RNG call"
    );

    for (mode_name, is_from) in [("FailOnCall", false), ("FailFromCall", true)] {
        for n in 1..=baseline_calls + 2 {
            let sched = if is_from {
                FaultSchedule::FailFromCall(n)
            } else {
                FaultSchedule::FailOnCall(n)
            };
            let mut rng = FaultyEntropy::new(
                SimRng::seed_from_u64(0xE000_0001),
                SimRng::seed_from_u64(0xF000_0001),
                sched,
            );
            let res = op(&mut rng);
            if rng.failures_injected() == 0 {
                assert!(
                    res.is_ok(),
                    "entropy sweep {label} {mode_name}({n}): no fault injected yet failed: {:?}",
                    res.err()
                );
                break;
            }
            match res {
                Err(err) => {
                    assert!(
                        check_err(&err),
                        "entropy sweep {label} {mode_name}({n}): unexpected error variant {err:?}"
                    );
                }
                Ok(_) => {
                    assert!(
                        !is_from && allow_ok_on_single_fault,
                        "entropy sweep {label} {mode_name}({n}): succeeded despite {} injected fault(s)",
                        rng.failures_injected()
                    );
                }
            }
        }
    }
}

#[test]
fn sso_dst_entropy_fault_sweep() {
    let keys = KeyBank::new(0xE111_0000);
    let rsa = keys.get(keys.rsa2048_1);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let now = ts_from_ms(EPOCH_MS);
    let policy = SignaturePolicy::default();

    // 1. gen_saml_request_id_with_rng
    sweep_entropy(
        "gen_saml_request_id_with_rng",
        false,
        gen_saml_request_id_with_rng,
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );

    // 2. PrivateKey::generate_with_rng (EC P-256)
    sweep_entropy(
        "PrivateKey::generate_with_rng(EcP256)",
        false,
        |rng| PrivateKey::generate_with_rng(KeySpec::EcP256, rng),
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );

    // 3. Certificate::self_signed_at_with_rng (RSA & EC)
    let cert_params = CertificateParams::new("sweep.example", 30);
    sweep_entropy(
        "Certificate::self_signed_at_with_rng(RSA)",
        false,
        |rng| Certificate::self_signed_at_with_rng(&rsa.private_key, &cert_params, now, rng),
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );
    sweep_entropy(
        "Certificate::self_signed_at_with_rng(EC)",
        false,
        |rng| Certificate::self_signed_at_with_rng(&ec.private_key, &cert_params, now, rng),
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );

    // 4. sign_xml_with_rng (RSA)
    let unsigned_xml = format!(
        r##"<Root ID="r1"><ds:Signature xmlns:ds="{XML_DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/><ds:SignatureMethod Algorithm="{sig}"/><ds:Reference URI="#r1"><ds:Transforms><ds:Transform Algorithm="{TRANSFORM_ENVELOPED}"/><ds:Transform Algorithm="{TRANSFORM_EXCL_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="{dig}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></Root>"##,
        sig = SignatureAlgorithm::RsaSha256.uri(),
        dig = SignatureAlgorithm::RsaSha256.digest().uri(),
    );
    sweep_entropy(
        "sign_xml_with_rng(RSA)",
        false,
        |rng| sign_xml_with_rng(&unsigned_xml, &rsa.private_key, &policy, rng),
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );

    // 5. sign_url_with_alg_policy_and_rng (RSA)
    sweep_entropy(
        "sign_url_with_alg_policy_and_rng(RSA)",
        false,
        |rng| {
            sign_url_with_alg_policy_and_rng(
                "https://idp.example/sso?SAMLRequest=abc&RelayState=st",
                &rsa.private_key,
                SignatureAlgorithm::RsaSha256,
                &policy,
                rng,
            )
        },
        |e| {
            matches!(
                e,
                UrlVerifierError::Crypto(CryptoError::RandomGenerationFailed(_))
            )
        },
    );

    // 6. make_authn_request_at_with_rng
    let ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![rsa.cert.clone()]],
        None,
        None,
    );
    let sp = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .decryption(DecryptionConfig::new(rsa.private_key.clone()).expect("dec"))
        .build_with_idp(ed)
        .expect("sp");
    sweep_entropy(
        "make_authn_request_at_with_rng",
        false,
        |rng| sp.make_authn_request_at_with_rng("https://idp.example/post", now, rng),
        |e| matches!(e, SpError::Crypto(CryptoError::RandomGenerationFailed(_))),
    );

    // 7. sign_authn_response_at_with_rng (RSA, single and dual signing)
    let idp = IdentityProvider::new(rsa.creds.clone()).with_signature_policy(policy.clone());
    let resp_params = AuthnResponseParams::new(
        "https://idp.example",
        "https://sp.example",
        "https://sp.example/acs",
        "alice@example.com",
    );
    sweep_entropy(
        "sign_authn_response_at_with_rng(RSA, Response)",
        false,
        |rng| idp.sign_authn_response_at_with_rng(&resp_params, now, rng),
        |e| matches!(e, IdpError::Crypto(CryptoError::RandomGenerationFailed(_))),
    );
    let dual_params = resp_params.signing(ResponseSigning::ResponseAndAssertion);
    sweep_entropy(
        "sign_authn_response_at_with_rng(RSA, ResponseAndAssertion)",
        false,
        |rng| idp.sign_authn_response_at_with_rng(&dual_params, now, rng),
        |e| matches!(e, IdpError::Crypto(CryptoError::RandomGenerationFailed(_))),
    );

    // 8. decrypt_assertion_key_info_with_rng (plus direct empty/non-empty OAEPparams checks)
    let mut enc_rng = SimRng::derive(0xE111_0000, StreamTag::Encrypt, 0);
    let cek = [0x33u8; 16];
    let ek = crate::fixtures::build_encrypted_key_with_rng(
        rsa.rsa_pub.as_ref().expect("rsa pub"),
        KeyWrapSpec::OaepMgf1pDefaultSha1,
        &cek,
        &mut enc_rng,
    );
    let wrapped_b64 = ek.cipher_data.expect("cd").cipher_value.expect("cv").value;
    let kt_params = KeyTransportParams::new(XMLENC_RSA_OAEP_MGF1P);
    sweep_entropy(
        "decrypt_assertion_key_info_with_rng",
        false,
        |rng| decrypt_assertion_key_info_with_rng(&wrapped_b64, &kt_params, &rsa.private_key, rng),
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );
    let kt_empty_oaep = KeyTransportParams::new(XMLENC_RSA_OAEP_MGF1P).with_oaep_params(Some(""));
    assert_eq!(
        decrypt_assertion_key_info_with_rng(
            &wrapped_b64,
            &kt_empty_oaep,
            &rsa.private_key,
            &mut enc_rng
        )
        .expect("empty OAEPparams represents the empty OAEP label")
        .as_slice(),
        &cek
    );
    let kt_non_empty_oaep =
        KeyTransportParams::new(XMLENC_RSA_OAEP_MGF1P).with_oaep_params(Some("AA=="));
    assert!(matches!(
        decrypt_assertion_key_info_with_rng(
            &wrapped_b64,
            &kt_non_empty_oaep,
            &rsa.private_key,
            &mut enc_rng
        ),
        Err(CryptoError::DecryptionFailed)
    ));

    // 9. decrypt_assertion_value_bytes_with_rng
    let ct = encrypt_content_with_rng(
        ContentEncryptionAlgorithm::Aes128Gcm,
        &cek,
        b"plaintext-assertion",
        &mut enc_rng,
    );
    sweep_entropy(
        "decrypt_assertion_value_bytes_with_rng",
        false,
        |rng| {
            decrypt_assertion_value_bytes_with_rng(
                &ct,
                ContentEncryptionAlgorithm::Aes128Gcm,
                &cek,
                rng,
            )
        },
        |e| matches!(e, CryptoError::RandomGenerationFailed(_)),
    );

    // 10. parse_xml_response_at_with_rng (Case 1b RSA & Case 3 RSA)
    let mut sign_rng = SimRng::seed_from_u64(0xE222_0000);
    let build_mode = |mode: ResponseMode, erng: &mut SimRng, srng: &mut SimRng| {
        let mut opts = ResponseBuildOpts::new(mode, &rsa.creds);
        opts.enc = Some(EncOpts {
            target_pub: rsa.rsa_pub.as_ref().expect("rsa pub"),
            decoy_pubs: Vec::new(),
            sibling_mode: false,
            key_wrap: KeyWrapSpec::OaepMgf1pDefaultSha1,
            content_alg: ContentEncryptionAlgorithm::Aes128Gcm,
            used_fallback_key: false,
        });
        build_response_at_with_rng(&idp, &resp_params, &opts, now, &policy, erng, srng)
            .expect("build encrypted response")
            .xml
    };
    let case1b_xml = build_mode(ResponseMode::Case1b, &mut enc_rng, &mut sign_rng);
    sweep_entropy(
        "parse_xml_response_at_with_rng(Case1b)",
        true,
        |rng| {
            sp.parse_xml_response_at_with_rng(&case1b_xml, ExpectedRequest::IdpInitiated, now, rng)
        },
        |e| {
            matches!(
                e,
                SpError::Crypto(CryptoError::RandomGenerationFailed(_)) | SpError::DecryptionFailed
            )
        },
    );

    let case3_xml = build_mode(ResponseMode::Case3, &mut enc_rng, &mut sign_rng);
    sweep_entropy(
        "parse_xml_response_at_with_rng(Case3)",
        false,
        |rng| {
            sp.parse_xml_response_at_with_rng(&case3_xml, ExpectedRequest::IdpInitiated, now, rng)
        },
        |e| matches!(e, SpError::DecryptionFailed),
    );

    // Case 3 with 2 decryption keys (1 decoy + 1 real): FailOnCall may succeed if the real key
    // succeeds, or must fail strictly with opaque `SpError::DecryptionFailed`.
    let rsa2 = keys.get(keys.rsa2048_2);
    let sp2 = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .decryption(
            DecryptionConfig::new(rsa2.private_key.clone())
                .expect("dec")
                .with_fallback_key(rsa.private_key.clone())
                .expect("fallback"),
        )
        .build_with_idp(build_idp_entity_descriptor(
            "https://idp.example",
            "https://idp.example/post",
            "https://idp.example/redirect",
            &[vec![rsa.cert.clone()]],
            None,
            None,
        ))
        .expect("sp2");
    sweep_entropy(
        "parse_xml_response_at_with_rng(Case3, 2 keys)",
        true,
        |rng| {
            sp2.parse_xml_response_at_with_rng(&case3_xml, ExpectedRequest::IdpInitiated, now, rng)
        },
        |e| matches!(e, SpError::DecryptionFailed),
    );
}

#[test]
fn sso_dst_oracle_mutation_check() {
    let keys = KeyBank::new(0x0A00_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let other_ec = keys.get(keys.ec_p256_gen[1]);
    let now = ts_from_ms(EPOCH_MS);
    let idp = IdentityProvider::new(ec.creds.clone());
    let attrs = [ResponseAttribute::new("role", "engineer")];
    let params = AuthnResponseParams::new(
        "https://idp-0.example",
        "https://sp-0.example",
        "https://sp-0.example/acs",
        "alice@example.com",
    )
    .attributes(&attrs);
    let mut enc_rng = SimRng::seed_from_u64(1);
    let mut sign_rng = SimRng::seed_from_u64(2);
    let built = build_response_at_with_rng(
        &idp,
        &params,
        &ResponseBuildOpts::new(ResponseMode::Case1a, &ec.creds),
        now,
        &SignaturePolicy::default(),
        &mut enc_rng,
        &mut sign_rng,
    )
    .expect("build");

    let sp = ServiceProvider::builder("https://sp-0.example", "https://sp-0.example/acs")
        .build_with_idp(build_idp_entity_descriptor(
            "https://idp-0.example",
            "https://idp-0.example/post",
            "https://idp-0.example/redirect",
            &[vec![ec.cert.clone()]],
            None,
            None,
        ))
        .expect("sp");
    let va = sp
        .parse_xml_response_at(&built.xml, ExpectedRequest::IdpInitiated, now)
        .expect("valid assertion");

    let base_issued = || {
        let mut a = BTreeMap::new();
        let _ = a.insert("role".to_owned(), vec!["engineer".to_owned()]);
        IssuedAssertion {
            assertion_id: built.assertion_id.clone(),
            response_id: built.response_id.clone(),
            idp_idx: 0,
            target_sp_idx: 0,
            subject_name_id: "alice@example.com".to_owned(),
            attributes: a,
            in_response_to: None,
            mode: ResponseMode::Case1a,
            outer_cert: Some(ec.cert.clone()),
            inner_cert: None,
            not_on_or_after: built.not_on_or_after,
            used_rsa_1_5: false,
            used_cbc: false,
        }
    };

    let honest_origin = DeliveryOrigin::Honest {
        assertion_id: built.assertion_id.clone(),
    };

    let run_accept = |issued: IssuedAssertion,
                      pre_accept: bool,
                      origin: DeliveryOrigin,
                      expected_cert: Option<&Certificate>,
                      tweak: &dyn Fn(&mut SpAcceptContext<'_>)|
     -> (Result<(), String>, Probes) {
        let mut oracle = Oracle::new();
        let mut probes = Probes::default();
        oracle.record_assertion(issued);
        if pre_accept {
            let _ = oracle
                .accepted_assertions
                .insert((0, built.assertion_id.clone()), va.replay_until());
        }
        let mut ctx = SpAcceptContext {
            sp_idx: 0,
            idp_idx: 0,
            expected_idp_entity_id: "https://idp-0.example",
            expected_acs_url: "https://sp-0.example/acs",
            max_clock_skew: sp.timing_policy().max_clock_skew(),
            sp_now: now,
            origin: &origin,
            require_assertions_signed: false,
            allow_rsa_1_5: false,
            allow_unsigned_cbc: false,
            enforce_certificate_validity: false,
            effective_idp_valid_until: None,
            all_idp_descs_expired: false,
            sp_expected_idp_cert_at_index: expected_cert,
            ca_certs_dropped_from_metadata: &[],
        };
        tweak(&mut ctx);
        let res = oracle.check_sp_accept(&va, &ctx, &mut probes);
        (res, probes)
    };

    // Baseline passes.
    let (res, probes) = run_accept(
        base_issued(),
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_ok(), "baseline oracle accept failed: {res:?}");
    assert!(probes.never_violations().is_empty());

    // 1. Invalidating origin accepted.
    let (res, p) = run_accept(
        base_issued(),
        false,
        DeliveryOrigin::Invalidating {
            attack: ResponseAttackKind::FlipSignatureValueByte,
        },
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedInvalidating) == 1);

    // 2. Replay accepted.
    let (res, p) = run_accept(
        base_issued(),
        true,
        honest_origin.clone(),
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedReplay) == 1);

    // 3. Wrong SP accepted.
    let mut wrong_sp = base_issued();
    wrong_sp.target_sp_idx = 1;
    let (res, p) = run_accept(
        wrong_sp,
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedWrongSp) == 1);

    // 4. Wrong IdP accepted.
    let mut wrong_idp = base_issued();
    wrong_idp.idp_idx = 1;
    let (res, p) = run_accept(
        wrong_idp,
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedWrongIdp) == 1);

    // 5. Wrong user / attribute accepted (including comment-split identity).
    let mut wrong_user = base_issued();
    wrong_user.subject_name_id = "bob@example.com".to_owned();
    let (res, p) = run_accept(
        wrong_user,
        false,
        DeliveryOrigin::EquivMutated {
            assertion_id: built.assertion_id.clone(),
            attack: ResponseAttackKind::EquivCommentInNameId,
            effective_mode: None,
        },
        Some(&ec.cert),
        &|_| {},
    );
    assert!(
        res.is_err()
            && p.count(Probe::NeverAcceptedWrongUserOrAttr) == 1
            && p.count(Probe::NeverCommentSplitIdentity) == 1
    );

    let mut wrong_attr = base_issued();
    let _ = wrong_attr
        .attributes
        .insert("role".to_owned(), vec!["admin".to_owned()]);
    let (res, p) = run_accept(
        wrong_attr,
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedWrongUserOrAttr) == 1);

    // 6. Unsigned when require_assertions_signed = true.
    let (res, p) = run_accept(
        base_issued(),
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|c| {
            c.require_assertions_signed = true;
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedUnsignedWhenRequired) == 1);

    // 7. Unauthorized rsa-1_5.
    let mut rsa15 = base_issued();
    rsa15.used_rsa_1_5 = true;
    let (res, p) = run_accept(rsa15, false, honest_origin.clone(), Some(&ec.cert), &|_| {});
    assert!(res.is_err() && p.count(Probe::NeverAcceptedUnauthorizedRsa15) == 1);

    // 8. Unauthorized AES-CBC on unsigned outer response.
    let mut cbc = base_issued();
    cbc.mode = ResponseMode::Case3;
    cbc.used_cbc = true;
    let (res, p) = run_accept(cbc, false, honest_origin.clone(), Some(&ec.cert), &|_| {});
    assert!(res.is_err() && p.count(Probe::NeverAcceptedUnauthorizedCbc) == 1);

    // 9. Case 3 non-DecryptionFailed error leak.
    let oracle = Oracle::new();
    let mut p = Probes::default();
    let res = oracle.check_sp_reject(
        &SpError::SignatureValidation(CryptoError::InvalidSignature),
        true,
        &mut p,
    );
    assert!(res.is_err() && p.count(Probe::NeverCase3ErrorLeak) == 1);

    // 10. Expired metadata accepted.
    let (res, p) = run_accept(
        base_issued(),
        false,
        honest_origin.clone(),
        Some(&ec.cert),
        &|c| {
            c.effective_idp_valid_until = Some(now);
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedExpiredMetadata) == 1);

    // 11. Wrong signing_cert_index.
    let (res, p) = run_accept(
        base_issued(),
        false,
        honest_origin.clone(),
        Some(&other_ec.cert),
        &|_| {},
    );
    assert!(res.is_err() && p.count(Probe::NeverWrongSigningCertIndex) == 1);

    // 12. Expired cert accepted when enforced.
    let (res, p) = run_accept(base_issued(), false, honest_origin, Some(&ec.cert), &|c| {
        c.enforce_certificate_validity = true;
        c.sp_now = ec
            .cert
            .not_after()
            .checked_add(SignedDuration::from_secs(10))
            .expect("+10s");
    });
    assert!(res.is_err() && p.count(Probe::NeverAcceptedExpiredCertWhenEnforced) == 1);

    // 13. CA cert accepted when leaf present.
    let mut oracle_ca = Oracle::new();
    let mut p_ca = Probes::default();
    oracle_ca.record_assertion(base_issued());
    let dropped = [ec.cert.clone()];
    let origin_ca = DeliveryOrigin::Honest {
        assertion_id: built.assertion_id.clone(),
    };
    let res = oracle_ca.check_sp_accept(
        &va,
        &SpAcceptContext {
            sp_idx: 0,
            idp_idx: 0,
            expected_idp_entity_id: "https://idp-0.example",
            expected_acs_url: "https://sp-0.example/acs",
            max_clock_skew: sp.timing_policy().max_clock_skew(),
            sp_now: now,
            origin: &origin_ca,
            require_assertions_signed: false,
            allow_rsa_1_5: false,
            allow_unsigned_cbc: false,
            enforce_certificate_validity: false,
            effective_idp_valid_until: None,
            all_idp_descs_expired: false,
            sp_expected_idp_cert_at_index: Some(&ec.cert),
            ca_certs_dropped_from_metadata: &dropped,
        },
        &mut p_ca,
    );
    assert!(res.is_err() && p_ca.count(Probe::NeverAcceptedCaCertWhenLeafPresent) == 1);

    // 14. IdP oracle mutation checks covering every IdP `Never*` probe.
    let mut idp_oracle = Oracle::new();
    idp_oracle.record_request(
        "_req1".to_owned(),
        IssuedRequest {
            sp_idx: 0,
            idp_idx: 0,
            signed: true,
            acs_url: "https://sp-0.example/acs".to_owned(),
            signing_cert: Some(ec.cert.clone()),
        },
    );
    let mut registered = BTreeSet::new();
    let _ = registered.insert("https://sp-0.example/acs".to_owned());
    let make_idp_ctx = || IdpAcceptContext {
        idp_idx: 0,
        idp_now: now,
        is_invalidating_attack: false,
        debug_origin: "Honest",
        sp_idx: 0,
        expected_sp_entity_id: "https://sp-0.example",
        sp_entity_id: "https://sp-0.example",
        resolved_acs_url: "https://sp-0.example/acs",
        acs_binding: HTTP_POST_BINDING,
        request_id: "_req1",
        has_acs_index_and_url: false,
        has_acs_index_and_binding: false,
        sp_metadata_valid_until: None,
        sp_metadata_all_descs_expired: false,
        registered_acs_urls: &registered,
        was_signed_and_verified: true,
        enforce_certificate_validity: false,
        verified_signing_cert: Some(&ec.cert),
        signing_cert_index: Some(0),
        expected_cert_at_index: Some(&ec.cert),
        self_signed: false,
        ca_certs_dropped_from_sp_metadata: &[],
    };

    // Baseline signed IdP accept passes.
    let mut p_idp = Probes::default();
    let res = idp_oracle.check_idp_accept(&make_idp_ctx(), &mut p_idp);
    assert!(res.is_ok(), "baseline IdP oracle accept failed: {res:?}");
    assert!(p_idp.never_violations().is_empty());

    // Baseline unsigned IdP accept (signing_cert == None, signing_cert_index == None) passes.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.was_signed_and_verified = false;
    ctx.verified_signing_cert = None;
    ctx.signing_cert_index = None;
    ctx.expected_cert_at_index = None;
    assert!(idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_ok());
    assert!(p_idp.never_violations().is_empty());

    // Unsigned IdP accept reporting signing cert or index fails with NeverWrongSigningCertIndex.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.was_signed_and_verified = false;
    ctx.signing_cert_index = None;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverWrongSigningCertIndex) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.was_signed_and_verified = false;
    ctx.verified_signing_cert = None;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverWrongSigningCertIndex) == 1
    );

    // Baseline self-signed IdP accept (signing_cert_index == None) passes.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.self_signed = true;
    ctx.signing_cert_index = None;
    ctx.expected_cert_at_index = None;
    assert!(idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_ok());
    assert!(p_idp.never_violations().is_empty());

    // Invalid ACS URL (fragment), conflicting ACSIndex+ACSURL, and non-HTTP-POST binding.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.resolved_acs_url = "https://sp-0.example/acs#frag";
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedInvalidAcs) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.has_acs_index_and_url = true;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedInvalidAcs) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.acs_binding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedInvalidAcs) == 1
    );

    // Invalidating request accepted.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.is_invalidating_attack = true;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedInvalidatingRequest) == 1
    );

    // Expired SP metadata accepted.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.sp_metadata_valid_until = Some(now);
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverAcceptedExpiredMetadata) == 1
    );

    // Unknown request ID, mismatched sp_entity_id, missing verified cert, and wrong cert.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.request_id = "_unknown";
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedUnknownOrWrongSp) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.sp_entity_id = "https://sp-1.example";
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedUnknownOrWrongSp) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.verified_signing_cert = None;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedUnknownOrWrongSp) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.verified_signing_cert = Some(&other_ec.cert);
    ctx.expected_cert_at_index = Some(&other_ec.cert);
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedUnknownOrWrongSp) == 1
    );

    // Wrong signing_cert_index (missing index, mismatched cert, or Some on self-signed).
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.signing_cert_index = None;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverWrongSigningCertIndex) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.expected_cert_at_index = Some(&other_ec.cert);
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverWrongSigningCertIndex) == 1
    );

    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.self_signed = true;
    ctx.signing_cert_index = Some(0);
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverWrongSigningCertIndex) == 1
    );

    // Expired SP cert accepted when validity is enforced.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.enforce_certificate_validity = true;
    ctx.idp_now = ec
        .cert
        .not_after()
        .checked_add(SignedDuration::from_secs(10))
        .expect("+10s");
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverIdpAcceptedInvalidCertWhenEnforced) == 1
    );

    // Dropped CA cert accepted for SP request.
    let mut p_idp = Probes::default();
    let mut ctx = make_idp_ctx();
    ctx.ca_certs_dropped_from_sp_metadata = &dropped;
    assert!(
        idp_oracle.check_idp_accept(&ctx, &mut p_idp).is_err()
            && p_idp.count(Probe::NeverAcceptedCaCertWhenLeafPresent) == 1
    );

    // 15. SP accepted assertion whose issuer entity ID disagrees with bound IdP.
    let (res, p) = run_accept(
        base_issued(),
        false,
        DeliveryOrigin::Honest {
            assertion_id: built.assertion_id.clone(),
        },
        Some(&ec.cert),
        &|c| {
            c.expected_idp_entity_id = "https://idp-other.example";
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverAcceptedWrongIdp) == 1);

    // 16. SP accepted assertion at `replay_until` (or exceeding `replay_until` upper bound).
    let (res, p) = run_accept(
        base_issued(),
        false,
        DeliveryOrigin::Honest {
            assertion_id: built.assertion_id.clone(),
        },
        Some(&ec.cert),
        &|c| {
            c.sp_now = va.replay_until();
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverWrongVerifiedFlags) == 1);

    let (res, p) = run_accept(
        base_issued(),
        false,
        DeliveryOrigin::Honest {
            assertion_id: built.assertion_id.clone(),
        },
        Some(&ec.cert),
        &|c| {
            c.max_clock_skew = SignedDuration::from_secs(0);
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverWrongVerifiedFlags) == 1);

    let (res, p) = run_accept(
        base_issued(),
        false,
        DeliveryOrigin::Honest {
            assertion_id: built.assertion_id.clone(),
        },
        Some(&ec.cert),
        &|c| {
            c.max_clock_skew = SignedDuration::from_secs(3600);
        },
    );
    assert!(res.is_err() && p.count(Probe::NeverWrongVerifiedFlags) == 1);
}

#[test]
fn sso_dst_metadata_and_schema_limits() {
    let keys = KeyBank::new(0x1111_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);

    // 1. `MAX_METADATA_SIGNING_CERTS` (128 ok, 129 rejected) on IdP and SP metadata.
    assert_eq!(samael::MAX_METADATA_SIGNING_CERTS, 128);
    let sp_cfg = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .build_config()
        .expect("sp config");
    let idp_128 = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone(); samael::MAX_METADATA_SIGNING_CERTS]],
        None,
        None,
    );
    assert!(ServiceProvider::from_config(sp_cfg.clone(), idp_128).is_ok());

    let idp_129 = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![
            ec.cert.clone();
            samael::MAX_METADATA_SIGNING_CERTS + 1
        ]],
        None,
        None,
    );
    assert!(matches!(
        ServiceProvider::from_config(sp_cfg, idp_129),
        Err(ConfigError::TooManyIdpSigningCertificates {
            actual: 129,
            max: 128,
        })
    ));

    let make_sp_ed = |count: usize| EntityDescriptor {
        entity_id: "https://sp.example".to_owned(),
        sp_sso_descriptors: vec![SpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            key_descriptors: vec![KeyDescriptor {
                key_use: Some("signing".to_owned()),
                key_info: KeyInfo {
                    id: None,
                    x509_data: vec![X509Data {
                        certificates: vec![ec.cert.to_base64(); count],
                    }],
                },
                encryption_methods: Vec::new(),
            }],
            ..SpSsoDescriptor::default()
        }],
        ..EntityDescriptor::default()
    };
    assert!(SpMetadata::from_descriptor(make_sp_ed(samael::MAX_METADATA_SIGNING_CERTS)).is_ok());
    let sp_err = SpMetadata::from_descriptor(make_sp_ed(samael::MAX_METADATA_SIGNING_CERTS + 1))
        .expect_err("129 SP signing certs must be rejected");
    assert!(matches!(
        sp_err,
        IdpError::TooManyCertificates {
            actual: 129,
            max: 128,
        }
    ));
    assert_eq!(
        sp_err.to_string(),
        "contains 129 X.509 certificates, exceeding maximum 128"
    );

    // 2. `MAX_ROLE_DESCRIPTORS_PER_ENTITY` (64 ok, 65 rejected) for IDPSSODescriptor & SPSSODescriptor.
    assert_eq!(MAX_ROLE_DESCRIPTORS_PER_ENTITY, 64);
    for (tag, is_idp) in [("IDPSSODescriptor", true), ("SPSSODescriptor", false)] {
        let mut at_cap = format!(
            r#"<md:EntityDescriptor xmlns:md="{SAML_METADATA_NS}" entityID="https://entity.example">"#
        );
        for _ in 0..MAX_ROLE_DESCRIPTORS_PER_ENTITY {
            at_cap.push_str(&format!("<md:{tag}/>"));
        }
        at_cap.push_str("</md:EntityDescriptor>");
        let parsed: EntityDescriptor = at_cap
            .parse()
            .unwrap_or_else(|e| panic!("64 {tag} entries should parse: {e}"));
        let count = if is_idp {
            parsed.idp_sso_descriptors.len()
        } else {
            parsed.sp_sso_descriptors.len()
        };
        assert_eq!(count, MAX_ROLE_DESCRIPTORS_PER_ENTITY);

        let over_cap = at_cap.replacen(
            "</md:EntityDescriptor>",
            &format!("<md:{tag}/></md:EntityDescriptor>"),
            1,
        );
        assert!(
            matches!(
                over_cap.parse::<EntityDescriptor>(),
                Err(ParseError::Xml(_))
            ),
            "65 {tag} entries must be rejected"
        );
    }

    // 3. `MAX_SUBJECT_CONFIRMATIONS` (32 ok, 33 rejected).
    assert_eq!(MAX_SUBJECT_CONFIRMATIONS, 32);
    let build_sc_assertion = |count: usize| -> String {
        let mut xml = format!(
            r#"<saml2:Assertion xmlns:saml2="{SAML_ASSERTION_NS}" ID="_sc_lim" Version="2.0" IssueInstant="2026-06-01T12:00:00Z"><saml2:Issuer>https://idp.example</saml2:Issuer><saml2:Subject>"#
        );
        for _ in 0..count {
            xml.push_str(&format!(
                r#"<saml2:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"/>"#
            ));
        }
        xml.push_str("</saml2:Subject></saml2:Assertion>");
        xml
    };
    let ok_sc: Assertion = build_sc_assertion(MAX_SUBJECT_CONFIRMATIONS)
        .parse()
        .expect("32 SubjectConfirmations must parse");
    assert_eq!(
        ok_sc.subject.expect("subject").subject_confirmations.len(),
        MAX_SUBJECT_CONFIRMATIONS
    );
    assert!(matches!(
        build_sc_assertion(MAX_SUBJECT_CONFIRMATIONS + 1).parse::<Assertion>(),
        Err(ParseError::Xml(_))
    ));
}

#[test]
fn sso_dst_case3_split_encrypted_keys_opaque() {
    assert_eq!(MAX_ENCRYPTED_KEYS, 8);
    let keys = KeyBank::new(0x2222_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let dec = keys.get(keys.rsa2048_1);
    let dec_pub = dec.rsa_pub.as_ref().expect("rsa2048 pub");
    let now = ts_from_ms(EPOCH_MS);
    let policy = SignaturePolicy::default();
    let mut enc_rng = SimRng::seed_from_u64(0x2222_0002);
    let mut sign_rng = SimRng::seed_from_u64(0x2222_0003);

    let idp = IdentityProvider::new(ec.creds.clone());
    let params = AuthnResponseParams::new(
        "https://idp.example",
        "https://sp.example",
        "https://sp.example/acs",
        "alice@example.com",
    );
    let mut opts = ResponseBuildOpts::new(ResponseMode::Case3, &ec.creds);
    opts.enc = Some(EncOpts {
        target_pub: dec_pub,
        decoy_pubs: Vec::new(),
        sibling_mode: false,
        key_wrap: KeyWrapSpec::Oaep11Sha256Mgf256,
        content_alg: ContentEncryptionAlgorithm::Aes128Gcm,
        used_fallback_key: false,
    });
    let built = build_response_at_with_rng(
        &idp,
        &params,
        &opts,
        now,
        &policy,
        &mut enc_rng,
        &mut sign_rng,
    )
    .expect("build Case 3");

    let cek = [0x77u8; 16];
    let combined = encrypt_content_with_rng(
        ContentEncryptionAlgorithm::Aes128Gcm,
        &cek,
        built.inner_assertion_xml.as_bytes(),
        &mut enc_rng,
    );
    let make_keys = |n: usize, rng: &mut SimRng| {
        (0..n)
            .map(|_| {
                build_encrypted_key_with_rng(dec_pub, KeyWrapSpec::Oaep11Sha256Mgf256, &cek, rng)
            })
            .collect::<Vec<_>>()
    };

    let sp = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .decryption(DecryptionConfig::new(dec.private_key.clone()).expect("dec"))
        .build_with_idp(build_idp_entity_descriptor(
            "https://idp.example",
            "https://idp.example/post",
            "https://idp.example/redirect",
            &[vec![ec.cert.clone()]],
            None,
            None,
        ))
        .expect("sp");

    let wrap_resp = |nested: Vec<_>, sibling: Vec<_>| -> String {
        let ea = wrap_encrypted_assertion(
            ContentEncryptionAlgorithm::Aes128Gcm,
            nested,
            sibling,
            &combined,
        );
        format!(
            r#"<saml2p:Response xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:saml2="{SAML_ASSERTION_NS}" ID="_r_split" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml2:Issuer>https://idp.example</saml2:Issuer><saml2p:Status><saml2p:StatusCode Value="{SAML_STATUS_SUCCESS}"/></saml2p:Status>{}</saml2p:Response>"#,
            ea.to_xml().expect("ea xml")
        )
    };

    // 4 nested + 4 sibling = 8 (allowed).
    let ok_xml = wrap_resp(make_keys(4, &mut enc_rng), make_keys(4, &mut enc_rng));
    assert!(ok_xml.parse::<Response>().is_ok());
    let va = sp
        .parse_xml_response_at_with_rng(&ok_xml, ExpectedRequest::IdpInitiated, now, &mut enc_rng)
        .expect("4 nested + 4 sibling = 8 must succeed");
    assert_eq!(va.assertion_id(), built.assertion_id);

    // 5 nested + 4 sibling = 9 passes both per-list parse caps (8) and hits the combined cap (8),
    // collapsing to opaque `SpError::DecryptionFailed` in Case 3.
    let bad_xml = wrap_resp(make_keys(5, &mut enc_rng), make_keys(4, &mut enc_rng));
    assert!(
        bad_xml.parse::<Response>().is_ok(),
        "5 nested + 4 sibling must pass per-list XML parse caps"
    );
    assert!(matches!(
        sp.parse_xml_response_at_with_rng(
            &bad_xml,
            ExpectedRequest::IdpInitiated,
            now,
            &mut enc_rng
        ),
        Err(SpError::DecryptionFailed)
    ));
}

#[test]
fn sso_dst_namespace_and_c14n_resurrection() {
    let keys = KeyBank::new(0x3333_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let dec = keys.get(keys.rsa2048_1);
    let dec_pub = dec.rsa_pub.as_ref().expect("rsa2048 pub");
    let now = ts_from_ms(EPOCH_MS);
    let noa = now
        .checked_add(SignedDuration::from_secs(300))
        .expect("noa");
    let policy = SignaturePolicy::default();
    let timing = TimingPolicy::default();
    let mut rng = SimRng::seed_from_u64(0x3333_0002);

    let idp_ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone()]],
        None,
        None,
    );
    let sp = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .signing_credentials(ec.creds.clone())
        .decryption(DecryptionConfig::new(dec.private_key.clone()).expect("dec"))
        .build_with_idp(idp_ed.clone())
        .expect("sp");
    let sp_req_signed = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .require_assertions_signed(true)
        .build_with_idp(idp_ed)
        .expect("sp_req_signed");
    let sp_meta =
        SpMetadata::from_descriptor(sp.config().metadata_at(now).expect("sp md")).expect("meta");

    let sig_for = |id: &str| {
        Signature::template(
            id,
            ec.cert.as_der(),
            SignatureAlgorithm::EcdsaSha256,
            DigestAlgorithm::Sha256,
        )
        .to_xml()
        .expect("sig xml")
    };
    let sign = |xml: &str, rng: &mut SimRng| {
        sign_xml_with_rng(xml, &ec.private_key, &policy, rng).expect("sign")
    };

    // Valid control AuthnRequest (including `into_owned()` on `from_xml`).
    let ctrl_req = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_ctrl_req" Version="2.0" IssueInstant="{now}" Destination="https://idp.example/post" AssertionConsumerServiceURL="https://sp.example/acs"><saml:Issuer>https://sp.example</saml:Issuer>{}</samlp:AuthnRequest>"#,
        sig_for("_ctrl_req")
    );
    let ctrl_req_signed = sign(&ctrl_req, &mut rng);
    let owned_req = {
        let local = ctrl_req_signed.clone();
        let borrowed = UnverifiedAuthnRequest::from_xml(&local).expect("ctrl req parse");
        assert!(!borrowed.is_redirect());
        assert!(borrowed.has_signature());
        assert_eq!(borrowed.unverified_issuer(), Some("https://sp.example"));
        assert_eq!(borrowed.unverified_raw_relay_state(), None);
        borrowed.into_owned()
    };
    assert!(owned_req.has_signature());
    assert_eq!(owned_req.unverified_issuer(), Some("https://sp.example"));
    assert!(
        owned_req
            .verify_with_sp_at(&sp_meta, &policy, now)
            .expect("ctrl req verify")
            .validate_at(&sp_meta, "https://idp.example/post", timing, now)
            .is_ok()
    );

    // 1. Round-14 M1: C14N `xmlns=""` resurrection under prefixed bound root with default xmlns.
    let m1_req = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns="{SAML_ASSERTION_NS}" ID="_m1_req" Version="2.0" IssueInstant="{now}" Destination="https://idp.example/post" AssertionConsumerServiceURL="https://sp.example/acs"><Issuer xmlns="">https://sp.example</Issuer>{}</samlp:AuthnRequest>"#,
        sig_for("_m1_req")
    );
    let m1_req_signed = sign(&m1_req, &mut rng);
    let m1_unv = UnverifiedAuthnRequest::from_xml(&m1_req_signed).expect("m1 req parse");
    assert_eq!(m1_unv.unverified_issuer(), None);
    let m1_verified =
        verify_and_extract_signed(&m1_req_signed, std::slice::from_ref(&ec.cert), &policy)
            .expect("m1 req sig");
    if let Ok(parsed) = m1_verified.xml().parse::<AuthnRequest>() {
        assert!(
            parsed.issuer.is_none(),
            "C14N must not resurrect <Issuer xmlns=\"\"> into AuthnRequest.issuer"
        );
    }
    let m1_res = m1_unv
        .verify_with_sp_at(&sp_meta, &policy, now)
        .and_then(|v| v.validate_at(&sp_meta, "https://idp.example/post", timing, now));
    assert!(matches!(
        m1_res,
        Err(IdpError::IssuerMismatch | IdpError::ParseAuthnRequest(_))
    ));

    // `<Signature xmlns=""/>` must not count as a signature.
    let empty_ns_sig_req = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns="{XML_DSIG_NS}" ID="_m1_sig" Version="2.0" IssueInstant="{now}" Destination="https://idp.example/post"><saml:Issuer xmlns:saml="{SAML_ASSERTION_NS}">https://sp.example</saml:Issuer><Signature xmlns=""/></samlp:AuthnRequest>"#
    );
    let empty_ns_sig_unv =
        UnverifiedAuthnRequest::from_xml(&empty_ns_sig_req).expect("empty ns sig parse");
    assert!(!empty_ns_sig_unv.has_signature());

    // `<Assertion xmlns="">` under `<samlp:Response>` (with and without default assertion xmlns).
    for extra_ns in ["", r#" xmlns="urn:oasis:names:tc:SAML:2.0:assertion""#] {
        let m1_resp = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}"{extra_ns} ID="_m1_resp" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><Assertion xmlns="" ID="_m1_a" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer></Assertion></samlp:Response>"#,
            sig_for("_m1_resp")
        );
        let m1_resp_signed = sign(&m1_resp, &mut rng);
        assert!(
            sp.parse_xml_response_at(&m1_resp_signed, ExpectedRequest::IdpInitiated, now)
                .is_err(),
            "<Assertion xmlns=\"\"> must be rejected (extra_ns={extra_ns:?})"
        );
    }

    // `<Conditions xmlns="">` inside `<saml:Assertion>` is treated as foreign -> missing Conditions.
    let authn_ctx = format!(
        r#"<saml:AuthnContext><saml:AuthnContextClassRef>{DEFAULT_AUTHN_CONTEXT_CLASS_REF}</saml:AuthnContextClassRef></saml:AuthnContext>"#
    );
    let empty_cond_resp = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_m1_cond" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_m1_ca" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><Conditions xmlns="" NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
        sig_for("_m1_cond")
    );
    let empty_cond_signed = sign(&empty_cond_resp, &mut rng);
    assert!(matches!(
        sp.parse_xml_response_at(&empty_cond_signed, ExpectedRequest::IdpInitiated, now),
        Err(SpError::AssertionMissingConditions | SpError::ParseSamlResponse(_))
    ));

    // `<Signature xmlns=""/>` inside `<saml:Assertion>` must not satisfy `require_assertions_signed`.
    let empty_asig_resp = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_m1_asig" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_m1_asa" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><Signature xmlns=""/><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
        sig_for("_m1_asig")
    );
    let empty_asig_signed = sign(&empty_asig_resp, &mut rng);
    assert!(matches!(
        sp_req_signed.parse_xml_response_at(&empty_asig_signed, ExpectedRequest::IdpInitiated, now),
        Err(SpError::AssertionNotSigned)
    ));
    let va_asig = sp
        .parse_xml_response_at(&empty_asig_signed, ExpectedRequest::IdpInitiated, now)
        .expect("outer-signed Case 1a with foreign <Signature xmlns=\"\"/> accepted when inner sig not required");
    assert!(!va_asig.assertion_was_signed());
    assert!(va_asig.assertion().signature.is_none());

    // 2. Round-14 M2: cross-namespace `<md:Issuer>`, `<remd:Issuer>`, and `<ds:Assertion>`.
    for (prefix, uri) in [("md", SAML_METADATA_NS), ("remd", REMD_NAMESPACE)] {
        let xns_resp = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" xmlns:{prefix}="{uri}" xmlns:ds="{XML_DSIG_NS}" ID="_m2_resp" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><{prefix}:Issuer>https://evil-idp.example</{prefix}:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><ds:Assertion ID="_m2_a" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer></ds:Assertion></samlp:Response>"#,
            sig_for("_m2_resp")
        );
        let xns_resp_signed = sign(&xns_resp, &mut rng);
        if let Ok(parsed) = xns_resp_signed.parse::<Response>() {
            assert!(
                parsed.issuer.is_none(),
                "<{prefix}:Issuer> must not populate Response.issuer"
            );
            assert!(
                parsed.assertion.is_none(),
                "<ds:Assertion> must not populate Response.assertion"
            );
        }
        assert!(
            sp.parse_xml_response_at(&xns_resp_signed, ExpectedRequest::IdpInitiated, now)
                .is_err(),
            "signed Response with <{prefix}:Issuer> / <ds:Assertion> must be rejected"
        );

        let xns_inner_issuer = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" xmlns:{prefix}="{uri}" ID="_m2_ri" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_m2_ia" Version="2.0" IssueInstant="{now}"><{prefix}:Issuer>https://idp.example</{prefix}:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
            sig_for("_m2_ri")
        );
        let xns_inner_signed = sign(&xns_inner_issuer, &mut rng);
        assert!(
            sp.parse_xml_response_at(&xns_inner_signed, ExpectedRequest::IdpInitiated, now)
                .is_err(),
            "Assertion with <{prefix}:Issuer> must be rejected"
        );

        let xns_req = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:{prefix}="{uri}" ID="_m2_req" Version="2.0" IssueInstant="{now}" Destination="https://idp.example/post" AssertionConsumerServiceURL="https://sp.example/acs"><{prefix}:Issuer>https://sp.example</{prefix}:Issuer>{}</samlp:AuthnRequest>"#,
            sig_for("_m2_req")
        );
        let xns_req_signed = sign(&xns_req, &mut rng);
        let unv = UnverifiedAuthnRequest::from_xml(&xns_req_signed).expect("xns req parse");
        assert_eq!(unv.unverified_issuer(), None);
        let res = unv
            .verify_with_sp_at(&sp_meta, &policy, now)
            .and_then(|v| v.validate_at(&sp_meta, "https://idp.example/post", timing, now));
        assert!(matches!(
            res,
            Err(IdpError::IssuerMismatch | IdpError::ParseAuthnRequest(_))
        ));
    }

    // 3. Case 1b unsigned inner assertion with unbound attribute/element prefix.
    for (label, inner_assertion) in [
        (
            "unbound attr on Issuer",
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" ID="_ub_a1" Version="2.0" IssueInstant="{now}"><saml:Issuer unbound:attr="1">https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion>"#
            ),
        ),
        (
            "unbound child element",
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" ID="_ub_a2" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><unbound:X/><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion>"#
            ),
        ),
    ] {
        let ea = common::build_encrypted_assertion_with_rng(
            dec_pub,
            &[],
            false,
            KeyWrapSpec::Oaep11Sha256Mgf256,
            ContentEncryptionAlgorithm::Aes128Gcm,
            inner_assertion.as_bytes(),
            &mut rng,
        );
        let resp = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_ub_r" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status>{}</samlp:Response>"#,
            sig_for("_ub_r"),
            ea.to_xml().expect("ea xml")
        );
        let signed = sign(&resp, &mut rng);
        assert!(
            sp.parse_xml_response_at_with_rng(
                &signed,
                ExpectedRequest::IdpInitiated,
                now,
                &mut rng
            )
            .is_err(),
            "Case 1b inner assertion with {label} must be rejected"
        );
    }

    // 4. Re-signed `U+00A0`-padded `Issuer` and `Destination` rejected (not stripped by `trim_xml_ws`).
    let nbsp_resp_issuer = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_nb_ri" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>{nbsp}https://idp.example{nbsp}</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_nb_a" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
        sig_for("_nb_ri"),
        nbsp = '\u{00A0}'
    );
    assert!(matches!(
        sp.parse_xml_response_at(
            &sign(&nbsp_resp_issuer, &mut rng),
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(SpError::ResponseIssuerMismatch { .. })
    ));

    let nbsp_resp_dest = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_nb_rd" Version="2.0" IssueInstant="{now}" Destination="{nbsp}https://sp.example/acs{nbsp}"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_nb_a2" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
        sig_for("_nb_rd"),
        nbsp = '\u{00A0}'
    );
    assert!(matches!(
        sp.parse_xml_response_at(
            &sign(&nbsp_resp_dest, &mut rng),
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(SpError::DestinationValidationError { .. })
    ));

    let nbsp_req_issuer = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_nb_qi" Version="2.0" IssueInstant="{now}" Destination="https://idp.example/post" AssertionConsumerServiceURL="https://sp.example/acs"><saml:Issuer>{nbsp}https://sp.example{nbsp}</saml:Issuer>{}</samlp:AuthnRequest>"#,
        sig_for("_nb_qi"),
        nbsp = '\u{00A0}'
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&sign(&nbsp_req_issuer, &mut rng))
            .expect("parse")
            .verify_with_sp_at(&sp_meta, &policy, now)
            .expect("sig")
            .validate_at(&sp_meta, "https://idp.example/post", timing, now),
        Err(IdpError::IssuerMismatch)
    ));

    let nbsp_req_dest = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_nb_qd" Version="2.0" IssueInstant="{now}" Destination="{nbsp}https://idp.example/post{nbsp}" AssertionConsumerServiceURL="https://sp.example/acs"><saml:Issuer>https://sp.example</saml:Issuer>{}</samlp:AuthnRequest>"#,
        sig_for("_nb_qd"),
        nbsp = '\u{00A0}'
    );
    assert!(matches!(
        UnverifiedAuthnRequest::from_xml(&sign(&nbsp_req_dest, &mut rng))
            .expect("parse")
            .verify_with_sp_at(&sp_meta, &policy, now)
            .expect("sig")
            .validate_at(&sp_meta, "https://idp.example/post", timing, now),
        Err(IdpError::DestinationMismatch)
    ));
}

#[test]
fn sso_dst_wave2_strictness_invariants() {
    let keys = KeyBank::new(0x4444_0001);
    let ec = keys.get(keys.ec_p256_gen[0]);
    let dec = keys.get(keys.rsa2048_1);
    let dec_pub = dec.rsa_pub.as_ref().expect("rsa2048 pub");
    let now = ts_from_ms(EPOCH_MS);
    let noa = now
        .checked_add(SignedDuration::from_secs(300))
        .expect("noa");
    let policy = SignaturePolicy::default();
    let mut rng = SimRng::seed_from_u64(0x4444_0002);

    let idp_ed = build_idp_entity_descriptor(
        "https://idp.example",
        "https://idp.example/post",
        "https://idp.example/redirect",
        &[vec![ec.cert.clone()]],
        None,
        None,
    );
    let sp = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .signing_credentials(ec.creds.clone())
        .decryption(DecryptionConfig::new(dec.private_key.clone()).expect("dec"))
        .build_with_idp(idp_ed.clone())
        .expect("sp");
    let sp_strict_signed = ServiceProvider::builder("https://sp.example", "https://sp.example/acs")
        .signing_credentials(ec.creds.clone())
        .authn_requests_signed(true)
        .authn_name_id_format(NameIdFormat::Transient)
        .force_authn(true)
        .build_with_idp(idp_ed)
        .expect("sp_strict_signed");

    // 1. ResponseSigning::{Response, Assertion, ResponseAndAssertion} round-trips.
    let idp = IdentityProvider::new(ec.creds.clone()).with_signature_policy(policy.clone());
    for (signing, expect_resp_signed, expect_assert_signed) in [
        (ResponseSigning::Response, true, false),
        (ResponseSigning::Assertion, false, true),
        (ResponseSigning::ResponseAndAssertion, true, true),
    ] {
        let params = AuthnResponseParams::new(
            "https://idp.example",
            "https://sp.example",
            "https://sp.example/acs",
            "alice@example.com",
        )
        .signing(signing);
        let xml = idp
            .sign_authn_response_at_with_rng(&params, now, &mut rng)
            .expect("sign_authn_response");
        let va = sp
            .parse_xml_response_at(&xml, ExpectedRequest::IdpInitiated, now)
            .expect("parse response");
        assert_eq!(va.response_was_signed(), expect_resp_signed);
        assert_eq!(va.assertion_was_signed(), expect_assert_signed);
        assert_eq!(va.response_id().is_some(), expect_resp_signed);
        assert_eq!(
            va.authn_context_class_ref(),
            Some(DEFAULT_AUTHN_CONTEXT_CLASS_REF)
        );
    }

    let sig_for = |id: &str| {
        Signature::template(
            id,
            ec.cert.as_der(),
            SignatureAlgorithm::EcdsaSha256,
            DigestAlgorithm::Sha256,
        )
        .to_xml()
        .expect("sig xml")
    };
    let sign = |xml: &str, rng: &mut SimRng| {
        sign_xml_with_rng(xml, &ec.private_key, &policy, rng).expect("sign")
    };
    let authn_ctx = format!(
        r#"<saml:AuthnContext><saml:AuthnContextClassRef>{DEFAULT_AUTHN_CONTEXT_CLASS_REF}</saml:AuthnContextClassRef></saml:AuthnContext>"#
    );

    // 2. Signed Case 1a and unsigned encrypted Case 3 without <Response>/<Issuer> -> MissingResponseIssuer.
    let no_resp_issuer_signed = sign(
        &format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_mi1" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs">{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_w2_a1" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
            sig_for("_w2_mi1")
        ),
        &mut rng,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&no_resp_issuer_signed, ExpectedRequest::IdpInitiated, now),
        Err(SpError::MissingResponseIssuer)
    ));

    let signed_inner = sign(
        &format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_a3" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer>{}<saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion>"#,
            sig_for("_w2_a3")
        ),
        &mut rng,
    );
    let ea = common::build_encrypted_assertion_with_rng(
        dec_pub,
        &[],
        false,
        KeyWrapSpec::Oaep11Sha256Mgf256,
        ContentEncryptionAlgorithm::Aes128Gcm,
        signed_inner.as_bytes(),
        &mut rng,
    );
    let no_resp_issuer_case3 = format!(
        r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_mi3" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status>{}</samlp:Response>"#,
        ea.to_xml().expect("ea xml")
    );
    assert!(matches!(
        sp.parse_xml_response_at_with_rng(
            &no_resp_issuer_case3,
            ExpectedRequest::IdpInitiated,
            now,
            &mut rng
        ),
        Err(SpError::MissingResponseIssuer)
    ));

    // 3. Missing <AuthnContext>, forbidden NotBefore, and missing NotOnOrAfter on bearer SubjectConfirmationData.
    let no_authn_ctx = sign(
        &format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_nac" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_w2_a_nac" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}"/></saml:Assertion></samlp:Response>"#,
            sig_for("_w2_nac")
        ),
        &mut rng,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&no_authn_ctx, ExpectedRequest::IdpInitiated, now),
        Err(SpError::AssertionMissingAuthnContext)
    ));

    let bearer_not_before = sign(
        &format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_nb" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_w2_a_nb" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData NotBefore="{now}" NotOnOrAfter="{noa}" Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
            sig_for("_w2_nb")
        ),
        &mut rng,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&bearer_not_before, ExpectedRequest::IdpInitiated, now),
        Err(SpError::AssertionSubjectConfirmationNotBeforeForbidden)
    ));

    let bearer_no_noa = sign(
        &format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}" ID="_w2_nonoa" Version="2.0" IssueInstant="{now}" Destination="https://sp.example/acs"><saml:Issuer>https://idp.example</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="{SAML_STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_w2_a_nonoa" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="{SUBJECT_CONFIRMATION_METHOD_BEARER}"><saml:SubjectConfirmationData Recipient="https://sp.example/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>https://sp.example</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}">{authn_ctx}</saml:AuthnStatement></saml:Assertion></samlp:Response>"#,
            sig_for("_w2_nonoa")
        ),
        &mut rng,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&bearer_no_noa, ExpectedRequest::IdpInitiated, now),
        Err(SpError::AssertionSubjectConfirmationNotOnOrAfterMissing)
    ));

    // 4. `make_authn_request`: Transient omits AllowCreate; force_authn is None vs Some(true); RelayState > 80 rejected.
    let req_default = sp
        .make_authn_request_at_with_rng("https://idp.example/post", now, &mut rng)
        .expect("default req");
    assert_eq!(req_default.force_authn, None);

    let req_strict = sp_strict_signed
        .make_authn_request_at_with_rng("https://idp.example/post", now, &mut rng)
        .expect("strict req");
    assert_eq!(req_strict.force_authn, Some(true));
    assert_eq!(
        req_strict
            .name_id_policy
            .as_ref()
            .and_then(|p| p.allow_create),
        None
    );

    let long_relay = "x".repeat(81);
    assert!(matches!(
        req_default.post(&long_relay),
        Err(SpError::RelayStateTooLong { actual: 81 })
    ));
    assert!(matches!(
        req_default.signed_post_with_policy_and_rng(&long_relay, &ec.creds, &policy, &mut rng),
        Err(SpError::RelayStateTooLong { actual: 81 })
    ));
    assert!(matches!(
        req_default.redirect(&long_relay),
        Err(SpError::RelayStateTooLong { actual: 81 })
    ));
    assert!(matches!(
        req_default.signed_redirect_with_alg_policy_and_rng(
            &long_relay,
            &ec.private_key,
            SignatureAlgorithm::EcdsaSha256,
            &policy,
            &mut rng
        ),
        Err(SpError::RelayStateTooLong { actual: 81 })
    ));

    // 5. `validate_unsigned_at` & `verify_self_signed` error variants.
    let sp_meta =
        SpMetadata::from_descriptor(sp.config().metadata_at(now).expect("sp md")).expect("meta");
    let sp_meta_signed = SpMetadata::from_descriptor(
        sp_strict_signed
            .config()
            .metadata_at(now)
            .expect("strict sp md"),
    )
    .expect("strict meta");

    let unsigned_pb = req_default.post("ok").expect("unsigned post");
    let unsigned_unv = UnverifiedAuthnRequest::from_post(&unsigned_pb.saml_request).expect("parse");
    let validated_unsigned = unsigned_unv
        .clone()
        .validate_unsigned_at(&sp_meta, "https://idp.example/post", now)
        .expect("unsigned accepted when AuthnRequestsSigned is false");
    assert!(!validated_unsigned.is_signed());
    assert!(validated_unsigned.signing_cert().is_none());
    assert!(validated_unsigned.signing_cert_index().is_none());
    assert!(matches!(
        unsigned_unv.validate_unsigned_at(&sp_meta_signed, "https://idp.example/post", now),
        Err(IdpError::UnsignedRequestNotAllowed)
    ));

    let signed_pb = req_default
        .signed_post_with_policy_and_rng("ok", &ec.creds, &policy, &mut rng)
        .expect("signed post");
    let signed_unv = UnverifiedAuthnRequest::from_post(&signed_pb.saml_request).expect("parse");
    assert!(matches!(
        signed_unv.validate_unsigned_at(&sp_meta, "https://idp.example/post", now),
        Err(IdpError::SignatureVerificationRequired)
    ));

    let unsigned_redir = req_default.redirect("ok").expect("unsigned redirect");
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&unsigned_redir)
            .expect("parse")
            .verify_self_signed(&policy),
        Err(IdpError::NoSignature)
    ));
    let signed_redir = req_default
        .signed_redirect_with_alg_policy_and_rng(
            "ok",
            &ec.private_key,
            SignatureAlgorithm::EcdsaSha256,
            &policy,
            &mut rng,
        )
        .expect("signed redirect");
    assert!(matches!(
        UnverifiedAuthnRequest::from_redirect_url(&signed_redir)
            .expect("parse")
            .verify_self_signed(&policy),
        Err(IdpError::SelfSignedVerificationRequiresXml)
    ));
}

#[ignore = "long 1000-seed DST campaign"]
#[test]
fn sso_dst_stress_1000() {
    let steps = parse_usize_env("SAMAEL_DST_STEPS", 120);
    if let Some(seed) = parse_u64_env("SAMAEL_DST_SEED") {
        let _ = run_seed_or_panic(RunConfig {
            seed,
            steps,
            profile_override: None,
            force_disable_buggify: false,
            require_all_honest_succeed: false,
        });
        return;
    }
    let seeds = parse_usize_env("SAMAEL_DST_SEEDS", 1_000);
    let totals = run_campaign(seeds, steps);
    let unhit = totals.unhit_sometimes();
    assert!(
        unhit.is_empty(),
        "stress campaign missed probes: {unhit:#?}"
    );
}
