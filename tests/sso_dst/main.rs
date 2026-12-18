//! FDB-inspired deterministic SAML 2.0 / SSO simulation test suite (`sso_dst`).

mod attacker;
mod fixtures;
mod oracle;
mod sim;
mod world;

use std::collections::{BTreeMap, BTreeSet};

use samael::crypto::{
    Certificate, CertificateParams, ContentEncryptionAlgorithm, CryptoError, KeySpec,
    KeyTransportParams, PrivateKey, SignatureAlgorithm, SignaturePolicy, SigningCredentials,
    UrlVerifierError, XMLENC_RSA_OAEP_MGF1P, decrypt_assertion_key_info_with_rng,
    decrypt_assertion_value_bytes_ct_with_rng, gen_saml_request_id_with_rng,
    sign_url_with_alg_policy_and_rng, sign_xml_with_rng,
};
use samael::idp::{AuthnResponseParams, Error as IdpError, IdentityProvider, ResponseAttribute};
use samael::metadata::HTTP_POST_BINDING;
use samael::ns::{TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N, XML_DSIG_NS};
use samael::schema::Assertion;
use samael::service_provider::{
    DecryptionConfig, Error as SpError, ExpectedRequest, ServiceProvider,
};
use samael::signature::Signature;
use samael::timing::truncate_millis;
use samael::traits::ToXml as _;
use samael::{SignedDuration, Timestamp};

use crate::attacker::ResponseAttackKind;
use crate::fixtures::{
    EncOpts, KeyBank, KeyWrapSpec, ResponseBuildOpts, ResponseMode, build_idp_entity_descriptor,
    build_response_at_with_rng, encrypt_content_with_rng, wrap_in_entities_descriptor,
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
    let (leaf, eff) = agg.iter_with_valid_until().next().expect("leaf");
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
        Err(SpError::AssertionConditionExpiredBefore { .. })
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
        &CertificateParams::new("boundary.example", "boundary.example", 1),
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
    let cert_params = CertificateParams::new("sweep.example", "sweep.example", 30);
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

    // 7. sign_authn_response_with_policy_at_with_rng (RSA)
    let idp = IdentityProvider::new(rsa.creds.clone());
    let resp_params = AuthnResponseParams::new(
        "https://idp.example",
        "https://sp.example",
        "https://sp.example/acs",
        "alice@example.com",
    );
    sweep_entropy(
        "sign_authn_response_with_policy_at_with_rng(RSA)",
        false,
        |rng| idp.sign_authn_response_with_policy_at_with_rng(&resp_params, &policy, now, rng),
        |e| matches!(e, IdpError::Crypto(CryptoError::RandomGenerationFailed(_))),
    );

    // 8. decrypt_assertion_key_info_with_rng (plus direct empty OAEPparams rejection check)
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
    assert!(matches!(
        decrypt_assertion_key_info_with_rng(
            &wrapped_b64,
            &kt_empty_oaep,
            &rsa.private_key,
            &mut enc_rng
        ),
        Err(CryptoError::DecryptionFailed)
    ));

    // 9. decrypt_assertion_value_bytes_ct_with_rng
    let ct = encrypt_content_with_rng(
        ContentEncryptionAlgorithm::Aes128Gcm,
        &cek,
        b"plaintext-assertion",
        &mut enc_rng,
    );
    sweep_entropy(
        "decrypt_assertion_value_bytes_ct_with_rng",
        false,
        |rng| {
            decrypt_assertion_value_bytes_ct_with_rng(
                &ct,
                ContentEncryptionAlgorithm::Aes128Gcm,
                &cek,
                rng,
            )
        },
        |e| matches!(e, CryptoError::DecryptionFailed),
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
