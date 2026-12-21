//! Discrete-event deterministic SSO simulation world (`SimWorld`), actors (`IdpActor`,
//! `SpActor`), fault profiles, and FDB 4-phase lifecycle (`setup` -> `start` -> `check` -> `metrics`).

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use base64::{Engine as _, engine::general_purpose};
use samael::crypto::{
    Certificate, ContentEncryptionAlgorithm, CryptoError, DEFAULT_MAX_XML_BYTES, UrlVerifierError,
    decode_base64_xml_bounded, rfc3986_percent_encode,
};
use samael::idp::{
    AuthnResponseParams, Error as IdpError, IdentityProvider, ResponseAttribute, SpMetadata,
    UnverifiedAuthnRequest,
};
use samael::metadata::{Binding, EntityDescriptor};
use samael::ns::{NAMEID_FORMAT_ENTITY, SAML_STATUS_SUCCESS};
use samael::schema::{AuthnRequest, Response};
use samael::service_provider::{
    AuthnRequestBindingExt as _, DecryptionConfig, Error as SpError, ExpectedRequest,
    ServiceProvider, SpConfig,
};
use samael::timing::{IssueInstantStatus, TimingPolicy, truncate_millis};
use samael::traits::{ParseError, trim_xml_ws};
use samael::{SignedDuration, Timestamp};

use crate::attacker::{
    AuthnRequestAttackKind, RedirectAttackKind, ResponseAttackCtx, ResponseAttackKind,
    mutate_authn_request_xml, mutate_redirect_url, mutate_response,
};
use crate::fixtures::{
    BuiltResponse, EncOpts, KeyBank, KeyKind, KeyWrapSpec, ResponseBuildOpts, ResponseMode,
    add_mixed_ca_cert_to_sp_ed, build_idp_entity_descriptor, build_response_at_with_rng,
    extract_hidden_input, extract_id_after, pick_oaep_spec, policy_for,
    wrap_in_entities_descriptor, xml_whitespace_wrap_b64,
};
use crate::oracle::{
    DeliveryOrigin, IdpAcceptContext, IssuedAssertion, IssuedRequest, Oracle, SpAcceptContext,
};
use crate::sim::{
    ActorClock, BuggifySite, EPOCH_MS, EventLog, FaultSchedule, FaultyEntropy, HARNESS_VERSION,
    Probe, Probes, SimBugInjector, SimRng, SimTranscriptHash, StreamTag, ts_from_ms,
    ts_from_ms_subms,
};

const USERS: &[(&str, &str)] = &[
    ("alice@example.com", "engineer"),
    ("bob@example.com", "analyst"),
    ("carol@example.com", "operator"),
    ("dave@example.com", "reviewer"),
];

/// High-level chaos profile rotated across seeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultProfile {
    /// No faults, no attacker, no buggify (when paired with `disable_buggify`).
    Clean,
    /// Aggressive clock skew, drift, backward jumps, and boundary snaps.
    ClockChaos,
    /// Frequent IdP/SP signing and SP decryption key rotations.
    KeyRotationHeavy,
    /// Drops, delays, duplicates, and replays before/after `replay_until`.
    NetworkAndReplay,
    /// Heavy protocol/XMLDSig/XSW/XML-Enc/Redirect adversarial mutations.
    AdversarialHeavy,
    /// Balanced combination of all fault and attacker classes.
    MixedAll,
}

impl FaultProfile {
    /// Selects a profile deterministically from `seed`.
    #[must_use]
    pub const fn for_seed(seed: u64) -> Self {
        match seed % 6 {
            0 => Self::MixedAll,
            1 => Self::ClockChaos,
            2 => Self::KeyRotationHeavy,
            3 => Self::NetworkAndReplay,
            4 => Self::AdversarialHeavy,
            _ => Self::Clean,
        }
    }

    /// Stable profile name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::ClockChaos => "ClockChaos",
            Self::KeyRotationHeavy => "KeyRotationHeavy",
            Self::NetworkAndReplay => "NetworkAndReplay",
            Self::AdversarialHeavy => "AdversarialHeavy",
            Self::MixedAll => "MixedAll",
        }
    }

    const fn attacker_enabled(self) -> bool {
        !matches!(self, Self::Clean)
    }

    const fn faults_enabled(self) -> bool {
        !matches!(self, Self::Clean)
    }
}

/// Configuration for executing a single deterministic simulation seed.
#[derive(Clone, Copy, Debug)]
pub struct RunConfig {
    /// Root 64-bit seed.
    pub seed: u64,
    /// Number of workload steps during the `start` phase.
    pub steps: usize,
    /// Optional explicit fault profile override.
    pub profile_override: Option<FaultProfile>,
    /// Force buggify off (used by `sso_dst_clean_baseline`).
    pub force_disable_buggify: bool,
    /// Assert 100% of honest flows succeed (used by `sso_dst_clean_baseline`).
    pub require_all_honest_succeed: bool,
}

/// Reproducibility snapshot kept in thread-local storage for panic diagnostics.
#[derive(Clone, Debug, Default)]
pub struct ReproContext {
    /// Seed.
    pub seed: u64,
    /// Configured step count.
    pub steps: usize,
    /// Current step index.
    pub current_step: usize,
    /// Current global virtual time (ms).
    pub virtual_time_ms: i64,
    /// Topology summary (e.g. `2 IdPs x 3 SPs`).
    pub topology: String,
    /// Whether buggify is enabled for this seed.
    pub buggify_enabled: bool,
    /// Active buggify site names.
    pub buggify_flags: Vec<&'static str>,
    /// Active fault profile name.
    pub fault_profile: &'static str,
    /// Recent events ring buffer snapshot.
    pub last_events: Vec<String>,
}

impl ReproContext {
    /// Formats the complete reproducibility tuple and exact replay command.
    #[must_use]
    pub fn format_failure(&self, reason: &str) -> String {
        let features = if cfg!(feature = "rsa-1-5") {
            "sp,idp,sha1,rsa-1-5"
        } else {
            "sp,idp,sha1"
        };
        let feat_flag = if cfg!(feature = "rsa-1-5") {
            "--all-features"
        } else {
            "--no-default-features -F sp,idp,sha1"
        };
        let mut out = String::new();
        out.push_str("=== SAMAEL DST FAILURE ===\n");
        out.push_str(&format!("reason: {reason}\n"));
        out.push_str(&format!("harness_version: {HARNESS_VERSION}\n"));
        out.push_str(&format!("arch: {}\n", std::env::consts::ARCH));
        out.push_str(&format!("os: {}\n", std::env::consts::OS));
        out.push_str(&format!("features: {features}\n"));
        out.push_str(&format!("seed: 0x{:016x} ({})\n", self.seed, self.seed));
        out.push_str(&format!("steps: {}\n", self.steps));
        out.push_str(&format!("current_step: {}\n", self.current_step));
        out.push_str(&format!(
            "virtual_time: {} ({} ms)\n",
            ts_from_ms(self.virtual_time_ms),
            self.virtual_time_ms
        ));
        out.push_str(&format!("topology: {}\n", self.topology));
        out.push_str(&format!("buggify_enabled: {}\n", self.buggify_enabled));
        out.push_str(&format!("buggify_flags: {:?}\n", self.buggify_flags));
        out.push_str(&format!("fault_profile: {}\n", self.fault_profile));
        out.push_str("last_events:\n");
        for ev in &self.last_events {
            out.push_str(&format!("  - {ev}\n"));
        }
        out.push_str(&format!(
            "repro: SAMAEL_DST_SEED=0x{:016x} SAMAEL_DST_STEPS={} cargo test --locked --offline -p samael {feat_flag} --test sso_dst sso_dst_campaign -- --nocapture\n",
            self.seed, self.steps
        ));
        out
    }
}

thread_local! {
    static CURRENT_REPRO: RefCell<ReproContext> = RefCell::new(ReproContext::default());
}

/// Returns a clone of the current thread's last recorded [`ReproContext`].
#[must_use]
pub fn take_last_repro_context() -> ReproContext {
    CURRENT_REPRO.with(|cell| cell.borrow().clone())
}

/// Summary returned after a successful simulation run.
#[derive(Clone, Debug)]
pub struct SeedReport {
    /// Deterministic SHA-256 transcript digest.
    pub transcript_hash: [u8; 32],
    /// Recorded probes for this seed.
    pub probes: Probes,
    /// Number of honest SSO deliveries accepted.
    pub honest_accepted: u64,
    /// Number of honest SSO deliveries attempted.
    pub honest_attempted: u64,
}

#[derive(Clone, Debug)]
struct BoundIdpView {
    sp: ServiceProvider,
    effective_valid_until: Option<Timestamp>,
    desc_valid_until: Option<Timestamp>,
    ca_certs_dropped: Vec<Certificate>,
    tighter_outer_valid_until: bool,
}

#[derive(Clone, Debug)]
struct BoundSpView {
    metadata: SpMetadata,
    effective_valid_until: Option<Timestamp>,
    desc_valid_until: Option<Timestamp>,
    ca_certs_dropped: Vec<Certificate>,
    registered_acs_urls: BTreeSet<String>,
}

struct IdpActor {
    entity_id: String,
    post_url: String,
    redirect_url: String,
    active_key_id: usize,
    published_key_ids: Vec<usize>,
    idp: IdentityProvider,
    clock: ActorClock,
    entropy: FaultyEntropy,
    timing: TimingPolicy,
    enforce_sp_cert_validity: bool,
    allow_rsa1024: bool,
    allow_sha1: bool,
    sp_views: BTreeMap<usize, BoundSpView>,
    sp_encryption_keys: BTreeMap<usize, Vec<usize>>,
}

struct SpActor {
    entity_id: String,
    acs_url: String,
    signing_key_id: usize,
    published_signing_key_ids: Vec<usize>,
    decryption_key_ids: Vec<usize>,
    allow_rsa_1_5: bool,
    allow_unsigned_cbc: bool,
    require_assertions_signed: bool,
    enforce_certificate_validity: bool,
    allow_rsa1024: bool,
    allow_sha1: bool,
    accept_idp_initiated: bool,
    timing: TimingPolicy,
    config: SpConfig,
    clock: ActorClock,
    entropy: FaultyEntropy,
    idp_views: BTreeMap<usize, BoundIdpView>,
    pending_requests: BTreeMap<String, i64>,
    replay_cache: BTreeMap<String, Timestamp>,
    /// Floor preventing backward clock jumps from rewinding past an already-evicted entry.
    eviction_floor_ms: i64,
    last_jump_was_backward: bool,
}

#[derive(Clone, Debug)]
enum RequestPayload {
    Post {
        saml_request_b64: String,
        from_html_form: bool,
        signed: bool,
    },
    Redirect {
        url_or_query: String,
        is_raw_query: bool,
        signed: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestOriginTag {
    Honest,
    EquivTrailingFragment,
    EquivBenignExtraParam,
    InvalidatingRedirect,
    InvalidatingRedirectBody(RedirectAttackKind),
    InvalidatingHashBeforeSignature,
    InvalidatingQueryHash,
    InvalidatingAuthn,
    InvalidatingWrongRoot,
    InvalidatingDtd,
    InvalidatingCaCert,
}

#[derive(Clone, Debug)]
struct DeliveredRequest {
    idp_idx: usize,
    payload: RequestPayload,
    origin: RequestOriginTag,
    use_self_signed_path: bool,
    expected_raw_relay_state: Option<String>,
}

impl DeliveredRequest {
    fn new(idp_idx: usize, payload: RequestPayload, origin: RequestOriginTag) -> Self {
        Self {
            idp_idx,
            payload,
            origin,
            use_self_signed_path: false,
            expected_raw_relay_state: None,
        }
    }
}

#[derive(Clone, Debug)]
struct DeliveredResponse {
    sp_idx: usize,
    idp_idx: usize,
    xml: String,
    via_post_b64: bool,
    whitespace_wrap_b64: bool,
    origin: DeliveryOrigin,
    mode: ResponseMode,
    signer_key_kind: Option<KeyKind>,
    used_sha1: bool,
    used_rsa_1_5: bool,
    used_cbc: bool,
    used_sibling_key: bool,
    used_decoy_key: bool,
    used_fallback_key: bool,
    has_multi_valued_attrs: bool,
    is_idp_initiated: bool,
    check_opaque_case3_if_gate_passes: bool,
    expected_in_response_to: Option<String>,
    signed_with_ca_cert: bool,
    signed_with_expired_cert: bool,
    expect_non_xmldsig_case1b: bool,
    was_resigned: bool,
}

impl DeliveredResponse {
    fn new(
        sp_idx: usize,
        idp_idx: usize,
        xml: String,
        origin: DeliveryOrigin,
        mode: ResponseMode,
    ) -> Self {
        Self {
            sp_idx,
            idp_idx,
            xml,
            via_post_b64: false,
            whitespace_wrap_b64: false,
            origin,
            mode,
            signer_key_kind: None,
            used_sha1: false,
            used_rsa_1_5: false,
            used_cbc: false,
            used_sibling_key: false,
            used_decoy_key: false,
            used_fallback_key: false,
            has_multi_valued_attrs: false,
            is_idp_initiated: true,
            check_opaque_case3_if_gate_passes: false,
            expected_in_response_to: None,
            signed_with_ca_cert: false,
            signed_with_expired_cert: false,
            expect_non_xmldsig_case1b: false,
            was_resigned: false,
        }
    }

    fn from_captured(cap: &CapturedResponse, origin: DeliveryOrigin) -> Self {
        Self {
            sp_idx: cap.sp_idx,
            idp_idx: cap.idp_idx,
            xml: cap.built.xml.clone(),
            via_post_b64: false,
            whitespace_wrap_b64: false,
            origin,
            mode: cap.built.mode,
            signer_key_kind: Some(cap.signer_key_kind),
            used_sha1: cap.built.used_sha1,
            used_rsa_1_5: cap.built.key_wrap.is_some_and(KeyWrapSpec::is_rsa_1_5),
            used_cbc: cap.built.content_alg.is_some_and(|a| !a.is_aead()),
            used_sibling_key: cap.built.used_sibling_key,
            used_decoy_key: cap.built.used_decoy_key,
            used_fallback_key: cap.built.used_fallback_decryption_key,
            has_multi_valued_attrs: cap.has_multi_valued_attrs,
            is_idp_initiated: cap.is_idp_initiated,
            check_opaque_case3_if_gate_passes: false,
            expected_in_response_to: cap.in_response_to.clone(),
            signed_with_ca_cert: false,
            signed_with_expired_cert: false,
            expect_non_xmldsig_case1b: false,
            was_resigned: false,
        }
    }
}

#[derive(Clone, Debug)]
struct ScheduledEvent {
    deliver_at_ms: i64,
    tie_key: u64,
    seq: u64,
    kind: EventKind,
}

impl PartialEq for ScheduledEvent {
    fn eq(&self, other: &Self) -> bool {
        (self.deliver_at_ms, self.tie_key, self.seq)
            == (other.deliver_at_ms, other.tie_key, other.seq)
    }
}

impl Eq for ScheduledEvent {}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at_ms, self.tie_key, self.seq).cmp(&(
            other.deliver_at_ms,
            other.tie_key,
            other.seq,
        ))
    }
}

#[derive(Clone, Debug)]
enum EventKind {
    DeliverRequest(Box<DeliveredRequest>),
    DeliverResponse(Box<DeliveredResponse>),
    RefreshIdpMetadata {
        idp_idx: usize,
        target_sp: Option<usize>,
        mix_ca: bool,
        tighter_outer: bool,
        include_expired_cert: bool,
    },
    RefreshSpMetadata {
        sp_idx: usize,
        mix_ca: bool,
    },
}

struct CapturedResponse {
    built: BuiltResponse,
    idp_idx: usize,
    sp_idx: usize,
    signer_key_kind: KeyKind,
    is_idp_initiated: bool,
    in_response_to: Option<String>,
    has_multi_valued_attrs: bool,
}

struct CapturedRequest {
    sp_idx: usize,
    idp_idx: usize,
    redirect_url: Option<String>,
    post_xml: Option<String>,
    signed: bool,
    expected_raw_relay_state: Option<String>,
}

/// Complete deterministic SSO simulation world.
pub struct SimWorld {
    cfg: RunConfig,
    profile: FaultProfile,
    sim_ms: i64,
    current_step: usize,
    seq: u64,
    keys: KeyBank,
    idps: Vec<IdpActor>,
    sps: Vec<SpActor>,
    workload_rng: SimRng,
    attacker_rng: SimRng,
    encrypt_rng: SimRng,
    buggify: SimBugInjector,
    queue: BinaryHeap<Reverse<ScheduledEvent>>,
    oracle: Oracle,
    probes: Probes,
    transcript: SimTranscriptHash,
    event_log: EventLog,
    captured_responses: Vec<CapturedResponse>,
    captured_requests: Vec<CapturedRequest>,
    honest_accepted: u64,
    honest_attempted: u64,
    healed_phase: bool,
}

impl SimWorld {
    /// Runs the full 4-phase FDB simulation (`setup` -> `start` -> `check` -> `metrics`).
    pub fn run(cfg: RunConfig) -> Result<SeedReport, String> {
        let profile = cfg
            .profile_override
            .unwrap_or_else(|| FaultProfile::for_seed(cfg.seed));
        CURRENT_REPRO.with(|cell| {
            *cell.borrow_mut() = ReproContext {
                seed: cfg.seed,
                steps: cfg.steps,
                current_step: 0,
                virtual_time_ms: EPOCH_MS,
                topology: String::from("(initializing)"),
                buggify_enabled: false,
                buggify_flags: Vec::new(),
                fault_profile: profile.name(),
                last_events: Vec::new(),
            };
        });
        let mut world = Self::setup(cfg);
        world.sync_repro_ctx();
        world.start()?;
        world.check_healed_liveness()?;
        Ok(world.metrics())
    }

    fn setup(cfg: RunConfig) -> Self {
        let profile = cfg
            .profile_override
            .unwrap_or_else(|| FaultProfile::for_seed(cfg.seed));
        let disable_buggify = cfg.force_disable_buggify || profile == FaultProfile::Clean;
        let buggify = SimBugInjector::new(cfg.seed, disable_buggify);
        let mut workload_rng = SimRng::derive(cfg.seed, StreamTag::Workload, 0);
        let attacker_rng = SimRng::derive(cfg.seed, StreamTag::Attacker, 0);
        let encrypt_rng = SimRng::derive(cfg.seed, StreamTag::Encrypt, 0);
        let keys = KeyBank::new(cfg.seed);

        let num_idps = if workload_rng.chance_bps(7_500) { 2 } else { 3 };
        let num_sps = if workload_rng.chance_bps(7_500) { 2 } else { 3 };

        let mut idps = Vec::with_capacity(num_idps);
        let distinct_idp_pool = [
            keys.ec_p256_gen[0],
            keys.ec_p256_gen[1],
            keys.ec_p256_gen[2],
            keys.rsa2048_1,
            keys.rsa2048_2,
            keys.ec_p384_gen,
            keys.ec_p521_gen,
            keys.rsa3072,
            keys.rsa1024_leaf,
            keys.ec_p256_vec,
        ];
        for i in 0..num_idps {
            let mut key_id = keys.pick_weighted_signing_key(&mut workload_rng);
            // Keep initial IdP keys distinct to exercise cross-IdP signature isolation too.
            if idps
                .iter()
                .any(|other: &IdpActor| other.active_key_id == key_id)
            {
                key_id = distinct_idp_pool
                    .iter()
                    .copied()
                    .find(|&cand| !idps.iter().any(|o: &IdpActor| o.active_key_id == cand))
                    .unwrap_or(key_id);
            }
            let (offset_ms, drift_ms) = match profile {
                FaultProfile::Clean => (0, 0),
                FaultProfile::ClockChaos => (
                    workload_rng.gen_range_i64_inclusive(-12_000, 12_000),
                    workload_rng.gen_range_i64_inclusive(-1_000, 1_000),
                ),
                _ => (
                    workload_rng.gen_range_i64_inclusive(-2_000, 2_000),
                    workload_rng.gen_range_i64_inclusive(-100, 100),
                ),
            };
            let timing =
                TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                    .expect("valid IdP timing policy");
            let entry = keys.get(key_id);
            idps.push(IdpActor {
                entity_id: format!("https://idp-{i}.example"),
                post_url: format!("https://idp-{i}.example/sso/post"),
                redirect_url: format!("https://idp-{i}.example/sso/redirect"),
                active_key_id: key_id,
                published_key_ids: vec![key_id],
                idp: IdentityProvider::new(entry.creds.clone()),
                clock: ActorClock::new(offset_ms, drift_ms, EPOCH_MS),
                entropy: FaultyEntropy::new(
                    SimRng::derive(cfg.seed, StreamTag::Actor, i as u64),
                    SimRng::derive(cfg.seed, StreamTag::Faults, i as u64),
                    FaultSchedule::Healthy,
                ),
                timing,
                enforce_sp_cert_validity: workload_rng.chance_bps(5_000),
                allow_rsa1024: profile == FaultProfile::Clean || workload_rng.chance_bps(7_500),
                allow_sha1: buggify.is_active(BuggifySite::AllowSha1Policy)
                    || workload_rng.chance_bps(2_500),
                sp_views: BTreeMap::new(),
                sp_encryption_keys: BTreeMap::new(),
            });
        }

        let mut sps = Vec::with_capacity(num_sps);
        let rsa_pool = keys.rsa_decryption_pool();
        for j in 0..num_sps {
            let signing_key_id = keys.pick_weighted_signing_key(&mut workload_rng);
            let initial_dec_count = if profile == FaultProfile::KeyRotationHeavy {
                2
            } else {
                1 + usize::from(workload_rng.chance_bps(3_500))
            };
            let mut dec_pool = rsa_pool.to_vec();
            workload_rng.shuffle(&mut dec_pool);
            dec_pool.truncate(initial_dec_count);
            let allow_rsa_1_5 = workload_rng.chance_bps(5_000);
            let allow_unsigned_cbc = workload_rng.chance_bps(4_500);
            let require_assertions_signed =
                profile != FaultProfile::Clean && workload_rng.chance_bps(3_500);
            let enforce_certificate_validity = workload_rng.chance_bps(5_000);
            let allow_sha1 =
                buggify.is_active(BuggifySite::AllowSha1Policy) || workload_rng.chance_bps(3_000);
            let allow_rsa1024 = profile == FaultProfile::Clean || workload_rng.chance_bps(7_500);
            let accept_idp_initiated =
                profile == FaultProfile::Clean || workload_rng.chance_bps(7_500);
            let timing =
                TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                    .expect("valid SP timing policy");
            let entity_id = format!("https://sp-{j}.example");
            let acs_url = format!("https://sp-{j}.example/acs");
            let config = build_sp_config(
                &entity_id,
                &acs_url,
                &keys,
                signing_key_id,
                &dec_pool,
                allow_rsa_1_5,
                allow_unsigned_cbc,
                require_assertions_signed,
                enforce_certificate_validity,
                allow_rsa1024,
                allow_sha1,
                timing,
            );
            let (offset_ms, drift_ms) = match profile {
                FaultProfile::Clean => (0, 0),
                FaultProfile::ClockChaos => (
                    workload_rng.gen_range_i64_inclusive(-12_000, 12_000),
                    workload_rng.gen_range_i64_inclusive(-1_000, 1_000),
                ),
                _ => (
                    workload_rng.gen_range_i64_inclusive(-2_000, 2_000),
                    workload_rng.gen_range_i64_inclusive(-100, 100),
                ),
            };
            let sub_id = 1_000 + j as u64;
            sps.push(SpActor {
                entity_id,
                acs_url,
                signing_key_id,
                published_signing_key_ids: vec![signing_key_id],
                decryption_key_ids: dec_pool,
                allow_rsa_1_5,
                allow_unsigned_cbc,
                require_assertions_signed,
                enforce_certificate_validity,
                allow_rsa1024,
                allow_sha1,
                accept_idp_initiated,
                timing,
                config,
                clock: ActorClock::new(offset_ms, drift_ms, EPOCH_MS),
                entropy: FaultyEntropy::new(
                    SimRng::derive(cfg.seed, StreamTag::Actor, sub_id),
                    SimRng::derive(cfg.seed, StreamTag::Faults, sub_id),
                    FaultSchedule::Healthy,
                ),
                idp_views: BTreeMap::new(),
                pending_requests: BTreeMap::new(),
                replay_cache: BTreeMap::new(),
                eviction_floor_ms: EPOCH_MS - 3_600_000,
                last_jump_was_backward: false,
            });
        }

        let mut world = Self {
            cfg,
            profile,
            sim_ms: EPOCH_MS,
            current_step: 0,
            seq: 0,
            keys,
            idps,
            sps,
            workload_rng,
            attacker_rng,
            encrypt_rng,
            buggify,
            queue: BinaryHeap::new(),
            oracle: Oracle::new(),
            probes: Probes::default(),
            transcript: SimTranscriptHash::new(),
            event_log: EventLog::new(24),
            captured_responses: Vec::new(),
            captured_requests: Vec::new(),
            honest_accepted: 0,
            honest_attempted: 0,
            healed_phase: false,
        };

        world.transcript.update_tag("setup");
        world.transcript.update_u64(cfg.seed);
        world.transcript.update_u64(world.idps.len() as u64);
        world.transcript.update_u64(world.sps.len() as u64);

        // Exchange initial valid metadata across all IdP <-> SP pairs.
        for i in 0..num_idps {
            world.install_idp_metadata(i, None, false, false, false, 600_000, 900_000);
        }
        for j in 0..num_sps {
            world.install_sp_metadata(j, false, 900_000);
        }
        world
    }

    fn sync_repro_ctx(&self) {
        let ctx = ReproContext {
            seed: self.cfg.seed,
            steps: self.cfg.steps,
            current_step: self.current_step,
            virtual_time_ms: self.sim_ms,
            topology: format!("{} IdPs x {} SPs", self.idps.len(), self.sps.len()),
            buggify_enabled: self.buggify.enabled(),
            buggify_flags: self.buggify.active_names(),
            fault_profile: self.profile.name(),
            last_events: self.event_log.snapshot(),
        };
        CURRENT_REPRO.with(|cell| {
            *cell.borrow_mut() = ctx;
        });
    }

    fn log_event(&mut self, msg: String) {
        self.event_log.push(msg);
    }

    fn schedule(&mut self, delay_ms: i64, kind: EventKind) {
        let deliver_at_ms = self.sim_ms.saturating_add(delay_ms.max(0));
        let tie_key = if self.buggify.fire(BuggifySite::ShuffleSimultaneousEvents) {
            self.workload_rng.next_u64()
        } else {
            0
        };
        self.seq += 1;
        let seq = self.seq;
        self.queue.push(Reverse(ScheduledEvent {
            deliver_at_ms,
            tie_key,
            seq,
            kind,
        }));
    }

    fn make_timestamp(&mut self, ms: i64) -> Timestamp {
        if self.buggify.fire(BuggifySite::SubMsTimestamps) {
            let extra = (self.workload_rng.next_u32() % 999_999) as i32;
            let ts = ts_from_ms_subms(ms, extra);
            if self.workload_rng.chance_bps(5_000) {
                truncate_millis(ts)
            } else {
                ts
            }
        } else {
            ts_from_ms(ms)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install_idp_metadata(
        &mut self,
        idp_idx: usize,
        target_sp: Option<usize>,
        mix_ca: bool,
        tighter_outer: bool,
        include_expired_cert: bool,
        entity_ttl_ms: i64,
        desc_ttl_ms: i64,
    ) {
        let idp = &self.idps[idp_idx];
        let mut cert_groups: Vec<Vec<Certificate>> = idp
            .published_key_ids
            .iter()
            .map(|&kid| vec![self.keys.get(kid).cert.clone()])
            .collect();
        if include_expired_cert {
            cert_groups.push(vec![self.keys.get(self.keys.ec_p256_expired).cert.clone()]);
            cert_groups.push(vec![self.keys.get(self.keys.ec_p256_future).cert.clone()]);
        }
        let mut ca_certs_dropped = Vec::new();
        let has_small_leaf = idp.published_key_ids.contains(&self.keys.rsa1024_leaf);
        if mix_ca && !has_small_leaf && !cert_groups.is_empty() {
            let ca_cert = self.keys.get(self.keys.rsa1024_ca).cert.clone();
            // Mix CA cert alongside a leaf cert in the same KeyDescriptor so MetadataCertCache strips it.
            if !cert_groups[0][0].is_ca() {
                cert_groups[0].push(ca_cert.clone());
                ca_certs_dropped.push(ca_cert);
            }
        }
        let entity_valid_until = Some(ts_from_ms(self.sim_ms.saturating_add(entity_ttl_ms)));
        let desc_valid_until = Some(ts_from_ms(self.sim_ms.saturating_add(desc_ttl_ms)));
        let raw_ed = build_idp_entity_descriptor(
            &idp.entity_id,
            &idp.post_url,
            &idp.redirect_url,
            &cert_groups,
            entity_valid_until,
            desc_valid_until,
        );

        let (ed, effective_valid_until, applied_tighter) = if tighter_outer {
            let outer_vu = ts_from_ms(self.sim_ms.saturating_add(entity_ttl_ms.min(25_000)));
            let agg = wrap_in_entities_descriptor(vec![raw_ed], Some(outer_vu));
            let (leaf, eff) = agg.iter().next().expect("EntitiesDescriptor yields leaf");
            let effective_ed = leaf.with_effective_valid_until(eff);
            let is_tighter = entity_valid_until.is_some_and(|e| eff.is_some_and(|o| o < e));
            (effective_ed, eff, is_tighter)
        } else {
            (raw_ed, entity_valid_until, false)
        };

        let targets: Vec<usize> = match target_sp {
            Some(j) => vec![j],
            None => (0..self.sps.len()).collect(),
        };
        for j in targets {
            let sp_bound = self.sps[j]
                .config
                .with_idp(ed.clone())
                .expect("bind IdP metadata");
            let _ = self.sps[j].idp_views.insert(
                idp_idx,
                BoundIdpView {
                    sp: sp_bound,
                    effective_valid_until,
                    desc_valid_until,
                    ca_certs_dropped: ca_certs_dropped.clone(),
                    tighter_outer_valid_until: applied_tighter,
                },
            );
        }
    }

    fn install_sp_metadata(&mut self, sp_idx: usize, mix_ca: bool, ttl_ms: i64) {
        let sp = &self.sps[sp_idx];
        let mut ed: EntityDescriptor = sp
            .config
            .metadata_at(ts_from_ms(self.sim_ms))
            .expect("generate SP metadata");
        let vu = Some(ts_from_ms(self.sim_ms.saturating_add(ttl_ms)));
        ed.valid_until = vu;
        if let Some(sd) = ed.sp_sso_descriptors.first_mut() {
            sd.valid_until = vu;
            // Include any previous rollover signing certificates too.
            for &kid in &sp.published_signing_key_ids {
                if kid != sp.signing_key_id {
                    sd.key_descriptors.push(samael::metadata::KeyDescriptor {
                        key_use: Some("signing".to_owned()),
                        key_info: samael::key_info::KeyInfo {
                            id: None,
                            x509_data: vec![samael::key_info::X509Data {
                                certificates: vec![self.keys.get(kid).cert.to_base64()],
                            }],
                        },
                        encryption_methods: Vec::new(),
                    });
                }
            }
        }
        let mut ca_certs_dropped = Vec::new();
        let has_small_leaf = sp
            .published_signing_key_ids
            .contains(&self.keys.rsa1024_leaf);
        if mix_ca && !has_small_leaf && !self.keys.get(sp.signing_key_id).cert.is_ca() {
            let ca = self.keys.get(self.keys.rsa1024_ca).cert.clone();
            add_mixed_ca_cert_to_sp_ed(&mut ed, &ca);
            ca_certs_dropped.push(ca);
        }
        let mut registered_acs_urls = BTreeSet::new();
        let _ = registered_acs_urls.insert(sp.acs_url.clone());
        let dec_keys = sp.decryption_key_ids.clone();

        for idp in &mut self.idps {
            let meta = SpMetadata::from_descriptor(ed.clone())
                .expect("parse SP metadata")
                .with_certificate_validity_enforced(idp.enforce_sp_cert_validity);
            let _ = idp.sp_views.insert(
                sp_idx,
                BoundSpView {
                    metadata: meta,
                    effective_valid_until: vu,
                    desc_valid_until: vu,
                    ca_certs_dropped: ca_certs_dropped.clone(),
                    registered_acs_urls: registered_acs_urls.clone(),
                },
            );
            let _ = idp.sp_encryption_keys.insert(sp_idx, dec_keys.clone());
        }
    }

    fn rebuild_sp_config(&mut self, sp_idx: usize) {
        let sp = &mut self.sps[sp_idx];
        sp.config = build_sp_config(
            &sp.entity_id,
            &sp.acs_url,
            &self.keys,
            sp.signing_key_id,
            &sp.decryption_key_ids,
            sp.allow_rsa_1_5,
            sp.allow_unsigned_cbc,
            sp.require_assertions_signed,
            sp.enforce_certificate_validity,
            sp.allow_rsa1024,
            sp.allow_sha1,
            sp.timing,
        );
        // Rebind every cached IdP descriptor onto the updated SpConfig.
        for view in sp.idp_views.values_mut() {
            let ed = view.sp.idp_metadata().clone();
            view.sp = sp.config.with_idp(ed).expect("rebind IdP metadata");
        }
    }

    fn start(&mut self) -> Result<(), String> {
        let steps = self.cfg.steps;
        for step in 0..steps {
            self.current_step = step;
            let dt = match self.profile {
                FaultProfile::Clean => 1_000,
                FaultProfile::ClockChaos => self.workload_rng.gen_range_i64_inclusive(500, 4_000),
                _ => self.workload_rng.gen_range_i64_inclusive(500, 2_000),
            };
            self.sim_ms = self.sim_ms.saturating_add(dt);

            for idp in &mut self.idps {
                idp.clock.advance_step();
            }
            for sp in &mut self.sps {
                sp.clock.advance_step();
            }

            // Deliver any events due up to `sim_ms`.
            self.drain_due_events(self.sim_ms)?;

            // Choose an action for this step.
            self.run_workload_step(step)?;
            self.sync_repro_ctx();
        }

        // Advance past remaining in-flight events (bounded so simulation stays fast).
        if let Some(Reverse(ev)) = self.queue.peek() {
            let horizon = self.sim_ms.saturating_add(60_000).max(ev.deliver_at_ms);
            self.sim_ms = horizon.min(self.sim_ms.saturating_add(600_000));
        }
        self.drain_due_events(self.sim_ms)?;
        Ok(())
    }

    fn run_workload_step(&mut self, step: usize) -> Result<(), String> {
        let roll = self.workload_rng.gen_range_u64(100);
        match self.profile {
            FaultProfile::Clean => {
                if roll < 55 {
                    self.emit_sp_initiated_request(false)?;
                } else {
                    self.emit_idp_initiated_response(None)?;
                }
            }
            FaultProfile::AdversarialHeavy => {
                if roll < 14 {
                    self.emit_sp_initiated_request(true)?;
                } else if roll < 28 {
                    self.emit_idp_initiated_response(None)?;
                } else if roll < 36 {
                    self.maybe_rotate_or_refresh();
                } else if roll < 42 {
                    self.maybe_perturb_clock();
                } else if roll < 46 {
                    self.maybe_inject_entropy_fault()?;
                } else {
                    self.emit_adversarial_step(step)?;
                }
            }
            _ => {
                if roll < 22 {
                    self.emit_sp_initiated_request(true)?;
                } else if roll < 44 {
                    self.emit_idp_initiated_response(None)?;
                } else if roll < 58 {
                    self.maybe_rotate_or_refresh();
                } else if roll < 68 {
                    self.maybe_perturb_clock();
                } else if roll < 74 {
                    self.maybe_inject_entropy_fault()?;
                } else {
                    self.emit_adversarial_step(step)?;
                }
            }
        }
        Ok(())
    }

    fn emit_sp_initiated_request(&mut self, allow_buggify: bool) -> Result<(), String> {
        let sp_idx = self.workload_rng.gen_range_usize(self.sps.len());
        let idp_idx = self.workload_rng.gen_range_usize(self.idps.len());
        let use_redirect = self.workload_rng.chance_bps(5_000);
        let signed = self.workload_rng.chance_bps(6_500);
        let relay = if self.workload_rng.chance_bps(7_500) {
            if self.workload_rng.chance_bps(2_500) {
                "a/b?c=1".to_owned()
            } else {
                format!("relay-{}-{sp_idx}", self.workload_rng.next_u32() % 10_000)
            }
        } else {
            String::new()
        };

        let sp_now_ms = self.sps[sp_idx].clock.now_ms(self.sim_ms);
        let now = if allow_buggify {
            self.make_timestamp(sp_now_ms)
        } else {
            ts_from_ms(sp_now_ms)
        };
        let binding = if use_redirect {
            Binding::HttpRedirect
        } else {
            Binding::HttpPost
        };
        let dest = match self.sps[sp_idx].idp_views[&idp_idx]
            .sp
            .idp_sso_url_at(binding, now)
        {
            Some(url) => url.to_owned(),
            None => {
                self.probes.record(Probe::SometimesRejectedExpiredMetadata);
                return Ok(());
            }
        };

        let req_res = {
            let sp = &mut self.sps[sp_idx];
            sp.idp_views[&idp_idx]
                .sp
                .make_authn_request_at_with_rng(&dest, now, &mut sp.entropy)
        };
        let req = match req_res {
            Ok(r) => r,
            Err(SpError::Crypto(samael::crypto::CryptoError::RandomGenerationFailed(_))) => {
                self.probes.record(Probe::SometimesRejectedEntropyFault);
                return Ok(());
            }
            Err(err) => {
                if self.cfg.require_all_honest_succeed {
                    return Err(format!("honest make_authn_request failed: {err:?}"));
                }
                return Ok(());
            }
        };

        let sp_key_id = self.sps[sp_idx].signing_key_id;
        let sp_key = self.keys.get(sp_key_id).clone();
        let policy = policy_for(self.sps[sp_idx].allow_rsa1024, self.sps[sp_idx].allow_sha1);
        let use_html_form = !use_redirect
            && allow_buggify
            && (self.buggify.fire(BuggifySite::UseHttpPostHtmlForm)
                || self.workload_rng.chance_bps(2_000));
        let use_self_signed = !use_redirect
            && signed
            && allow_buggify
            && (self
                .buggify
                .fire(BuggifySite::UseSelfSignedAuthnRequestPath)
                || self.workload_rng.chance_bps(2_500));

        let (payload, captured_redirect, captured_post_xml) = if use_redirect {
            let url_res = if signed {
                let alg = sp_key.creds.default_signature_algorithm();
                req.signed_redirect_with_policy_and_rng(
                    &relay,
                    &sp_key.private_key,
                    alg,
                    &policy,
                    &mut self.sps[sp_idx].entropy,
                )
            } else {
                req.redirect(&relay)
            };
            let mut url = match url_res {
                Ok(u) => u,
                Err(SpError::UrlSign(samael::crypto::UrlVerifierError::Crypto(
                    samael::crypto::CryptoError::RandomGenerationFailed(_),
                ))) => {
                    self.probes.record(Probe::SometimesRejectedEntropyFault);
                    return Ok(());
                }
                Err(err) => {
                    if self.cfg.require_all_honest_succeed {
                        return Err(format!("honest redirect failed: {err:?}"));
                    }
                    return Ok(());
                }
            };
            let raw_url = url.clone();
            let mut origin_tag = RequestOriginTag::Honest;
            if allow_buggify && signed {
                if self.buggify.fire(BuggifySite::BenignExtraQueryParams) {
                    url.push_str("&dst_extra=ok");
                    origin_tag = RequestOriginTag::EquivBenignExtraParam;
                } else if self.buggify.fire(BuggifySite::RedirectTrailingAmp) {
                    url.push('&');
                }
                if self.buggify.fire(BuggifySite::RedirectUrlFragment) {
                    url.push_str("#frag");
                    if origin_tag == RequestOriginTag::Honest {
                        origin_tag = RequestOriginTag::EquivTrailingFragment;
                    }
                }
            }
            let (url_or_query, is_raw_query) = if origin_tag
                != RequestOriginTag::EquivTrailingFragment
                && self.workload_rng.chance_bps(2_500)
                && let Some((_, query_and_frag)) = url.split_once('?')
            {
                let query = query_and_frag.split('#').next().unwrap_or(query_and_frag);
                (query.to_owned(), true)
            } else {
                (url, false)
            };
            let p = RequestPayload::Redirect {
                url_or_query,
                is_raw_query,
                signed,
            };
            self.record_and_schedule_request(
                sp_idx,
                idp_idx,
                &req,
                signed,
                &relay,
                &sp_key.cert,
                sp_now_ms,
                p,
                origin_tag,
                false,
                Some(raw_url),
                None,
            );
            return Ok(());
        } else if use_html_form {
            let post_res = if signed {
                req.signed_post_with_policy_and_rng(
                    &relay,
                    &sp_key.creds,
                    &policy,
                    &mut self.sps[sp_idx].entropy,
                )
            } else {
                req.post(&relay)
            };
            let pb = match post_res {
                Ok(p) => p,
                Err(SpError::SignXml(samael::SignXmlError::Crypto(
                    samael::crypto::CryptoError::RandomGenerationFailed(_),
                ))) => {
                    self.probes.record(Probe::SometimesRejectedEntropyFault);
                    return Ok(());
                }
                Err(err) => {
                    if self.cfg.require_all_honest_succeed {
                        return Err(format!("honest signed_post failed: {err:?}"));
                    }
                    return Ok(());
                }
            };
            let html = pb.to_html_form();
            let b64 = extract_hidden_input(&html, "SAMLRequest")
                .expect("HTML form contains SAMLRequest")
                .to_owned();
            let raw_xml = decode_base64_xml_bounded(&b64, DEFAULT_MAX_XML_BYTES)
                .ok()
                .and_then(|v| String::from_utf8(v).ok());
            (
                RequestPayload::Post {
                    saml_request_b64: b64,
                    from_html_form: true,
                    signed,
                },
                None,
                raw_xml,
            )
        } else {
            let post_res = if signed {
                req.signed_post_with_policy_and_rng(
                    &relay,
                    &sp_key.creds,
                    &policy,
                    &mut self.sps[sp_idx].entropy,
                )
            } else {
                req.post(&relay)
            };
            let pb = match post_res {
                Ok(p) => p,
                Err(SpError::SignXml(samael::SignXmlError::Crypto(
                    samael::crypto::CryptoError::RandomGenerationFailed(_),
                ))) => {
                    self.probes.record(Probe::SometimesRejectedEntropyFault);
                    return Ok(());
                }
                Err(err) => {
                    if self.cfg.require_all_honest_succeed {
                        return Err(format!("honest post failed: {err:?}"));
                    }
                    return Ok(());
                }
            };
            let raw_xml = decode_base64_xml_bounded(&pb.saml_request, DEFAULT_MAX_XML_BYTES)
                .ok()
                .and_then(|v| String::from_utf8(v).ok());
            let mut b64 = pb.saml_request;
            if allow_buggify && self.buggify.fire(BuggifySite::XmlWhitespaceInBase64) {
                b64 = xml_whitespace_wrap_b64(&b64, &mut self.workload_rng);
            }
            (
                RequestPayload::Post {
                    saml_request_b64: b64,
                    from_html_form: false,
                    signed,
                },
                None,
                raw_xml,
            )
        };

        self.record_and_schedule_request(
            sp_idx,
            idp_idx,
            &req,
            signed,
            &relay,
            &sp_key.cert,
            sp_now_ms,
            payload,
            RequestOriginTag::Honest,
            use_self_signed,
            captured_redirect,
            captured_post_xml,
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_and_schedule_request(
        &mut self,
        sp_idx: usize,
        idp_idx: usize,
        req: &AuthnRequest,
        signed: bool,
        relay: &str,
        cert: &Certificate,
        sp_now_ms: i64,
        payload: RequestPayload,
        origin: RequestOriginTag,
        use_self_signed_path: bool,
        captured_redirect: Option<String>,
        captured_post_xml: Option<String>,
    ) {
        let _ = self.sps[sp_idx]
            .pending_requests
            .insert(req.id.clone(), sp_now_ms);
        self.oracle.record_request(
            req.id.clone(),
            IssuedRequest {
                sp_idx,
                idp_idx,
                signed,
                acs_url: self.sps[sp_idx].acs_url.clone(),
                signing_cert: signed.then(|| cert.clone()),
            },
        );
        self.transcript.update_tag("emit_req");
        self.transcript.update_i64(sp_now_ms);
        self.transcript.update_bytes(req.id.as_bytes());
        self.log_event(format!(
            "sp{sp_idx}->idp{idp_idx} req {} signed={signed}",
            req.id
        ));
        let is_redirect = matches!(payload, RequestPayload::Redirect { .. });
        let expected_raw_relay_state =
            (is_redirect && !relay.is_empty()).then(|| rfc3986_percent_encode(relay));
        if self.captured_requests.len() < 32
            && (captured_redirect.is_some() || captured_post_xml.is_some())
        {
            self.captured_requests.push(CapturedRequest {
                sp_idx,
                idp_idx,
                redirect_url: captured_redirect,
                post_xml: captured_post_xml,
                signed,
                expected_raw_relay_state: expected_raw_relay_state.clone(),
            });
        }
        let delay = if self.profile == FaultProfile::Clean {
            200
        } else {
            self.workload_rng.gen_range_i64_inclusive(0, 1_500)
        };
        let drop_it =
            self.profile == FaultProfile::NetworkAndReplay && self.workload_rng.chance_bps(500);
        if !drop_it {
            let mut delivery = DeliveredRequest::new(idp_idx, payload, origin);
            delivery.use_self_signed_path = use_self_signed_path;
            delivery.expected_raw_relay_state = expected_raw_relay_state;
            self.schedule(delay, EventKind::DeliverRequest(Box::new(delivery)));
        }
    }

    fn pick_response_mode(&mut self) -> ResponseMode {
        let idx = self.workload_rng.choose_weighted(&[26, 16, 14, 10, 20, 14]);
        ResponseMode::ALL[idx]
    }

    fn emit_idp_initiated_response(
        &mut self,
        forced: Option<(usize, usize, Option<String>, ResponseMode)>,
    ) -> Result<(), String> {
        let (idp_idx, sp_idx, irt, mode) = match forced {
            Some(f) => f,
            None => {
                let i = self.workload_rng.gen_range_usize(self.idps.len());
                let j = self.workload_rng.gen_range_usize(self.sps.len());
                let m = self.pick_response_mode();
                (i, j, None, m)
            }
        };
        let acs_url = self.sps[sp_idx].acs_url.clone();
        let sp_entity_id = self.sps[sp_idx].entity_id.clone();
        self.build_and_schedule_response(idp_idx, sp_idx, &sp_entity_id, &acs_url, irt, mode, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_and_schedule_response(
        &mut self,
        idp_idx: usize,
        sp_idx: usize,
        sp_entity_id: &str,
        acs_url: &str,
        in_response_to: Option<String>,
        mode: ResponseMode,
        is_healed: bool,
    ) -> Result<(), String> {
        let (user, role) = *self.workload_rng.choose(USERS);
        let multi_valued = !is_healed
            && self.profile != FaultProfile::Clean
            && (self.buggify.fire(BuggifySite::MultiValuedAttributes)
                || self.workload_rng.chance_bps(2_500));
        let roles_multi = [role, "member"];
        let attrs_single = [ResponseAttribute::new("role", role)];
        let attrs_multi = [ResponseAttribute::many("roles", &roles_multi)];
        let attr_slice: &[ResponseAttribute<'_>] = if multi_valued {
            &attrs_multi
        } else {
            &attrs_single
        };
        let mut expected_attrs = BTreeMap::new();
        if multi_valued {
            let _ = expected_attrs.insert(
                "roles".to_owned(),
                vec![role.to_owned(), "member".to_owned()],
            );
        } else {
            let _ = expected_attrs.insert("role".to_owned(), vec![role.to_owned()]);
        }

        let idp_entity_id = self.idps[idp_idx].entity_id.clone();
        let mut params = AuthnResponseParams::new(&idp_entity_id, sp_entity_id, acs_url, user)
            .attributes(attr_slice)
            .validity(SignedDuration::from_secs(
                if self.profile == FaultProfile::Clean || is_healed {
                    300
                } else {
                    90
                },
            ));
        if let Some(ref req_id) = in_response_to {
            params = params.in_response_to(req_id);
        }

        let idp_now_ms = self.idps[idp_idx].clock.now_ms(self.sim_ms);
        let now = if is_healed || self.profile == FaultProfile::Clean {
            ts_from_ms(idp_now_ms)
        } else {
            self.make_timestamp(idp_now_ms)
        };

        let signer_key_id = self.idps[idp_idx].active_key_id;
        let signer_entry = self.keys.get(signer_key_id).clone();
        let allow_sha1 = self.sps[sp_idx].allow_sha1;
        let use_sha1 = !is_healed
            && allow_sha1
            && (self.buggify.fire(BuggifySite::AllowSha1Policy)
                || self.workload_rng.chance_bps(1_500));
        let use_sha1_sig = use_sha1 && signer_entry.kind.is_rsa();
        let use_sha1_digest = use_sha1 && !use_sha1_sig;

        let enc_opts = if mode.is_encrypted() {
            let sp_dec_keys = self.idps[idp_idx]
                .sp_encryption_keys
                .get(&sp_idx)
                .cloned()
                .unwrap_or_else(|| vec![self.keys.rsa2048_1]);
            let prefer_fallback = !is_healed
                && sp_dec_keys.len() > 1
                && (self.buggify.fire(BuggifySite::PreferFallbackDecryptionKey)
                    || self.workload_rng.chance_bps(3_500));
            let (target_kid, used_fallback_key) = if prefer_fallback {
                let idx = 1 + self.workload_rng.gen_range_usize(sp_dec_keys.len() - 1);
                (sp_dec_keys[idx], true)
            } else {
                (sp_dec_keys[0], false)
            };
            let target_pub = self
                .keys
                .get(target_kid)
                .rsa_pub
                .as_ref()
                .expect("decryption key is RSA");
            let mut decoy_pubs = Vec::new();
            if !is_healed
                && self.profile != FaultProfile::Clean
                && (self.buggify.fire(BuggifySite::MultiEncryptedKeyDecoy)
                    || self.workload_rng.chance_bps(2_500))
            {
                let pool = self.keys.rsa_decryption_pool();
                for cand in pool.into_iter().chain([self.keys.rsa3072]) {
                    if !self.sps[sp_idx].decryption_key_ids.contains(&cand)
                        && let Some(pk) = self.keys.get(cand).rsa_pub.as_ref()
                    {
                        decoy_pubs.push(pk);
                        if decoy_pubs.len() == 1 {
                            break;
                        }
                    }
                }
            }
            let sibling_mode = !is_healed
                && self.profile != FaultProfile::Clean
                && (self.buggify.fire(BuggifySite::SiblingEncryptedKey)
                    || self.workload_rng.chance_bps(2_500));
            let content_alg = if is_healed {
                ContentEncryptionAlgorithm::Aes128Gcm
            } else if mode.outer_signed() {
                if self.workload_rng.chance_bps(4_000) {
                    *self.workload_rng.choose(&[
                        ContentEncryptionAlgorithm::Aes128Cbc,
                        ContentEncryptionAlgorithm::Aes192Cbc,
                        ContentEncryptionAlgorithm::Aes256Cbc,
                    ])
                } else {
                    *self.workload_rng.choose(&[
                        ContentEncryptionAlgorithm::Aes128Gcm,
                        ContentEncryptionAlgorithm::Aes192Gcm,
                        ContentEncryptionAlgorithm::Aes256Gcm,
                    ])
                }
            } else if self.sps[sp_idx].allow_unsigned_cbc && self.workload_rng.chance_bps(4_500) {
                *self.workload_rng.choose(&[
                    ContentEncryptionAlgorithm::Aes128Cbc,
                    ContentEncryptionAlgorithm::Aes256Cbc,
                ])
            } else {
                *self.workload_rng.choose(&[
                    ContentEncryptionAlgorithm::Aes128Gcm,
                    ContentEncryptionAlgorithm::Aes192Gcm,
                    ContentEncryptionAlgorithm::Aes256Gcm,
                ])
            };
            #[cfg(feature = "rsa-1-5")]
            let key_wrap = if !is_healed
                && mode.outer_signed()
                && self.sps[sp_idx].allow_rsa_1_5
                && self.workload_rng.chance_bps(3_500)
            {
                KeyWrapSpec::Pkcs1v15
            } else {
                pick_oaep_spec(&mut self.encrypt_rng)
            };
            #[cfg(not(feature = "rsa-1-5"))]
            let key_wrap = pick_oaep_spec(&mut self.encrypt_rng);

            Some(EncOpts {
                target_pub,
                decoy_pubs,
                sibling_mode,
                key_wrap,
                content_alg,
                used_fallback_key,
            })
        } else {
            None
        };

        let policy = policy_for(true, allow_sha1);
        let add_comments = !is_healed
            && self.profile != FaultProfile::Clean
            && self.buggify.fire(BuggifySite::ExtraXmlComments);

        // Exercise the production `IdentityProvider::sign_authn_response_at_with_rng` across all
        // three `ResponseSigning` modes (`Response`, `Assertion`, `ResponseAndAssertion`) when no
        // SHA-1 or comment override is active.
        let built = if let Some(signing_mode) = mode.response_signing()
            && !use_sha1_sig
            && !use_sha1_digest
            && !add_comments
        {
            let signed_params = params.signing(signing_mode);
            let xml_res = {
                let idp = &mut self.idps[idp_idx];
                idp.idp
                    .clone()
                    .with_signature_policy(policy.clone())
                    .sign_authn_response_at_with_rng(&signed_params, now, &mut idp.entropy)
            };
            let xml = match xml_res {
                Ok(x) => x,
                Err(samael::idp::Error::Crypto(
                    samael::crypto::CryptoError::RandomGenerationFailed(_),
                )) => {
                    self.probes.record(Probe::SometimesRejectedEntropyFault);
                    return Ok(());
                }
                Err(err) => {
                    return Err(format!("sign_authn_response ({mode:?}) failed: {err:?}"));
                }
            };
            let response_id = extract_id_after(&xml, "<saml2p:Response")
                .expect("Response ID")
                .to_owned();
            let assertion_id = extract_id_after(&xml, "<saml2:Assertion")
                .expect("Assertion ID")
                .to_owned();
            BuiltResponse {
                xml,
                inner_assertion_xml: String::new(),
                response_id,
                assertion_id,
                mode,
                outer_cert: mode.outer_signed().then(|| signer_entry.cert.clone()),
                inner_cert: mode.inner_signed().then(|| signer_entry.cert.clone()),
                key_wrap: None,
                content_alg: None,
                used_sibling_key: false,
                used_decoy_key: false,
                used_fallback_decryption_key: false,
                used_sha1: false,
                not_on_or_after: now.checked_add(params.validity).expect("noa"),
            }
        } else {
            let mut opts = ResponseBuildOpts::new(mode, &signer_entry.creds);
            opts.use_sha1_sig = use_sha1_sig;
            opts.use_sha1_digest = use_sha1_digest;
            opts.enc = enc_opts;
            opts.add_extra_xml_comments = add_comments;
            let res = {
                let idp = &mut self.idps[idp_idx];
                build_response_at_with_rng(
                    &idp.idp,
                    &params,
                    &opts,
                    now,
                    &policy,
                    &mut self.encrypt_rng,
                    &mut idp.entropy,
                )
            };
            match res {
                Ok(b) => b,
                Err(samael::idp::Error::Crypto(
                    samael::crypto::CryptoError::RandomGenerationFailed(_),
                )) => {
                    self.probes.record(Probe::SometimesRejectedEntropyFault);
                    return Ok(());
                }
                Err(err) => {
                    return Err(format!("build_response failed ({mode:?}): {err:?}"));
                }
            }
        };

        let used_rsa_1_5 = built.key_wrap.is_some_and(KeyWrapSpec::is_rsa_1_5);
        let used_cbc = built.content_alg.is_some_and(|a| !a.is_aead());

        self.oracle.record_assertion(IssuedAssertion {
            assertion_id: built.assertion_id.clone(),
            response_id: built.response_id.clone(),
            idp_idx,
            target_sp_idx: sp_idx,
            subject_name_id: user.to_owned(),
            attributes: expected_attrs,
            in_response_to: in_response_to.clone(),
            mode,
            outer_cert: built.outer_cert.clone(),
            inner_cert: built.inner_cert.clone(),
            not_on_or_after: built.not_on_or_after,
            used_rsa_1_5,
            used_cbc,
        });

        self.transcript.update_tag("emit_resp");
        self.transcript.update_bytes(built.assertion_id.as_bytes());
        self.transcript.update_u64(mode as u64);

        let is_idp_initiated = in_response_to.is_none();
        let mut delivery = DeliveredResponse::new(
            sp_idx,
            idp_idx,
            built.xml.clone(),
            DeliveryOrigin::Honest {
                assertion_id: built.assertion_id.clone(),
            },
            mode,
        );
        delivery.via_post_b64 = self.workload_rng.chance_bps(5_000);
        delivery.whitespace_wrap_b64 = !is_healed
            && self.profile != FaultProfile::Clean
            && self.buggify.fire(BuggifySite::XmlWhitespaceInBase64);
        delivery.signer_key_kind = Some(signer_entry.kind);
        delivery.used_sha1 = built.used_sha1;
        delivery.used_rsa_1_5 = used_rsa_1_5;
        delivery.used_cbc = used_cbc;
        delivery.used_sibling_key = built.used_sibling_key;
        delivery.used_decoy_key = built.used_decoy_key;
        delivery.used_fallback_key = built.used_fallback_decryption_key;
        delivery.has_multi_valued_attrs = multi_valued;
        delivery.is_idp_initiated = is_idp_initiated;
        delivery.expected_in_response_to = in_response_to.clone();

        if !is_healed && self.captured_responses.len() < 48 {
            self.captured_responses.push(CapturedResponse {
                built: built.clone(),
                idp_idx,
                sp_idx,
                signer_key_kind: signer_entry.kind,
                is_idp_initiated,
                in_response_to,
                has_multi_valued_attrs: multi_valued,
            });
        }

        if is_healed {
            self.handle_deliver_response(delivery)?;
            return Ok(());
        }

        let delay = if self.profile == FaultProfile::Clean {
            200
        } else {
            self.workload_rng.gen_range_i64_inclusive(0, 2_000)
        };
        let drop_it =
            self.profile == FaultProfile::NetworkAndReplay && self.workload_rng.chance_bps(500);
        if !drop_it {
            self.schedule(
                delay,
                EventKind::DeliverResponse(Box::new(delivery.clone())),
            );
        }
        if self.profile == FaultProfile::NetworkAndReplay && self.workload_rng.chance_bps(3_500) {
            let replay_delay = if self.workload_rng.chance_bps(5_000) {
                delay + self.workload_rng.gen_range_i64_inclusive(500, 10_000)
            } else {
                // After NotOnOrAfter + skew (90s + 30s = 120s).
                delay + 125_000
            };
            let mut dup = delivery;
            dup.origin = DeliveryOrigin::Honest {
                assertion_id: built.assertion_id,
            };
            self.schedule(replay_delay, EventKind::DeliverResponse(Box::new(dup)));
        }
        Ok(())
    }

    fn maybe_rotate_or_refresh(&mut self) {
        let roll = self.workload_rng.gen_range_u64(100);
        if roll < 35 {
            // Rotate an IdP signing key (keeping previous key in published set briefly).
            let i = self.workload_rng.gen_range_usize(self.idps.len());
            let new_kid = self.keys.pick_weighted_signing_key(&mut self.workload_rng);
            let old_kid = self.idps[i].active_key_id;
            self.idps[i].active_key_id = new_kid;
            self.idps[i].idp = IdentityProvider::new(self.keys.get(new_kid).creds.clone());
            self.idps[i].published_key_ids = if old_kid == new_kid {
                vec![new_kid]
            } else {
                vec![new_kid, old_kid]
            };
            let mix_ca = self.buggify.fire(BuggifySite::MixedCaAndLeafX509)
                || self.workload_rng.chance_bps(3_000);
            let tighter = self
                .buggify
                .fire(BuggifySite::EntitiesDescriptorTighterValidUntil)
                || self.workload_rng.chance_bps(2_500);
            let include_expired = self.workload_rng.chance_bps(3_000);
            self.probes.record(Probe::SometimesKeyRotation);
            self.log_event(format!("rotate idp{i} key {old_kid}->{new_kid}"));
            self.schedule(
                0,
                EventKind::RefreshIdpMetadata {
                    idp_idx: i,
                    target_sp: None,
                    mix_ca,
                    tighter_outer: tighter,
                    include_expired_cert: include_expired,
                },
            );
        } else if roll < 65 {
            // Rotate an SP signing key.
            let j = self.workload_rng.gen_range_usize(self.sps.len());
            let new_kid = self.keys.pick_weighted_signing_key(&mut self.workload_rng);
            let old_kid = self.sps[j].signing_key_id;
            self.sps[j].signing_key_id = new_kid;
            self.sps[j].published_signing_key_ids = if old_kid == new_kid {
                vec![new_kid]
            } else {
                vec![new_kid, old_kid]
            };
            self.rebuild_sp_config(j);
            let mix_ca = self.buggify.fire(BuggifySite::MixedCaAndLeafX509)
                || self.workload_rng.chance_bps(2_500);
            self.probes.record(Probe::SometimesKeyRotation);
            self.log_event(format!("rotate sp{j} sign key {old_kid}->{new_kid}"));
            self.schedule(0, EventKind::RefreshSpMetadata { sp_idx: j, mix_ca });
        } else {
            // Rotate SP decryption keys (1–2 normally, 3–4 during KeyRotationHeavy).
            let j = self.workload_rng.gen_range_usize(self.sps.len());
            let pool = self.keys.rsa_decryption_pool();
            let max_keys = if self.profile == FaultProfile::KeyRotationHeavy {
                3 + self.workload_rng.gen_range_usize(2)
            } else {
                1 + usize::from(self.workload_rng.chance_bps(6_000))
            };
            let new_primary = *self.workload_rng.choose(&pool);
            let mut updated = vec![new_primary];
            for &old in &self.sps[j].decryption_key_ids {
                if !updated.contains(&old) && updated.len() < max_keys {
                    updated.push(old);
                }
            }
            for &cand in &pool {
                if !updated.contains(&cand) && updated.len() < max_keys {
                    updated.push(cand);
                }
            }
            self.sps[j].decryption_key_ids = updated.clone();
            self.rebuild_sp_config(j);
            for idp in &mut self.idps {
                let _ = idp.sp_encryption_keys.insert(j, updated.clone());
            }
            self.probes.record(Probe::SometimesDecryptionKeyRotation);
            self.log_event(format!("rotate sp{j} dec keys -> {updated:?}"));
        }
    }

    fn maybe_perturb_clock(&mut self) {
        if !self.profile.faults_enabled() {
            return;
        }
        let j = self.workload_rng.gen_range_usize(self.sps.len());
        let roll = self.workload_rng.gen_range_u64(100);
        if roll < 45 {
            // Backward clock jump (clamped so we don't rewind past an already-evicted replay entry).
            let delta = self.workload_rng.gen_range_i64_inclusive(-25_000, -3_000);
            let cur = self.sps[j].clock.peek_ms(self.sim_ms);
            let target = cur.saturating_add(delta).max(self.sps[j].eviction_floor_ms);
            let applied = target.saturating_sub(cur);
            if applied < 0 {
                self.sps[j].clock.jump(applied);
                self.sps[j].last_jump_was_backward = true;
                self.log_event(format!("sp{j} clock jump {applied}ms"));
                // Immediately replay a cached assertion on this SP if one exists.
                if let Some((aid, _)) = self.sps[j].replay_cache.iter().next() {
                    let aid = aid.clone();
                    if let Some(cap) = self
                        .captured_responses
                        .iter()
                        .find(|c| c.built.assertion_id == aid && c.sp_idx == j)
                    {
                        let delivery = DeliveredResponse::from_captured(
                            cap,
                            DeliveryOrigin::Replay { assertion_id: aid },
                        );
                        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                    }
                }
            }
        } else if roll < 75
            && self
                .buggify
                .fire_with_bps(BuggifySite::BoundaryClockSnap, 6_000)
        {
            // Snap close to a tighter EntitiesDescriptor validUntil if any exists.
            let target_vu = self.sps[j]
                .idp_views
                .values()
                .find(|v| v.tighter_outer_valid_until)
                .and_then(|v| v.effective_valid_until);
            if let Some(vu) = target_vu {
                let offset_choices = [-1i64, 0, 1];
                let eps = *self.workload_rng.choose(&offset_choices);
                let cur = self.sps[j].clock.peek_ms(self.sim_ms);
                let target = vu.as_millisecond().saturating_add(eps);
                if target >= self.sps[j].eviction_floor_ms {
                    self.sps[j].clock.jump(target.saturating_sub(cur));
                    self.sps[j].last_jump_was_backward = target < cur;
                }
            }
        } else {
            let delta = self.workload_rng.gen_range_i64_inclusive(2_000, 15_000);
            self.sps[j].clock.jump(delta);
            self.sps[j].last_jump_was_backward = false;
        }
    }

    fn maybe_inject_entropy_fault(&mut self) -> Result<(), String> {
        if !self.profile.faults_enabled() {
            return Ok(());
        }
        let target_sp = self.workload_rng.chance_bps(5_000);
        let sched_roll = self.workload_rng.gen_range_u64(3);
        if target_sp {
            let j = self.workload_rng.gen_range_usize(self.sps.len());
            let sched = match sched_roll {
                0 => FaultSchedule::FailOnCall(self.sps[j].entropy.next_call_index()),
                1 => FaultSchedule::FailUntilHealed,
                _ => FaultSchedule::FailWithBps(5_000),
            };
            self.sps[j].entropy.set_schedule(sched);
            let res = self.emit_sp_initiated_request(false);
            self.sps[j].entropy.heal();
            res?;
        } else {
            let i = self.workload_rng.gen_range_usize(self.idps.len());
            let sched = match sched_roll {
                0 => FaultSchedule::FailOnCall(self.idps[i].entropy.next_call_index()),
                1 => FaultSchedule::FailUntilHealed,
                _ => FaultSchedule::FailWithBps(5_000),
            };
            self.idps[i].entropy.set_schedule(sched);
            let res = self.emit_idp_initiated_response(None);
            self.idps[i].entropy.heal();
            res?;
        }
        Ok(())
    }

    fn emit_adversarial_step(&mut self, _step: usize) -> Result<(), String> {
        if !self.profile.attacker_enabled() {
            return Ok(());
        }
        let roll = self.attacker_rng.gen_range_u64(100);
        if roll < 52 && !self.captured_responses.is_empty() {
            self.emit_response_attack();
        } else if roll < 76 && !self.captured_requests.is_empty() {
            self.emit_request_attack();
        } else {
            self.emit_targeted_scenario()?;
        }
        Ok(())
    }

    fn emit_response_attack(&mut self) {
        let cap_idx = self
            .attacker_rng
            .gen_range_usize(self.captured_responses.len());
        let sp_idx = self.captured_responses[cap_idx].sp_idx;
        let idp_idx = self.captured_responses[cap_idx].idp_idx;

        // Cross-SP or Cross-IdP forwarding.
        let sub_roll = self.attacker_rng.gen_range_u64(100);
        if sub_roll < 12 {
            let other_sp = (sp_idx + 1) % self.sps.len();
            if other_sp != sp_idx {
                let mut delivery = DeliveredResponse::from_captured(
                    &self.captured_responses[cap_idx],
                    DeliveryOrigin::CrossSp {
                        intended_sp_idx: sp_idx,
                    },
                );
                delivery.sp_idx = other_sp;
                self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                return;
            }
        } else if sub_roll < 24 {
            let other_idp = (idp_idx + 1) % self.idps.len();
            if other_idp != idp_idx {
                let mut delivery = DeliveredResponse::from_captured(
                    &self.captured_responses[cap_idx],
                    DeliveryOrigin::CrossIdp {
                        actual_idp_idx: idp_idx,
                    },
                );
                delivery.idp_idx = other_idp;
                self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                return;
            }
        } else if sub_roll < 36 {
            // Replay existing assertion.
            let cap = &self.captured_responses[cap_idx];
            let delivery = DeliveredResponse::from_captured(
                cap,
                DeliveryOrigin::Honest {
                    assertion_id: cap.built.assertion_id.clone(),
                },
            );
            self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
            return;
        }

        let base = self.captured_responses[cap_idx].built.clone();

        let target_sp_rsa_pub = self.sps[sp_idx]
            .decryption_key_ids
            .first()
            .and_then(|&kid| self.keys.get(kid).rsa_pub.as_ref());
        let wrong_rsa_pub = self
            .keys
            .get(self.keys.rsa3072)
            .rsa_pub
            .as_ref()
            .expect("rsa3072 pub");
        let wrong_is_actually_wrong = !self.sps[sp_idx]
            .decryption_key_ids
            .contains(&self.keys.rsa3072);

        let mut candidates = vec![
            ResponseAttackKind::XswWrapInForgedOuter,
            ResponseAttackKind::XswInjectSecondUnsignedAssertion,
            ResponseAttackKind::XswStaticAncestor,
            ResponseAttackKind::XswStaticObject,
            ResponseAttackKind::XswStaticXpath,
            ResponseAttackKind::XswStaticXpointer,
            ResponseAttackKind::Case2AddSiblingEncryptedAssertion,
            ResponseAttackKind::StripOuterSignature,
            ResponseAttackKind::StripInnerSignature,
            ResponseAttackKind::FlipSignatureValueByte,
            ResponseAttackKind::SwapInResponseTo,
            ResponseAttackKind::SwapRecipient,
            ResponseAttackKind::SwapDestination,
            ResponseAttackKind::SwapAudience,
            ResponseAttackKind::SwapIssuer,
            ResponseAttackKind::RemoveResponseIssuer,
            ResponseAttackKind::SwapIssuerFormat,
            ResponseAttackKind::NonSuccessStatusCode,
            ResponseAttackKind::RemoveAuthnInstant,
            ResponseAttackKind::RemoveAuthnContext,
            ResponseAttackKind::AddNotBeforeOnBearer,
            ResponseAttackKind::NbspPadIssuer,
            ResponseAttackKind::NbspPadDestination,
            ResponseAttackKind::XmlEncFlipCiphertextByte,
            ResponseAttackKind::XmlEncFlipIvByte,
            ResponseAttackKind::XmlEncFlipTagByte,
            ResponseAttackKind::XmlEncFlipWrappedKeyByte,
            ResponseAttackKind::XmlEncOaepParamsNonEmpty,
            ResponseAttackKind::XmlEncTooManyEncryptedKeys,
            ResponseAttackKind::DtdInjection,
            ResponseAttackKind::TextChangingCommentInNameId,
            ResponseAttackKind::EquivCommentInNameId,
            ResponseAttackKind::EquivCommentInAttrValue,
            ResponseAttackKind::EquivCase2MutateOuterWrapper,
        ];
        if wrong_is_actually_wrong {
            candidates.push(ResponseAttackKind::XmlEncWrongKey);
        }
        if !self.sps[sp_idx].allow_unsigned_cbc {
            candidates.push(ResponseAttackKind::XmlEncAesCbcDisallowedCase3);
        }
        #[cfg(feature = "rsa-1-5")]
        {
            candidates.push(ResponseAttackKind::XmlEncRsa15InCase3);
            if !self.sps[sp_idx].allow_rsa_1_5 {
                candidates.push(ResponseAttackKind::XmlEncRsa15DisallowedCase1b);
            }
            if self.sps[sp_idx].allow_rsa_1_5 {
                candidates.push(ResponseAttackKind::XmlEncOaepParamsEmptyOnRsa15);
            }
        }
        if !self.sps[sp_idx].idp_views[&idp_idx]
            .ca_certs_dropped
            .is_empty()
        {
            candidates.push(ResponseAttackKind::SignWithCaCert);
        }
        if self.sps[sp_idx].require_assertions_signed {
            candidates.push(ResponseAttackKind::Case1bNonXmldsigSignature);
        }

        let permissive = policy_for(true, true);
        let idp_creds = self
            .keys
            .get(self.idps[idp_idx].active_key_id)
            .creds
            .clone();
        let ctx = ResponseAttackCtx {
            keys: &self.keys,
            target_sp_rsa_pub,
            wrong_rsa_pub,
            permissive_policy: &permissive,
            honest_outer_creds: Some(&idp_creds),
            allow_unsigned_cbc: self.sps[sp_idx].allow_unsigned_cbc,
        };

        // Pick a candidate compatible with `base.mode`.
        let mut rng_copy = self.attacker_rng.clone();
        rng_copy.shuffle(&mut candidates);
        let mut chosen = None;
        for kind in candidates {
            if let Some(m) = mutate_response(&base, kind, &ctx, &mut rng_copy) {
                chosen = Some(m);
                break;
            }
        }
        self.attacker_rng = rng_copy;
        let Some(mutated) = chosen else {
            return;
        };

        let origin = match mutated.class {
            crate::attacker::MutationClass::Invalidating => DeliveryOrigin::Invalidating {
                attack: mutated.kind,
            },
            crate::attacker::MutationClass::MustPreserveOrReject => DeliveryOrigin::EquivMutated {
                assertion_id: base.assertion_id.clone(),
                attack: mutated.kind,
                effective_mode: mutated.effective_mode,
            },
        };
        let mut delivery =
            DeliveredResponse::from_captured(&self.captured_responses[cap_idx], origin);
        delivery.xml = mutated.xml;
        delivery.mode = mutated.effective_mode.unwrap_or(base.mode);
        delivery.check_opaque_case3_if_gate_passes = mutated.opaque_case3;
        delivery.signed_with_ca_cert = mutated.kind == ResponseAttackKind::SignWithCaCert;
        delivery.expect_non_xmldsig_case1b =
            mutated.kind == ResponseAttackKind::Case1bNonXmldsigSignature;
        delivery.was_resigned = mutated.was_resigned;
        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
    }

    fn is_case3_outer_gate_passing(
        &self,
        sp_idx: usize,
        idp_idx: usize,
        xml: &str,
        in_response_to: Option<&str>,
    ) -> bool {
        let sp = &self.sps[sp_idx];
        let now = ts_from_ms(sp.clock.peek_ms(self.sim_ms));
        let Some(view) = sp.idp_views.get(&idp_idx) else {
            return false;
        };
        if view.sp.idp_signing_certs_at(now).is_err() || view.sp.decryption().is_none() {
            return false;
        }
        let Ok(resp) = xml.parse::<Response>() else {
            return false;
        };
        if resp.encrypted_assertion.is_none() || resp.assertion.is_some() {
            return false;
        }
        if trim_xml_ws(&resp.version) != "2.0" || trim_xml_ws(&resp.id).is_empty() {
            return false;
        }
        if resp
            .destination
            .as_deref()
            .is_some_and(|d| trim_xml_ws(d) != sp.acs_url)
        {
            return false;
        }
        if let Some(irt) = in_response_to {
            if !sp.pending_requests.contains_key(irt) || resp.in_response_to.as_deref() != Some(irt)
            {
                return false;
            }
        } else if !sp.accept_idp_initiated || resp.in_response_to.is_some() {
            return false;
        }
        if sp.timing.check_issue_instant(resp.issue_instant, now) != IssueInstantStatus::Valid {
            return false;
        }
        let Some(ref iss) = resp.issuer else {
            return false;
        };
        if iss
            .format
            .as_deref()
            .is_some_and(|f| trim_xml_ws(f) != NAMEID_FORMAT_ENTITY)
            || iss.value.as_deref().map(trim_xml_ws) != Some(self.idps[idp_idx].entity_id.as_str())
        {
            return false;
        }
        trim_xml_ws(&resp.status.status_code.value) == SAML_STATUS_SUCCESS
    }

    fn emit_request_attack(&mut self) {
        let idx = self
            .attacker_rng
            .gen_range_usize(self.captured_requests.len());
        let cap = &self.captured_requests[idx];
        let sp_idx = cap.sp_idx;
        let idp_idx = cap.idp_idx;

        if let Some(url) = cap.redirect_url.clone() {
            let cap_signed = cap.signed;
            let expected_raw_relay_state = cap.expected_raw_relay_state.clone();
            let mut kind = RedirectAttackKind::ALL[self
                .attacker_rng
                .choose_weighted(RedirectAttackKind::WEIGHTS)];
            if !cap_signed && kind.requires_signed_redirect() {
                let unsigned_only: Vec<(RedirectAttackKind, u32)> = RedirectAttackKind::ALL
                    .iter()
                    .copied()
                    .zip(RedirectAttackKind::WEIGHTS.iter().copied())
                    .filter(|(k, _)| !k.requires_signed_redirect())
                    .collect();
                let weights: Vec<u32> = unsigned_only.iter().map(|(_, w)| *w).collect();
                kind = unsigned_only[self.attacker_rng.choose_weighted(&weights)].0;
            }
            if let Some((mutated, is_raw_query)) = mutate_redirect_url(&url, kind) {
                let origin = match kind {
                    RedirectAttackKind::EquivTrailingFragment => {
                        RequestOriginTag::EquivTrailingFragment
                    }
                    RedirectAttackKind::EquivBenignExtraParam => {
                        RequestOriginTag::EquivBenignExtraParam
                    }
                    RedirectAttackKind::QueryHash => RequestOriginTag::InvalidatingQueryHash,
                    RedirectAttackKind::HashBeforeSignature => {
                        RequestOriginTag::InvalidatingHashBeforeSignature
                    }
                    k if k.is_body_attack() => RequestOriginTag::InvalidatingRedirectBody(k),
                    _ => RequestOriginTag::InvalidatingRedirect,
                };
                let mut delivery = DeliveredRequest::new(
                    idp_idx,
                    RequestPayload::Redirect {
                        url_or_query: mutated,
                        is_raw_query,
                        signed: cap_signed,
                    },
                    origin,
                );
                delivery.expected_raw_relay_state = expected_raw_relay_state;
                self.schedule(0, EventKind::DeliverRequest(Box::new(delivery)));
                return;
            }
        }

        if let Some(ref xml) = cap.post_xml {
            let mut kind = *self.attacker_rng.choose(AuthnRequestAttackKind::ALL);
            if kind == AuthnRequestAttackKind::SignWithCaCert
                && self.idps[idp_idx]
                    .sp_views
                    .get(&sp_idx)
                    .is_none_or(|v| v.ca_certs_dropped.is_empty())
            {
                kind = AuthnRequestAttackKind::SpoofAcsUrl;
            }
            let sp_creds = self.keys.get(self.sps[sp_idx].signing_key_id).creds.clone();
            let ca_creds = self.keys.get(self.keys.rsa1024_ca).creds.clone();
            let policy = policy_for(true, true);
            let resign = cap.signed.then_some(&sp_creds);
            if let Some(mutated_xml) = mutate_authn_request_xml(
                xml,
                kind,
                resign,
                &ca_creds,
                &policy,
                &mut self.attacker_rng,
            ) {
                let origin = match kind {
                    AuthnRequestAttackKind::WrongRootLogoutRequest => {
                        RequestOriginTag::InvalidatingWrongRoot
                    }
                    AuthnRequestAttackKind::DtdInjection => RequestOriginTag::InvalidatingDtd,
                    AuthnRequestAttackKind::SignWithCaCert => RequestOriginTag::InvalidatingCaCert,
                    _ => RequestOriginTag::InvalidatingAuthn,
                };
                self.schedule(
                    0,
                    EventKind::DeliverRequest(Box::new(DeliveredRequest::new(
                        idp_idx,
                        RequestPayload::Post {
                            saml_request_b64: general_purpose::STANDARD
                                .encode(mutated_xml.as_bytes()),
                            from_html_form: false,
                            signed: cap.signed || kind == AuthnRequestAttackKind::SignWithCaCert,
                        },
                        origin,
                    ))),
                );
            }
        }
    }

    /// Directly schedules high-value targeted security scenarios (non-XMLDSig `<evil:Signature>`
    /// in Case 1b, CA cert mixed with leaf cert, expired cert when enforced, tighter
    /// `<EntitiesDescriptor validUntil>`, Case 3 `rsa-1_5` / `AES-CBC`, Case 2 outer mutation,
    /// `EquivCommentInNameId`, `QueryHash`, `LogoutRequest` wrong root).
    fn emit_targeted_scenario(&mut self) -> Result<(), String> {
        let which = self.attacker_rng.gen_range_u64(9);
        let idp_idx = self.attacker_rng.gen_range_usize(self.idps.len());
        let sp_idx = self.attacker_rng.gen_range_usize(self.sps.len());
        let sp_now_ms = self.sps[sp_idx].clock.peek_ms(self.sim_ms);
        let now = ts_from_ms(sp_now_ms);
        let idp_entity = self.idps[idp_idx].entity_id.clone();
        let policy = policy_for(true, true);

        match which {
            0 => {
                // Case 1b with non-XMLDSig `<evil:Signature xmlns:evil="urn:evil"/>`:
                // - When `require_assertions_signed == true`, MUST be rejected (`AssertionNotSigned`).
                // - When `require_assertions_signed == false`, outer IdP signature covers it, and
                //   `assertion_was_signed()` MUST remain `false` (and `assertion.signature.is_none()`).
                let target_sp = (0..self.sps.len())
                    .map(|k| (sp_idx + k) % self.sps.len())
                    .find(|&j| {
                        self.sps[j].require_assertions_signed && self.sps[j].accept_idp_initiated
                    })
                    .or_else(|| self.sps.iter().position(|s| s.require_assertions_signed))
                    .filter(|_| self.attacker_rng.chance_bps(7_000))
                    .unwrap_or(sp_idx);
                let sp_pub = self
                    .keys
                    .get(self.sps[target_sp].decryption_key_ids[0])
                    .rsa_pub
                    .as_ref()
                    .expect("rsa pub");
                let creds = self
                    .keys
                    .get(self.idps[idp_idx].active_key_id)
                    .creds
                    .clone();
                let p = AuthnResponseParams::new(
                    &idp_entity,
                    &self.sps[target_sp].entity_id,
                    &self.sps[target_sp].acs_url,
                    "alice@example.com",
                )
                .validity(SignedDuration::from_secs(120));
                let target_now = ts_from_ms(self.sps[target_sp].clock.peek_ms(self.sim_ms));
                let mut opts = ResponseBuildOpts::new(ResponseMode::Case1b, &creds);
                opts.enc = Some(EncOpts {
                    target_pub: sp_pub,
                    decoy_pubs: Vec::new(),
                    sibling_mode: false,
                    key_wrap: KeyWrapSpec::OaepMgf1pDefaultSha1,
                    content_alg: ContentEncryptionAlgorithm::Aes128Gcm,
                    used_fallback_key: false,
                });
                opts.inject_inner_xml_after_issuer =
                    Some(r#"<evil:Signature xmlns:evil="urn:evil"/>"#);
                if let Ok(built) = build_response_at_with_rng(
                    &self.idps[idp_idx].idp,
                    &p,
                    &opts,
                    target_now,
                    &policy,
                    &mut self.encrypt_rng,
                    &mut self.attacker_rng,
                ) {
                    self.oracle.record_assertion(IssuedAssertion {
                        assertion_id: built.assertion_id.clone(),
                        response_id: built.response_id.clone(),
                        idp_idx,
                        target_sp_idx: target_sp,
                        subject_name_id: "alice@example.com".to_owned(),
                        attributes: BTreeMap::new(),
                        in_response_to: None,
                        mode: ResponseMode::Case1b,
                        outer_cert: built.outer_cert.clone(),
                        inner_cert: None,
                        not_on_or_after: built.not_on_or_after,
                        used_rsa_1_5: false,
                        used_cbc: false,
                    });
                    let origin = if self.sps[target_sp].require_assertions_signed {
                        DeliveryOrigin::Invalidating {
                            attack: ResponseAttackKind::Case1bNonXmldsigSignature,
                        }
                    } else {
                        DeliveryOrigin::EquivMutated {
                            assertion_id: built.assertion_id,
                            attack: ResponseAttackKind::Case1bNonXmldsigSignature,
                            effective_mode: None,
                        }
                    };
                    let mut delivery = DeliveredResponse::new(
                        target_sp,
                        idp_idx,
                        built.xml,
                        origin,
                        ResponseMode::Case1b,
                    );
                    delivery.expect_non_xmldsig_case1b =
                        self.sps[target_sp].require_assertions_signed;
                    self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                }
                // Also exercise Case 1b unsigned inner assertion with unbound element/attribute prefixes.
                if self.attacker_rng.chance_bps(5_000) {
                    let sp_pub = self
                        .keys
                        .get(self.sps[target_sp].decryption_key_ids[0])
                        .rsa_pub
                        .as_ref()
                        .expect("rsa pub");
                    let inject = if self.attacker_rng.chance_bps(5_000) {
                        "<unbound:X/>"
                    } else {
                        r#"<saml2:Advice unbound:attr="1"/>"#
                    };
                    let mut opts = ResponseBuildOpts::new(ResponseMode::Case1b, &creds);
                    opts.enc = Some(EncOpts {
                        target_pub: sp_pub,
                        decoy_pubs: Vec::new(),
                        sibling_mode: false,
                        key_wrap: KeyWrapSpec::OaepMgf1pDefaultSha1,
                        content_alg: ContentEncryptionAlgorithm::Aes128Gcm,
                        used_fallback_key: false,
                    });
                    opts.inject_inner_xml_after_issuer = Some(inject);
                    let p2 = AuthnResponseParams::new(
                        &idp_entity,
                        &self.sps[target_sp].entity_id,
                        &self.sps[target_sp].acs_url,
                        "alice@example.com",
                    )
                    .validity(SignedDuration::from_secs(120));
                    if let Ok(built) = build_response_at_with_rng(
                        &self.idps[idp_idx].idp,
                        &p2,
                        &opts,
                        target_now,
                        &policy,
                        &mut self.encrypt_rng,
                        &mut self.attacker_rng,
                    ) {
                        self.schedule(
                            0,
                            EventKind::DeliverResponse(Box::new(DeliveredResponse::new(
                                target_sp,
                                idp_idx,
                                built.xml,
                                DeliveryOrigin::Invalidating {
                                    attack: ResponseAttackKind::Case1bUnboundPrefix,
                                },
                                ResponseMode::Case1b,
                            ))),
                        );
                    }
                }
            }
            1 => {
                // CA cert mixed with leaf cert in IdP metadata -> sign with CA private key.
                if !self.idps[idp_idx]
                    .published_key_ids
                    .contains(&self.keys.rsa1024_leaf)
                {
                    let target_sp = (0..self.sps.len())
                        .map(|k| (sp_idx + k) % self.sps.len())
                        .find(|&j| self.sps[j].allow_rsa1024 && self.sps[j].accept_idp_initiated)
                        .or_else(|| self.sps.iter().position(|s| s.allow_rsa1024))
                        .unwrap_or(sp_idx);
                    self.install_idp_metadata(
                        idp_idx,
                        Some(target_sp),
                        true,
                        false,
                        false,
                        600_000,
                        900_000,
                    );
                    let p = AuthnResponseParams::new(
                        &idp_entity,
                        &self.sps[target_sp].entity_id,
                        &self.sps[target_sp].acs_url,
                        "alice@example.com",
                    )
                    .validity(SignedDuration::from_secs(120));
                    let target_now = ts_from_ms(self.sps[target_sp].clock.peek_ms(self.sim_ms));
                    let ca = self.keys.get(self.keys.rsa1024_ca).clone();
                    let temp_idp = IdentityProvider::new(ca.creds.clone());
                    let opts = ResponseBuildOpts::new(ResponseMode::Case1a, &ca.creds);
                    if let Ok(built) = build_response_at_with_rng(
                        &temp_idp,
                        &p,
                        &opts,
                        target_now,
                        &policy,
                        &mut self.encrypt_rng,
                        &mut self.attacker_rng,
                    ) {
                        let mut delivery = DeliveredResponse::new(
                            target_sp,
                            idp_idx,
                            built.xml,
                            DeliveryOrigin::Invalidating {
                                attack: ResponseAttackKind::SignWithCaCert,
                            },
                            ResponseMode::Case1a,
                        );
                        delivery.signer_key_kind = Some(KeyKind::Rsa1024);
                        delivery.signed_with_ca_cert = true;
                        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                    }
                }
            }
            2 => {
                // Expired cert when SP enforces certificate validity.
                if let Some(enf_sp) = (0..self.sps.len())
                    .map(|k| (sp_idx + k) % self.sps.len())
                    .find(|&j| {
                        self.sps[j].enforce_certificate_validity && self.sps[j].accept_idp_initiated
                    })
                    .or_else(|| self.sps.iter().position(|s| s.enforce_certificate_validity))
                {
                    self.install_idp_metadata(
                        idp_idx,
                        Some(enf_sp),
                        false,
                        false,
                        true,
                        600_000,
                        900_000,
                    );
                    let kid = if self.attacker_rng.chance_bps(5_000) {
                        self.keys.ec_p256_expired
                    } else {
                        self.keys.ec_p256_future
                    };
                    let exp = self.keys.get(kid).clone();
                    let temp_idp = IdentityProvider::new(exp.creds.clone());
                    let p = AuthnResponseParams::new(
                        &idp_entity,
                        &self.sps[enf_sp].entity_id,
                        &self.sps[enf_sp].acs_url,
                        "alice@example.com",
                    );
                    let opts = ResponseBuildOpts::new(ResponseMode::Case1aInnerSigned, &exp.creds);
                    if let Ok(built) = build_response_at_with_rng(
                        &temp_idp,
                        &p,
                        &opts,
                        ts_from_ms(self.sps[enf_sp].clock.peek_ms(self.sim_ms)),
                        &policy,
                        &mut self.encrypt_rng,
                        &mut self.attacker_rng,
                    ) {
                        let mut delivery = DeliveredResponse::new(
                            enf_sp,
                            idp_idx,
                            built.xml,
                            DeliveryOrigin::Invalidating {
                                attack: ResponseAttackKind::SignWithInvalidValidityCert,
                            },
                            ResponseMode::Case1aInnerSigned,
                        );
                        delivery.signer_key_kind = Some(KeyKind::EcP256);
                        delivery.signed_with_expired_cert = true;
                        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                    }
                }
            }
            3 => {
                // Tighter outer `<EntitiesDescriptor validUntil>` already expired while inner is valid.
                let cert_groups = self.idps[idp_idx]
                    .published_key_ids
                    .iter()
                    .map(|&kid| vec![self.keys.get(kid).cert.clone()])
                    .collect::<Vec<_>>();
                let inner_vu = ts_from_ms(sp_now_ms.saturating_add(600_000));
                let outer_vu = ts_from_ms(sp_now_ms);
                let raw_ed = build_idp_entity_descriptor(
                    &idp_entity,
                    &self.idps[idp_idx].post_url,
                    &self.idps[idp_idx].redirect_url,
                    &cert_groups,
                    Some(inner_vu),
                    Some(inner_vu),
                );
                let agg = wrap_in_entities_descriptor(vec![raw_ed], Some(outer_vu));
                let (leaf, eff) = agg.iter().next().expect("leaf");
                let effective_ed = leaf.with_effective_valid_until(eff);
                let bound = self.sps[sp_idx]
                    .config
                    .with_idp(effective_ed)
                    .expect("bind");
                let _ = self.sps[sp_idx].idp_views.insert(
                    idp_idx,
                    BoundIdpView {
                        sp: bound,
                        effective_valid_until: eff,
                        desc_valid_until: Some(inner_vu),
                        ca_certs_dropped: Vec::new(),
                        tighter_outer_valid_until: true,
                    },
                );
                self.emit_idp_initiated_response(Some((
                    idp_idx,
                    sp_idx,
                    None,
                    ResponseMode::Case1a,
                )))?;
                // Restore fresh metadata strictly after the max DeliverResponse delay (2_000 ms).
                self.schedule(
                    2_500,
                    EventKind::RefreshIdpMetadata {
                        idp_idx,
                        target_sp: Some(sp_idx),
                        mix_ca: false,
                        tighter_outer: false,
                        include_expired_cert: false,
                    },
                );
            }
            4 => {
                // Case 3 with disallowed AES-CBC (or rsa-1_5) -> must collapse to opaque DecryptionFailed.
                let creds = self
                    .keys
                    .get(self.idps[idp_idx].active_key_id)
                    .creds
                    .clone();
                #[cfg(feature = "rsa-1-5")]
                let do_rsa15 = self.attacker_rng.chance_bps(5_000)
                    || self.sps.iter().all(|s| s.allow_unsigned_cbc);
                #[cfg(not(feature = "rsa-1-5"))]
                let do_rsa15 = false;

                let target_sp = (0..self.sps.len())
                    .map(|k| (sp_idx + k) % self.sps.len())
                    .find(|&j| {
                        self.sps[j].accept_idp_initiated
                            && (do_rsa15 || !self.sps[j].allow_unsigned_cbc)
                    })
                    .or_else(|| {
                        (0..self.sps.len())
                            .map(|k| (sp_idx + k) % self.sps.len())
                            .find(|&j| do_rsa15 || !self.sps[j].allow_unsigned_cbc)
                    });
                if let Some(target_sp) = target_sp {
                    let sp_pub = self
                        .keys
                        .get(self.sps[target_sp].decryption_key_ids[0])
                        .rsa_pub
                        .as_ref()
                        .expect("rsa pub");
                    let p = AuthnResponseParams::new(
                        &idp_entity,
                        &self.sps[target_sp].entity_id,
                        &self.sps[target_sp].acs_url,
                        "alice@example.com",
                    )
                    .validity(SignedDuration::from_secs(120));
                    let target_now = ts_from_ms(self.sps[target_sp].clock.peek_ms(self.sim_ms));
                    #[cfg(feature = "rsa-1-5")]
                    let (wrap, alg, attack_kind) = if do_rsa15 {
                        (
                            KeyWrapSpec::Pkcs1v15,
                            ContentEncryptionAlgorithm::Aes128Gcm,
                            ResponseAttackKind::XmlEncRsa15InCase3,
                        )
                    } else {
                        (
                            KeyWrapSpec::OaepMgf1pDefaultSha1,
                            ContentEncryptionAlgorithm::Aes128Cbc,
                            ResponseAttackKind::XmlEncAesCbcDisallowedCase3,
                        )
                    };
                    #[cfg(not(feature = "rsa-1-5"))]
                    let (wrap, alg, attack_kind) = (
                        KeyWrapSpec::OaepMgf1pDefaultSha1,
                        ContentEncryptionAlgorithm::Aes128Cbc,
                        ResponseAttackKind::XmlEncAesCbcDisallowedCase3,
                    );
                    let mut opts = ResponseBuildOpts::new(ResponseMode::Case3, &creds);
                    opts.enc = Some(EncOpts {
                        target_pub: sp_pub,
                        decoy_pubs: Vec::new(),
                        sibling_mode: false,
                        key_wrap: wrap,
                        content_alg: alg,
                        used_fallback_key: false,
                    });
                    if let Ok(built) = build_response_at_with_rng(
                        &self.idps[idp_idx].idp,
                        &p,
                        &opts,
                        target_now,
                        &policy,
                        &mut self.encrypt_rng,
                        &mut self.attacker_rng,
                    ) {
                        let mut delivery = DeliveredResponse::new(
                            target_sp,
                            idp_idx,
                            built.xml,
                            DeliveryOrigin::Invalidating {
                                attack: attack_kind,
                            },
                            ResponseMode::Case3,
                        );
                        delivery.used_rsa_1_5 = do_rsa15;
                        delivery.used_cbc = !alg.is_aead();
                        delivery.check_opaque_case3_if_gate_passes = true;
                        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                    }
                }
            }
            5 => {
                // Static attack vector.
                let kind = *self.attacker_rng.choose(&[
                    ResponseAttackKind::XswStaticAncestor,
                    ResponseAttackKind::XswStaticObject,
                    ResponseAttackKind::XswStaticXpath,
                    ResponseAttackKind::XswStaticXpointer,
                ]);
                let xml = match kind {
                    ResponseAttackKind::XswStaticAncestor => crate::fixtures::ANCESTOR_ATTACK_XML,
                    ResponseAttackKind::XswStaticObject => crate::fixtures::OBJECT_ATTACK_XML,
                    ResponseAttackKind::XswStaticXpath => crate::fixtures::XPATH_ATTACK_XML,
                    _ => crate::fixtures::XPOINTER_ATTACK_XML,
                };
                self.schedule(
                    0,
                    EventKind::DeliverResponse(Box::new(DeliveredResponse::new(
                        sp_idx,
                        idp_idx,
                        xml.to_owned(),
                        DeliveryOrigin::Invalidating { attack: kind },
                        ResponseMode::Case1a,
                    ))),
                );
            }
            6 => {
                // Direct `LogoutRequest` parsed as `AuthnRequest` (wrong root tag).
                self.schedule(
                    0,
                    EventKind::DeliverRequest(Box::new(DeliveredRequest::new(
                        idp_idx,
                        RequestPayload::Post {
                            saml_request_b64: general_purpose::STANDARD
                                .encode(crate::fixtures::LOGOUT_REQUEST_XML.as_bytes()),
                            from_html_form: false,
                            signed: false,
                        },
                        RequestOriginTag::InvalidatingWrongRoot,
                    ))),
                );
            }
            7 => {
                // Direct signed Redirect raw query containing `#` (tested via `UnverifiedAuthnRequest::from_redirect_query`).
                let sp_key = self.keys.get(self.sps[sp_idx].signing_key_id).clone();
                let dest = self.idps[idp_idx].redirect_url.clone();
                let req_res = {
                    let sp = &mut self.sps[sp_idx];
                    sp.idp_views[&idp_idx].sp.make_authn_request_at_with_rng(
                        &dest,
                        now,
                        &mut sp.entropy,
                    )
                };
                if let Ok(req) = req_res
                    && let Ok(url) = req.signed_redirect_with_policy_and_rng(
                        "qhash",
                        &sp_key.private_key,
                        sp_key.creds.default_signature_algorithm(),
                        &policy,
                        &mut self.attacker_rng,
                    )
                {
                    if let Some((mutated_query, true)) =
                        mutate_redirect_url(&url, RedirectAttackKind::QueryHash)
                    {
                        self.schedule(
                            0,
                            EventKind::DeliverRequest(Box::new(DeliveredRequest::new(
                                idp_idx,
                                RequestPayload::Redirect {
                                    url_or_query: mutated_query,
                                    is_raw_query: true,
                                    signed: true,
                                },
                                RequestOriginTag::InvalidatingQueryHash,
                            ))),
                        );
                    }
                    let body_kind = *self.attacker_rng.choose(&[
                        RedirectAttackKind::RawPlusInPayload,
                        RedirectAttackKind::Percent20InPayload,
                        RedirectAttackKind::EmbeddedSignature,
                        RedirectAttackKind::DeflateZipBomb,
                        RedirectAttackKind::TrailingDeflateBytes,
                    ]);
                    if let Some((mutated_url, is_raw_query)) = mutate_redirect_url(&url, body_kind)
                    {
                        self.schedule(
                            0,
                            EventKind::DeliverRequest(Box::new(DeliveredRequest::new(
                                idp_idx,
                                RequestPayload::Redirect {
                                    url_or_query: mutated_url,
                                    is_raw_query,
                                    signed: true,
                                },
                                RequestOriginTag::InvalidatingRedirectBody(body_kind),
                            ))),
                        );
                    }
                }
            }
            _ => {
                // Direct `EquivCommentInNameId` or `EquivCase2MutateOuterWrapper` on a fresh Case 2 assertion.
                let target_sp = (0..self.sps.len())
                    .map(|k| (sp_idx + k) % self.sps.len())
                    .find(|&j| self.sps[j].accept_idp_initiated)
                    .unwrap_or(sp_idx);
                let p = AuthnResponseParams::new(
                    &idp_entity,
                    &self.sps[target_sp].entity_id,
                    &self.sps[target_sp].acs_url,
                    "alice@example.com",
                )
                .validity(SignedDuration::from_secs(120));
                let target_now = ts_from_ms(self.sps[target_sp].clock.peek_ms(self.sim_ms));
                let creds = self
                    .keys
                    .get(self.idps[idp_idx].active_key_id)
                    .creds
                    .clone();
                let opts = ResponseBuildOpts::new(ResponseMode::Case2, &creds);
                if let Ok(built) = build_response_at_with_rng(
                    &self.idps[idp_idx].idp,
                    &p,
                    &opts,
                    target_now,
                    &policy,
                    &mut self.encrypt_rng,
                    &mut self.attacker_rng,
                ) {
                    self.oracle.record_assertion(IssuedAssertion {
                        assertion_id: built.assertion_id.clone(),
                        response_id: built.response_id.clone(),
                        idp_idx,
                        target_sp_idx: target_sp,
                        subject_name_id: "alice@example.com".to_owned(),
                        attributes: BTreeMap::new(),
                        in_response_to: None,
                        mode: ResponseMode::Case2,
                        outer_cert: None,
                        inner_cert: built.inner_cert.clone(),
                        not_on_or_after: built.not_on_or_after,
                        used_rsa_1_5: false,
                        used_cbc: false,
                    });
                    let kind = if self.attacker_rng.chance_bps(5_000) {
                        ResponseAttackKind::EquivCommentInNameId
                    } else {
                        ResponseAttackKind::EquivCase2MutateOuterWrapper
                    };
                    let wrong_pub = self
                        .keys
                        .get(self.keys.rsa3072)
                        .rsa_pub
                        .as_ref()
                        .expect("rsa");
                    let ctx = ResponseAttackCtx {
                        keys: &self.keys,
                        target_sp_rsa_pub: None,
                        wrong_rsa_pub: wrong_pub,
                        permissive_policy: &policy,
                        honest_outer_creds: None,
                        allow_unsigned_cbc: self.sps[target_sp].allow_unsigned_cbc,
                    };
                    if let Some(m) = mutate_response(&built, kind, &ctx, &mut self.attacker_rng) {
                        let mut delivery = DeliveredResponse::new(
                            target_sp,
                            idp_idx,
                            m.xml,
                            DeliveryOrigin::EquivMutated {
                                assertion_id: built.assertion_id,
                                attack: kind,
                                effective_mode: m.effective_mode,
                            },
                            ResponseMode::Case2,
                        );
                        delivery.signer_key_kind =
                            Some(self.keys.get(self.idps[idp_idx].active_key_id).kind);
                        self.schedule(0, EventKind::DeliverResponse(Box::new(delivery)));
                    }
                }
            }
        }
        Ok(())
    }

    fn drain_due_events(&mut self, up_to_ms: i64) -> Result<(), String> {
        while let Some(Reverse(peeked)) = self.queue.peek() {
            if peeked.deliver_at_ms > up_to_ms {
                break;
            }
            let Reverse(ev) = self.queue.pop().expect("non-empty heap");
            let prev_sim = self.sim_ms;
            if ev.deliver_at_ms > self.sim_ms {
                self.sim_ms = ev.deliver_at_ms;
            }
            match ev.kind {
                EventKind::DeliverRequest(req) => self.handle_deliver_request(*req)?,
                EventKind::DeliverResponse(resp) => self.handle_deliver_response(*resp)?,
                EventKind::RefreshIdpMetadata {
                    idp_idx,
                    target_sp,
                    mix_ca,
                    tighter_outer,
                    include_expired_cert,
                } => {
                    self.install_idp_metadata(
                        idp_idx,
                        target_sp,
                        mix_ca,
                        tighter_outer,
                        include_expired_cert,
                        600_000,
                        900_000,
                    );
                }
                EventKind::RefreshSpMetadata { sp_idx, mix_ca } => {
                    self.install_sp_metadata(sp_idx, mix_ca, 900_000);
                }
            }
            if prev_sim > self.sim_ms {
                self.sim_ms = prev_sim;
            }
        }
        Ok(())
    }

    fn handle_deliver_request(&mut self, req: DeliveredRequest) -> Result<(), String> {
        let idp_idx = req.idp_idx;
        let idp_now_ms = self.idps[idp_idx].clock.now_ms(self.sim_ms);
        let idp_now = ts_from_ms(idp_now_ms);
        let timing = self.idps[idp_idx].timing;
        let policy = policy_for(
            self.idps[idp_idx].allow_rsa1024,
            self.idps[idp_idx].allow_sha1,
        );
        let is_invalidating = !matches!(
            req.origin,
            RequestOriginTag::Honest
                | RequestOriginTag::EquivTrailingFragment
                | RequestOriginTag::EquivBenignExtraParam
        );

        enum VerifiedReqOutcome {
            Accepted {
                sp_idx: usize,
                request_id: String,
                sp_entity_id: String,
                acs_url: String,
                acs_binding: String,
                signed: bool,
                redirect: bool,
                self_signed: bool,
                html_form: bool,
                has_acs_index_and_url: bool,
                has_acs_index_and_binding: bool,
                verified_cert: Option<Certificate>,
                signing_cert_index: Option<usize>,
            },
            Rejected(ReqRejectKind),
        }

        let (expected_dest, is_redirect, signed, from_html_form, parsed) = match &req.payload {
            RequestPayload::Post {
                saml_request_b64,
                from_html_form,
                signed,
            } => (
                self.idps[idp_idx].post_url.clone(),
                false,
                *signed,
                *from_html_form,
                UnverifiedAuthnRequest::from_post(saml_request_b64),
            ),
            RequestPayload::Redirect {
                url_or_query,
                is_raw_query,
                signed,
            } => (
                self.idps[idp_idx].redirect_url.clone(),
                true,
                *signed,
                false,
                if *is_raw_query {
                    UnverifiedAuthnRequest::from_redirect_query(url_or_query)
                } else {
                    UnverifiedAuthnRequest::from_redirect_url(url_or_query)
                },
            ),
        };

        let convert_owned = self.buggify.fire(BuggifySite::UseIntoOwnedAuthnRequest)
            || (!self.healed_phase && self.workload_rng.chance_bps(2_500));
        let mut resolved_sp_idx: Option<usize> = None;
        let mut sp_meta_expired = false;

        let outcome = match parsed {
            Err(err) => VerifiedReqOutcome::Rejected(classify_idp_req_err(&err)),
            Ok(unverified) => {
                let unverified: UnverifiedAuthnRequest<'_> = if convert_owned {
                    let (owned, orig_is_redirect, orig_has_sig, orig_issuer, orig_relay) =
                        match &req.payload {
                            RequestPayload::Post {
                                saml_request_b64, ..
                            } => {
                                let cloned = saml_request_b64.clone();
                                let borrowed =
                                    UnverifiedAuthnRequest::from_post(&cloned).map_err(|e| {
                                        format!(
                                            "IdP {idp_idx} POST re-parse for into_owned failed: {e:?}"
                                        )
                                    })?;
                                let snap = (
                                    borrowed.is_redirect(),
                                    borrowed.has_signature(),
                                    borrowed.unverified_issuer().map(str::to_owned),
                                    borrowed.unverified_raw_relay_state().map(str::to_owned),
                                );
                                (borrowed.into_owned(), snap.0, snap.1, snap.2, snap.3)
                            }
                            RequestPayload::Redirect {
                                url_or_query,
                                is_raw_query,
                                ..
                            } => {
                                let cloned = url_or_query.clone();
                                let borrowed = if *is_raw_query {
                                    UnverifiedAuthnRequest::from_redirect_query(&cloned)
                                } else {
                                    UnverifiedAuthnRequest::from_redirect_url(&cloned)
                                }
                                .map_err(|e| {
                                    format!(
                                        "IdP {idp_idx} redirect re-parse for into_owned failed: {e:?}"
                                    )
                                })?;
                                let snap = (
                                    borrowed.is_redirect(),
                                    borrowed.has_signature(),
                                    borrowed.unverified_issuer().map(str::to_owned),
                                    borrowed.unverified_raw_relay_state().map(str::to_owned),
                                );
                                (borrowed.into_owned(), snap.0, snap.1, snap.2, snap.3)
                            }
                        };
                    if owned.is_redirect() != orig_is_redirect
                        || owned.has_signature() != orig_has_sig
                        || owned.unverified_issuer() != orig_issuer.as_deref()
                        || owned.unverified_raw_relay_state() != orig_relay.as_deref()
                    {
                        return Err(format!(
                            "IdP {idp_idx} UnverifiedAuthnRequest::into_owned() field mismatch"
                        ));
                    }
                    owned
                } else {
                    unverified
                };
                if let RequestPayload::Redirect {
                    url_or_query,
                    is_raw_query,
                    ..
                } = &req.payload
                {
                    let reparsed = if *is_raw_query {
                        UnverifiedAuthnRequest::from_redirect_query(url_or_query)
                    } else {
                        UnverifiedAuthnRequest::from_redirect_url(url_or_query)
                    }
                    .map_err(|e| {
                        format!(
                            "IdP {idp_idx} redirect re-parse for verify_self_signed failed: {e:?}"
                        )
                    })?;
                    let has_sig = reparsed.has_signature();
                    let self_signed_res = reparsed.verify_self_signed(&policy);
                    let expected_err = if has_sig {
                        matches!(
                            self_signed_res,
                            Err(IdpError::SelfSignedVerificationRequiresXml)
                        )
                    } else {
                        matches!(self_signed_res, Err(IdpError::NoSignature))
                    };
                    if !expected_err {
                        return Err(format!(
                            "IdP {idp_idx} verify_self_signed() on redirect (has_signature={has_sig}) returned unexpected {self_signed_res:?}"
                        ));
                    }
                }
                if unverified.is_redirect() != is_redirect {
                    return Err(format!(
                        "IdP {idp_idx} UnverifiedAuthnRequest::is_redirect()={} != expected {is_redirect}",
                        unverified.is_redirect()
                    ));
                }
                if !is_invalidating && unverified.has_signature() != signed {
                    return Err(format!(
                        "IdP {idp_idx} UnverifiedAuthnRequest::has_signature()={} != expected {signed} (origin={:?})",
                        unverified.has_signature(),
                        req.origin
                    ));
                }
                if req.origin == RequestOriginTag::InvalidatingHashBeforeSignature
                    && !unverified.has_signature()
                {
                    return Err(format!(
                        "IdP {idp_idx} HashBeforeSignature request reported has_signature() == false"
                    ));
                }
                if !is_invalidating
                    && unverified.unverified_raw_relay_state()
                        != req.expected_raw_relay_state.as_deref()
                {
                    return Err(format!(
                        "IdP {idp_idx} unverified_raw_relay_state()={:?} != expected {:?} (origin={:?})",
                        unverified.unverified_raw_relay_state(),
                        req.expected_raw_relay_state,
                        req.origin
                    ));
                }
                let issuer_opt = unverified.unverified_issuer().map(str::to_owned);
                let matched_sp = issuer_opt
                    .as_deref()
                    .and_then(|iss| self.sps.iter().position(|s| s.entity_id == iss));
                resolved_sp_idx = matched_sp;
                match matched_sp {
                    None => VerifiedReqOutcome::Rejected(ReqRejectKind::UnknownSp),
                    Some(sp_idx) => {
                        let view = &self.idps[idp_idx].sp_views[&sp_idx];
                        sp_meta_expired = view.effective_valid_until.is_some_and(|v| v <= idp_now)
                            || view.desc_valid_until.is_some_and(|v| v <= idp_now);
                        if signed {
                            if unverified.has_signature()
                                && !matches!(
                                    unverified.clone().validate_unsigned_at(
                                        &view.metadata,
                                        &expected_dest,
                                        idp_now,
                                    ),
                                    Err(IdpError::SignatureVerificationRequired)
                                )
                            {
                                return Err(format!(
                                    "IdP {idp_idx} validate_unsigned_at() accepted or misclassified a signed AuthnRequest"
                                ));
                            }
                            let self_signed = !is_redirect && req.use_self_signed_path;
                            let ver_res = if self_signed {
                                unverified.verify_self_signed(&policy).and_then(|ss| {
                                    let active = view.metadata.signing_certs_at(idp_now)?;
                                    ss.trust_with(|trusted_req, cert| {
                                        if trusted_req
                                            .issuer
                                            .as_ref()
                                            .and_then(|i| i.value.as_deref())
                                            .map(trim_xml_ws)
                                            != Some(view.metadata.entity_id())
                                        {
                                            return Err(IdpError::IssuerMismatch);
                                        }
                                        if active.iter().any(|c| c == cert) {
                                            Ok(())
                                        } else {
                                            Err(IdpError::NoCertificate)
                                        }
                                    })
                                })
                            } else {
                                unverified.verify_with_sp_at(&view.metadata, &policy, idp_now)
                            };
                            match ver_res {
                                Err(err) => {
                                    VerifiedReqOutcome::Rejected(classify_idp_req_err(&err))
                                }
                                Ok(verified) => {
                                    if verified.is_redirect() != is_redirect {
                                        return Err(format!(
                                            "IdP {idp_idx} VerifiedAuthnRequest::is_redirect()={} != expected {is_redirect}",
                                            verified.is_redirect()
                                        ));
                                    }
                                    if !is_invalidating
                                        && verified.raw_relay_state()
                                            != req.expected_raw_relay_state.as_deref()
                                    {
                                        return Err(format!(
                                            "IdP {idp_idx} verified raw_relay_state()={:?} != expected {:?} (origin={:?})",
                                            verified.raw_relay_state(),
                                            req.expected_raw_relay_state,
                                            req.origin
                                        ));
                                    }
                                    match verified.validate_at(
                                        &view.metadata,
                                        &expected_dest,
                                        timing,
                                        idp_now,
                                    ) {
                                        Err(err) => {
                                            VerifiedReqOutcome::Rejected(classify_idp_req_err(&err))
                                        }
                                        Ok(val) => {
                                            if !val.is_signed() {
                                                return Err(format!(
                                                    "IdP {idp_idx} signed ValidatedAuthnRequest reported is_signed() == false"
                                                ));
                                            }
                                            if val.is_redirect() != is_redirect {
                                                return Err(format!(
                                                    "IdP {idp_idx} ValidatedAuthnRequest::is_redirect()={} != expected {is_redirect}",
                                                    val.is_redirect()
                                                ));
                                            }
                                            if !is_invalidating
                                                && val.raw_relay_state()
                                                    != req.expected_raw_relay_state.as_deref()
                                            {
                                                return Err(format!(
                                                    "IdP {idp_idx} validated raw_relay_state()={:?} != expected {:?} (origin={:?})",
                                                    val.raw_relay_state(),
                                                    req.expected_raw_relay_state,
                                                    req.origin
                                                ));
                                            }
                                            let Some(verified_cert) = val.signing_cert().cloned()
                                            else {
                                                return Err(format!(
                                                    "IdP {idp_idx} signed ValidatedAuthnRequest missing signing_cert()"
                                                ));
                                            };
                                            let r = val.request();
                                            let signing_cert_index = val.signing_cert_index();
                                            VerifiedReqOutcome::Accepted {
                                                sp_idx,
                                                request_id: r.id.clone(),
                                                sp_entity_id: val.sp_entity_id().to_owned(),
                                                acs_url: val.acs_url().to_owned(),
                                                acs_binding: val.acs_binding().to_owned(),
                                                signed: true,
                                                redirect: is_redirect,
                                                self_signed,
                                                html_form: from_html_form,
                                                has_acs_index_and_url: r
                                                    .assertion_consumer_service_index
                                                    .is_some()
                                                    && r.assertion_consumer_service_url.is_some(),
                                                has_acs_index_and_binding: r
                                                    .assertion_consumer_service_index
                                                    .is_some()
                                                    && r.protocol_binding.is_some(),
                                                verified_cert: Some(verified_cert),
                                                signing_cert_index,
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            match unverified.validate_unsigned_at(
                                &view.metadata,
                                &expected_dest,
                                idp_now,
                            ) {
                                Ok(val) => {
                                    if val.is_signed()
                                        || val.signing_cert().is_some()
                                        || val.signing_cert_index().is_some()
                                    {
                                        return Err(format!(
                                            "IdP {idp_idx} unsigned ValidatedAuthnRequest reported signing metadata"
                                        ));
                                    }
                                    if val.is_redirect() != is_redirect {
                                        return Err(format!(
                                            "IdP {idp_idx} unsigned ValidatedAuthnRequest::is_redirect()={} != expected {is_redirect}",
                                            val.is_redirect()
                                        ));
                                    }
                                    if !is_invalidating
                                        && val.raw_relay_state()
                                            != req.expected_raw_relay_state.as_deref()
                                    {
                                        return Err(format!(
                                            "IdP {idp_idx} unsigned validated raw_relay_state()={:?} != expected {:?} (origin={:?})",
                                            val.raw_relay_state(),
                                            req.expected_raw_relay_state,
                                            req.origin
                                        ));
                                    }
                                    let r = val.request();
                                    VerifiedReqOutcome::Accepted {
                                        sp_idx,
                                        request_id: r.id.clone(),
                                        sp_entity_id: val.sp_entity_id().to_owned(),
                                        acs_url: val.acs_url().to_owned(),
                                        acs_binding: val.acs_binding().to_owned(),
                                        signed: false,
                                        redirect: is_redirect,
                                        self_signed: false,
                                        html_form: from_html_form,
                                        has_acs_index_and_url: r
                                            .assertion_consumer_service_index
                                            .is_some()
                                            && r.assertion_consumer_service_url.is_some(),
                                        has_acs_index_and_binding: r
                                            .assertion_consumer_service_index
                                            .is_some()
                                            && r.protocol_binding.is_some(),
                                        verified_cert: None,
                                        signing_cert_index: None,
                                    }
                                }
                                Err(err) => {
                                    VerifiedReqOutcome::Rejected(classify_idp_req_err(&err))
                                }
                            }
                        }
                    }
                }
            }
        };

        match outcome {
            VerifiedReqOutcome::Accepted {
                sp_idx,
                request_id,
                sp_entity_id,
                acs_url,
                acs_binding,
                signed,
                redirect,
                self_signed,
                html_form,
                has_acs_index_and_url,
                has_acs_index_and_binding,
                verified_cert,
                signing_cert_index,
            } => {
                let view = &self.idps[idp_idx].sp_views[&sp_idx];
                let expected_cert_at_index =
                    signing_cert_index.and_then(|i| view.metadata.signing_cert(i));
                let all_descs_expired = view.desc_valid_until.is_some_and(|v| v <= idp_now);
                self.oracle.check_idp_accept(
                    &IdpAcceptContext {
                        idp_idx,
                        idp_now,
                        is_invalidating_attack: is_invalidating,
                        debug_origin: &format!("{:?}", req.origin),
                        sp_idx,
                        expected_sp_entity_id: view.metadata.entity_id(),
                        sp_entity_id: &sp_entity_id,
                        resolved_acs_url: &acs_url,
                        acs_binding: &acs_binding,
                        request_id: &request_id,
                        has_acs_index_and_url,
                        has_acs_index_and_binding,
                        sp_metadata_valid_until: view.effective_valid_until,
                        sp_metadata_all_descs_expired: all_descs_expired,
                        registered_acs_urls: &view.registered_acs_urls,
                        was_signed_and_verified: signed,
                        enforce_certificate_validity: self.idps[idp_idx].enforce_sp_cert_validity,
                        verified_signing_cert: verified_cert.as_ref(),
                        signing_cert_index,
                        expected_cert_at_index,
                        self_signed,
                        ca_certs_dropped_from_sp_metadata: &view.ca_certs_dropped,
                    },
                    &mut self.probes,
                )?;
                self.transcript.update_tag("idp_ok");
                self.transcript.update_bytes(request_id.as_bytes());
                match (redirect, signed) {
                    (false, true) => self
                        .probes
                        .record(Probe::SometimesAcceptedPostRequestSigned),
                    (false, false) => {
                        self.probes
                            .record(Probe::SometimesAcceptedPostRequestUnsigned);
                    }
                    (true, true) => {
                        self.probes
                            .record(Probe::SometimesAcceptedRedirectRequestSigned);
                    }
                    (true, false) => {
                        self.probes
                            .record(Probe::SometimesAcceptedRedirectRequestUnsigned);
                    }
                }
                if self_signed {
                    self.probes
                        .record(Probe::SometimesAcceptedSelfSignedAuthnRequest);
                }
                if html_form {
                    self.probes.record(Probe::SometimesAcceptedHtmlPostForm);
                }
                if req.origin == RequestOriginTag::EquivTrailingFragment {
                    self.probes
                        .record(Probe::SometimesAcceptedRedirectTrailingFragment);
                }
                if req.origin == RequestOriginTag::EquivBenignExtraParam {
                    self.probes
                        .record(Probe::SometimesAcceptedBenignExtraQueryParams);
                }
                if req.origin == RequestOriginTag::Honest && !self.healed_phase {
                    let mode = self.pick_response_mode();
                    let sp_entity_id = self.sps[sp_idx].entity_id.clone();
                    self.build_and_schedule_response(
                        idp_idx,
                        sp_idx,
                        &sp_entity_id,
                        &acs_url,
                        Some(request_id),
                        mode,
                        false,
                    )?;
                }
            }
            VerifiedReqOutcome::Rejected(kind) => {
                self.transcript.update_tag("idp_err");
                self.transcript.update_tag(kind.tag());
                if matches!(kind, ReqRejectKind::MetadataExpired) {
                    self.probes.record(Probe::SometimesRejectedExpiredMetadata);
                }
                match req.origin {
                    RequestOriginTag::InvalidatingRedirect => {
                        if matches!(
                            kind,
                            ReqRejectKind::Parse
                                | ReqRejectKind::Redirect
                                | ReqRejectKind::NoSignature
                                | ReqRejectKind::Crypto
                        ) {
                            self.probes
                                .record(Probe::SometimesRejectedRedirectUrlAttack);
                        }
                    }
                    RequestOriginTag::InvalidatingHashBeforeSignature => {
                        if !sp_meta_expired && kind != ReqRejectKind::Redirect {
                            return Err(format!(
                                "IdP {idp_idx} HashBeforeSignature rejected with {kind:?}, expected Redirect"
                            ));
                        }
                        if kind == ReqRejectKind::Redirect {
                            self.probes
                                .record(Probe::SometimesRejectedRedirectUrlAttack);
                        }
                    }
                    RequestOriginTag::InvalidatingRedirectBody(attack) => {
                        let (expected_kind, probe) = match attack {
                            RedirectAttackKind::RawPlusInPayload
                            | RedirectAttackKind::Percent20InPayload => (
                                ReqRejectKind::ParseWhitespace,
                                Probe::SometimesRejectedRedirectBodyWhitespace,
                            ),
                            RedirectAttackKind::EmbeddedSignature => (
                                ReqRejectKind::ParseEmbeddedSignature,
                                Probe::SometimesRejectedRedirectBodyEmbeddedSig,
                            ),
                            RedirectAttackKind::DeflateZipBomb => (
                                ReqRejectKind::ParseInputTooLarge,
                                Probe::SometimesRejectedRedirectBodyZipBomb,
                            ),
                            RedirectAttackKind::TrailingDeflateBytes => (
                                ReqRejectKind::ParseTrailingDeflate,
                                Probe::SometimesRejectedRedirectBodyTrailingDeflate,
                            ),
                            other => {
                                return Err(format!(
                                    "unexpected non-body RedirectAttackKind in InvalidatingRedirectBody: {other:?}"
                                ));
                            }
                        };
                        if kind != expected_kind {
                            return Err(format!(
                                "IdP {idp_idx} redirect body attack {attack:?} rejected with {kind:?}, expected {expected_kind:?}"
                            ));
                        }
                        self.probes
                            .record(Probe::SometimesRejectedRedirectUrlAttack);
                        self.probes.record(probe);
                    }
                    RequestOriginTag::InvalidatingQueryHash => {
                        if matches!(kind, ReqRejectKind::Redirect) {
                            self.probes
                                .record(Probe::SometimesRejectedRedirectQueryHash);
                        }
                    }
                    RequestOriginTag::InvalidatingAuthn => {
                        if matches!(
                            kind,
                            ReqRejectKind::Parse
                                | ReqRejectKind::Crypto
                                | ReqRejectKind::Validation
                                | ReqRejectKind::UnknownSp
                        ) {
                            self.probes
                                .record(Probe::SometimesRejectedAuthnRequestAttack);
                        }
                    }
                    RequestOriginTag::InvalidatingWrongRoot => {
                        if matches!(kind, ReqRejectKind::Parse | ReqRejectKind::Validation) {
                            self.probes
                                .record(Probe::SometimesRejectedWrongRootLogoutRequest);
                        }
                    }
                    RequestOriginTag::InvalidatingDtd => {
                        if matches!(kind, ReqRejectKind::Dtd) {
                            self.probes.record(Probe::SometimesRejectedDtd);
                        }
                    }
                    RequestOriginTag::InvalidatingCaCert => {
                        let rsa1024_ca_cert = &self.keys.get(self.keys.rsa1024_ca).cert;
                        let idp_dropped_ca = resolved_sp_idx.is_some_and(|sp_idx| {
                            self.idps[idp_idx].sp_views.get(&sp_idx).is_some_and(|v| {
                                v.ca_certs_dropped.iter().any(|c| c == rsa1024_ca_cert)
                            })
                        });
                        if self.idps[idp_idx].allow_rsa1024
                            && idp_dropped_ca
                            && matches!(kind, ReqRejectKind::Crypto | ReqRejectKind::NoCert)
                        {
                            self.probes
                                .record(Probe::SometimesRejectedCaCertWhenLeafPresent);
                        }
                    }
                    RequestOriginTag::Honest
                        if self.cfg.require_all_honest_succeed || self.healed_phase =>
                    {
                        if self.healed_phase {
                            self.probes.record(Probe::NeverHealedLivenessFailed);
                        }
                        return Err(format!("honest request rejected: {kind:?}"));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn handle_deliver_response(&mut self, resp: DeliveredResponse) -> Result<(), String> {
        let sp_idx = resp.sp_idx;
        let idp_idx = resp.idp_idx;
        let is_honest_fresh = matches!(
            resp.origin,
            DeliveryOrigin::Honest { ref assertion_id }
                if !self.oracle.was_accepted(sp_idx, assertion_id)
        );
        if is_honest_fresh {
            self.honest_attempted += 1;
        }

        let sp_now_ms = self.sps[sp_idx].clock.now_ms(self.sim_ms);
        let sp_now = ts_from_ms(sp_now_ms);

        // Prune replay cache strictly via monotonic `clock.max_observed_ms`.
        {
            let sp = &mut self.sps[sp_idx];
            let watermark = ts_from_ms(sp.clock.max_observed_ms);
            let mut floor = sp.eviction_floor_ms;
            sp.replay_cache.retain(|_, replay_until| {
                if *replay_until <= watermark {
                    floor = floor.max(replay_until.as_millisecond().saturating_add(1));
                    false
                } else {
                    true
                }
            });
            sp.eviction_floor_ms = floor;
        }

        let pending_ids: Vec<String> = self.sps[sp_idx].pending_requests.keys().cloned().collect();
        let pending_refs: Vec<&str> = pending_ids.iter().map(String::as_str).collect();
        let expected = if self.sps[sp_idx].accept_idp_initiated {
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &pending_refs,
            }
        } else {
            ExpectedRequest::AnyOf(&pending_refs)
        };

        let expect_opaque_case3 = resp.check_opaque_case3_if_gate_passes
            && self.is_case3_outer_gate_passing(
                sp_idx,
                idp_idx,
                &resp.xml,
                resp.expected_in_response_to.as_deref(),
            );

        let parse_res = if resp.via_post_b64 {
            let mut b64 = general_purpose::STANDARD.encode(resp.xml.as_bytes());
            if resp.whitespace_wrap_b64 {
                b64 = xml_whitespace_wrap_b64(&b64, &mut self.workload_rng);
            }
            let sp = &mut self.sps[sp_idx];
            sp.idp_views[&idp_idx].sp.parse_post_response_at_with_rng(
                &b64,
                expected,
                sp_now,
                &mut sp.entropy,
            )
        } else {
            let sp = &mut self.sps[sp_idx];
            sp.idp_views[&idp_idx].sp.parse_xml_response_at_with_rng(
                &resp.xml,
                expected,
                sp_now,
                &mut sp.entropy,
            )
        };

        match parse_res {
            Ok(va) => {
                // SP-level replay cache check.
                if self.sps[sp_idx]
                    .replay_cache
                    .contains_key(va.assertion_id())
                {
                    self.transcript.update_tag("sp_replay_cached");
                    self.transcript.update_bytes(va.assertion_id().as_bytes());
                    self.probes.record(Probe::SometimesRejectedReplay);
                    if self.sps[sp_idx].last_jump_was_backward {
                        self.probes
                            .record(Probe::SometimesRejectedReplayAfterBackwardClockJump);
                    }
                    return Ok(());
                }

                // Consume InResponseTo as single-use and insert into replay cache.
                if let Some(irt) = va.in_response_to() {
                    let _ = self.sps[sp_idx].pending_requests.remove(irt);
                }
                let _ = self.sps[sp_idx]
                    .replay_cache
                    .insert(va.assertion_id().to_owned(), va.replay_until());

                let view = &self.sps[sp_idx].idp_views[&idp_idx];
                let expected_cert_at_idx = view.sp.idp_signing_cert(va.signing_cert_index());
                let all_descs_expired = view.desc_valid_until.is_some_and(|v| v <= sp_now);
                let effective_allow_rsa15 = view
                    .sp
                    .decryption()
                    .is_some_and(DecryptionConfig::allows_rsa_1_5);
                let effective_allow_cbc = view
                    .sp
                    .decryption()
                    .is_some_and(DecryptionConfig::allows_unsigned_cbc);

                self.oracle.check_sp_accept(
                    &va,
                    &SpAcceptContext {
                        sp_idx,
                        idp_idx,
                        expected_idp_entity_id: &self.idps[idp_idx].entity_id,
                        expected_acs_url: &self.sps[sp_idx].acs_url,
                        max_clock_skew: self.sps[sp_idx].timing.max_clock_skew(),
                        sp_now,
                        origin: &resp.origin,
                        require_assertions_signed: self.sps[sp_idx].require_assertions_signed,
                        allow_rsa_1_5: effective_allow_rsa15,
                        allow_unsigned_cbc: effective_allow_cbc,
                        enforce_certificate_validity: self.sps[sp_idx].enforce_certificate_validity,
                        effective_idp_valid_until: view.effective_valid_until,
                        all_idp_descs_expired: all_descs_expired,
                        sp_expected_idp_cert_at_index: expected_cert_at_idx,
                        ca_certs_dropped_from_metadata: &view.ca_certs_dropped,
                    },
                    &mut self.probes,
                )?;

                if is_honest_fresh {
                    self.honest_accepted += 1;
                }
                self.transcript.update_tag("sp_ok");
                self.transcript.update_bytes(va.assertion_id().as_bytes());
                self.transcript.update_u64(va.signing_cert_index() as u64);
                self.transcript.update_bool(va.response_was_signed());
                self.transcript.update_bool(va.assertion_was_signed());
                self.transcript.update_bool(va.was_encrypted());
                self.transcript.update_bool(resp.used_rsa_1_5);

                self.record_accept_probes(&resp);
            }
            Err(err) => {
                self.oracle
                    .check_sp_reject(&err, expect_opaque_case3, &mut self.probes)?;
                self.transcript.update_tag("sp_err");
                self.transcript.update_tag(sp_error_tag(&err));
                self.record_reject_probes(&resp, &err, expect_opaque_case3);

                if (self.cfg.require_all_honest_succeed || self.healed_phase)
                    && matches!(resp.origin, DeliveryOrigin::Honest { .. })
                {
                    if self.healed_phase {
                        self.probes.record(Probe::NeverHealedLivenessFailed);
                    }
                    return Err(format!(
                        "SP {sp_idx} rejected honest {:?} response from IdP {idp_idx}: {err:?} (expected_irt={:?}, pending={:?})",
                        resp.mode, resp.expected_in_response_to, pending_ids
                    ));
                }
            }
        }
        Ok(())
    }

    fn record_accept_probes(&mut self, resp: &DeliveredResponse) {
        match resp.mode {
            ResponseMode::Case1a => self.probes.record(Probe::SometimesAcceptedCase1a),
            ResponseMode::Case1aInnerSigned => {
                self.probes
                    .record(Probe::SometimesAcceptedCase1aInnerSigned);
            }
            ResponseMode::Case1b => self.probes.record(Probe::SometimesAcceptedCase1b),
            ResponseMode::Case1bInnerSigned => {
                self.probes
                    .record(Probe::SometimesAcceptedCase1bInnerSigned);
            }
            ResponseMode::Case2 => self.probes.record(Probe::SometimesAcceptedCase2),
            ResponseMode::Case3 => self.probes.record(Probe::SometimesAcceptedCase3),
        }
        if resp.is_idp_initiated {
            self.probes.record(Probe::SometimesAcceptedIdpInitiated);
        } else {
            self.probes.record(Probe::SometimesAcceptedSpInitiated);
        }
        if resp.has_multi_valued_attrs {
            self.probes.record(Probe::SometimesAcceptedMultiValuedAttrs);
        }
        if let Some(kind) = resp.signer_key_kind {
            match kind {
                KeyKind::EcP256 => self.probes.record(Probe::SometimesAcceptedEcP256),
                KeyKind::EcP384 => self.probes.record(Probe::SometimesAcceptedEcP384),
                KeyKind::EcP521 => self.probes.record(Probe::SometimesAcceptedEcP521),
                KeyKind::Rsa2048 => self.probes.record(Probe::SometimesAcceptedRsa2048),
                KeyKind::Rsa3072 => self.probes.record(Probe::SometimesAcceptedRsa3072),
                KeyKind::Rsa1024 => self
                    .probes
                    .record(Probe::SometimesAcceptedRsa1024WithPolicy),
            }
        }
        if resp.used_sha1 {
            self.probes.record(Probe::SometimesAcceptedSha1WithPolicy);
        }
        if resp.mode.is_encrypted() {
            if resp.used_cbc {
                if resp.mode.outer_signed() {
                    self.probes
                        .record(Probe::SometimesAcceptedAesCbcSignedOuter);
                } else {
                    self.probes
                        .record(Probe::SometimesAcceptedAesCbcUnsignedOuterAllowed);
                }
            } else {
                self.probes.record(Probe::SometimesAcceptedAesGcm);
            }
            #[cfg(feature = "rsa-1-5")]
            if resp.used_rsa_1_5 && resp.mode.outer_signed() {
                self.probes
                    .record(Probe::SometimesAcceptedRsa15SignedOuterAllowed);
            }
            if resp.used_sibling_key {
                self.probes
                    .record(Probe::SometimesAcceptedSiblingEncryptedKey);
            }
            if resp.used_fallback_key {
                self.probes
                    .record(Probe::SometimesAcceptedFallbackDecryptionKey);
            }
            if resp.used_decoy_key {
                self.probes
                    .record(Probe::SometimesAcceptedDecoyEncryptedKey);
            }
        }
        if let DeliveryOrigin::EquivMutated { attack, .. } = resp.origin {
            match attack {
                ResponseAttackKind::EquivCommentInNameId
                | ResponseAttackKind::EquivCommentInAttrValue => {
                    self.probes
                        .record(Probe::SometimesAcceptedCommentNormalized);
                }
                ResponseAttackKind::EquivCase2MutateOuterWrapper
                | ResponseAttackKind::StripOuterSignature => {
                    self.probes
                        .record(Probe::SometimesAcceptedCase2OuterMutated);
                }
                _ => {}
            }
        }
    }

    fn record_reject_probes(
        &mut self,
        resp: &DeliveredResponse,
        err: &SpError,
        expect_opaque_case3: bool,
    ) {
        if matches!(err, SpError::MetadataExpired { .. }) {
            self.probes.record(Probe::SometimesRejectedExpiredMetadata);
            if self.sps[resp.sp_idx]
                .idp_views
                .get(&resp.idp_idx)
                .is_some_and(|v| v.tighter_outer_valid_until)
            {
                self.probes
                    .record(Probe::SometimesRejectedTighterEntitiesDescriptor);
            }
        }
        let is_entropy_err = matches!(err, SpError::Crypto(CryptoError::RandomGenerationFailed(_)));
        if is_entropy_err {
            self.probes.record(Probe::SometimesRejectedEntropyFault);
        }
        if matches!(err, SpError::AssertionNotSigned) {
            self.probes
                .record(Probe::SometimesRejectedUnsignedWhenRequired);
        }
        let rsa1024_ca_cert = &self.keys.get(self.keys.rsa1024_ca).cert;
        let sp_dropped_ca = self.sps[resp.sp_idx]
            .idp_views
            .get(&resp.idp_idx)
            .is_some_and(|v| v.ca_certs_dropped.iter().any(|c| c == rsa1024_ca_cert));
        if resp.signed_with_ca_cert
            && self.sps[resp.sp_idx].allow_rsa1024
            && sp_dropped_ca
            && !matches!(
                err,
                SpError::SignatureValidation(CryptoError::KeyTooSmall { .. })
                    | SpError::Crypto(CryptoError::KeyTooSmall { .. })
            )
            && matches!(
                err,
                SpError::SignatureValidation(_) | SpError::MissingIdpSigningCertificates
            )
        {
            self.probes
                .record(Probe::SometimesRejectedCaCertWhenLeafPresent);
        }
        if resp.signed_with_expired_cert
            && matches!(
                err,
                SpError::SignatureValidation(_) | SpError::MissingIdpSigningCertificates
            )
        {
            self.probes
                .record(Probe::SometimesRejectedExpiredCertEnforced);
        }
        if resp.expect_non_xmldsig_case1b && matches!(err, SpError::AssertionNotSigned) {
            self.probes
                .record(Probe::SometimesRejectedNonXmldsigSigInCase1b);
        }

        match &resp.origin {
            DeliveryOrigin::Honest { assertion_id } | DeliveryOrigin::Replay { assertion_id } => {
                if self.oracle.was_accepted(resp.sp_idx, assertion_id)
                    && matches!(
                        err,
                        SpError::ResponseInResponseToInvalid { .. }
                            | SpError::AssertionInResponseToInvalid { .. }
                            | SpError::ResponseExpired { .. }
                            | SpError::AssertionExpired { .. }
                            | SpError::AssertionSubjectConfirmationExpired { .. }
                            | SpError::AssertionConditionExpired { .. }
                    )
                {
                    self.probes.record(Probe::SometimesRejectedReplay);
                }
            }
            DeliveryOrigin::CrossSp { .. } => {
                if matches!(
                    err,
                    SpError::DestinationValidationError { .. }
                        | SpError::AssertionRecipientMismatch { .. }
                        | SpError::AssertionConditionAudienceRestrictionFailed { .. }
                        | SpError::ResponseInResponseToInvalid { .. }
                        | SpError::AssertionInResponseToInvalid { .. }
                        | SpError::ResponseIssuerMismatch { .. }
                        | SpError::AssertionIssuerMismatch { .. }
                        | SpError::SignatureValidation(_)
                        | SpError::DecryptionFailed
                ) {
                    self.probes.record(Probe::SometimesRejectedCrossSp);
                }
            }
            DeliveryOrigin::CrossIdp { .. } => {
                if matches!(
                    err,
                    SpError::SignatureValidation(_)
                        | SpError::ResponseIssuerMismatch { .. }
                        | SpError::AssertionIssuerMismatch { .. }
                        | SpError::MissingIdpSigningCertificates
                        | SpError::DecryptionFailed
                ) {
                    self.probes.record(Probe::SometimesRejectedCrossIdp);
                }
            }
            DeliveryOrigin::Invalidating { attack } => match attack {
                ResponseAttackKind::XswWrapInForgedOuter
                | ResponseAttackKind::XswInjectSecondUnsignedAssertion
                | ResponseAttackKind::Case2AddSiblingEncryptedAssertion => {
                    if !is_entropy_err
                        && matches!(
                            err,
                            SpError::SignatureValidation(_)
                                | SpError::ParseSamlResponse(_)
                                | SpError::ParseSamlAssertion(_)
                                | SpError::ResponseContainsMultipleAssertions
                                | SpError::ResponseMissingAssertion
                                | SpError::ResponseMissingStatus
                                | SpError::ResponseIssuerMismatch { .. }
                                | SpError::DestinationValidationError { .. }
                                | SpError::DecryptionFailed
                                | SpError::Crypto(_)
                        )
                    {
                        self.probes.record(Probe::SometimesRejectedXsw);
                    }
                }
                ResponseAttackKind::XswStaticAncestor
                | ResponseAttackKind::XswStaticObject
                | ResponseAttackKind::XswStaticXpath
                | ResponseAttackKind::XswStaticXpointer => {
                    if !is_entropy_err
                        && matches!(
                            err,
                            SpError::SignatureValidation(_)
                                | SpError::ParseSamlResponse(_)
                                | SpError::ParseSamlAssertion(_)
                                | SpError::DecryptionFailed
                                | SpError::ResponseIssuerMismatch { .. }
                                | SpError::MissingResponseIssuer
                                | SpError::AssertionIssuerMismatch { .. }
                                | SpError::DestinationValidationError { .. }
                                | SpError::ResponseExpired { .. }
                                | SpError::AssertionExpired { .. }
                                | SpError::Crypto(_)
                        )
                    {
                        self.probes
                            .record(Probe::SometimesRejectedStaticAttackVector);
                    }
                }
                ResponseAttackKind::StripOuterSignature
                | ResponseAttackKind::StripInnerSignature
                | ResponseAttackKind::FlipSignatureValueByte
                | ResponseAttackKind::TextChangingCommentInNameId => {
                    if !is_entropy_err
                        && matches!(
                            err,
                            SpError::SignatureValidation(_)
                                | SpError::AssertionNotSigned
                                | SpError::DecryptionFailed
                                | SpError::ParseSamlResponse(_)
                                | SpError::ParseSamlAssertion(_)
                                | SpError::Crypto(_)
                        )
                    {
                        self.probes
                            .record(Probe::SometimesRejectedTamperedSignature);
                    }
                }
                kind if kind.is_semantic_field_swap() => {
                    let semantic_err = matches!(
                        err,
                        SpError::ResponseInResponseToInvalid { .. }
                            | SpError::AssertionInResponseToInvalid { .. }
                            | SpError::AssertionRecipientMismatch { .. }
                            | SpError::DestinationValidationError { .. }
                            | SpError::AssertionConditionAudienceRestrictionFailed { .. }
                            | SpError::MissingResponseIssuer
                            | SpError::ResponseIssuerMismatch { .. }
                            | SpError::AssertionIssuerMismatch { .. }
                            | SpError::InvalidIssuerFormat { .. }
                            | SpError::InvalidIssuerQualifier
                            | SpError::ResponseBadStatusCode { .. }
                            | SpError::AssertionMissingAuthnInstant
                            | SpError::AssertionMissingAuthnContext
                            | SpError::AssertionSubjectConfirmationNotBeforeForbidden
                            | SpError::AssertionSubjectConfirmationNotOnOrAfterMissing
                            | SpError::AssertionInvalidValidityWindow
                            | SpError::ParseSamlResponse(_)
                            | SpError::ParseSamlAssertion(_)
                    );
                    let fallback_err = !resp.was_resigned
                        && matches!(
                            err,
                            SpError::SignatureValidation(_) | SpError::DecryptionFailed
                        );
                    if semantic_err || fallback_err {
                        self.probes.record(Probe::SometimesRejectedFieldSwap);
                    }
                }
                #[cfg(feature = "rsa-1-5")]
                ResponseAttackKind::XmlEncRsa15InCase3 => {
                    if matches!(err, SpError::DecryptionFailed) {
                        self.probes.record(Probe::SometimesRejectedRsa15InCase3);
                    }
                }
                ResponseAttackKind::XmlEncAesCbcDisallowedCase3 => {
                    if matches!(err, SpError::DecryptionFailed) {
                        self.probes
                            .record(Probe::SometimesRejectedCbcInCase3Disallowed);
                    }
                }
                kind if is_xmlenc_tamper(*kind) => {
                    if !is_entropy_err
                        && matches!(
                            err,
                            SpError::DecryptionFailed
                                | SpError::SignatureValidation(_)
                                | SpError::EncryptedAssertionKeyMethodUnsupported { .. }
                                | SpError::EncryptedAssertionValueMethodUnsupported { .. }
                                | SpError::ParseSamlAssertion(_)
                                | SpError::ParseSamlResponse(_)
                                | SpError::Crypto(_)
                        )
                    {
                        self.probes.record(Probe::SometimesRejectedXmlEncTamper);
                    }
                }
                ResponseAttackKind::DtdInjection => {
                    if matches!(
                        err,
                        SpError::ParseSamlResponse(ParseError::DtdNotAllowed)
                            | SpError::SignatureValidation(CryptoError::DtdNotAllowed)
                    ) {
                        self.probes.record(Probe::SometimesRejectedDtd);
                    } else {
                        assert!(
                            is_entropy_err
                                || expect_opaque_case3
                                || matches!(
                                    err,
                                    SpError::MetadataExpired { .. }
                                        | SpError::MissingIdpSigningCertificates
                                ),
                            "DtdInjection response rejected with unexpected error {err:?} (expected DtdNotAllowed)"
                        );
                    }
                }
                _ => {}
            },
            DeliveryOrigin::EquivMutated { .. } => {}
        }
    }

    /// FDB Phase 3 (`check`): zero clocks, heal entropy, deliver fresh metadata, disable
    /// attacker/drops, and verify every `(sp, idp)` pair completes POST/Redirect (signed/unsigned)
    /// and Case 1a/1b/2/3 flows.
    fn check_healed_liveness(&mut self) -> Result<(), String> {
        self.healed_phase = true;
        self.queue.clear();

        // Advance global simulation time past any actor's max observed time so zeroing clocks
        // never rewinds past evicted replay-cache entries.
        let mut max_ms = self.sim_ms;
        for sp in &self.sps {
            max_ms = max_ms
                .max(sp.clock.max_observed_ms)
                .max(sp.eviction_floor_ms);
        }
        for idp in &self.idps {
            max_ms = max_ms.max(idp.clock.max_observed_ms);
        }
        self.sim_ms = max_ms.saturating_add(5_000);
        let now = ts_from_ms(self.sim_ms);

        for idp in &mut self.idps {
            idp.clock.zero();
            idp.entropy.heal();
            idp.allow_rsa1024 = true;
            idp.published_key_ids = vec![idp.active_key_id];
        }
        for sp in &mut self.sps {
            sp.clock.zero();
            sp.entropy.heal();
            sp.last_jump_was_backward = false;
            sp.published_signing_key_ids = vec![sp.signing_key_id];
            // Retire fallback decryption keys to the active primary for steady-state healed checks.
            sp.decryption_key_ids.truncate(1);
            // Temporarily relax require_assertions_signed and allow_rsa1024 so steady-state liveness succeeds.
            sp.require_assertions_signed = false;
            sp.allow_rsa1024 = true;
            sp.accept_idp_initiated = true;
        }
        for j in 0..self.sps.len() {
            self.rebuild_sp_config(j);
            self.install_sp_metadata(j, false, 3_600_000);
        }
        for i in 0..self.idps.len() {
            self.install_idp_metadata(i, None, false, false, false, 3_600_000, 3_600_000);
        }

        let num_sps = self.sps.len();
        let num_idps = self.idps.len();
        let liveness_modes = [
            ResponseMode::Case1a,
            ResponseMode::Case1aInnerSigned,
            ResponseMode::Case1b,
            ResponseMode::Case2,
            ResponseMode::Case3,
        ];
        for j in 0..num_sps {
            let sp_key = self.keys.get(self.sps[j].signing_key_id).clone();
            let policy = policy_for(true, true);
            for i in 0..num_idps {
                // Verify POST signed/unsigned & Redirect signed/unsigned AuthnRequests.
                for (redirect, signed) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let binding = if redirect {
                        Binding::HttpRedirect
                    } else {
                        Binding::HttpPost
                    };
                    let dest = self.sps[j].idp_views[&i]
                        .sp
                        .idp_sso_url_at(binding, now)
                        .expect("healed IdP SSO URL")
                        .to_owned();
                    let req = {
                        let sp = &mut self.sps[j];
                        sp.idp_views[&i].sp.make_authn_request_at_with_rng(
                            &dest,
                            now,
                            &mut sp.entropy,
                        )
                    }
                    .map_err(|e| format!("healed make_authn_request failed: {e:?}"))?;
                    let payload = if redirect {
                        let url = if signed {
                            req.signed_redirect_with_policy_and_rng(
                                "healed",
                                &sp_key.private_key,
                                sp_key.creds.default_signature_algorithm(),
                                &policy,
                                &mut self.sps[j].entropy,
                            )
                        } else {
                            req.redirect("healed")
                        }
                        .map_err(|e| format!("healed redirect failed: {e:?}"))?;
                        let (url_or_query, is_raw_query) = if self.workload_rng.chance_bps(2_500)
                            && let Some((_, query_and_frag)) = url.split_once('?')
                        {
                            let query = query_and_frag.split('#').next().unwrap_or(query_and_frag);
                            (query.to_owned(), true)
                        } else {
                            (url, false)
                        };
                        RequestPayload::Redirect {
                            url_or_query,
                            is_raw_query,
                            signed,
                        }
                    } else {
                        let pb = if signed {
                            req.signed_post_with_policy_and_rng(
                                "healed",
                                &sp_key.creds,
                                &policy,
                                &mut self.sps[j].entropy,
                            )
                        } else {
                            req.post("healed")
                        }
                        .map_err(|e| format!("healed post failed: {e:?}"))?;
                        RequestPayload::Post {
                            saml_request_b64: pb.saml_request,
                            from_html_form: false,
                            signed,
                        }
                    };
                    self.oracle.record_request(
                        req.id.clone(),
                        IssuedRequest {
                            sp_idx: j,
                            idp_idx: i,
                            signed,
                            acs_url: self.sps[j].acs_url.clone(),
                            signing_cert: signed.then(|| sp_key.cert.clone()),
                        },
                    );
                    let mut delivery = DeliveredRequest::new(i, payload, RequestOriginTag::Honest);
                    delivery.expected_raw_relay_state =
                        redirect.then(|| rfc3986_percent_encode("healed"));
                    self.handle_deliver_request(delivery)?;
                }

                // Verify Case 1a, 1b, 2, 3 responses (use SP-initiated on Case 1a, IdP-initiated on rest).
                for mode in liveness_modes {
                    let irt = if mode == ResponseMode::Case1a {
                        let dest = self.idps[i].post_url.clone();
                        let req = {
                            let sp = &mut self.sps[j];
                            sp.idp_views[&i].sp.make_authn_request_at_with_rng(
                                &dest,
                                now,
                                &mut sp.entropy,
                            )
                        }
                        .map_err(|e| format!("healed req for Case1a failed: {e:?}"))?;
                        let _ = self.sps[j]
                            .pending_requests
                            .insert(req.id.clone(), self.sim_ms);
                        Some(req.id)
                    } else {
                        None
                    };
                    let sp_entity = self.sps[j].entity_id.clone();
                    let acs_url = self.sps[j].acs_url.clone();
                    self.build_and_schedule_response(i, j, &sp_entity, &acs_url, irt, mode, true)?;
                }
            }
        }
        self.probes.record(Probe::SometimesHealedLivenessSucceeded);
        Ok(())
    }

    fn metrics(self) -> SeedReport {
        SeedReport {
            transcript_hash: self.transcript.finalize(),
            probes: self.probes,
            honest_accepted: self.honest_accepted,
            honest_attempted: self.honest_attempted,
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn build_sp_config(
    entity_id: &str,
    acs_url: &str,
    keys: &KeyBank,
    signing_key_id: usize,
    decryption_key_ids: &[usize],
    allow_rsa_1_5: bool,
    allow_unsigned_cbc: bool,
    require_assertions_signed: bool,
    enforce_certificate_validity: bool,
    allow_rsa1024: bool,
    allow_sha1: bool,
    timing: TimingPolicy,
) -> SpConfig {
    let mut dec = DecryptionConfig::from_credentials(&keys.get(decryption_key_ids[0]).creds)
        .expect("primary decryption key")
        .allow_unsigned_cbc(allow_unsigned_cbc);
    #[cfg(feature = "rsa-1-5")]
    {
        dec = dec.allow_rsa_1_5(allow_rsa_1_5);
    }
    #[cfg(not(feature = "rsa-1-5"))]
    let _ = allow_rsa_1_5;
    for &kid in &decryption_key_ids[1..] {
        dec = dec
            .with_fallback_credentials(&keys.get(kid).creds)
            .expect("fallback decryption key");
    }
    ServiceProvider::builder(entity_id, acs_url)
        .signing_credentials(keys.get(signing_key_id).creds.clone())
        .decryption(dec)
        .require_assertions_signed(require_assertions_signed)
        .enforce_certificate_validity(enforce_certificate_validity)
        .timing_policy(timing)
        .signature_policy(policy_for(allow_rsa1024, allow_sha1))
        .build_config()
        .expect("valid SpConfig")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqRejectKind {
    Parse,
    ParseInputTooLarge,
    ParseWhitespace,
    ParseEmbeddedSignature,
    ParseTrailingDeflate,
    Dtd,
    Redirect,
    NoSignature,
    NoCert,
    Crypto,
    KeyTooSmall,
    MetadataExpired,
    Validation,
    UnknownSp,
}

impl ReqRejectKind {
    const fn tag(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::ParseInputTooLarge => "parse_input_too_large",
            Self::ParseWhitespace => "parse_whitespace",
            Self::ParseEmbeddedSignature => "parse_embedded_signature",
            Self::ParseTrailingDeflate => "parse_trailing_deflate",
            Self::Dtd => "dtd",
            Self::Redirect => "redirect",
            Self::NoSignature => "no_signature",
            Self::NoCert => "no_cert",
            Self::Crypto => "crypto",
            Self::KeyTooSmall => "key_too_small",
            Self::MetadataExpired => "metadata_expired",
            Self::Validation => "validation",
            Self::UnknownSp => "unknown_sp",
        }
    }
}

fn classify_idp_req_err(err: &IdpError) -> ReqRejectKind {
    match err {
        IdpError::ParseAuthnRequest(ParseError::DtdNotAllowed)
        | IdpError::ParseMetadata(ParseError::DtdNotAllowed)
        | IdpError::Crypto(CryptoError::DtdNotAllowed) => ReqRejectKind::Dtd,
        IdpError::ParseAuthnRequest(ParseError::InputTooLarge { .. }) => {
            ReqRejectKind::ParseInputTooLarge
        }
        IdpError::ParseAuthnRequest(ParseError::InvalidValue(msg))
            if msg.contains("unexpected whitespace") =>
        {
            ReqRejectKind::ParseWhitespace
        }
        IdpError::ParseAuthnRequest(ParseError::InvalidValue(msg))
            if msg.contains("embedded Signature") =>
        {
            ReqRejectKind::ParseEmbeddedSignature
        }
        IdpError::ParseAuthnRequest(ParseError::InvalidValue(msg))
            if msg.contains("trailing data") =>
        {
            ReqRejectKind::ParseTrailingDeflate
        }
        IdpError::ParseAuthnRequest(_) | IdpError::ParseMetadata(_) => ReqRejectKind::Parse,
        IdpError::Crypto(CryptoError::KeyTooSmall { .. })
        | IdpError::RedirectVerification(
            UrlVerifierError::KeyTooSmall { .. }
            | UrlVerifierError::Crypto(CryptoError::KeyTooSmall { .. }),
        ) => ReqRejectKind::KeyTooSmall,
        IdpError::RedirectVerification(_) => ReqRejectKind::Redirect,
        IdpError::NoSignature => ReqRejectKind::NoSignature,
        IdpError::NoCertificate | IdpError::TooManyCertificates { .. } => ReqRejectKind::NoCert,
        IdpError::Crypto(_) | IdpError::InvalidCertificateEncoding(_) => ReqRejectKind::Crypto,
        IdpError::MetadataExpired { .. } => ReqRejectKind::MetadataExpired,
        _ => ReqRejectKind::Validation,
    }
}

fn is_xmlenc_tamper(attack: ResponseAttackKind) -> bool {
    #[cfg(feature = "rsa-1-5")]
    if matches!(
        attack,
        ResponseAttackKind::XmlEncRsa15DisallowedCase1b
            | ResponseAttackKind::XmlEncOaepParamsEmptyOnRsa15
    ) {
        return true;
    }
    matches!(
        attack,
        ResponseAttackKind::XmlEncFlipCiphertextByte
            | ResponseAttackKind::XmlEncFlipIvByte
            | ResponseAttackKind::XmlEncFlipTagByte
            | ResponseAttackKind::XmlEncFlipWrappedKeyByte
            | ResponseAttackKind::XmlEncWrongKey
            | ResponseAttackKind::XmlEncOaepParamsNonEmpty
            | ResponseAttackKind::XmlEncTooManyEncryptedKeys
    )
}

fn sp_error_tag(err: &SpError) -> &'static str {
    match err {
        SpError::DecryptionFailed => "DecryptionFailed",
        SpError::MetadataExpired { .. } => "MetadataExpired",
        SpError::MissingIdpSigningCertificates => "MissingIdpSigningCertificates",
        SpError::AssertionNotSigned => "AssertionNotSigned",
        SpError::SignatureValidation(_) => "SignatureValidation",
        SpError::Crypto(_) => "Crypto",
        SpError::DestinationValidationError { .. } => "DestinationValidationError",
        SpError::ResponseInResponseToInvalid { .. } => "ResponseInResponseToInvalid",
        SpError::AssertionInResponseToInvalid { .. } => "AssertionInResponseToInvalid",
        SpError::MissingResponseIssuer => "MissingResponseIssuer",
        SpError::ResponseIssuerMismatch { .. } => "ResponseIssuerMismatch",
        SpError::AssertionIssuerMismatch { .. } => "AssertionIssuerMismatch",
        SpError::ResponseExpired { .. } => "ResponseExpired",
        SpError::ResponseIssuedInFuture { .. } => "ResponseIssuedInFuture",
        SpError::AssertionExpired { .. } => "AssertionExpired",
        SpError::AssertionIssuedInFuture { .. } => "AssertionIssuedInFuture",
        SpError::AssertionSubjectConfirmationNotOnOrAfterMissing => {
            "AssertionSubjectConfirmationNotOnOrAfterMissing"
        }
        SpError::AssertionSubjectConfirmationNotBeforeForbidden => {
            "AssertionSubjectConfirmationNotBeforeForbidden"
        }
        SpError::AssertionSubjectConfirmationExpired { .. } => {
            "AssertionSubjectConfirmationExpired"
        }
        SpError::AssertionConditionExpired { .. } => "AssertionConditionExpired",
        SpError::AssertionConditionNotYetValid { .. } => "AssertionConditionNotYetValid",
        SpError::AssertionConditionAudienceRestrictionFailed { .. } => "AudienceFailed",
        SpError::AssertionMissingAuthnContext => "AssertionMissingAuthnContext",
        SpError::AssertionRecipientMismatch { .. } => "RecipientMismatch",
        SpError::ResponseBadStatusCode { .. } => "ResponseBadStatusCode",
        SpError::ResponseContainsMultipleAssertions => "MultipleAssertions",
        SpError::ParseSamlResponse(_) => "ParseSamlResponse",
        SpError::ParseSamlAssertion(_) => "ParseSamlAssertion",
        SpError::EncryptedAssertionKeyMethodUnsupported { .. } => "KeyMethodUnsupported",
        SpError::EncryptedAssertionValueMethodUnsupported { .. } => "ValueMethodUnsupported",
        SpError::RelayStateTooLong { .. } => "RelayStateTooLong",
        SpError::InvalidPostRelayState => "InvalidPostRelayState",
        SpError::InvalidIssuerQualifier => "InvalidIssuerQualifier",
        _ => "Other",
    }
}
