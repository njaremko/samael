//! Hegel-driven shrinkable stateful SSO simulation (2 IdPs x 2 SPs, cached EC P-256 keys).
//!
//! Uses only cached NIST P-256 keys (RFC 6979 deterministic ECDSA, no runtime keygen, no RSA
//! blinding) and ordered maps/sets (`BTreeMap`/`BTreeSet`) so Hegel's in-process engine can
//! explore and shrink multi-step counterexamples deterministically and offline.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine as _, engine::general_purpose};
use hegel::TestCase;
use hegel::generators as gs;
use samael::SignXmlError;
use samael::crypto::{
    Certificate, CryptoError, DEFAULT_MAX_XML_BYTES, EntropyError, EntropySource,
    SigningCredentials, UrlVerifierError, decode_base64_xml_bounded, rfc3986_percent_encode,
};
use samael::idp::{
    AuthnResponseParams, Error as IdpError, IdentityProvider, SpMetadata, UnverifiedAuthnRequest,
};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{Binding, EntityDescriptor, KeyDescriptor};
use samael::service_provider::{
    AuthnRequestBindingExt as _, Error as SpError, ExpectedRequest, ServiceProvider, SpConfig,
};
use samael::timing::TimingPolicy;
use samael::traits::ParseError;
use samael::{SignedDuration, Timestamp};

use crate::attacker::{
    AuthnRequestAttackKind, MutationClass, RedirectAttackKind, ResponseAttackCtx,
    ResponseAttackKind, mutate_authn_request_xml, mutate_redirect_url, mutate_response,
};
use crate::fixtures::{
    BuiltResponse, KeyBank, ResponseMode, add_mixed_ca_cert_to_sp_ed, build_idp_entity_descriptor,
    extract_id_after, policy_for, shared_key_bank_base, wrap_in_entities_descriptor,
};
use crate::oracle::{
    DeliveryOrigin, IdpAcceptContext, IssuedAssertion, IssuedRequest, Oracle, SpAcceptContext,
};
use crate::sim::{ActorClock, EPOCH_MS, Probes, SimRng, ts_from_ms};

const SUBJECT_USER: &str = "alice@example.com";

const RELAY_STATES: [&str; 3] = ["", "hegel-state", "a/b?c=1"];

const SIGNED_REDIRECT_ATTACKS: [RedirectAttackKind; 6] = [
    RedirectAttackKind::HppDuplicateParam,
    RedirectAttackKind::HashBeforeSignature,
    RedirectAttackKind::SigAlgDowngrade,
    RedirectAttackKind::RawPlusInPayload,
    RedirectAttackKind::EmbeddedSignature,
    RedirectAttackKind::TrailingDeflateBytes,
];

const UNSIGNED_REDIRECT_ATTACKS: [RedirectAttackKind; 5] = [
    RedirectAttackKind::HppDuplicateParam,
    RedirectAttackKind::Semicolon,
    RedirectAttackKind::RawPlusInPayload,
    RedirectAttackKind::EmbeddedSignature,
    RedirectAttackKind::TrailingDeflateBytes,
];

const SIGNED_POST_ATTACKS: [AuthnRequestAttackKind; 12] = [
    AuthnRequestAttackKind::SpoofAcsUrl,
    AuthnRequestAttackKind::AcsUrlWithFragment,
    AuthnRequestAttackKind::BothAcsIndexAndUrl,
    AuthnRequestAttackKind::WrongDestination,
    AuthnRequestAttackKind::WrongIssuer,
    AuthnRequestAttackKind::Version11,
    AuthnRequestAttackKind::WrongRootLogoutRequest,
    AuthnRequestAttackKind::DtdInjection,
    AuthnRequestAttackKind::FlipSignatureByte,
    AuthnRequestAttackKind::XmlnsEmptyIssuer,
    AuthnRequestAttackKind::NbspPadIssuer,
    AuthnRequestAttackKind::NbspPadDestination,
];

const UNSIGNED_POST_ATTACKS: [AuthnRequestAttackKind; 11] = [
    AuthnRequestAttackKind::SpoofAcsUrl,
    AuthnRequestAttackKind::AcsUrlWithFragment,
    AuthnRequestAttackKind::BothAcsIndexAndUrl,
    AuthnRequestAttackKind::WrongDestination,
    AuthnRequestAttackKind::WrongIssuer,
    AuthnRequestAttackKind::Version11,
    AuthnRequestAttackKind::WrongRootLogoutRequest,
    AuthnRequestAttackKind::DtdInjection,
    AuthnRequestAttackKind::XmlnsEmptyIssuer,
    AuthnRequestAttackKind::NbspPadIssuer,
    AuthnRequestAttackKind::NbspPadDestination,
];

const RESPONSE_SWAP_ATTACKS: [ResponseAttackKind; 20] = [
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
    ResponseAttackKind::DtdInjection,
    ResponseAttackKind::XswWrapInForgedOuter,
    ResponseAttackKind::XswInjectSecondUnsignedAssertion,
    ResponseAttackKind::StripOuterSignature,
    ResponseAttackKind::StripInnerSignature,
    ResponseAttackKind::Case2AddSiblingEncryptedAssertion,
    ResponseAttackKind::TextChangingCommentInNameId,
];

struct HegelEntropy<'a> {
    tc: &'a TestCase,
    fail_on_call: Option<u8>,
    counter: u64,
}

impl EntropySource for HegelEntropy<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if let Some(remaining) = self.fail_on_call.as_mut() {
            if *remaining <= 1 {
                self.fail_on_call = None;
                return Err(EntropyError::new("hegel entropy fault"));
            }
            *remaining -= 1;
        }
        let bytes = self
            .tc
            .draw_silent(gs::binary().min_size(dest.len()).max_size(dest.len()));
        dest.copy_from_slice(&bytes);
        // Stamp a deterministic counter into the trailing 8 bytes so shrinking draws to
        // all-zeros cannot synthesize colliding SAML IDs across distinct oracle records.
        if dest.len() >= 8 {
            self.counter += 1;
            let start = dest.len() - 8;
            dest[start..].copy_from_slice(&self.counter.to_le_bytes());
        }
        Ok(())
    }
}

fn ec_pool(keys: &KeyBank) -> [usize; 4] {
    [
        keys.ec_p256_vec,
        keys.ec_p256_gen[0],
        keys.ec_p256_gen[1],
        keys.ec_p256_gen[2],
    ]
}

fn make_sp_config(
    entity_id: &str,
    acs_url: &str,
    signing_creds: &SigningCredentials,
    timing: TimingPolicy,
) -> SpConfig {
    ServiceProvider::builder(entity_id, acs_url)
        .signing_credentials(signing_creds.clone())
        .enforce_certificate_validity(true)
        .timing_policy(timing)
        .signature_policy(policy_for(false, false))
        .build_config()
        .expect("valid hegel SpConfig")
}

struct MiniIdpView {
    sp: ServiceProvider,
    effective_valid_until: Option<Timestamp>,
    desc_valid_until: Option<Timestamp>,
    ca_certs_dropped: Vec<Certificate>,
}

struct MiniSpView {
    metadata: SpMetadata,
    effective_valid_until: Option<Timestamp>,
    desc_valid_until: Option<Timestamp>,
    ca_certs_dropped: Vec<Certificate>,
    registered_acs_urls: BTreeSet<String>,
}

struct MiniIdp {
    entity_id: String,
    post_url: String,
    redirect_url: String,
    active_key_id: usize,
    published_key_ids: Vec<usize>,
    idp: IdentityProvider,
    clock: ActorClock,
    sp_views: BTreeMap<usize, MiniSpView>,
}

struct MiniSp {
    entity_id: String,
    acs_url: String,
    signing_key_id: usize,
    published_signing_key_ids: Vec<usize>,
    config: SpConfig,
    clock: ActorClock,
    idp_views: BTreeMap<usize, MiniIdpView>,
    pending_requests: BTreeMap<String, i64>,
    replay_cache: BTreeMap<String, Timestamp>,
    eviction_floor_ms: i64,
}

#[derive(Clone)]
struct CapturedReq {
    sp_idx: usize,
    idp_idx: usize,
    is_redirect: bool,
    signed: bool,
    payload: String,
    raw_xml: Option<String>,
    expected_raw_relay_state: Option<String>,
}

#[derive(Clone)]
struct CapturedResp {
    built: BuiltResponse,
    idp_idx: usize,
    sp_idx: usize,
}

fn parse_unverified_req(
    input: &str,
    is_redirect: bool,
    is_raw_query: bool,
) -> Result<UnverifiedAuthnRequest<'_>, IdpError> {
    if is_redirect {
        if is_raw_query {
            UnverifiedAuthnRequest::from_redirect_query(input)
        } else {
            UnverifiedAuthnRequest::from_redirect_url(input)
        }
    } else {
        UnverifiedAuthnRequest::from_post(input)
    }
}

struct SsoStateMachine {
    sim_ms: i64,
    keys: &'static KeyBank,
    timing: TimingPolicy,
    idps: [MiniIdp; 2],
    sps: [MiniSp; 2],
    oracle: Oracle,
    probes: Probes,
    requests: Vec<CapturedReq>,
    responses: Vec<CapturedResp>,
    accepted_replay_until: BTreeMap<(usize, String), Timestamp>,
    fail_on_call: Option<u8>,
    entropy_counter: u64,
}

impl SsoStateMachine {
    fn new() -> Self {
        let keys = shared_key_bank_base();
        let pool = ec_pool(keys);
        let timing =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .expect("valid hegel TimingPolicy");

        let make_idp = |i: usize, kid: usize| MiniIdp {
            entity_id: format!("https://idp-{i}.example"),
            post_url: format!("https://idp-{i}.example/sso/post"),
            redirect_url: format!("https://idp-{i}.example/sso/redirect"),
            active_key_id: kid,
            published_key_ids: vec![kid],
            idp: IdentityProvider::new(keys.get(kid).creds.clone()),
            clock: ActorClock::new(0, 0, EPOCH_MS),
            sp_views: BTreeMap::new(),
        };
        let make_sp = |j: usize, kid: usize| {
            let entity_id = format!("https://sp-{j}.example");
            let acs_url = format!("https://sp-{j}.example/acs");
            let config = make_sp_config(&entity_id, &acs_url, &keys.get(kid).creds, timing);
            MiniSp {
                entity_id,
                acs_url,
                signing_key_id: kid,
                published_signing_key_ids: vec![kid],
                config,
                clock: ActorClock::new(0, 0, EPOCH_MS),
                idp_views: BTreeMap::new(),
                pending_requests: BTreeMap::new(),
                replay_cache: BTreeMap::new(),
                eviction_floor_ms: EPOCH_MS - 3_600_000,
            }
        };

        let mut machine = Self {
            sim_ms: EPOCH_MS,
            keys,
            timing,
            idps: [make_idp(0, pool[0]), make_idp(1, pool[1])],
            sps: [make_sp(0, pool[2]), make_sp(1, pool[3])],
            oracle: Oracle::new(),
            probes: Probes::default(),
            requests: Vec::new(),
            responses: Vec::new(),
            accepted_replay_until: BTreeMap::new(),
            fail_on_call: None,
            entropy_counter: 0,
        };
        for i in 0..2 {
            machine.install_idp_metadata(i, false, false, 600);
        }
        for j in 0..2 {
            machine.install_sp_metadata(j, false, 600);
        }
        machine
    }

    fn advance_sim_ms(&mut self, delta_ms: i64) {
        self.sim_ms = self.sim_ms.saturating_add(delta_ms);
        self.prune_all_replay_caches();
    }

    /// Prunes entries at or before each SP's current virtual clock reading and raises
    /// `eviction_floor_ms` so backward clock jumps cannot rewind past an evicted entry.
    /// Using the current reading avoids prematurely evicting an assertion freshly accepted while
    /// the clock sits temporarily behind a prior `max_observed_ms`.
    fn prune_all_replay_caches(&mut self) {
        let sim_ms = self.sim_ms;
        for sp in &mut self.sps {
            let watermark = ts_from_ms(sp.clock.peek_ms(sim_ms));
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
    }

    fn install_idp_metadata(
        &mut self,
        idp_idx: usize,
        mix_ca: bool,
        tighter_outer: bool,
        ttl_s: i64,
    ) {
        let idp = &self.idps[idp_idx];
        let mut cert_groups: Vec<Vec<Certificate>> = idp
            .published_key_ids
            .iter()
            .map(|&kid| vec![self.keys.get(kid).cert.clone()])
            .collect();
        let mut ca_certs_dropped = Vec::new();
        if mix_ca && !cert_groups.is_empty() && !cert_groups[0][0].is_ca() {
            let ca = self.keys.get(self.keys.rsa1024_ca).cert.clone();
            cert_groups[0].push(ca.clone());
            ca_certs_dropped.push(ca);
        }
        let entity_ttl_ms = ttl_s.saturating_mul(1_000);
        let desc_ttl_ms = entity_ttl_ms.saturating_add(60_000);
        let entity_vu = Some(ts_from_ms(self.sim_ms.saturating_add(entity_ttl_ms)));
        let desc_vu = Some(ts_from_ms(self.sim_ms.saturating_add(desc_ttl_ms)));
        let raw_ed = build_idp_entity_descriptor(
            &idp.entity_id,
            &idp.post_url,
            &idp.redirect_url,
            &cert_groups,
            entity_vu,
            desc_vu,
        );
        let (ed, effective_valid_until) = if tighter_outer {
            let outer_ttl_ms = (entity_ttl_ms / 2).max(1_000);
            let outer_vu = ts_from_ms(self.sim_ms.saturating_add(outer_ttl_ms));
            let agg = wrap_in_entities_descriptor(vec![raw_ed], Some(outer_vu));
            let (leaf, eff) = agg.iter().next().expect("EntitiesDescriptor yields leaf");
            (leaf.with_effective_valid_until(eff), eff)
        } else {
            (raw_ed, entity_vu)
        };
        for sp in &mut self.sps {
            let bound = sp.config.with_idp(ed.clone()).expect("bind IdP metadata");
            let _ = sp.idp_views.insert(
                idp_idx,
                MiniIdpView {
                    sp: bound,
                    effective_valid_until,
                    desc_valid_until: desc_vu,
                    ca_certs_dropped: ca_certs_dropped.clone(),
                },
            );
        }
    }

    fn install_sp_metadata(&mut self, sp_idx: usize, mix_ca: bool, ttl_s: i64) {
        let sp = &self.sps[sp_idx];
        let mut ed: EntityDescriptor = sp
            .config
            .metadata_at(ts_from_ms(self.sim_ms))
            .expect("generate SP metadata");
        let vu = Some(ts_from_ms(
            self.sim_ms.saturating_add(ttl_s.saturating_mul(1_000)),
        ));
        ed.valid_until = vu;
        if let Some(sd) = ed.sp_sso_descriptors.first_mut() {
            sd.valid_until = vu;
            for &kid in &sp.published_signing_key_ids {
                if kid != sp.signing_key_id {
                    sd.key_descriptors.push(KeyDescriptor {
                        key_use: Some("signing".to_owned()),
                        key_info: KeyInfo {
                            id: None,
                            x509_data: vec![X509Data {
                                certificates: vec![self.keys.get(kid).cert.to_base64()],
                            }],
                        },
                        encryption_methods: Vec::new(),
                    });
                }
            }
        }
        let mut ca_certs_dropped = Vec::new();
        if mix_ca && !self.keys.get(sp.signing_key_id).cert.is_ca() {
            let ca = self.keys.get(self.keys.rsa1024_ca).cert.clone();
            add_mixed_ca_cert_to_sp_ed(&mut ed, &ca);
            ca_certs_dropped.push(ca);
        }
        let mut registered_acs_urls = BTreeSet::new();
        let _ = registered_acs_urls.insert(sp.acs_url.clone());
        for idp in &mut self.idps {
            let metadata = SpMetadata::from_descriptor(ed.clone())
                .expect("parse SP metadata")
                .with_certificate_validity_enforced(true);
            let _ = idp.sp_views.insert(
                sp_idx,
                MiniSpView {
                    metadata,
                    effective_valid_until: vu,
                    desc_valid_until: vu,
                    ca_certs_dropped: ca_certs_dropped.clone(),
                    registered_acs_urls: registered_acs_urls.clone(),
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_response(
        &mut self,
        tc: &TestCase,
        idp_idx: usize,
        sp_idx: usize,
        sp_entity_id: &str,
        acs_url: &str,
        in_response_to: Option<String>,
        resp_mode: ResponseMode,
        idp_now: Timestamp,
        policy: &samael::crypto::SignaturePolicy,
    ) -> bool {
        let creds = &self.keys.get(self.idps[idp_idx].active_key_id).creds;
        let signing_mode = resp_mode
            .response_signing()
            .expect("hegel state machine mints plaintext response modes");
        let mut params = AuthnResponseParams::new(
            &self.idps[idp_idx].entity_id,
            sp_entity_id,
            acs_url,
            SUBJECT_USER,
        )
        .validity(SignedDuration::from_secs(60))
        .signing(signing_mode);
        if let Some(ref irt) = in_response_to {
            params = params.in_response_to(irt);
        }
        let mut entropy = HegelEntropy {
            tc,
            fail_on_call: self.fail_on_call,
            counter: self.entropy_counter,
        };
        let xml_res = self.idps[idp_idx]
            .idp
            .clone()
            .with_signature_policy(policy.clone())
            .sign_authn_response_at_with_rng(&params, idp_now, &mut entropy);
        self.fail_on_call = entropy.fail_on_call;
        self.entropy_counter = entropy.counter;
        let xml = match xml_res {
            Ok(x) => x,
            Err(IdpError::Crypto(CryptoError::RandomGenerationFailed(_))) => {
                tc.event("entropy_fault");
                return false;
            }
            Err(err) => {
                panic!("hegel sign_authn_response_at_with_rng ({resp_mode:?}) failed: {err:?}")
            }
        };
        let response_id = extract_id_after(&xml, "<saml2p:Response")
            .expect("Response ID")
            .to_owned();
        let assertion_id = extract_id_after(&xml, "<saml2:Assertion")
            .expect("Assertion ID")
            .to_owned();
        let built = BuiltResponse {
            xml,
            inner_assertion_xml: String::new(),
            response_id,
            assertion_id,
            mode: resp_mode,
            outer_cert: resp_mode
                .outer_signed()
                .then(|| creds.certificate().clone()),
            inner_cert: resp_mode
                .inner_signed()
                .then(|| creds.certificate().clone()),
            key_wrap: None,
            content_alg: None,
            used_sibling_key: false,
            used_decoy_key: false,
            used_fallback_decryption_key: false,
            used_sha1: false,
            not_on_or_after: idp_now.checked_add(params.validity).expect("noa"),
        };

        self.oracle.record_assertion(IssuedAssertion {
            assertion_id: built.assertion_id.clone(),
            response_id: built.response_id.clone(),
            idp_idx,
            target_sp_idx: sp_idx,
            subject_name_id: SUBJECT_USER.to_owned(),
            attributes: BTreeMap::new(),
            in_response_to,
            mode: resp_mode,
            outer_cert: built.outer_cert.clone(),
            inner_cert: built.inner_cert.clone(),
            not_on_or_after: built.not_on_or_after,
            used_rsa_1_5: false,
            used_cbc: false,
        });
        self.responses.push(CapturedResp {
            built,
            idp_idx,
            sp_idx,
        });
        true
    }
}

#[hegel::state_machine]
impl SsoStateMachine {
    #[rule(weight = 4.0)]
    fn issue_request(&mut self, tc: TestCase) {
        let sp_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let idp_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let is_redirect = tc.draw(gs::booleans());
        let signed = tc.draw(gs::booleans());
        let relay_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
        let relay = RELAY_STATES[relay_idx];

        self.advance_sim_ms(1_000);
        let sp_now_ms = self.sps[sp_idx].clock.now_ms(self.sim_ms);
        let now = ts_from_ms(sp_now_ms);
        let binding = if is_redirect {
            Binding::HttpRedirect
        } else {
            Binding::HttpPost
        };
        let Some(dest) = self.sps[sp_idx].idp_views[&idp_idx]
            .sp
            .idp_sso_url_at(binding, now)
            .map(str::to_owned)
        else {
            return;
        };

        let mut entropy = HegelEntropy {
            tc: &tc,
            fail_on_call: self.fail_on_call,
            counter: self.entropy_counter,
        };
        let req_res = self.sps[sp_idx].idp_views[&idp_idx]
            .sp
            .make_authn_request_at_with_rng(&dest, now, &mut entropy);
        let req = match req_res {
            Ok(r) => r,
            Err(SpError::Crypto(CryptoError::RandomGenerationFailed(_))) => {
                self.fail_on_call = entropy.fail_on_call;
                self.entropy_counter = entropy.counter;
                tc.event("entropy_fault");
                return;
            }
            Err(err) => panic!("hegel make_authn_request_at_with_rng failed: {err:?}"),
        };

        let sp_key = self.keys.get(self.sps[sp_idx].signing_key_id);
        let policy = policy_for(false, false);
        let (payload, raw_xml) = if is_redirect {
            let url_res = if signed {
                req.signed_redirect_with_alg_policy_and_rng(
                    relay,
                    &sp_key.private_key,
                    sp_key.creds.default_signature_algorithm(),
                    &policy,
                    &mut entropy,
                )
            } else {
                req.redirect(relay)
            };
            match url_res {
                Ok(url) => (url, None),
                Err(SpError::UrlSign(UrlVerifierError::Crypto(
                    CryptoError::RandomGenerationFailed(_),
                ))) => {
                    self.fail_on_call = entropy.fail_on_call;
                    self.entropy_counter = entropy.counter;
                    tc.event("entropy_fault");
                    return;
                }
                Err(err) => panic!("hegel redirect binding failed: {err:?}"),
            }
        } else {
            let post_res = if signed {
                req.signed_post_with_policy_and_rng(relay, &sp_key.creds, &policy, &mut entropy)
            } else {
                req.post(relay)
            };
            let pb = match post_res {
                Ok(pb) => pb,
                Err(SpError::SignXml(SignXmlError::Crypto(
                    CryptoError::RandomGenerationFailed(_),
                ))) => {
                    self.fail_on_call = entropy.fail_on_call;
                    self.entropy_counter = entropy.counter;
                    tc.event("entropy_fault");
                    return;
                }
                Err(err) => panic!("hegel POST binding failed: {err:?}"),
            };
            let xml = decode_base64_xml_bounded(&pb.saml_request, DEFAULT_MAX_XML_BYTES)
                .ok()
                .and_then(|v| String::from_utf8(v).ok());
            (pb.saml_request, xml)
        };
        self.fail_on_call = entropy.fail_on_call;
        self.entropy_counter = entropy.counter;

        let expected_raw_relay_state =
            (is_redirect && !relay.is_empty()).then(|| rfc3986_percent_encode(relay));
        let _ = self.sps[sp_idx]
            .pending_requests
            .insert(req.id.clone(), sp_now_ms);
        self.oracle.record_request(
            req.id,
            IssuedRequest {
                sp_idx,
                idp_idx,
                signed,
                acs_url: self.sps[sp_idx].acs_url.clone(),
                signing_cert: signed.then(|| sp_key.cert.clone()),
            },
        );
        self.requests.push(CapturedReq {
            sp_idx,
            idp_idx,
            is_redirect,
            signed,
            payload,
            raw_xml,
            expected_raw_relay_state,
        });
        tc.event("issue_request");
    }

    #[rule(weight = 2.0)]
    fn issue_idp_initiated_response(&mut self, tc: TestCase) {
        let idp_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let sp_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let mode_idx = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
        let resp_mode = match mode_idx {
            0 => ResponseMode::Case1a,
            1 => ResponseMode::Case2,
            _ => ResponseMode::Case1aInnerSigned,
        };

        self.advance_sim_ms(500);
        let idp_now = ts_from_ms(self.idps[idp_idx].clock.now_ms(self.sim_ms));
        let sp_entity_id = self.sps[sp_idx].entity_id.clone();
        let acs_url = self.sps[sp_idx].acs_url.clone();
        let policy = policy_for(false, false);
        if self.mint_response(
            &tc,
            idp_idx,
            sp_idx,
            &sp_entity_id,
            &acs_url,
            None,
            resp_mode,
            idp_now,
            &policy,
        ) {
            tc.event("idp_initiated_issued");
        }
    }

    #[rule(weight = 4.0)]
    fn deliver_request(&mut self, tc: TestCase) {
        tc.assume(!self.requests.is_empty());
        let req_idx = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(self.requests.len() - 1),
        );
        let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
        let test_into_owned = tc.draw(gs::booleans());
        let test_self_signed_on_redirect = tc.draw(gs::booleans());
        let resp_mode_idx = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));

        self.advance_sim_ms(500);
        let cap = self.requests[req_idx].clone();
        let policy = policy_for(false, false);

        let (
            target_idp,
            is_invalidating,
            payload,
            is_raw_query,
            is_hash_before_sig,
            is_dtd_attack,
            debug_origin,
        ) = match mode {
            0 => (
                cap.idp_idx,
                false,
                cap.payload,
                false,
                false,
                false,
                "Valid",
            ),
            2 => (
                1 - cap.idp_idx,
                true,
                cap.payload,
                false,
                false,
                false,
                "CrossIdp",
            ),
            _ => {
                if cap.is_redirect {
                    let list: &[RedirectAttackKind] = if cap.signed {
                        &SIGNED_REDIRECT_ATTACKS
                    } else {
                        &UNSIGNED_REDIRECT_ATTACKS
                    };
                    let mut_idx = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(list.len() - 1),
                    );
                    let kind = list[mut_idx];
                    let Some((mutated, raw_q)) = mutate_redirect_url(&cap.payload, kind) else {
                        tc.event("req_noop_mutation");
                        return;
                    };
                    (
                        cap.idp_idx,
                        true,
                        mutated,
                        raw_q,
                        kind == RedirectAttackKind::HashBeforeSignature,
                        false,
                        "MutatedRedirect",
                    )
                } else {
                    let Some(ref raw_xml) = cap.raw_xml else {
                        tc.event("req_noop_mutation");
                        return;
                    };
                    let list: &[AuthnRequestAttackKind] = if cap.signed {
                        &SIGNED_POST_ATTACKS
                    } else {
                        &UNSIGNED_POST_ATTACKS
                    };
                    let mut_idx = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(list.len() - 1),
                    );
                    let kind = list[mut_idx];
                    let sp_creds = &self.keys.get(self.sps[cap.sp_idx].signing_key_id).creds;
                    let ca_creds = &self.keys.get(self.keys.rsa1024_ca).creds;
                    let resign = cap.signed.then_some(sp_creds);
                    let mut mut_rng = SimRng::seed_from_u64(0);
                    let Some(mutated_xml) = mutate_authn_request_xml(
                        raw_xml,
                        kind,
                        resign,
                        ca_creds,
                        &policy,
                        &mut mut_rng,
                    ) else {
                        tc.event("req_noop_mutation");
                        return;
                    };
                    (
                        cap.idp_idx,
                        true,
                        general_purpose::STANDARD.encode(mutated_xml.as_bytes()),
                        false,
                        false,
                        kind == AuthnRequestAttackKind::DtdInjection,
                        "MutatedPost",
                    )
                }
            }
        };
        tc.event("deliver_request");

        let unverified = match parse_unverified_req(&payload, cap.is_redirect, is_raw_query) {
            Ok(u) => {
                assert!(
                    !is_dtd_attack,
                    "DtdInjection AuthnRequest unexpectedly passed parse_unverified_req"
                );
                u
            }
            Err(err) => {
                if is_dtd_attack {
                    assert!(
                        matches!(err, IdpError::ParseAuthnRequest(ParseError::DtdNotAllowed)),
                        "DtdInjection AuthnRequest rejected with {err:?}, expected ParseAuthnRequest(DtdNotAllowed)"
                    );
                }
                tc.event("req_rejected");
                return;
            }
        };
        let unverified: UnverifiedAuthnRequest<'_> = if test_into_owned {
            let (owned, orig_redir, orig_sig, orig_iss, orig_relay) = {
                let cloned = payload.clone();
                let borrowed = parse_unverified_req(&cloned, cap.is_redirect, is_raw_query)
                    .expect("re-parse for into_owned");
                let snap = (
                    borrowed.is_redirect(),
                    borrowed.has_signature(),
                    borrowed.unverified_issuer().map(str::to_owned),
                    borrowed.unverified_raw_relay_state().map(str::to_owned),
                );
                (borrowed.into_owned(), snap.0, snap.1, snap.2, snap.3)
            };
            assert_eq!(owned.is_redirect(), orig_redir);
            assert_eq!(owned.has_signature(), orig_sig);
            assert_eq!(owned.unverified_issuer(), orig_iss.as_deref());
            assert_eq!(owned.unverified_raw_relay_state(), orig_relay.as_deref());
            owned
        } else {
            unverified
        };

        assert_eq!(unverified.is_redirect(), cap.is_redirect);
        if !is_invalidating {
            assert_eq!(unverified.has_signature(), cap.signed);
            assert_eq!(
                unverified.unverified_raw_relay_state(),
                cap.expected_raw_relay_state.as_deref()
            );
        }
        if is_hash_before_sig {
            assert!(
                unverified.has_signature(),
                "HashBeforeSignature must report has_signature() == true"
            );
        }
        if cap.is_redirect && test_self_signed_on_redirect {
            let reparsed = parse_unverified_req(&payload, cap.is_redirect, is_raw_query)
                .expect("re-parse for verify_self_signed");
            let has_sig = reparsed.has_signature();
            let res = reparsed.verify_self_signed(&policy);
            if has_sig {
                assert!(
                    matches!(res, Err(IdpError::SelfSignedVerificationRequiresXml)),
                    "verify_self_signed() on signed redirect must return Err(SelfSignedVerificationRequiresXml), got {res:?}"
                );
            } else {
                assert!(
                    matches!(res, Err(IdpError::NoSignature)),
                    "verify_self_signed() on unsigned redirect must return Err(NoSignature), got {res:?}"
                );
            }
        }

        let Some(sp_idx) = unverified
            .unverified_issuer()
            .and_then(|iss| self.sps.iter().position(|s| s.entity_id == iss))
        else {
            tc.event("req_rejected");
            return;
        };
        let idp_now = ts_from_ms(self.idps[target_idp].clock.now_ms(self.sim_ms));
        let expected_dest = if cap.is_redirect {
            self.idps[target_idp].redirect_url.clone()
        } else {
            self.idps[target_idp].post_url.clone()
        };
        let view = &self.idps[target_idp].sp_views[&sp_idx];
        let sp_meta_expired = view.effective_valid_until.is_some_and(|v| v <= idp_now)
            || view.desc_valid_until.is_some_and(|v| v <= idp_now);

        let accepted = if cap.signed {
            if unverified.has_signature() {
                assert!(
                    matches!(
                        unverified.clone().validate_unsigned_at(
                            &view.metadata,
                            &expected_dest,
                            idp_now
                        ),
                        Err(IdpError::SignatureVerificationRequired)
                    ),
                    "validate_unsigned_at() must reject signed AuthnRequest with SignatureVerificationRequired"
                );
            }
            match unverified.verify_with_sp_at(&view.metadata, &policy, idp_now) {
                Err(err) => {
                    if is_hash_before_sig && !sp_meta_expired {
                        assert!(
                            matches!(err, IdpError::RedirectVerification(_)),
                            "HashBeforeSignature rejected with {err:?}, expected RedirectVerification"
                        );
                    }
                    tc.event("req_rejected");
                    return;
                }
                Ok(verified) => {
                    match verified.validate_at(&view.metadata, &expected_dest, self.timing, idp_now)
                    {
                        Err(_) => {
                            tc.event("req_rejected");
                            return;
                        }
                        Ok(val) => {
                            assert!(
                                val.is_signed(),
                                "signed request must report is_signed() == true"
                            );
                            let cert = val
                                .signing_cert()
                                .expect("signed ValidatedAuthnRequest must have signing_cert()")
                                .clone();
                            let r = val.request();
                            (
                                r.id.clone(),
                                val.sp_entity_id().to_owned(),
                                val.acs_url().to_owned(),
                                val.acs_binding().to_owned(),
                                r.assertion_consumer_service_index.is_some()
                                    && r.assertion_consumer_service_url.is_some(),
                                r.assertion_consumer_service_index.is_some()
                                    && r.protocol_binding.is_some(),
                                Some(cert),
                                val.signing_cert_index(),
                            )
                        }
                    }
                }
            }
        } else {
            match unverified.validate_unsigned_at(&view.metadata, &expected_dest, idp_now) {
                Err(_) => {
                    tc.event("req_rejected");
                    return;
                }
                Ok(val) => {
                    assert!(
                        !val.is_signed()
                            && val.signing_cert().is_none()
                            && val.signing_cert_index().is_none(),
                        "unsigned ValidatedAuthnRequest must not report signing metadata"
                    );
                    assert_eq!(val.is_redirect(), cap.is_redirect);
                    if !is_invalidating {
                        assert_eq!(
                            val.raw_relay_state(),
                            cap.expected_raw_relay_state.as_deref()
                        );
                    }
                    let r = val.request();
                    (
                        r.id.clone(),
                        val.sp_entity_id().to_owned(),
                        val.acs_url().to_owned(),
                        val.acs_binding().to_owned(),
                        r.assertion_consumer_service_index.is_some()
                            && r.assertion_consumer_service_url.is_some(),
                        r.assertion_consumer_service_index.is_some()
                            && r.protocol_binding.is_some(),
                        None,
                        None,
                    )
                }
            }
        };

        let (
            request_id,
            sp_entity_id,
            acs_url,
            acs_binding,
            has_acs_index_and_url,
            has_acs_index_and_binding,
            verified_cert,
            signing_cert_index,
        ) = accepted;
        let expected_cert_at_index = signing_cert_index.and_then(|i| view.metadata.signing_cert(i));
        let all_descs_expired = view.desc_valid_until.is_some_and(|v| v <= idp_now);
        self.oracle
            .check_idp_accept(
                &IdpAcceptContext {
                    idp_idx: target_idp,
                    idp_now,
                    is_invalidating_attack: is_invalidating,
                    debug_origin,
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
                    was_signed_and_verified: cap.signed,
                    enforce_certificate_validity: true,
                    verified_signing_cert: verified_cert.as_ref(),
                    signing_cert_index,
                    expected_cert_at_index,
                    self_signed: false,
                    ca_certs_dropped_from_sp_metadata: &view.ca_certs_dropped,
                },
                &mut self.probes,
            )
            .unwrap_or_else(|msg| panic!("hegel IdP accept invariant violation: {msg}"));

        if is_invalidating {
            return;
        }
        let resp_mode = match resp_mode_idx {
            0 => ResponseMode::Case1a,
            1 => ResponseMode::Case2,
            _ => ResponseMode::Case1aInnerSigned,
        };
        if self.mint_response(
            &tc,
            target_idp,
            sp_idx,
            &sp_entity_id,
            &acs_url,
            Some(request_id),
            resp_mode,
            idp_now,
            &policy,
        ) {
            tc.event("req_accepted");
        }
    }

    #[rule(weight = 4.0)]
    fn deliver_response(&mut self, tc: TestCase) {
        tc.assume(!self.responses.is_empty());
        let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
        let accepted_indices: Vec<usize> = if mode == 3 {
            self.responses
                .iter()
                .enumerate()
                .filter_map(|(idx, r)| {
                    self.oracle
                        .was_accepted(r.sp_idx, &r.built.assertion_id)
                        .then_some(idx)
                })
                .collect()
        } else {
            Vec::new()
        };
        let resp_idx = if !accepted_indices.is_empty() {
            let pick = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(accepted_indices.len() - 1),
            );
            accepted_indices[pick]
        } else {
            tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(self.responses.len() - 1),
            )
        };
        let via_post = tc.draw(gs::booleans());

        self.advance_sim_ms(500);
        let cap = self.responses[resp_idx].clone();
        let policy = policy_for(false, false);
        let wrong_rsa_pub = self
            .keys
            .get(self.keys.rsa3072)
            .rsa_pub
            .as_ref()
            .expect("rsa3072 pub");

        let (target_sp, target_idp, xml, origin) = match mode {
            0 | 3 => {
                let origin = if self
                    .oracle
                    .was_accepted(cap.sp_idx, &cap.built.assertion_id)
                {
                    DeliveryOrigin::Replay {
                        assertion_id: cap.built.assertion_id,
                    }
                } else {
                    DeliveryOrigin::Honest {
                        assertion_id: cap.built.assertion_id,
                    }
                };
                (cap.sp_idx, cap.idp_idx, cap.built.xml, origin)
            }
            1 => {
                let ctx = ResponseAttackCtx {
                    keys: self.keys,
                    target_sp_rsa_pub: None,
                    wrong_rsa_pub,
                    permissive_policy: &policy,
                    honest_outer_creds: None,
                    allow_unsigned_cbc: false,
                };
                let mut mut_rng = SimRng::seed_from_u64(0);
                let Some(m) = mutate_response(
                    &cap.built,
                    ResponseAttackKind::FlipSignatureValueByte,
                    &ctx,
                    &mut mut_rng,
                ) else {
                    tc.event("resp_noop_mutation");
                    return;
                };
                (
                    cap.sp_idx,
                    cap.idp_idx,
                    m.xml,
                    DeliveryOrigin::Invalidating {
                        attack: ResponseAttackKind::FlipSignatureValueByte,
                    },
                )
            }
            2 => {
                let swap_idx = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(RESPONSE_SWAP_ATTACKS.len() - 1),
                );
                let kind = RESPONSE_SWAP_ATTACKS[swap_idx];
                let idp_creds = &self.keys.get(self.idps[cap.idp_idx].active_key_id).creds;
                let ctx = ResponseAttackCtx {
                    keys: self.keys,
                    target_sp_rsa_pub: None,
                    wrong_rsa_pub,
                    permissive_policy: &policy,
                    honest_outer_creds: Some(idp_creds),
                    allow_unsigned_cbc: false,
                };
                let mut mut_rng = SimRng::seed_from_u64(0);
                let Some(m) = mutate_response(&cap.built, kind, &ctx, &mut mut_rng) else {
                    tc.event("resp_noop_mutation");
                    return;
                };
                let origin = match m.class {
                    MutationClass::Invalidating => DeliveryOrigin::Invalidating { attack: kind },
                    MutationClass::MustPreserveOrReject => {
                        if self
                            .oracle
                            .was_accepted(cap.sp_idx, &cap.built.assertion_id)
                        {
                            DeliveryOrigin::Replay {
                                assertion_id: cap.built.assertion_id,
                            }
                        } else {
                            DeliveryOrigin::EquivMutated {
                                assertion_id: cap.built.assertion_id,
                                attack: kind,
                                effective_mode: m.effective_mode,
                            }
                        }
                    }
                };
                (cap.sp_idx, cap.idp_idx, m.xml, origin)
            }
            4 => (
                1 - cap.sp_idx,
                cap.idp_idx,
                cap.built.xml,
                DeliveryOrigin::CrossSp {
                    intended_sp_idx: cap.sp_idx,
                },
            ),
            _ => (
                cap.sp_idx,
                1 - cap.idp_idx,
                cap.built.xml,
                DeliveryOrigin::CrossIdp {
                    actual_idp_idx: cap.idp_idx,
                },
            ),
        };
        tc.event("deliver_response");

        let sp_now = ts_from_ms(self.sps[target_sp].clock.now_ms(self.sim_ms));

        let pending_ids: Vec<String> = self.sps[target_sp]
            .pending_requests
            .keys()
            .cloned()
            .collect();
        let pending_refs: Vec<&str> = pending_ids.iter().map(String::as_str).collect();
        let expected = ExpectedRequest::SpOrIdpInitiated {
            allowed_ids: &pending_refs,
        };

        let mut entropy = HegelEntropy {
            tc: &tc,
            fail_on_call: self.fail_on_call,
            counter: self.entropy_counter,
        };
        let parse_res = if via_post {
            let b64 = general_purpose::STANDARD.encode(xml.as_bytes());
            self.sps[target_sp].idp_views[&target_idp]
                .sp
                .parse_post_response_at_with_rng(&b64, expected, sp_now, &mut entropy)
        } else {
            self.sps[target_sp].idp_views[&target_idp]
                .sp
                .parse_xml_response_at_with_rng(&xml, expected, sp_now, &mut entropy)
        };
        self.fail_on_call = entropy.fail_on_call;
        self.entropy_counter = entropy.counter;

        let va = match parse_res {
            Ok(va) => va,
            Err(err) => {
                if matches!(err, SpError::Crypto(CryptoError::RandomGenerationFailed(_))) {
                    tc.event("entropy_fault");
                }
                tc.event("resp_rejected");
                return;
            }
        };
        if self.sps[target_sp]
            .replay_cache
            .contains_key(va.assertion_id())
        {
            tc.event("resp_replay_cached");
            return;
        }

        let view = &self.sps[target_sp].idp_views[&target_idp];
        let expected_cert_at_idx = view.sp.idp_signing_cert(va.signing_cert_index());
        let all_descs_expired = view.desc_valid_until.is_some_and(|v| v <= sp_now);
        self.oracle
            .check_sp_accept(
                &va,
                &SpAcceptContext {
                    sp_idx: target_sp,
                    idp_idx: target_idp,
                    expected_idp_entity_id: &self.idps[target_idp].entity_id,
                    expected_acs_url: &self.sps[target_sp].acs_url,
                    max_clock_skew: self.timing.max_clock_skew(),
                    sp_now,
                    origin: &origin,
                    require_assertions_signed: false,
                    allow_rsa_1_5: false,
                    allow_unsigned_cbc: false,
                    enforce_certificate_validity: true,
                    effective_idp_valid_until: view.effective_valid_until,
                    all_idp_descs_expired: all_descs_expired,
                    sp_expected_idp_cert_at_index: expected_cert_at_idx,
                    ca_certs_dropped_from_metadata: &view.ca_certs_dropped,
                },
                &mut self.probes,
            )
            .unwrap_or_else(|msg| panic!("hegel SP accept invariant violation: {msg}"));

        if let Some(irt) = va.in_response_to() {
            let _ = self.sps[target_sp].pending_requests.remove(irt);
        }
        let _ = self.sps[target_sp]
            .replay_cache
            .insert(va.assertion_id().to_owned(), va.replay_until());
        let _ = self
            .accepted_replay_until
            .insert((target_sp, va.assertion_id().to_owned()), va.replay_until());
        tc.event("resp_accepted");
    }

    #[rule(weight = 1.0)]
    fn rotate_key(&mut self, tc: TestCase) {
        let is_idp = tc.draw(gs::booleans());
        let actor_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let new_ec_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));
        let keep_prev = tc.draw(gs::booleans());
        let refresh_now = tc.draw(gs::booleans());
        let new_kid = ec_pool(self.keys)[new_ec_idx];

        if is_idp {
            let old_kid = self.idps[actor_idx].active_key_id;
            self.idps[actor_idx].active_key_id = new_kid;
            self.idps[actor_idx].idp = IdentityProvider::new(self.keys.get(new_kid).creds.clone());
            self.idps[actor_idx].published_key_ids = if keep_prev && old_kid != new_kid {
                vec![new_kid, old_kid]
            } else {
                vec![new_kid]
            };
            if refresh_now {
                self.install_idp_metadata(actor_idx, false, false, 600);
            }
        } else {
            let old_kid = self.sps[actor_idx].signing_key_id;
            self.sps[actor_idx].signing_key_id = new_kid;
            self.sps[actor_idx].published_signing_key_ids = if keep_prev && old_kid != new_kid {
                vec![new_kid, old_kid]
            } else {
                vec![new_kid]
            };
            let sp = &mut self.sps[actor_idx];
            sp.config = make_sp_config(
                &sp.entity_id,
                &sp.acs_url,
                &self.keys.get(new_kid).creds,
                self.timing,
            );
            for view in sp.idp_views.values_mut() {
                let ed = view.sp.idp_metadata().clone();
                view.sp = sp.config.with_idp(ed).expect("rebind IdP metadata");
            }
            if refresh_now {
                self.install_sp_metadata(actor_idx, false, 600);
            }
        }
    }

    #[rule(weight = 1.0)]
    fn refresh_metadata(&mut self, tc: TestCase) {
        let is_idp = tc.draw(gs::booleans());
        let actor_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let mix_ca = tc.draw(gs::booleans());
        let tighter_outer = tc.draw(gs::booleans());
        let ttl_s = tc.draw(gs::integers::<i64>().min_value(5).max_value(600));

        if is_idp {
            self.install_idp_metadata(actor_idx, mix_ca, tighter_outer, ttl_s);
        } else {
            self.install_sp_metadata(actor_idx, mix_ca, ttl_s);
        }
    }

    #[rule(weight = 0.75)]
    fn shift_clock(&mut self, tc: TestCase) {
        let is_idp = tc.draw(gs::booleans());
        let actor_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let delta_s = tc.draw(gs::integers::<i64>().min_value(-100).max_value(100));
        let delta_ms = delta_s.saturating_mul(1_000);

        if is_idp {
            self.idps[actor_idx].clock.jump(delta_ms);
        } else {
            let cur = self.sps[actor_idx].clock.peek_ms(self.sim_ms);
            let target = if delta_ms < 0 {
                cur.saturating_add(delta_ms)
                    .max(self.sps[actor_idx].eviction_floor_ms)
            } else {
                cur.saturating_add(delta_ms)
            };
            self.sps[actor_idx].clock.jump(target.saturating_sub(cur));
            self.prune_all_replay_caches();
        }
    }

    #[rule(weight = 0.5)]
    fn arm_entropy_fault(&mut self, tc: TestCase) {
        let call = tc.draw(gs::integers::<u8>().min_value(1).max_value(3));
        self.fail_on_call = Some(call);
    }

    #[invariant(always_run)]
    fn safety_invariants(&self, _: TestCase) {
        let violations = self.probes.never_violations();
        assert!(
            violations.is_empty(),
            "hegel Never* probe violations: {violations:?}"
        );
        for (sp_idx, sp) in self.sps.iter().enumerate() {
            let watermark = ts_from_ms(sp.clock.peek_ms(self.sim_ms));
            for (aid, &replay_until) in &sp.replay_cache {
                assert!(
                    self.oracle
                        .accepted_assertions
                        .contains_key(&(sp_idx, aid.clone())),
                    "SP {sp_idx} replay_cache contains unaccepted assertion {aid}"
                );
                assert!(
                    replay_until > watermark,
                    "SP {sp_idx} replay_cache retained expired entry {aid}: {replay_until} <= {watermark}"
                );
            }
        }
        for ((sp_idx, aid), &replay_until) in &self.accepted_replay_until {
            let sp = &self.sps[*sp_idx];
            let watermark = ts_from_ms(sp.clock.peek_ms(self.sim_ms));
            let eviction_floor = ts_from_ms(sp.eviction_floor_ms);
            if replay_until > watermark && replay_until >= eviction_floor {
                assert_eq!(
                    sp.replay_cache.get(aid),
                    Some(&replay_until),
                    "SP {sp_idx} replay_cache missing live accepted assertion {aid} (replay_until={replay_until}, watermark={watermark}, eviction_floor={eviction_floor})"
                );
            }
        }
    }
}

#[hegel::test]
fn sso_dst_hegel_state_machine(tc: TestCase) {
    let machine = SsoStateMachine::new();
    hegel::stateful::machine(machine).steps(24).run(tc);
}
