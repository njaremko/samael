//! Ground-truth simulation oracle tracking issued requests, assertions, and accepted
//! assertion IDs strictly in ordered maps/sets (`BTreeMap`/`BTreeSet`).

use std::collections::{BTreeMap, BTreeSet};

use samael::crypto::Certificate;
use samael::metadata::HTTP_POST_BINDING;
use samael::ns::SUBJECT_CONFIRMATION_METHOD_BEARER;
use samael::service_provider::{Error as SpError, VerifiedAssertion};
use samael::traits::trim_xml_ws;
use samael::{SignedDuration, Timestamp};

use crate::attacker::ResponseAttackKind;
use crate::fixtures::ResponseMode;
use crate::sim::{Probe, Probes};

/// Ground-truth record of an honest `AuthnRequest` issued by an SP actor.
#[derive(Clone, Debug)]
pub struct IssuedRequest {
    /// Owning SP index.
    pub sp_idx: usize,
    /// Target IdP index.
    pub idp_idx: usize,
    /// Whether the request was cryptographically signed.
    pub signed: bool,
    /// Expected ACS URL.
    pub acs_url: String,
    /// Signing certificate if signed.
    pub signing_cert: Option<Certificate>,
}

/// Ground-truth record of an honest `Assertion` issued by an IdP actor.
#[derive(Clone, Debug)]
pub struct IssuedAssertion {
    /// Unique assertion `ID`.
    pub assertion_id: String,
    /// Outer response `ID`.
    pub response_id: String,
    /// Issuing IdP index.
    pub idp_idx: usize,
    /// Intended SP index.
    pub target_sp_idx: usize,
    /// Expected subject `NameID` value.
    pub subject_name_id: String,
    /// Expected attributes (`name -> values`).
    pub attributes: BTreeMap<String, Vec<String>>,
    /// Expected `InResponseTo` (`None` for IdP-initiated).
    pub in_response_to: Option<String>,
    /// Signing/encryption topology.
    pub mode: ResponseMode,
    /// Outer signing certificate when `mode.outer_signed()`.
    pub outer_cert: Option<Certificate>,
    /// Inner signing certificate when `mode.inner_signed()`.
    pub inner_cert: Option<Certificate>,
    /// Assertion `NotOnOrAfter`.
    pub not_on_or_after: Timestamp,
    /// Whether `rsa-1_5` key transport was used.
    pub used_rsa_1_5: bool,
    /// Whether AES-CBC content encryption was used.
    pub used_cbc: bool,
}

/// Provenance of a response delivered to an SP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryOrigin {
    /// Unmodified honest response.
    Honest {
        /// Ground-truth assertion ID.
        assertion_id: String,
    },
    /// Equivalence-preserving mutation (must yield identical semantics or be rejected).
    EquivMutated {
        /// Ground-truth assertion ID.
        assertion_id: String,
        /// Applied mutation kind.
        attack: ResponseAttackKind,
        /// Effective mode if a valid downgrade removed the outer signature of a dual-signed response.
        effective_mode: Option<ResponseMode>,
    },
    /// Invalidating mutation (must NEVER be accepted).
    Invalidating {
        /// Applied mutation kind.
        attack: ResponseAttackKind,
    },
    /// Re-delivery of an assertion already accepted by this SP.
    Replay {
        /// Ground-truth assertion ID.
        assertion_id: String,
    },
    /// Response forwarded to a different SP than its intended audience/recipient.
    CrossSp {
        /// Intended SP index.
        intended_sp_idx: usize,
    },
    /// Response from a different IdP than the SP's bound IdP.
    CrossIdp {
        /// Actual issuing IdP index.
        actual_idp_idx: usize,
    },
}

/// Context passed to [`Oracle::check_sp_accept`].
pub struct SpAcceptContext<'a> {
    /// Receiving SP index.
    pub sp_idx: usize,
    /// Bound IdP index on the receiving SP.
    pub idp_idx: usize,
    /// Expected bound IdP entity ID.
    pub expected_idp_entity_id: &'a str,
    /// Receiving SP's configured ACS URL (for matching bearer `SubjectConfirmationData/@Recipient`).
    pub expected_acs_url: &'a str,
    /// Receiving SP's configured maximum clock skew tolerance.
    pub max_clock_skew: SignedDuration,
    /// Receiving SP's evaluation timestamp.
    pub sp_now: Timestamp,
    /// Delivery provenance.
    pub origin: &'a DeliveryOrigin,
    /// Whether `require_assertions_signed` is enabled on this SP.
    pub require_assertions_signed: bool,
    /// Effective `allows_rsa_1_5()` (`cfg!(feature = "rsa-1-5") && allow_rsa_1_5`).
    pub allow_rsa_1_5: bool,
    /// Whether `allow_unsigned_cbc` is enabled on this SP's decryption config.
    pub allow_unsigned_cbc: bool,
    /// Whether `enforce_certificate_validity` is enabled on this SP.
    pub enforce_certificate_validity: bool,
    /// Effective `validUntil` of the bound IdP metadata (including ancestor `<EntitiesDescriptor>`).
    pub effective_idp_valid_until: Option<Timestamp>,
    /// Whether all SAML 2.0 `IDPSSODescriptor`s in bound metadata are expired at `sp_now`.
    pub all_idp_descs_expired: bool,
    /// Result of `sp.idp_signing_cert(va.signing_cert_index())`.
    pub sp_expected_idp_cert_at_index: Option<&'a Certificate>,
    /// CA certificates that were placed alongside a leaf cert in the same `KeyDescriptor`
    /// and therefore must have been stripped by `MetadataCertCache`.
    pub ca_certs_dropped_from_metadata: &'a [Certificate],
}

/// Context passed to [`Oracle::check_idp_accept`].
pub struct IdpAcceptContext<'a> {
    /// Receiving IdP index.
    pub idp_idx: usize,
    /// Receiving IdP's evaluation timestamp.
    pub idp_now: Timestamp,
    /// Whether this request carried an invalidating attack.
    pub is_invalidating_attack: bool,
    /// Human-readable origin label for diagnostics.
    pub debug_origin: &'a str,
    /// Resolved SP index (matching `sp_metadata.entity_id()`).
    pub sp_idx: usize,
    /// Expected SP entity ID from the matched `SpMetadata` view.
    pub expected_sp_entity_id: &'a str,
    /// Validated/resolved SP entity ID.
    pub sp_entity_id: &'a str,
    /// Resolved ACS URL.
    pub resolved_acs_url: &'a str,
    /// Resolved ACS binding URI.
    pub acs_binding: &'a str,
    /// Parsed `AuthnRequest/@ID`.
    pub request_id: &'a str,
    /// Whether both `AssertionConsumerServiceIndex` and `AssertionConsumerServiceURL` were present.
    pub has_acs_index_and_url: bool,
    /// Whether both `AssertionConsumerServiceIndex` and `ProtocolBinding` were present.
    pub has_acs_index_and_binding: bool,
    /// Effective `validUntil` of the SP metadata.
    pub sp_metadata_valid_until: Option<Timestamp>,
    /// Whether all SAML 2.0 `SPSSODescriptor`s are expired at `idp_now`.
    pub sp_metadata_all_descs_expired: bool,
    /// ACS URLs registered in unexpired SP metadata.
    pub registered_acs_urls: &'a BTreeSet<String>,
    /// Whether the request signature was verified.
    pub was_signed_and_verified: bool,
    /// Whether `enforce_certificate_validity` is enabled on `SpMetadata`.
    pub enforce_certificate_validity: bool,
    /// Certificate that verified the request, if signed.
    pub verified_signing_cert: Option<&'a Certificate>,
    /// Certificate index reported by `ValidatedAuthnRequest::signing_cert_index()`.
    pub signing_cert_index: Option<usize>,
    /// Certificate at `signing_cert_index` in the SP metadata view, if any.
    pub expected_cert_at_index: Option<&'a Certificate>,
    /// Whether the request was verified via `verify_self_signed` + `trust_with`.
    pub self_signed: bool,
    /// CA certificates mixed alongside a leaf cert in SP metadata (must be dropped).
    pub ca_certs_dropped_from_sp_metadata: &'a [Certificate],
}

/// Ground-truth oracle checking every SP accept/reject and IdP accept decision.
#[derive(Clone, Debug, Default)]
pub struct Oracle {
    /// Issued SP `AuthnRequest`s keyed by `request_id`.
    pub requests: BTreeMap<String, IssuedRequest>,
    /// Issued IdP `Assertion`s keyed by `assertion_id`.
    pub assertions: BTreeMap<String, IssuedAssertion>,
    /// Previously accepted `(sp_idx, assertion_id)` -> `replay_until`.
    pub accepted_assertions: BTreeMap<(usize, String), Timestamp>,
}

impl Oracle {
    /// Creates an empty oracle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a newly issued SP `AuthnRequest`.
    pub fn record_request(&mut self, request_id: String, req: IssuedRequest) {
        let _ = self.requests.insert(request_id, req);
    }

    /// Records a newly issued IdP `Assertion`.
    pub fn record_assertion(&mut self, assertion: IssuedAssertion) {
        let _ = self
            .assertions
            .insert(assertion.assertion_id.clone(), assertion);
    }

    /// Returns whether `(sp_idx, assertion_id)` has already been accepted.
    #[must_use]
    pub fn was_accepted(&self, sp_idx: usize, assertion_id: &str) -> bool {
        self.accepted_assertions
            .contains_key(&(sp_idx, assertion_id.to_owned()))
    }

    /// Validates an SP acceptance against ground truth and records any `Never*` violation.
    pub fn check_sp_accept(
        &mut self,
        va: &VerifiedAssertion,
        ctx: &SpAcceptContext<'_>,
        probes: &mut Probes,
    ) -> Result<(), String> {
        let (expected_id, equiv_attack, effective_mode_override) = match ctx.origin {
            DeliveryOrigin::Honest { assertion_id } => (assertion_id.as_str(), None, None),
            DeliveryOrigin::EquivMutated {
                assertion_id,
                attack,
                effective_mode,
            } => (assertion_id.as_str(), Some(*attack), *effective_mode),
            DeliveryOrigin::Invalidating { attack } => {
                probes.record(Probe::NeverAcceptedInvalidating);
                let base_mode = self.assertions.get(va.assertion_id()).map(|a| a.mode);
                return Err(format!(
                    "SP {} accepted invalidating response mutation {attack:?} (assertion_id={}, base_mode={base_mode:?}, resp_signed={}, assert_signed={}, enc={})",
                    ctx.sp_idx,
                    va.assertion_id(),
                    va.response_was_signed(),
                    va.assertion_was_signed(),
                    va.was_encrypted(),
                ));
            }
            DeliveryOrigin::Replay { assertion_id } => {
                probes.record(Probe::NeverAcceptedReplay);
                return Err(format!(
                    "SP {} accepted replayed assertion {assertion_id}",
                    ctx.sp_idx
                ));
            }
            DeliveryOrigin::CrossSp { intended_sp_idx } => {
                probes.record(Probe::NeverAcceptedWrongSp);
                return Err(format!(
                    "SP {} accepted assertion intended for SP {intended_sp_idx} (assertion_id={})",
                    ctx.sp_idx,
                    va.assertion_id()
                ));
            }
            DeliveryOrigin::CrossIdp { actual_idp_idx } => {
                probes.record(Probe::NeverAcceptedWrongIdp);
                return Err(format!(
                    "SP {} (bound to IdP {}) accepted assertion from IdP {actual_idp_idx}",
                    ctx.sp_idx, ctx.idp_idx
                ));
            }
        };

        if va.assertion_id() != expected_id {
            probes.record(Probe::NeverAcceptedInvalidating);
            return Err(format!(
                "SP {} accepted unexpected assertion_id {:?}, expected {expected_id:?}",
                ctx.sp_idx,
                va.assertion_id()
            ));
        }

        if let Some(prev_replay_until) = self
            .accepted_assertions
            .get(&(ctx.sp_idx, expected_id.to_owned()))
        {
            probes.record(Probe::NeverAcceptedReplay);
            return Err(format!(
                "SP {} accepted duplicate assertion {expected_id} at {} (prev replay_until={prev_replay_until})",
                ctx.sp_idx, ctx.sp_now
            ));
        }

        let Some(issued) = self.assertions.get(expected_id) else {
            probes.record(Probe::NeverAcceptedInvalidating);
            return Err(format!(
                "SP {} accepted unknown assertion_id {expected_id:?}",
                ctx.sp_idx
            ));
        };

        if issued.target_sp_idx != ctx.sp_idx {
            probes.record(Probe::NeverAcceptedWrongSp);
            return Err(format!(
                "SP {} accepted assertion {expected_id} targeting SP {}",
                ctx.sp_idx, issued.target_sp_idx
            ));
        }

        if issued.idp_idx != ctx.idp_idx {
            probes.record(Probe::NeverAcceptedWrongIdp);
            return Err(format!(
                "SP {} bound to IdP {} accepted assertion {expected_id} from IdP {}",
                ctx.sp_idx, ctx.idp_idx, issued.idp_idx
            ));
        }

        if va.assertion().issuer.value.as_deref().map(trim_xml_ws)
            != Some(ctx.expected_idp_entity_id)
        {
            probes.record(Probe::NeverAcceptedWrongIdp);
            return Err(format!(
                "SP {} accepted assertion issuer {:?}, expected {:?}",
                ctx.sp_idx,
                va.assertion().issuer.value,
                ctx.expected_idp_entity_id
            ));
        }

        if va.subject_name_id() != Some(issued.subject_name_id.as_str()) {
            if equiv_attack == Some(ResponseAttackKind::EquivCommentInNameId) {
                probes.record(Probe::NeverCommentSplitIdentity);
            }
            probes.record(Probe::NeverAcceptedWrongUserOrAttr);
            return Err(format!(
                "SP {} accepted wrong NameID {:?}, expected {:?} (attack={equiv_attack:?})",
                ctx.sp_idx,
                va.subject_name_id(),
                issued.subject_name_id
            ));
        }

        let mut actual_attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for attr in va.attributes() {
            if attr.name.is_empty() {
                probes.record(Probe::NeverAcceptedWrongUserOrAttr);
                return Err(format!(
                    "SP {} accepted attribute with empty Name (attack={equiv_attack:?})",
                    ctx.sp_idx
                ));
            }
            let name = attr.name.as_str();
            let entry = actual_attrs.entry(name.to_owned()).or_default();
            for v in &attr.values {
                let Some(val) = v.value.as_ref() else {
                    probes.record(Probe::NeverAcceptedWrongUserOrAttr);
                    return Err(format!(
                        "SP {} accepted attribute {name:?} with missing/nil AttributeValue (attack={equiv_attack:?})",
                        ctx.sp_idx
                    ));
                };
                entry.push(val.clone());
            }
        }
        if actual_attrs != issued.attributes {
            if equiv_attack == Some(ResponseAttackKind::EquivCommentInAttrValue) {
                probes.record(Probe::NeverCommentSplitIdentity);
            }
            probes.record(Probe::NeverAcceptedWrongUserOrAttr);
            return Err(format!(
                "SP {} accepted wrong attributes {actual_attrs:?}, expected {:?} (attack={equiv_attack:?})",
                ctx.sp_idx, issued.attributes
            ));
        }

        if ctx.require_assertions_signed && !va.assertion_was_signed() {
            probes.record(Probe::NeverAcceptedUnsignedWhenRequired);
            return Err(format!(
                "SP {} accepted unsigned assertion {expected_id} while require_assertions_signed=true",
                ctx.sp_idx
            ));
        }

        let effective_mode = effective_mode_override.unwrap_or(issued.mode);

        if issued.used_rsa_1_5 && (!ctx.allow_rsa_1_5 || !effective_mode.outer_signed()) {
            probes.record(Probe::NeverAcceptedUnauthorizedRsa15);
            return Err(format!(
                "SP {} accepted unauthorized rsa-1_5 (allow={}, outer_signed={})",
                ctx.sp_idx,
                ctx.allow_rsa_1_5,
                effective_mode.outer_signed()
            ));
        }

        if issued.used_cbc && !effective_mode.outer_signed() && !ctx.allow_unsigned_cbc {
            probes.record(Probe::NeverAcceptedUnauthorizedCbc);
            return Err(format!(
                "SP {} accepted unauthorized unsigned AES-CBC assertion {expected_id}",
                ctx.sp_idx
            ));
        }

        if ctx.all_idp_descs_expired
            || ctx
                .effective_idp_valid_until
                .is_some_and(|v| v <= ctx.sp_now)
        {
            probes.record(Probe::NeverAcceptedExpiredMetadata);
            return Err(format!(
                "SP {} accepted assertion {expected_id} with expired IdP metadata at {} (valid_until={:?}, all_expired={})",
                ctx.sp_idx, ctx.sp_now, ctx.effective_idp_valid_until, ctx.all_idp_descs_expired
            ));
        }

        if va.signing_cert().not_before() > va.signing_cert().not_after() {
            probes.record(Probe::NeverAcceptedExpiredCertWhenEnforced);
            return Err(format!(
                "SP {} accepted cert with inverted validity window [{}..={}]",
                ctx.sp_idx,
                va.signing_cert().not_before(),
                va.signing_cert().not_after(),
            ));
        }
        if let Some(ic) = &issued.inner_cert
            && ic.not_before() > ic.not_after()
        {
            probes.record(Probe::NeverAcceptedExpiredCertWhenEnforced);
            return Err(format!(
                "SP {} accepted inner cert with inverted validity window [{}..={}]",
                ctx.sp_idx,
                ic.not_before(),
                ic.not_after(),
            ));
        }
        if ctx.enforce_certificate_validity {
            let c = va.signing_cert();
            if c.not_before() > ctx.sp_now || ctx.sp_now > c.not_after() {
                probes.record(Probe::NeverAcceptedExpiredCertWhenEnforced);
                return Err(format!(
                    "SP {} accepted cert outside validity window [{}..={}] at {}",
                    ctx.sp_idx,
                    c.not_before(),
                    c.not_after(),
                    ctx.sp_now
                ));
            }
            if let Some(ic) = &issued.inner_cert
                && (ic.not_before() > ctx.sp_now || ctx.sp_now > ic.not_after())
            {
                probes.record(Probe::NeverAcceptedExpiredCertWhenEnforced);
                return Err(format!(
                    "SP {} accepted inner cert outside validity window [{}..={}] at {}",
                    ctx.sp_idx,
                    ic.not_before(),
                    ic.not_after(),
                    ctx.sp_now
                ));
            }
        }

        if ctx
            .ca_certs_dropped_from_metadata
            .iter()
            .any(|ca| ca == va.signing_cert())
        {
            probes.record(Probe::NeverAcceptedCaCertWhenLeafPresent);
            return Err(format!(
                "SP {} accepted signature verified by CA cert mixed with a leaf cert",
                ctx.sp_idx
            ));
        }

        if ctx.sp_expected_idp_cert_at_index != Some(va.signing_cert()) {
            probes.record(Probe::NeverWrongSigningCertIndex);
            return Err(format!(
                "SP {} signing_cert_index={} does not match signing_cert()",
                ctx.sp_idx,
                va.signing_cert_index()
            ));
        }

        let expected_outermost = if effective_mode.outer_signed() {
            issued.outer_cert.as_ref()
        } else {
            issued.inner_cert.as_ref()
        };
        if expected_outermost != Some(va.signing_cert()) {
            probes.record(Probe::NeverWrongSigningCertIndex);
            return Err(format!(
                "SP {} signing_cert() does not match ground-truth outermost cert for mode {effective_mode:?}",
                ctx.sp_idx
            ));
        }

        let expected_resp_id = effective_mode
            .outer_signed()
            .then_some(issued.response_id.as_str());
        if va.response_was_signed() != effective_mode.outer_signed()
            || va.assertion_was_signed() != effective_mode.inner_signed()
            || va.was_encrypted() != effective_mode.is_encrypted()
            || va.response_id() != expected_resp_id
            || va.in_response_to() != issued.in_response_to.as_deref()
            || va.not_on_or_after() != issued.not_on_or_after
        {
            probes.record(Probe::NeverWrongVerifiedFlags);
            return Err(format!(
                "SP {} VerifiedAssertion metadata mismatch for mode {effective_mode:?}: resp_signed={}, assert_signed={}, enc={}, resp_id={:?} (expected {:?}), irt={:?} (expected {:?})",
                ctx.sp_idx,
                va.response_was_signed(),
                va.assertion_was_signed(),
                va.was_encrypted(),
                va.response_id(),
                expected_resp_id,
                va.in_response_to(),
                issued.in_response_to
            ));
        }

        let conditions_not_on_or_after = va
            .assertion()
            .conditions
            .as_ref()
            .and_then(|c| c.not_on_or_after);
        let min_not_on_or_after = conditions_not_on_or_after
            .map_or(va.not_on_or_after(), |c| va.not_on_or_after().min(c));
        let lower_bound = min_not_on_or_after
            .checked_add(ctx.max_clock_skew)
            .unwrap_or(Timestamp::MAX);
        let max_bearer_noa = va
            .assertion()
            .subject
            .as_ref()
            .into_iter()
            .flat_map(|s| &s.subject_confirmations)
            .filter(|sc| trim_xml_ws(&sc.method) == SUBJECT_CONFIRMATION_METHOD_BEARER)
            .filter_map(|sc| sc.subject_confirmation_data.as_ref())
            .filter(|d| {
                d.not_before.is_none()
                    && d.recipient.as_deref().map(trim_xml_ws) == Some(ctx.expected_acs_url)
            })
            .filter_map(|d| d.not_on_or_after)
            .max()
            .unwrap_or(va.not_on_or_after());
        let clamped_max =
            conditions_not_on_or_after.map_or(max_bearer_noa, |c| max_bearer_noa.min(c));
        let upper_bound = clamped_max
            .checked_add(ctx.max_clock_skew)
            .unwrap_or(Timestamp::MAX);
        if va.replay_until() < lower_bound
            || va.replay_until() <= ctx.sp_now
            || va.replay_until() != upper_bound
        {
            probes.record(Probe::NeverWrongVerifiedFlags);
            return Err(format!(
                "SP {} accepted assertion {expected_id} with inconsistent replay_until={} (not_on_or_after={}, sp_now={}, lower_bound={lower_bound}, upper_bound={upper_bound})",
                ctx.sp_idx,
                va.replay_until(),
                va.not_on_or_after(),
                ctx.sp_now
            ));
        }

        if !va.assertion_was_signed() && va.assertion().signature.is_some() {
            probes.record(Probe::NeverWrongVerifiedFlags);
            return Err(format!(
                "SP {} accepted unsigned assertion {expected_id} with populated assertion.signature",
                ctx.sp_idx
            ));
        }

        if va.assertion().authn_statements.is_empty()
            || va
                .assertion()
                .authn_statements
                .iter()
                .any(|stmt| stmt.authn_context.is_none())
        {
            probes.record(Probe::NeverWrongVerifiedFlags);
            return Err(format!(
                "SP {} accepted assertion {expected_id} with missing AuthnStatement or AuthnContext",
                ctx.sp_idx
            ));
        }

        let _ = self
            .accepted_assertions
            .insert((ctx.sp_idx, expected_id.to_owned()), va.replay_until());
        Ok(())
    }

    /// Validates an SP rejection; in particular enforces opaque [`SpError::DecryptionFailed`]
    /// for Case 3 failures occurring past the outer structural gate.
    pub fn check_sp_reject(
        &self,
        err: &SpError,
        expect_opaque_case3: bool,
        probes: &mut Probes,
    ) -> Result<(), String> {
        if expect_opaque_case3 {
            if !matches!(err, SpError::DecryptionFailed) {
                probes.record(Probe::NeverCase3ErrorLeak);
                return Err(format!(
                    "Case 3 decryption-phase error leaked non-opaque variant: {err:?}"
                ));
            }
            probes.record(Probe::SometimesCase3OpaqueDecryptionFailed);
        }
        Ok(())
    }

    /// Validates an IdP acceptance of an incoming `AuthnRequest`.
    pub fn check_idp_accept(
        &self,
        ctx: &IdpAcceptContext<'_>,
        probes: &mut Probes,
    ) -> Result<(), String> {
        if ctx.is_invalidating_attack {
            probes.record(Probe::NeverIdpAcceptedInvalidatingRequest);
            return Err(format!(
                "IdP {} accepted invalidating AuthnRequest {} (sp={}, signed={}, acs={}, origin={:?})",
                ctx.idp_idx,
                ctx.request_id,
                ctx.sp_idx,
                ctx.was_signed_and_verified,
                ctx.resolved_acs_url,
                ctx.debug_origin,
            ));
        }

        if ctx.sp_entity_id != ctx.expected_sp_entity_id {
            probes.record(Probe::NeverIdpAcceptedUnknownOrWrongSp);
            return Err(format!(
                "IdP {} accepted AuthnRequest {} with sp_entity_id {:?}, expected {:?}",
                ctx.idp_idx, ctx.request_id, ctx.sp_entity_id, ctx.expected_sp_entity_id
            ));
        }

        if ctx.acs_binding != HTTP_POST_BINDING {
            probes.record(Probe::NeverIdpAcceptedInvalidAcs);
            return Err(format!(
                "IdP {} accepted AuthnRequest {} with unexpected ACS binding {:?}",
                ctx.idp_idx, ctx.request_id, ctx.acs_binding
            ));
        }

        if ctx.has_acs_index_and_url || ctx.has_acs_index_and_binding {
            probes.record(Probe::NeverIdpAcceptedInvalidAcs);
            return Err(format!(
                "IdP {} accepted AuthnRequest {} with conflicting ACSIndex/ACSURL/ProtocolBinding",
                ctx.idp_idx, ctx.request_id
            ));
        }

        if ctx.resolved_acs_url.contains('#')
            || !ctx.registered_acs_urls.contains(ctx.resolved_acs_url)
        {
            probes.record(Probe::NeverIdpAcceptedInvalidAcs);
            return Err(format!(
                "IdP {} accepted invalid/unregistered ACS URL {:?} (registered={:?})",
                ctx.idp_idx, ctx.resolved_acs_url, ctx.registered_acs_urls
            ));
        }

        if ctx.sp_metadata_all_descs_expired
            || ctx
                .sp_metadata_valid_until
                .is_some_and(|v| v <= ctx.idp_now)
        {
            probes.record(Probe::NeverAcceptedExpiredMetadata);
            return Err(format!(
                "IdP {} accepted AuthnRequest {} against expired SP metadata at {}",
                ctx.idp_idx, ctx.request_id, ctx.idp_now
            ));
        }

        if ctx.was_signed_and_verified {
            let Some(issued) = self.requests.get(ctx.request_id) else {
                probes.record(Probe::NeverIdpAcceptedUnknownOrWrongSp);
                return Err(format!(
                    "IdP {} accepted verified AuthnRequest {} never issued by any SP",
                    ctx.idp_idx, ctx.request_id
                ));
            };
            if issued.sp_idx != ctx.sp_idx
                || issued.idp_idx != ctx.idp_idx
                || !issued.signed
                || issued.acs_url != ctx.resolved_acs_url
            {
                probes.record(Probe::NeverIdpAcceptedUnknownOrWrongSp);
                return Err(format!(
                    "IdP {} attributed AuthnRequest {} to SP {} (acs={}), actual (sp={}, idp={}, signed={}, acs={})",
                    ctx.idp_idx,
                    ctx.request_id,
                    ctx.sp_idx,
                    ctx.resolved_acs_url,
                    issued.sp_idx,
                    issued.idp_idx,
                    issued.signed,
                    issued.acs_url
                ));
            }
            let Some(cert) = ctx.verified_signing_cert else {
                probes.record(Probe::NeverIdpAcceptedUnknownOrWrongSp);
                return Err(format!(
                    "IdP {} accepted signed AuthnRequest {} without a verified signing certificate",
                    ctx.idp_idx, ctx.request_id
                ));
            };
            if ctx.self_signed {
                if ctx.signing_cert_index.is_some() {
                    probes.record(Probe::NeverWrongSigningCertIndex);
                    return Err(format!(
                        "IdP {} self-signed AuthnRequest {} reported signing_cert_index={:?}",
                        ctx.idp_idx, ctx.request_id, ctx.signing_cert_index
                    ));
                }
            } else if ctx.signing_cert_index.is_none() || ctx.expected_cert_at_index != Some(cert) {
                probes.record(Probe::NeverWrongSigningCertIndex);
                return Err(format!(
                    "IdP {} AuthnRequest {} signing_cert_index={:?} does not match verifying cert",
                    ctx.idp_idx, ctx.request_id, ctx.signing_cert_index
                ));
            }
            if issued.signing_cert.as_ref() != Some(cert) {
                probes.record(Probe::NeverIdpAcceptedUnknownOrWrongSp);
                return Err(format!(
                    "IdP {} verified AuthnRequest {} with unexpected SP cert",
                    ctx.idp_idx, ctx.request_id
                ));
            }
            if cert.not_before() > cert.not_after() {
                probes.record(Probe::NeverIdpAcceptedInvalidCertWhenEnforced);
                return Err(format!(
                    "IdP {} accepted SP cert with inverted validity [{}..={}]",
                    ctx.idp_idx,
                    cert.not_before(),
                    cert.not_after(),
                ));
            }
            if ctx.enforce_certificate_validity
                && (cert.not_before() > ctx.idp_now || ctx.idp_now > cert.not_after())
            {
                probes.record(Probe::NeverIdpAcceptedInvalidCertWhenEnforced);
                return Err(format!(
                    "IdP {} accepted SP cert outside validity [{}..={}] at {}",
                    ctx.idp_idx,
                    cert.not_before(),
                    cert.not_after(),
                    ctx.idp_now
                ));
            }
            if ctx
                .ca_certs_dropped_from_sp_metadata
                .iter()
                .any(|ca| ca == cert)
            {
                probes.record(Probe::NeverAcceptedCaCertWhenLeafPresent);
                return Err(format!(
                    "IdP {} accepted SP signature verified by CA cert mixed with leaf cert",
                    ctx.idp_idx
                ));
            }
        } else if ctx.verified_signing_cert.is_some() || ctx.signing_cert_index.is_some() {
            probes.record(Probe::NeverWrongSigningCertIndex);
            return Err(format!(
                "IdP {} unsigned AuthnRequest {} reported signing cert metadata (cert={}, index={:?})",
                ctx.idp_idx,
                ctx.request_id,
                ctx.verified_signing_cert.is_some(),
                ctx.signing_cert_index
            ));
        }

        Ok(())
    }
}
