//! Deterministic simulation primitives: PRNG, entropy fault injection, two-level buggify,
//! probes, transcript hashing, and per-actor virtual clocks.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;

use rsa::rand_core::{TryCryptoRng, TryRng};
use samael::Timestamp;
use samael::crypto::{EntropyError, EntropySource};
use sha2::{Digest as _, Sha256};

/// Harness version recorded in reproducibility tuples.
pub const HARNESS_VERSION: &str = "1";

/// Deterministic simulation epoch: `2026-06-01T12:00:00.000Z`.
pub const EPOCH_MS: i64 = 1_780_315_200_000;

/// Converts a Unix timestamp in milliseconds to a [`Timestamp`].
#[must_use]
pub fn ts_from_ms(ms: i64) -> Timestamp {
    Timestamp::from_millisecond(ms).unwrap_or(if ms >= 0 {
        Timestamp::MAX
    } else {
        Timestamp::MIN
    })
}

/// Converts a Unix timestamp in milliseconds plus sub-millisecond nanoseconds (`0..1_000_000`).
#[must_use]
pub fn ts_from_ms_subms(ms: i64, extra_nanos: i32) -> Timestamp {
    let base = ts_from_ms(ms);
    let nanos = base
        .subsec_nanosecond()
        .saturating_add(extra_nanos % 1_000_000);
    Timestamp::new(base.as_second(), nanos).unwrap_or(base)
}

/// Independent PRNG stream domains derived from a single root seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u64)]
pub enum StreamTag {
    /// Per-actor entropy stream (IDs, RSA blinding, cert serials).
    Actor = 1,
    /// Two-level buggify activation and firing.
    Buggify = 2,
    /// Entropy and fault injection schedules.
    Faults = 3,
    /// Workload generation, topology, and scheduling.
    Workload = 4,
    /// Adversarial mutation selection.
    Attacker = 5,
    /// Deterministic key bank and fixture setup.
    KeyBank = 6,
    /// Deterministic XML-Enc CEK/IV/padding/OAEP randomness.
    Encrypt = 7,
}

#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Pure-integer deterministic PRNG (SplitMix64 seeder + Xoshiro256++).
///
/// Uses only `u64`/`u128` integer arithmetic and little-endian byte encoding (no floating point).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimRng {
    s: [u64; 4],
}

impl SimRng {
    /// Creates a generator seeded from a single `u64` via SplitMix64.
    #[must_use]
    pub fn seed_from_u64(mut seed: u64) -> Self {
        let mut s = [0u64; 4];
        for slot in &mut s {
            *slot = splitmix64_next(&mut seed);
        }
        if s == [0, 0, 0, 0] {
            s[0] = 0x9e37_79b9_7f4a_7c15;
        }
        Self { s }
    }

    /// Derives an independent sub-stream for `(seed, tag, sub_id)`.
    #[must_use]
    pub fn derive(seed: u64, tag: StreamTag, sub_id: u64) -> Self {
        let mut mixer = seed ^ 0xa076_1d64_78bd_642f;
        let _ = splitmix64_next(&mut mixer);
        mixer ^= (tag as u64).wrapping_mul(0xe703_7ed1_a0b4_28db);
        let _ = splitmix64_next(&mut mixer);
        mixer ^= sub_id.wrapping_mul(0x8ebc_6af0_9c88_c6e3);
        let derived = splitmix64_next(&mut mixer);
        Self::seed_from_u64(derived)
    }

    /// Returns the next uniformly distributed `u64` from Xoshiro256++.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Returns the next uniformly distributed `u32`.
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Fills `dest` with deterministic little-endian bytes.
    pub fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    /// Unbiased rejection sampling in `0..upper` using `u128` (Lemire's method).
    pub fn gen_range_u64(&mut self, upper: u64) -> u64 {
        assert!(upper > 0, "SimRng::gen_range_u64 requires upper > 0");
        let range = u128::from(upper);
        let mut m = u128::from(self.next_u64()) * range;
        let mut lo = m as u64;
        if lo < upper {
            let threshold = upper.wrapping_neg() % upper;
            while lo < threshold {
                m = u128::from(self.next_u64()) * range;
                lo = m as u64;
            }
        }
        (m >> 64) as u64
    }

    /// Unbiased rejection sampling in `0..upper`.
    pub fn gen_range_usize(&mut self, upper: usize) -> usize {
        self.gen_range_u64(upper as u64) as usize
    }

    /// Unbiased rejection sampling in `lo..=hi`.
    pub fn gen_range_i64_inclusive(&mut self, lo: i64, hi: i64) -> i64 {
        assert!(
            lo <= hi,
            "SimRng::gen_range_i64_inclusive requires lo ({lo}) <= hi ({hi})"
        );
        let span = hi.abs_diff(lo);
        if span == u64::MAX {
            self.next_u64() as i64
        } else {
            let offset = self.gen_range_u64(span + 1);
            lo.wrapping_add_unsigned(offset)
        }
    }

    /// Returns `true` with probability `bps / 10_000`.
    pub fn chance_bps(&mut self, bps: u16) -> bool {
        if bps >= 10_000 {
            true
        } else if bps == 0 {
            false
        } else {
            self.gen_range_u64(10_000) < u64::from(bps)
        }
    }

    /// Picks a uniform random element from a non-empty slice.
    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        assert!(!slice.is_empty(), "SimRng::choose requires non-empty slice");
        &slice[self.gen_range_usize(slice.len())]
    }

    /// Picks an index from `weights` proportionally to its weight.
    pub fn choose_weighted(&mut self, weights: &[u32]) -> usize {
        let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
        assert!(total > 0, "SimRng::choose_weighted requires positive total");
        let mut pick = self.gen_range_u64(total);
        for (idx, &w) in weights.iter().enumerate() {
            let wu = u64::from(w);
            if pick < wu {
                return idx;
            }
            pick -= wu;
        }
        panic!("SimRng::choose_weighted exhausted without matching index");
    }

    /// Deterministic Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

impl EntropySource for SimRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
        self.fill(dest);
        Ok(())
    }
}

impl TryRng for SimRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for SimRng {}

/// Schedule controlling when [`FaultyEntropy`] injects an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultSchedule {
    /// Never inject entropy failures.
    Healthy,
    /// Fail only the `n`-th call (1-indexed).
    FailOnCall(u64),
    /// Fail the `n`-th call and every subsequent call (1-indexed).
    FailFromCall(u64),
    /// Fail every call until [`FaultyEntropy::heal`] is invoked.
    FailUntilHealed,
    /// Fail each call independently with probability `bps / 10_000`.
    FailWithBps(u16),
}

/// [`EntropySource`] wrapper that injects deterministic faults without perturbing `inner`.
#[derive(Clone, Debug)]
pub struct FaultyEntropy {
    inner: SimRng,
    fault_rng: SimRng,
    schedule: FaultSchedule,
    calls: u64,
    failures_injected: u64,
}

impl FaultyEntropy {
    /// Creates a new fault-injecting entropy wrapper.
    #[must_use]
    pub fn new(inner: SimRng, fault_rng: SimRng, schedule: FaultSchedule) -> Self {
        Self {
            inner,
            fault_rng,
            schedule,
            calls: 0,
            failures_injected: 0,
        }
    }

    /// Replaces the active fault schedule.
    pub fn set_schedule(&mut self, schedule: FaultSchedule) {
        self.schedule = schedule;
    }

    /// Restores the entropy source to [`FaultSchedule::Healthy`].
    pub fn heal(&mut self) {
        self.schedule = FaultSchedule::Healthy;
    }

    /// Returns the total number of `fill_bytes` calls observed.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls
    }

    /// Returns the total number of injected failures.
    #[must_use]
    pub fn failures_injected(&self) -> u64 {
        self.failures_injected
    }

    /// Returns the next call's 1-indexed sequence number.
    #[must_use]
    pub fn next_call_index(&self) -> u64 {
        self.calls + 1
    }

    fn should_fail(&mut self, call_index: u64) -> bool {
        match self.schedule {
            FaultSchedule::Healthy => false,
            FaultSchedule::FailOnCall(n) => call_index == n,
            FaultSchedule::FailFromCall(n) => call_index >= n,
            FaultSchedule::FailUntilHealed => true,
            FaultSchedule::FailWithBps(bps) => self.fault_rng.chance_bps(bps),
        }
    }
}

impl EntropySource for FaultyEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        let call_index = self.calls;
        if self.should_fail(call_index) {
            self.failures_injected += 1;
            return Err(EntropyError::new("injected entropy fault"));
        }
        self.inner.fill(dest);
        Ok(())
    }
}

/// FDB-style buggify sites exercising rare but valid protocol/encoding/timing behaviors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BuggifySite {
    /// Insert harmless XML comments between elements.
    ExtraXmlComments = 0,
    /// Wrap POST Base64 payloads with XML whitespace/line breaks.
    XmlWhitespaceInBase64 = 1,
    /// Append benign non-SAML query parameters to Redirect URLs.
    BenignExtraQueryParams = 2,
    /// Append a trailing `&` to Redirect URLs.
    RedirectTrailingAmp = 3,
    /// Append a trailing `#fragment` to Redirect URLs.
    RedirectUrlFragment = 4,
    /// Place a CA cert alongside a leaf cert in the same `<KeyDescriptor>`.
    MixedCaAndLeafX509 = 5,
    /// Wrap metadata in `<EntitiesDescriptor>` with a tighter outer `validUntil`.
    EntitiesDescriptorTighterValidUntil = 6,
    /// Include decoy `<EncryptedKey>` entries alongside the real one.
    MultiEncryptedKeyDecoy = 7,
    /// Place `<EncryptedKey>` as a sibling of `<EncryptedData>` rather than nested inside it.
    SiblingEncryptedKey = 8,
    /// Emit sub-millisecond timestamps.
    SubMsTimestamps = 9,
    /// Snap actor clocks near timestamp boundaries.
    BoundaryClockSnap = 10,
    /// Assign randomized tie-break keys to simultaneous scheduled events.
    ShuffleSimultaneousEvents = 11,
    /// Render HTTP-POST requests as HTML auto-submit forms and extract hidden inputs.
    UseHttpPostHtmlForm = 12,
    /// Verify signed POST `AuthnRequest`s via `verify_self_signed` + `trust_with`.
    UseSelfSignedAuthnRequestPath = 13,
    /// Emit multi-valued SAML attributes.
    MultiValuedAttributes = 14,
    /// Enable SHA-1 policy on an SP and emit SHA-1-signed responses/requests.
    AllowSha1Policy = 15,
    /// Encrypt assertions to a fallback decryption key instead of the primary key.
    PreferFallbackDecryptionKey = 16,
}

impl BuggifySite {
    /// All sites in canonical activation order.
    pub const ALL: [Self; 17] = [
        Self::ExtraXmlComments,
        Self::XmlWhitespaceInBase64,
        Self::BenignExtraQueryParams,
        Self::RedirectTrailingAmp,
        Self::RedirectUrlFragment,
        Self::MixedCaAndLeafX509,
        Self::EntitiesDescriptorTighterValidUntil,
        Self::MultiEncryptedKeyDecoy,
        Self::SiblingEncryptedKey,
        Self::SubMsTimestamps,
        Self::BoundaryClockSnap,
        Self::ShuffleSimultaneousEvents,
        Self::UseHttpPostHtmlForm,
        Self::UseSelfSignedAuthnRequestPath,
        Self::MultiValuedAttributes,
        Self::AllowSha1Policy,
        Self::PreferFallbackDecryptionKey,
    ];

    /// Stable human-readable label for diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExtraXmlComments => "ExtraXmlComments",
            Self::XmlWhitespaceInBase64 => "XmlWhitespaceInBase64",
            Self::BenignExtraQueryParams => "BenignExtraQueryParams",
            Self::RedirectTrailingAmp => "RedirectTrailingAmp",
            Self::RedirectUrlFragment => "RedirectUrlFragment",
            Self::MixedCaAndLeafX509 => "MixedCaAndLeafX509",
            Self::EntitiesDescriptorTighterValidUntil => "EntitiesDescriptorTighterValidUntil",
            Self::MultiEncryptedKeyDecoy => "MultiEncryptedKeyDecoy",
            Self::SiblingEncryptedKey => "SiblingEncryptedKey",
            Self::SubMsTimestamps => "SubMsTimestamps",
            Self::BoundaryClockSnap => "BoundaryClockSnap",
            Self::ShuffleSimultaneousEvents => "ShuffleSimultaneousEvents",
            Self::UseHttpPostHtmlForm => "UseHttpPostHtmlForm",
            Self::UseSelfSignedAuthnRequestPath => "UseSelfSignedAuthnRequestPath",
            Self::MultiValuedAttributes => "MultiValuedAttributes",
            Self::AllowSha1Policy => "AllowSha1Policy",
            Self::PreferFallbackDecryptionKey => "PreferFallbackDecryptionKey",
        }
    }
}

/// FDB-style two-level buggify injector:
/// 1. Per-seed enablement (~85%) and eager per-site activation (3000 bps in canonical order).
/// 2. Per-call firing (default 2500 bps) for active sites.
#[derive(Clone, Debug)]
pub struct SimBugInjector {
    enabled: bool,
    active: u64,
    rng: SimRng,
}

impl SimBugInjector {
    /// Constructs a buggify injector for `seed`. If `force_disabled` is `true`, no site fires.
    #[must_use]
    pub fn new(seed: u64, force_disabled: bool) -> Self {
        let mut rng = SimRng::derive(seed, StreamTag::Buggify, 0);
        if force_disabled || !rng.chance_bps(8_500) {
            return Self {
                enabled: false,
                active: 0,
                rng,
            };
        }
        let mut active = 0u64;
        for site in BuggifySite::ALL {
            if rng.chance_bps(3_000) {
                active |= 1u64 << (site as u8);
            }
        }
        Self {
            enabled: true,
            active,
            rng,
        }
    }

    /// Fires `site` with the default 2500 bps probability if enabled and active for this seed.
    pub fn fire(&mut self, site: BuggifySite) -> bool {
        self.fire_with_bps(site, 2_500)
    }

    /// Fires `site` with probability `prob_bps / 10_000` if enabled and active for this seed.
    pub fn fire_with_bps(&mut self, site: BuggifySite, prob_bps: u16) -> bool {
        if !self.enabled || (self.active & (1u64 << (site as u8))) == 0 {
            return false;
        }
        self.rng.chance_bps(prob_bps)
    }

    /// Returns whether `site` was activated for this seed.
    #[must_use]
    pub fn is_active(&self, site: BuggifySite) -> bool {
        self.enabled && (self.active & (1u64 << (site as u8))) != 0
    }

    /// Returns whether buggify is enabled for this seed.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the names of all activated sites in canonical order.
    #[must_use]
    pub fn active_names(&self) -> Vec<&'static str> {
        BuggifySite::ALL
            .into_iter()
            .filter(|&site| self.is_active(site))
            .map(BuggifySite::name)
            .collect()
    }
}

/// Independent virtual clock for an SP or IdP actor with drift, jumps, and monotonic watermark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActorClock {
    /// Current offset relative to global simulation time (milliseconds).
    pub offset_ms: i64,
    /// Per-step offset drift (milliseconds).
    pub drift_ms_per_step: i64,
    /// Highest wall-clock reading ever observed by this actor (used for replay-cache pruning).
    pub max_observed_ms: i64,
}

impl ActorClock {
    /// Creates an actor clock initialized at `initial_sim_ms + offset_ms`.
    #[must_use]
    pub fn new(offset_ms: i64, drift_ms_per_step: i64, initial_sim_ms: i64) -> Self {
        let initial = initial_sim_ms.saturating_add(offset_ms);
        Self {
            offset_ms,
            drift_ms_per_step,
            max_observed_ms: initial,
        }
    }

    /// Applies one step of clock drift.
    pub fn advance_step(&mut self) {
        self.offset_ms = self.offset_ms.saturating_add(self.drift_ms_per_step);
    }

    /// Jumps the clock offset by `delta_ms` (may be negative).
    pub fn jump(&mut self, delta_ms: i64) {
        self.offset_ms = self.offset_ms.saturating_add(delta_ms);
    }

    /// Reads the clock at `sim_ms` and advances `max_observed_ms` monotonically.
    pub fn now_ms(&mut self, sim_ms: i64) -> i64 {
        let reading = sim_ms.saturating_add(self.offset_ms);
        if reading > self.max_observed_ms {
            self.max_observed_ms = reading;
        }
        reading
    }

    /// Reads the clock at `sim_ms` without updating `max_observed_ms`.
    #[must_use]
    pub fn peek_ms(&self, sim_ms: i64) -> i64 {
        sim_ms.saturating_add(self.offset_ms)
    }

    /// Resets offset and drift to zero during the healed liveness phase.
    pub fn zero(&mut self) {
        self.offset_ms = 0;
        self.drift_ms_per_step = 0;
    }
}

/// FDB-style simulation probes: `Never*` must always be `0`; `Sometimes*` must be `>= 1`
/// across a full multi-seed campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Probe {
    // --- Never (safety invariants) ---
    /// SP accepted a response with an invalidating mutation.
    NeverAcceptedInvalidating,
    /// SP accepted a replayed assertion.
    NeverAcceptedReplay,
    /// SP accepted an assertion issued for a different SP.
    NeverAcceptedWrongSp,
    /// SP accepted an assertion from a different IdP.
    NeverAcceptedWrongIdp,
    /// SP accepted an assertion with altered subject NameID or attributes.
    NeverAcceptedWrongUserOrAttr,
    /// SP accepted an unsigned assertion when `require_assertions_signed` is true.
    NeverAcceptedUnsignedWhenRequired,
    /// SP accepted `rsa-1_5` when unauthorized or in Case 3.
    NeverAcceptedUnauthorizedRsa15,
    /// SP accepted AES-CBC in Case 3 when `allow_unsigned_cbc` is false.
    NeverAcceptedUnauthorizedCbc,
    /// Case 3 returned a non-`DecryptionFailed` error during the opaque decryption phase.
    NeverCase3ErrorLeak,
    /// SP accepted a response with expired metadata.
    NeverAcceptedExpiredMetadata,
    /// SP accepted a response signed by a cert outside its X.509 validity when enforced.
    NeverAcceptedExpiredCertWhenEnforced,
    /// SP accepted a signature verified by a CA cert that shared a KeyDescriptor with a leaf.
    NeverAcceptedCaCertWhenLeafPresent,
    /// `signing_cert_index` did not match the actual verifying certificate.
    NeverWrongSigningCertIndex,
    /// `VerifiedAssertion` flags (`response_was_signed`, `assertion_was_signed`, `was_encrypted`, `response_id`) disagreed with ground truth.
    NeverWrongVerifiedFlags,
    /// Comment injection split or altered an identity.
    NeverCommentSplitIdentity,
    /// IdP accepted a request resolving to an invalid or unregistered ACS URL.
    NeverIdpAcceptedInvalidAcs,
    /// IdP accepted a request for an unknown or mismatched SP.
    NeverIdpAcceptedUnknownOrWrongSp,
    /// IdP accepted a request signed by an expired/future cert when enforced.
    NeverIdpAcceptedInvalidCertWhenEnforced,
    /// IdP accepted a request with an invalidating mutation.
    NeverIdpAcceptedInvalidatingRequest,
    /// Healed liveness check failed to complete a valid SSO flow.
    NeverHealedLivenessFailed,

    // --- Sometimes (coverage invariants) ---
    /// Accepted a Case 1a response.
    SometimesAcceptedCase1a,
    /// Accepted a Case 1a (inner-signed) response.
    SometimesAcceptedCase1aInnerSigned,
    /// Accepted a Case 1b response.
    SometimesAcceptedCase1b,
    /// Accepted a Case 1b (inner-signed) response.
    SometimesAcceptedCase1bInnerSigned,
    /// Accepted a Case 2 response.
    SometimesAcceptedCase2,
    /// Accepted a Case 3 response.
    SometimesAcceptedCase3,
    /// Accepted an IdP-initiated assertion.
    SometimesAcceptedIdpInitiated,
    /// Accepted an SP-initiated assertion.
    SometimesAcceptedSpInitiated,
    /// Accepted an assertion with multi-valued attributes.
    SometimesAcceptedMultiValuedAttrs,
    /// Accepted a signed HTTP-POST `AuthnRequest`.
    SometimesAcceptedPostRequestSigned,
    /// Accepted an unsigned HTTP-POST `AuthnRequest`.
    SometimesAcceptedPostRequestUnsigned,
    /// Accepted a signed HTTP-Redirect `AuthnRequest`.
    SometimesAcceptedRedirectRequestSigned,
    /// Accepted an unsigned HTTP-Redirect `AuthnRequest`.
    SometimesAcceptedRedirectRequestUnsigned,
    /// Accepted a signed POST `AuthnRequest` through `verify_self_signed` + `trust_with`.
    SometimesAcceptedSelfSignedAuthnRequest,
    /// Delivered an HTTP-POST `AuthnRequest` rendered as an HTML form.
    SometimesAcceptedHtmlPostForm,
    /// Accepted a signature with EC P-256.
    SometimesAcceptedEcP256,
    /// Accepted a signature with EC P-384.
    SometimesAcceptedEcP384,
    /// Accepted a signature with EC P-521.
    SometimesAcceptedEcP521,
    /// Accepted a signature with RSA-2048.
    SometimesAcceptedRsa2048,
    /// Accepted a signature with RSA-3072.
    SometimesAcceptedRsa3072,
    /// Accepted a signature with RSA-1024 under an opted-down policy.
    SometimesAcceptedRsa1024WithPolicy,
    /// Accepted a SHA-1 signature/digest under an opted-in policy.
    SometimesAcceptedSha1WithPolicy,
    /// Accepted an AES-GCM encrypted assertion.
    SometimesAcceptedAesGcm,
    /// Accepted an AES-CBC encrypted assertion inside a signed outer `Response`.
    SometimesAcceptedAesCbcSignedOuter,
    /// Accepted an AES-CBC encrypted assertion inside Case 3 with `allow_unsigned_cbc`.
    SometimesAcceptedAesCbcUnsignedOuterAllowed,
    /// Accepted an `rsa-1_5` encrypted assertion inside Case 1b when allowed.
    #[cfg(feature = "rsa-1-5")]
    SometimesAcceptedRsa15SignedOuterAllowed,
    /// Accepted an encrypted assertion with sibling `<EncryptedKey>`.
    SometimesAcceptedSiblingEncryptedKey,
    /// Accepted an encrypted assertion decrypted with a fallback key.
    SometimesAcceptedFallbackDecryptionKey,
    /// Accepted an encrypted assertion containing decoy `<EncryptedKey>` entries.
    SometimesAcceptedDecoyEncryptedKey,
    /// Accepted a response after comment injection normalized back to the original identity.
    SometimesAcceptedCommentNormalized,
    /// Accepted a Case 2 response whose unsigned outer wrapper was mutated.
    SometimesAcceptedCase2OuterMutated,
    /// Accepted a Redirect URL with a trailing `#fragment`.
    SometimesAcceptedRedirectTrailingFragment,
    /// Accepted a Redirect URL with benign extra query parameters.
    SometimesAcceptedBenignExtraQueryParams,
    /// Rejected a replayed assertion.
    SometimesRejectedReplay,
    /// Rejected a replay after a backward clock jump retained the cache entry.
    SometimesRejectedReplayAfterBackwardClockJump,
    /// Rejected a cross-SP forwarded response.
    SometimesRejectedCrossSp,
    /// Rejected a cross-IdP forwarded response.
    SometimesRejectedCrossIdp,
    /// Rejected an XSW response mutation.
    SometimesRejectedXsw,
    /// Rejected one of the static `test_vectors/` attack files.
    SometimesRejectedStaticAttackVector,
    /// Rejected a response with stripped or flipped signature.
    SometimesRejectedTamperedSignature,
    /// Rejected a response with a swapped protocol field.
    SometimesRejectedFieldSwap,
    /// Rejected an XML-Enc tampering or invalid-parameter attack.
    SometimesRejectedXmlEncTamper,
    /// Rejected `rsa-1_5` inside Case 3 (with opaque `DecryptionFailed`).
    #[cfg(feature = "rsa-1-5")]
    SometimesRejectedRsa15InCase3,
    /// Rejected AES-CBC inside Case 3 when `allow_unsigned_cbc` is false.
    SometimesRejectedCbcInCase3Disallowed,
    /// Rejected a signature by a CA cert mixed with a leaf cert in the same `KeyDescriptor`.
    SometimesRejectedCaCertWhenLeafPresent,
    /// Rejected a response or request containing a DTD declaration.
    SometimesRejectedDtd,
    /// Rejected a response or request due to expired metadata.
    SometimesRejectedExpiredMetadata,
    /// Rejected metadata expired by a tighter outer `<EntitiesDescriptor validUntil>`.
    SometimesRejectedTighterEntitiesDescriptor,
    /// Rejected a signature due to an expired/future cert when validity is enforced.
    SometimesRejectedExpiredCertEnforced,
    /// Rejected an unsigned assertion when `require_assertions_signed` is true.
    SometimesRejectedUnsignedWhenRequired,
    /// Rejected a Case 1b inner assertion carrying a non-XMLDSig `<evil:Signature>`.
    SometimesRejectedNonXmldsigSigInCase1b,
    /// Rejected an HTTP-Redirect URL attack (HPP, encoding, casing, semicolon, downgrade, etc.).
    SometimesRejectedRedirectUrlAttack,
    /// Rejected a raw HTTP-Redirect query containing `#` via `verify_request_query`.
    SometimesRejectedRedirectQueryHash,
    /// Rejected a mutated `AuthnRequest`.
    SometimesRejectedAuthnRequestAttack,
    /// Rejected a `<LogoutRequest>` parsed as an `AuthnRequest`.
    SometimesRejectedWrongRootLogoutRequest,
    /// Observed an injected entropy fault handled cleanly.
    SometimesRejectedEntropyFault,
    /// Observed Case 3 collapsing a decryption/inner error into opaque `DecryptionFailed`.
    SometimesCase3OpaqueDecryptionFailed,
    /// Performed a signing key rotation.
    SometimesKeyRotation,
    /// Performed an SP decryption key rotation.
    SometimesDecryptionKeyRotation,
    /// Completed a healed-phase liveness check.
    SometimesHealedLivenessSucceeded,
}

impl Probe {
    /// All `Sometimes*` probes expected to be hit at least once across a full campaign.
    pub const ALL_SOMETIMES: &'static [Self] = &[
        Self::SometimesAcceptedCase1a,
        Self::SometimesAcceptedCase1aInnerSigned,
        Self::SometimesAcceptedCase1b,
        Self::SometimesAcceptedCase1bInnerSigned,
        Self::SometimesAcceptedCase2,
        Self::SometimesAcceptedCase3,
        Self::SometimesAcceptedIdpInitiated,
        Self::SometimesAcceptedSpInitiated,
        Self::SometimesAcceptedMultiValuedAttrs,
        Self::SometimesAcceptedPostRequestSigned,
        Self::SometimesAcceptedPostRequestUnsigned,
        Self::SometimesAcceptedRedirectRequestSigned,
        Self::SometimesAcceptedRedirectRequestUnsigned,
        Self::SometimesAcceptedSelfSignedAuthnRequest,
        Self::SometimesAcceptedHtmlPostForm,
        Self::SometimesAcceptedEcP256,
        Self::SometimesAcceptedEcP384,
        Self::SometimesAcceptedEcP521,
        Self::SometimesAcceptedRsa2048,
        Self::SometimesAcceptedRsa3072,
        Self::SometimesAcceptedRsa1024WithPolicy,
        Self::SometimesAcceptedSha1WithPolicy,
        Self::SometimesAcceptedAesGcm,
        Self::SometimesAcceptedAesCbcSignedOuter,
        Self::SometimesAcceptedAesCbcUnsignedOuterAllowed,
        #[cfg(feature = "rsa-1-5")]
        Self::SometimesAcceptedRsa15SignedOuterAllowed,
        Self::SometimesAcceptedSiblingEncryptedKey,
        Self::SometimesAcceptedFallbackDecryptionKey,
        Self::SometimesAcceptedDecoyEncryptedKey,
        Self::SometimesAcceptedCommentNormalized,
        Self::SometimesAcceptedCase2OuterMutated,
        Self::SometimesAcceptedRedirectTrailingFragment,
        Self::SometimesAcceptedBenignExtraQueryParams,
        Self::SometimesRejectedReplay,
        Self::SometimesRejectedReplayAfterBackwardClockJump,
        Self::SometimesRejectedCrossSp,
        Self::SometimesRejectedCrossIdp,
        Self::SometimesRejectedXsw,
        Self::SometimesRejectedStaticAttackVector,
        Self::SometimesRejectedTamperedSignature,
        Self::SometimesRejectedFieldSwap,
        Self::SometimesRejectedXmlEncTamper,
        #[cfg(feature = "rsa-1-5")]
        Self::SometimesRejectedRsa15InCase3,
        Self::SometimesRejectedCbcInCase3Disallowed,
        Self::SometimesRejectedCaCertWhenLeafPresent,
        Self::SometimesRejectedDtd,
        Self::SometimesRejectedExpiredMetadata,
        Self::SometimesRejectedTighterEntitiesDescriptor,
        Self::SometimesRejectedExpiredCertEnforced,
        Self::SometimesRejectedUnsignedWhenRequired,
        Self::SometimesRejectedNonXmldsigSigInCase1b,
        Self::SometimesRejectedRedirectUrlAttack,
        Self::SometimesRejectedRedirectQueryHash,
        Self::SometimesRejectedAuthnRequestAttack,
        Self::SometimesRejectedWrongRootLogoutRequest,
        Self::SometimesRejectedEntropyFault,
        Self::SometimesCase3OpaqueDecryptionFailed,
        Self::SometimesKeyRotation,
        Self::SometimesDecryptionKeyRotation,
        Self::SometimesHealedLivenessSucceeded,
    ];

    /// Returns `true` if this probe represents a safety invariant that must never trigger.
    #[must_use]
    pub const fn is_never(self) -> bool {
        matches!(
            self,
            Self::NeverAcceptedInvalidating
                | Self::NeverAcceptedReplay
                | Self::NeverAcceptedWrongSp
                | Self::NeverAcceptedWrongIdp
                | Self::NeverAcceptedWrongUserOrAttr
                | Self::NeverAcceptedUnsignedWhenRequired
                | Self::NeverAcceptedUnauthorizedRsa15
                | Self::NeverAcceptedUnauthorizedCbc
                | Self::NeverCase3ErrorLeak
                | Self::NeverAcceptedExpiredMetadata
                | Self::NeverAcceptedExpiredCertWhenEnforced
                | Self::NeverAcceptedCaCertWhenLeafPresent
                | Self::NeverWrongSigningCertIndex
                | Self::NeverWrongVerifiedFlags
                | Self::NeverCommentSplitIdentity
                | Self::NeverIdpAcceptedInvalidAcs
                | Self::NeverIdpAcceptedUnknownOrWrongSp
                | Self::NeverIdpAcceptedInvalidCertWhenEnforced
                | Self::NeverIdpAcceptedInvalidatingRequest
                | Self::NeverHealedLivenessFailed
        )
    }
}

/// Ordered histogram of recorded simulation probes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probes {
    counts: BTreeMap<Probe, u64>,
}

impl Probes {
    /// Increments the hit counter for `probe`.
    pub fn record(&mut self, probe: Probe) {
        *self.counts.entry(probe).or_insert(0) += 1;
    }

    /// Returns the hit count for `probe`.
    #[must_use]
    pub fn count(&self, probe: Probe) -> u64 {
        self.counts.get(&probe).copied().unwrap_or(0)
    }

    /// Merges another probe map into `self`.
    pub fn merge(&mut self, other: &Self) {
        for (&probe, &count) in &other.counts {
            *self.counts.entry(probe).or_insert(0) += count;
        }
    }

    /// Returns all `Never*` probes that fired at least once.
    #[must_use]
    pub fn never_violations(&self) -> Vec<(Probe, u64)> {
        self.counts
            .iter()
            .filter(|&(&probe, &count)| probe.is_never() && count > 0)
            .map(|(&probe, &count)| (probe, count))
            .collect()
    }

    /// Returns all `Sometimes*` probes that were never hit.
    #[must_use]
    pub fn unhit_sometimes(&self) -> Vec<Probe> {
        Probe::ALL_SOMETIMES
            .iter()
            .copied()
            .filter(|&probe| self.count(probe) == 0)
            .collect()
    }

    /// Returns the underlying ordered map.
    #[must_use]
    pub fn map(&self) -> &BTreeMap<Probe, u64> {
        &self.counts
    }
}

/// Canonical SHA-256 hash over every event, artifact, and outcome in a simulation run.
#[derive(Clone, Debug)]
pub struct SimTranscriptHash {
    hasher: Sha256,
}

impl Default for SimTranscriptHash {
    fn default() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }
}

impl SimTranscriptHash {
    /// Creates an empty transcript hasher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a length-prefixed ASCII tag.
    pub fn update_tag(&mut self, tag: &str) {
        self.update_bytes(tag.as_bytes());
    }

    /// Feeds a little-endian `u64`.
    pub fn update_u64(&mut self, v: u64) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Feeds a little-endian `i64`.
    pub fn update_i64(&mut self, v: i64) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Feeds a single boolean byte.
    pub fn update_bool(&mut self, v: bool) {
        self.hasher.update([u8::from(v)]);
    }

    /// Feeds a length-prefixed byte slice (little-endian `u64` length).
    pub fn update_bytes(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_le_bytes());
        self.hasher.update(bytes);
    }

    /// Finalizes the transcript SHA-256 digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

/// Bounded ring buffer of human-readable event descriptions for failure diagnostics.
#[derive(Clone, Debug, Default)]
pub struct EventLog {
    entries: VecDeque<String>,
    cap: usize,
}

impl EventLog {
    /// Creates a ring buffer retaining at most `cap` entries.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(cap),
            cap,
        }
    }

    /// Appends a formatted event line, evicting the oldest entry if full.
    pub fn push(&mut self, entry: String) {
        if self.cap == 0 {
            return;
        }
        if self.entries.len() == self.cap {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Returns a snapshot of retained entries in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<String> {
        self.entries.iter().cloned().collect()
    }
}
