//! Validated timing tolerances shared between SP and IdP validation.

use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, de};
use thiserror::Error;

/// Default maximum age accepted for a SAML `IssueInstant` (before clock skew).
pub const DEFAULT_MAX_ISSUE_DELAY: SignedDuration = SignedDuration::from_secs(90);

/// Default symmetric clock skew tolerance applied to SAML timestamps.
pub const DEFAULT_MAX_CLOCK_SKEW: SignedDuration = SignedDuration::from_secs(180);

/// Error returned when a [`TimingPolicy`] is constructed with a negative duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
#[error("{field} must not be negative (got {value})")]
pub struct NegativeDurationError {
    /// Name of the tolerance parameter that was negative.
    pub field: &'static str,
    /// Rejected negative duration value.
    pub value: SignedDuration,
}

/// Outcome of validating a SAML `IssueInstant` against a [`TimingPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueInstantStatus {
    /// Within `[now - max_issue_delay - max_clock_skew, now + max_clock_skew]`.
    Valid,
    /// Strictly older than `max_issue_delay + max_clock_skew` before `now`.
    Expired {
        /// The computed `issue_instant + max_issue_delay + max_clock_skew` deadline.
        deadline: Timestamp,
    },
    /// Strictly more than `max_clock_skew` ahead of `now`.
    InFuture,
}

/// Non-negative delay and clock-skew tolerances for SAML timestamp validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimingPolicy {
    max_issue_delay: SignedDuration,
    max_clock_skew: SignedDuration,
}

impl Default for TimingPolicy {
    fn default() -> Self {
        Self {
            max_issue_delay: DEFAULT_MAX_ISSUE_DELAY,
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
        }
    }
}

impl TimingPolicy {
    /// Creates a validated [`TimingPolicy`], rejecting negative durations.
    pub fn new(
        max_issue_delay: SignedDuration,
        max_clock_skew: SignedDuration,
    ) -> Result<Self, NegativeDurationError> {
        if max_issue_delay < SignedDuration::ZERO {
            return Err(NegativeDurationError {
                field: "max_issue_delay",
                value: max_issue_delay,
            });
        }
        if max_clock_skew < SignedDuration::ZERO {
            return Err(NegativeDurationError {
                field: "max_clock_skew",
                value: max_clock_skew,
            });
        }
        Ok(Self {
            max_issue_delay,
            max_clock_skew,
        })
    }

    /// Returns the configured maximum issue delay.
    #[must_use]
    pub const fn max_issue_delay(self) -> SignedDuration {
        self.max_issue_delay
    }

    /// Returns the configured maximum clock skew.
    #[must_use]
    pub const fn max_clock_skew(self) -> SignedDuration {
        self.max_clock_skew
    }

    /// Checks whether `issue_instant` is valid, expired, or too far in the future at `now`.
    ///
    /// Compares elapsed `duration_since` against `max_issue_delay + max_clock_skew`
    /// (with saturating addition) when `issue_instant <= now`, and against `max_clock_skew`
    /// when `issue_instant > now`, avoiding spurious overflow on extreme timestamps or
    /// very large tolerances.
    #[must_use]
    pub fn check_issue_instant(
        self,
        issue_instant: Timestamp,
        now: Timestamp,
    ) -> IssueInstantStatus {
        if issue_instant > now {
            if issue_instant.duration_since(now) > self.max_clock_skew {
                IssueInstantStatus::InFuture
            } else {
                IssueInstantStatus::Valid
            }
        } else {
            let max_age = self.max_issue_delay.saturating_add(self.max_clock_skew);
            if now.duration_since(issue_instant) > max_age {
                let deadline = issue_instant
                    .checked_add(max_age)
                    .expect("deadline < now <= Timestamp::MAX");
                IssueInstantStatus::Expired { deadline }
            } else {
                IssueInstantStatus::Valid
            }
        }
    }
}

/// Truncates `ts` toward the Unix epoch to whole milliseconds, per SAML 2.0 Core §1.3.3.
#[must_use]
pub fn truncate_millis(ts: Timestamp) -> Timestamp {
    let subsec_ms = ts.subsec_nanosecond() / 1_000_000;
    Timestamp::new(ts.as_second(), subsec_ms * 1_000_000).unwrap_or(ts)
}

/// Returns the current UTC timestamp truncated toward the Unix epoch to whole milliseconds,
/// per SAML 2.0 Core §1.3.3.
#[doc(hidden)]
#[must_use]
pub fn now_millis() -> Timestamp {
    truncate_millis(Timestamp::now())
}

struct SamlTimestamp(Timestamp);

impl<'de> Deserialize<'de> for SamlTimestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_saml_timestamp(deserializer).map(Self)
    }
}

/// Parses a strict SAML 2.0 UTC timestamp (`YYYY-MM-DDThh:mm:ss[.fff...]Z`) after trimming XML 1.0
/// whitespace, rejecting year `0000`, leap seconds (`60`), lowercase `t`/`z`, space separators,
/// comma fractions, timezone offsets, and RFC 9557 suffixes.
///
/// Fractional seconds longer than 9 digits (all verified to be ASCII digits) are truncated to
/// nanoseconds.
///
/// The upper bound is [`Timestamp::MAX`] (`9999-12-30T22:00:00.999999999Z`); timestamps in
/// `9999-12-30T22:00:01Z..=9999-12-31T23:59:59Z` are rejected rather than silently clamped.
#[doc(hidden)]
pub fn parse_saml_timestamp(raw: &str) -> Result<Timestamp, &'static str> {
    const DIGIT_POSITIONS: [usize; 14] = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];

    let s = crate::traits::trim_xml_ws(raw);
    let b = s.as_bytes();
    if b.len() < 20
        || b[b.len() - 1] != b'Z'
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || !DIGIT_POSITIONS.into_iter().all(|i| b[i].is_ascii_digit())
    {
        return Err("expected SAML 2.0 UTC timestamp (YYYY-MM-DDThh:mm:ss[.fff...]Z)");
    }
    if &b[0..4] == b"0000" {
        return Err("SAML 2.0 timestamp year must be at least 0001");
    }
    if b[17] >= b'6' {
        return Err("SAML 2.0 timestamp seconds must be between 00 and 59");
    }
    if b.len() > 20 {
        let frac = &b[19..b.len() - 1];
        if frac.len() < 2 || frac[0] != b'.' || !frac[1..].iter().all(u8::is_ascii_digit) {
            return Err("invalid fractional seconds in SAML 2.0 timestamp");
        }
        if frac.len() > 10 {
            let mut buf = [0u8; 30];
            buf[..29].copy_from_slice(&b[..29]);
            buf[29] = b'Z';
            let truncated = std::str::from_utf8(&buf).map_err(|_| "invalid SAML 2.0 timestamp")?;
            return truncated.parse::<Timestamp>().map_err(|_| {
                "invalid or out-of-range SAML 2.0 timestamp (maximum 9999-12-30T22:00:00.999999999Z)"
            });
        }
    }
    s.parse::<Timestamp>().map_err(
        |_| "invalid or out-of-range SAML 2.0 timestamp (maximum 9999-12-30T22:00:00.999999999Z)",
    )
}

/// Deserializes a strict SAML 2.0 UTC timestamp via [`parse_saml_timestamp`].
#[doc(hidden)]
pub fn deserialize_saml_timestamp<'de, D>(deserializer: D) -> Result<Timestamp, D::Error>
where
    D: Deserializer<'de>,
{
    struct TimestampVisitor;

    impl de::Visitor<'_> for TimestampVisitor {
        type Value = Timestamp;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a SAML 2.0 UTC timestamp (YYYY-MM-DDThh:mm:ss[.fff...]Z)")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_saml_timestamp(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_str(TimestampVisitor)
}

/// Deserializes an optional strict SAML 2.0 UTC timestamp via [`parse_saml_timestamp`].
#[doc(hidden)]
pub fn deserialize_opt_saml_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<Timestamp>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<SamlTimestamp>::deserialize(deserializer).map(|opt| opt.map(|ts| ts.0))
}

/// Deserializes a single-occurrence strict SAML 2.0 UTC timestamp field from `map` into `slot`,
/// rejecting duplicates via `serde::de::Error::duplicate_field`.
#[doc(hidden)]
#[inline]
pub fn set_unique_saml_timestamp<'de, A>(
    slot: &mut Option<Timestamp>,
    map: &mut A,
    name: &'static str,
) -> Result<(), A::Error>
where
    A: de::MapAccess<'de>,
{
    if slot.is_some() {
        return Err(de::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value::<SamlTimestamp>()?.0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn defaults_and_validation() {
        let policy = TimingPolicy::default();
        assert_eq!(policy.max_issue_delay(), SignedDuration::from_secs(90));
        assert_eq!(policy.max_clock_skew(), SignedDuration::from_secs(180));

        assert!(TimingPolicy::new(SignedDuration::ZERO, SignedDuration::ZERO).is_ok());

        let err =
            TimingPolicy::new(SignedDuration::from_secs(-1), SignedDuration::ZERO).unwrap_err();
        assert_eq!(err.field, "max_issue_delay");

        let err =
            TimingPolicy::new(SignedDuration::ZERO, SignedDuration::from_nanos(-1)).unwrap_err();
        assert_eq!(err.field, "max_clock_skew");
    }

    #[test]
    fn check_issue_instant_boundaries_and_extremes() {
        let policy =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .unwrap();
        let now = ts("2026-06-01T12:00:00Z");

        assert_eq!(
            policy.check_issue_instant(now, now),
            IssueInstantStatus::Valid
        );
        // Exact past boundary: 90s before now -> Valid.
        assert_eq!(
            policy.check_issue_instant(ts("2026-06-01T11:58:30Z"), now),
            IssueInstantStatus::Valid
        );
        // 1s older -> Expired.
        assert_eq!(
            policy.check_issue_instant(ts("2026-06-01T11:58:29Z"), now),
            IssueInstantStatus::Expired {
                deadline: ts("2026-06-01T11:59:59Z"),
            }
        );
        // Exact future boundary: 30s after now -> Valid.
        assert_eq!(
            policy.check_issue_instant(ts("2026-06-01T12:00:30Z"), now),
            IssueInstantStatus::Valid
        );
        // 1s further ahead -> InFuture.
        assert_eq!(
            policy.check_issue_instant(ts("2026-06-01T12:00:31Z"), now),
            IssueInstantStatus::InFuture
        );

        // Extreme issue_instant values against a normal `now`.
        assert_eq!(
            policy.check_issue_instant(Timestamp::MAX, now),
            IssueInstantStatus::InFuture
        );
        assert!(matches!(
            policy.check_issue_instant(Timestamp::MIN, now),
            IssueInstantStatus::Expired { .. }
        ));

        // Extreme timestamps and very large tolerances do not overflow.
        assert_eq!(
            policy.check_issue_instant(Timestamp::MAX, Timestamp::MAX),
            IssueInstantStatus::Valid
        );
        let max_delay = TimingPolicy::new(SignedDuration::MAX, SignedDuration::ZERO).unwrap();
        assert_eq!(
            max_delay.check_issue_instant(now, now),
            IssueInstantStatus::Valid
        );
        assert_eq!(
            max_delay.check_issue_instant(Timestamp::MIN, now),
            IssueInstantStatus::Valid
        );

        assert_eq!(now_millis().subsec_nanosecond() % 1_000_000, 0);
    }

    #[test]
    fn truncate_millis_handles_positive_negative_exact_and_extremes() {
        assert_eq!(
            truncate_millis(Timestamp::new(42, 123_999_999).unwrap()),
            Timestamp::new(42, 123_000_000).unwrap()
        );
        assert_eq!(
            truncate_millis(Timestamp::new(0, 999_999).unwrap()),
            Timestamp::UNIX_EPOCH
        );
        // Truncates toward the Unix epoch for negative timestamps.
        assert_eq!(
            truncate_millis(Timestamp::new(0, -1).unwrap()),
            Timestamp::UNIX_EPOCH
        );
        assert_eq!(
            truncate_millis(Timestamp::new(-1, -999_999_999).unwrap()),
            Timestamp::new(-1, -999_000_000).unwrap()
        );
        // Exact millisecond timestamps are unchanged.
        for exact in [
            Timestamp::UNIX_EPOCH,
            Timestamp::new(5, 7_000_000).unwrap(),
            Timestamp::new(-5, -7_000_000).unwrap(),
        ] {
            assert_eq!(truncate_millis(exact), exact);
        }
        // Extremes do not overflow or panic.
        assert_eq!(truncate_millis(Timestamp::MIN), Timestamp::MIN);
        assert_eq!(
            truncate_millis(Timestamp::MAX),
            Timestamp::new(Timestamp::MAX.as_second(), 999_000_000).unwrap()
        );
    }

    #[test]
    fn parse_saml_timestamp_accepts_and_rejects_forms() {
        for (input, expected) in [
            ("2025-01-02T03:04:05Z", "2025-01-02T03:04:05Z"),
            (" \t\r\n2025-01-02T03:04:05Z \n", "2025-01-02T03:04:05Z"),
            ("2025-01-02T03:04:05.0Z", "2025-01-02T03:04:05Z"),
            ("2025-01-02T03:04:05.5Z", "2025-01-02T03:04:05.5Z"),
            ("2025-01-02T03:04:05.000Z", "2025-01-02T03:04:05Z"),
            (
                "2025-01-02T03:04:05.123456789Z",
                "2025-01-02T03:04:05.123456789Z",
            ),
            (
                "2025-01-02T03:04:05.1234567899876Z",
                "2025-01-02T03:04:05.123456789Z",
            ),
            ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"),
            ("9999-12-30T22:00:00Z", "9999-12-30T22:00:00Z"),
            (
                "9999-12-30T22:00:00.999999999Z",
                "9999-12-30T22:00:00.999999999Z",
            ),
            (
                "9999-12-30T22:00:00.9999999999Z",
                "9999-12-30T22:00:00.999999999Z",
            ),
            ("2024-02-29T12:00:00Z", "2024-02-29T12:00:00Z"),
        ] {
            assert_eq!(
                parse_saml_timestamp(input),
                Ok(ts(expected)),
                "expected Ok for {input:?}"
            );
        }

        for invalid in [
            "",
            "   ",
            "0000-01-01T00:00:00Z",
            "-0001-01-01T00:00:00Z",
            "+2025-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "2025-01-01T23:59:60Z",
            "2025-01-01T23:59:60.0Z",
            "2025-01-01T23:59:61Z",
            "2025-01-01T24:00:00Z",
            "2025-02-29T00:00:00Z",
            "2025-13-01T00:00:00Z",
            "2025-01-01t00:00:00Z",
            "2025-01-01T00:00:00z",
            "2025-01-01 00:00:00Z",
            "2025-01-01T00:00:00,5Z",
            "2025-01-01T00:00:00+00:00",
            "2025-01-01T00:00:00-05:00",
            "2025-01-01T00:00:00Z[UTC]",
            "2025-01-01T00:00:00Z[Etc/UTC]",
            "20250101T000000Z",
            "2025-01-01T00:00Z",
            "2025-01-01T00Z",
            "2025-01-01",
            "2025-01-01T00:00:00",
            "2025-01-01T00:00:00.Z",
            "2025-01-01T00:00:00.12aZ",
            "2025-01-01T00:00:00.123456789aZ",
            "2025-01-01T00:00:00.1_2Z",
            "2025-01-01T00:00:00.-1Z",
            "\u{00A0}2025-01-01T00:00:00Z",
            "2025-01-01T00:00:00Z\u{00A0}",
            "9999-12-30T22:00:01Z",
            "9999-12-30T22:00:01.0000000001Z",
            "9999-12-31T23:59:59Z",
            "9999-12-31T23:59:59.999999999Z",
        ] {
            assert!(
                parse_saml_timestamp(invalid).is_err(),
                "expected Err for {invalid:?}"
            );
        }

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Holder {
            #[serde(rename = "@req", deserialize_with = "deserialize_saml_timestamp")]
            req: Timestamp,
            #[serde(
                rename = "@opt",
                default,
                deserialize_with = "deserialize_opt_saml_timestamp"
            )]
            opt: Option<Timestamp>,
        }

        let parsed: Holder =
            crate::traits::deserialize_xml(r#"<Holder req="2025-01-02T03:04:05Z"/>"#).unwrap();
        assert_eq!(parsed.req, ts("2025-01-02T03:04:05Z"));
        assert_eq!(parsed.opt, None);

        let parsed_both: Holder = crate::traits::deserialize_xml(
            r#"<Holder req="2025-01-02T03:04:05Z" opt="2025-01-02T03:04:05.1234567899Z"/>"#,
        )
        .unwrap();
        assert_eq!(parsed_both.opt, Some(ts("2025-01-02T03:04:05.123456789Z")));

        assert!(
            crate::traits::deserialize_xml::<Holder>(
                r#"<Holder req="2025-01-02T03:04:05+00:00"/>"#
            )
            .is_err()
        );
        assert!(
            crate::traits::deserialize_xml::<Holder>(
                r#"<Holder req="2025-01-02T03:04:05Z" opt="2025-01-02T23:59:60Z"/>"#
            )
            .is_err()
        );
        assert_eq!(
            parse_saml_timestamp("9999-12-30T22:00:00.999999999Z"),
            Ok(Timestamp::MAX)
        );
    }

    mod props {
        use hegel::TestCase;
        use hegel::generators as gs;

        use super::*;

        /// Unix epoch second corresponding to `0001-01-01T00:00:00Z`.
        const MIN_YEAR1_SECS: i64 = -62_135_596_800;
        const MIN_YEAR1_NS: i128 = MIN_YEAR1_SECS as i128 * 1_000_000_000;

        fn draw_timestamp_like(tc: &TestCase) -> String {
            const TOKENS: &[&str] = &[
                "0", "1", "2", "5", "6", "9", "-", ":", "T", "t", "Z", "z", ".", ",", "+", " ",
                "\t", "\r", "\n", "\u{00A0}", "a", "[", "]", "UTC", "2025", "0000", "9999",
            ];
            let parts = tc.draw(gs::vecs(gs::sampled_from(TOKENS)).max_size(48));
            parts.concat()
        }

        #[hegel::test]
        fn parse_saml_timestamp_valid_round_trip_and_ws(tc: TestCase) {
            let ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(MIN_YEAR1_NS)
                    .max_value(Timestamp::MAX.as_nanosecond()),
            );
            let ts = Timestamp::from_nanosecond(ns).unwrap();
            let pre = tc.draw(gs::text().alphabet(" \t\r\n").max_size(12));
            let post = tc.draw(gs::text().alphabet(" \t\r\n").max_size(12));
            assert_eq!(parse_saml_timestamp(&format!("{pre}{ts}{post}")), Ok(ts));
        }

        #[hegel::test]
        fn parse_saml_timestamp_truncates_extra_fractional_digits(tc: TestCase) {
            let secs = tc.draw(
                gs::integers::<i64>()
                    .min_value(MIN_YEAR1_SECS)
                    .max_value(Timestamp::MAX.as_second()),
            );
            let base = Timestamp::from_second(secs).unwrap();
            let base_str = base.to_string();
            let prefix = base_str.strip_suffix('Z').unwrap();
            let frac = tc.draw(gs::text().alphabet("0123456789").min_size(1).max_size(24));
            let mut padded = [b'0'; 9];
            let keep = frac.len().min(9);
            padded[..keep].copy_from_slice(&frac.as_bytes()[..keep]);
            let nanos: i128 = std::str::from_utf8(&padded).unwrap().parse().unwrap();
            let expected = Timestamp::from_nanosecond(base.as_nanosecond() + nanos).unwrap();
            assert_eq!(
                parse_saml_timestamp(&format!("{prefix}.{frac}Z")),
                Ok(expected)
            );
        }

        #[hegel::test]
        fn parse_saml_timestamp_never_panics(tc: TestCase) {
            let s = if tc.draw(gs::booleans()) {
                tc.draw(gs::text())
            } else {
                draw_timestamp_like(&tc)
            };
            let _ = parse_saml_timestamp(&s);
        }

        #[hegel::test]
        fn parse_saml_timestamp_rejects_non_canonical_mutations(tc: TestCase) {
            let secs = tc.draw(
                gs::integers::<i64>()
                    .min_value(MIN_YEAR1_SECS)
                    .max_value(Timestamp::MAX.as_second()),
            );
            let base = Timestamp::from_second(secs).unwrap().to_string();
            let mutations = [
                base.replacen('T', "t", 1),
                base.replacen('Z', "z", 1),
                base.replacen('T', " ", 1),
                format!("{},5Z", &base[..19]),
                format!("{}+00:00", &base[..19]),
                format!("{}-05:00", &base[..19]),
                format!("{}:60Z", &base[..16]),
                format!("0000{}", &base[4..]),
                format!("{base}[UTC]"),
                format!("\u{00A0}{base}"),
                format!("{base}\u{00A0}"),
                format!("\u{2003}{base}"),
                format!("{base}\u{2003}"),
                format!("\x0c{base}"),
                format!("{base}\x0c"),
            ];
            for mutated in mutations {
                assert!(
                    parse_saml_timestamp(&mutated).is_err(),
                    "expected Err for {mutated:?}"
                );
            }
        }

        #[hegel::test]
        fn check_issue_instant_matches_i128_oracle(tc: TestCase) {
            let min_ns = Timestamp::MIN.as_nanosecond();
            let max_ns = Timestamp::MAX.as_nanosecond();
            let issue_ns = tc.draw(gs::integers::<i128>().min_value(min_ns).max_value(max_ns));
            let now_ns = tc.draw(gs::integers::<i128>().min_value(min_ns).max_value(max_ns));
            let delay_ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(0)
                    .max_value(SignedDuration::MAX.as_nanos()),
            );
            let skew_ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(0)
                    .max_value(SignedDuration::MAX.as_nanos()),
            );
            let policy = TimingPolicy::new(
                SignedDuration::from_nanos_i128(delay_ns),
                SignedDuration::from_nanos_i128(skew_ns),
            )
            .unwrap();
            let issue_instant = Timestamp::from_nanosecond(issue_ns).unwrap();
            let now = Timestamp::from_nanosecond(now_ns).unwrap();
            let expected = if issue_ns > now_ns + skew_ns {
                IssueInstantStatus::InFuture
            } else if now_ns > issue_ns + delay_ns + skew_ns {
                IssueInstantStatus::Expired {
                    deadline: Timestamp::from_nanosecond(issue_ns + delay_ns + skew_ns).unwrap(),
                }
            } else {
                IssueInstantStatus::Valid
            };
            assert_eq!(policy.check_issue_instant(issue_instant, now), expected);
        }

        #[hegel::test]
        fn check_issue_instant_exact_boundaries_and_monotonicity(tc: TestCase) {
            let min_ns = Timestamp::MIN.as_nanosecond();
            let max_ns = Timestamp::MAX.as_nanosecond();
            let now_ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(min_ns + 1)
                    .max_value(max_ns - 1),
            );
            let max_delay = (now_ns - min_ns - 1).min(SignedDuration::MAX.as_nanos());
            let delay_ns = tc.draw(gs::integers::<i128>().min_value(0).max_value(max_delay));
            let max_skew = (now_ns - min_ns - 1 - delay_ns)
                .min(max_ns - 1 - now_ns)
                .min(SignedDuration::MAX.as_nanos());
            let skew_ns = tc.draw(gs::integers::<i128>().min_value(0).max_value(max_skew));
            let policy = TimingPolicy::new(
                SignedDuration::from_nanos_i128(delay_ns),
                SignedDuration::from_nanos_i128(skew_ns),
            )
            .unwrap();
            let now = Timestamp::from_nanosecond(now_ns).unwrap();
            let past_edge = now_ns - delay_ns - skew_ns;
            let future_edge = now_ns + skew_ns;

            assert_eq!(
                policy.check_issue_instant(Timestamp::from_nanosecond(past_edge - 1).unwrap(), now),
                IssueInstantStatus::Expired {
                    deadline: Timestamp::from_nanosecond(now_ns - 1).unwrap(),
                }
            );
            assert_eq!(
                policy.check_issue_instant(Timestamp::from_nanosecond(past_edge).unwrap(), now),
                IssueInstantStatus::Valid
            );
            assert_eq!(
                policy.check_issue_instant(now, now),
                IssueInstantStatus::Valid
            );
            assert_eq!(
                policy.check_issue_instant(Timestamp::from_nanosecond(future_edge).unwrap(), now),
                IssueInstantStatus::Valid
            );
            assert_eq!(
                policy
                    .check_issue_instant(Timestamp::from_nanosecond(future_edge + 1).unwrap(), now),
                IssueInstantStatus::InFuture
            );

            let extra_delay = tc.draw(
                gs::integers::<i128>()
                    .min_value(0)
                    .max_value(SignedDuration::MAX.as_nanos() - delay_ns),
            );
            let extra_skew = tc.draw(
                gs::integers::<i128>()
                    .min_value(0)
                    .max_value(SignedDuration::MAX.as_nanos() - skew_ns),
            );
            let wider = TimingPolicy::new(
                SignedDuration::from_nanos_i128(delay_ns + extra_delay),
                SignedDuration::from_nanos_i128(skew_ns + extra_skew),
            )
            .unwrap();
            let sample = Timestamp::from_nanosecond(
                tc.draw(gs::integers::<i128>().min_value(min_ns).max_value(max_ns)),
            )
            .unwrap();
            if policy.check_issue_instant(sample, now) == IssueInstantStatus::Valid {
                assert_eq!(
                    wider.check_issue_instant(sample, now),
                    IssueInstantStatus::Valid
                );
            }
        }

        #[hegel::test]
        fn truncate_millis_truncates_toward_epoch_and_is_idempotent(tc: TestCase) {
            let ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(Timestamp::MIN.as_nanosecond())
                    .max_value(Timestamp::MAX.as_nanosecond()),
            );
            let ts = Timestamp::from_nanosecond(ns).unwrap();
            let truncated = truncate_millis(ts);
            assert_eq!(truncated.subsec_nanosecond() % 1_000_000, 0);
            assert_eq!(truncated.as_nanosecond(), (ns / 1_000_000) * 1_000_000);
            assert_eq!(truncate_millis(truncated), truncated);
        }
    }
}
