//! Validated timing tolerances shared between SP and IdP validation.

use jiff::{SignedDuration, Timestamp};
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
}
