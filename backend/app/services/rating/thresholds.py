"""Thresholds for policy readiness. No imports, so the protection engine can
use them without the database modules."""

READY_TO_ENFORCE_MIN_VOLUME = 50
READY_TO_ENFORCE_MIN_PASS_PCT = 98.0
# A quiet domain is also ready with fewer messages when they are spread out:
# at least this many messages, on this many days, from this many receivers.
STEADY_MIN_MESSAGES = 10
STEADY_MIN_REPORT_DAYS = 7
STEADY_MIN_REPORTERS = 2
POLICY_STABILITY_MIN_DAYS = 14
# How far back the rating (and high_volume_failure, which is meant to stay
# consistent with it) looks — a rolling window rather than all-time, so a
# domain isn't scored against traffic from a year ago forever. The default;
# each organization picks its own (organizations.rating_window_days).
RATING_WINDOW_DAYS = 90
