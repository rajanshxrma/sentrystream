"""Unit tests for the hand-rolled correlation logic in detection/engine.py
(the event-count/group-by/timespan semantics that would be a Sigma
`correlation:` rule if pysigma-backend-opensearch supported converting
one - see test_sigma_loader.py::test_correlation_rules_not_yet_supported_by_backend).
Pure functions over synthetic timestamped events, no live services."""
from datetime import datetime, timedelta, timezone

from sentrystream.detection.engine import detect_brute_force, detect_success_after_failures

T0 = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)


def _failure(user: str, offset_s: float) -> dict:
    return {"user": user, "@timestamp": (T0 + timedelta(seconds=offset_s)).isoformat()}


def _success(user: str, offset_s: float) -> dict:
    return {"user": user, "@timestamp": (T0 + timedelta(seconds=offset_s)).isoformat()}


def test_brute_force_detects_dense_failures_within_window():
    failures = [_failure("admin", i * 2) for i in range(6)]  # 6 failures across 10s
    alerts = detect_brute_force(failures, threshold=5, timespan_s=60)
    assert len(alerts) == 1
    assert alerts[0]["user"] == "admin"
    assert alerts[0]["count"] >= 5


def test_brute_force_ignores_sparse_failures_below_threshold():
    failures = [_failure("auditor", 0), _failure("auditor", 5)]  # only 2, like the fat-finger scenario
    alerts = detect_brute_force(failures, threshold=5, timespan_s=60)
    assert alerts == []


def test_brute_force_ignores_failures_spread_across_many_users_below_per_user_threshold():
    """This is the password-spray blind spot the ablation measures: same
    total volume as a credential-stuffing burst, but spread across
    distinct accounts, stays under any reasonable per-user threshold."""
    users = ["u1", "u2", "u3", "u4", "u5", "u6"]
    failures = [_failure(u, i * 3) for i, u in enumerate(users)]  # 1 failure each
    alerts = detect_brute_force(failures, threshold=3, timespan_s=60)
    assert alerts == []


def test_brute_force_respects_timespan_boundary():
    # 5 failures, but spread across 5 minutes - outside a 60s window
    failures = [_failure("admin", i * 75) for i in range(5)]
    alerts = detect_brute_force(failures, threshold=5, timespan_s=60)
    assert alerts == []


def test_brute_force_threshold_is_exact_boundary_inclusive():
    failures = [_failure("admin", i) for i in range(5)]  # exactly 5, tight window
    alerts = detect_brute_force(failures, threshold=5, timespan_s=60)
    assert len(alerts) == 1
    alerts_6 = detect_brute_force(failures, threshold=6, timespan_s=60)
    assert alerts_6 == []


def test_success_after_failures_fires_on_real_attack_pattern():
    failures = [_failure("admin", 0), _failure("admin", 2), _failure("admin", 4)]
    successes = [_success("admin", 5)]
    alerts = detect_success_after_failures(failures, successes, lookback_s=30, min_failures=2)
    assert len(alerts) == 1
    assert alerts[0]["preceding_failures"] == 3


def test_success_after_failures_also_fires_on_benign_fat_finger():
    """Documented, measured false positive (not hidden): a real user who
    mistypes their password twice then gets it right is indistinguishable,
    from the auth log alone, from a successful brute force."""
    failures = [_failure("auditor", 0), _failure("auditor", 1)]
    successes = [_success("auditor", 2)]
    alerts = detect_success_after_failures(failures, successes, lookback_s=30, min_failures=2)
    assert len(alerts) == 1
    assert alerts[0]["user"] == "auditor"


def test_success_after_failures_ignores_isolated_success():
    successes = [_success("opsuser", 0)]
    alerts = detect_success_after_failures([], successes, lookback_s=30, min_failures=2)
    assert alerts == []


def test_success_after_failures_ignores_failures_outside_lookback():
    failures = [_failure("admin", 0)]
    successes = [_success("admin", 60)]  # 60s later, outside a 30s lookback
    alerts = detect_success_after_failures(failures, successes, lookback_s=30, min_failures=1)
    assert alerts == []
