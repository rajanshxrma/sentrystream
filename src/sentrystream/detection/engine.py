"""Runs the Sigma rules (converted to OpenSearch Lucene queries by
sigma_loader) against the indexed logs, and implements the
count/threshold/group-by aggregation logic that a real Sigma correlation
rule would express, by hand - because pysigma-backend-opensearch does not
support correlation rules yet (see sigma_loader.correlation_rule_conversion_raises
and rules/ssh_brute_force_correlation.yml)."""
from collections import defaultdict
from datetime import datetime, timezone

from opensearchpy import OpenSearch

from sentrystream import config
from sentrystream.detection.sigma_loader import load_all_executable_rules


def _parse_ts(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def fetch_matches(client: OpenSearch, index: str, lucene_query: str, size: int = 10000) -> list[dict]:
    resp = client.search(
        index=index,
        body={"query": {"query_string": {"query": lucene_query}}, "size": size, "sort": [{"@timestamp": "asc"}]},
    )
    return [{"_id": h["_id"], **h["_source"]} for h in resp["hits"]["hits"]]


def detect_brute_force(failure_events: list[dict], threshold: int, timespan_s: float) -> list[dict]:
    """Sliding window per user: N+ auth_failure events within `timespan_s`
    seconds. Same semantics as the event_count correlation rule in
    rules/ssh_brute_force_correlation.yml (group-by: user, condition.gte:
    threshold, timespan: timespan_s)."""
    by_user: dict[str, list[datetime]] = defaultdict(list)
    for ev in failure_events:
        by_user[ev["user"]].append(_parse_ts(ev["@timestamp"]))

    alerts = []
    for user, timestamps in by_user.items():
        timestamps.sort()
        window_start_idx = 0
        last_alert_end = None
        for i, ts in enumerate(timestamps):
            while (ts - timestamps[window_start_idx]).total_seconds() > timespan_s:
                window_start_idx += 1
            count = i - window_start_idx + 1
            if count >= threshold:
                window_start = timestamps[window_start_idx]
                # collapse overlapping windows into one alert per burst
                if last_alert_end is None or window_start > last_alert_end:
                    alerts.append(
                        {
                            "rule": "ssh_brute_force",
                            "threshold": threshold,
                            "timespan_s": timespan_s,
                            "user": user,
                            "window_start": window_start.isoformat(),
                            "window_end": ts.isoformat(),
                            "count": count,
                        }
                    )
                last_alert_end = ts
    return alerts


def detect_success_after_failures(
    failure_events: list[dict], success_events: list[dict], lookback_s: float, min_failures: int
) -> list[dict]:
    """For each successful auth, count preceding failures by the same user
    within `lookback_s` seconds. Fires on real brute-force-then-guess-right
    scenarios *and* on real fat-finger-then-correct scenarios - that
    overlap is the false positive this project measures (see
    results/report.json and README Limitations)."""
    failures_by_user: dict[str, list[datetime]] = defaultdict(list)
    for ev in failure_events:
        failures_by_user[ev["user"]].append(_parse_ts(ev["@timestamp"]))
    for ts_list in failures_by_user.values():
        ts_list.sort()

    alerts = []
    for ev in success_events:
        user = ev["user"]
        success_ts = _parse_ts(ev["@timestamp"])
        preceding = [
            t for t in failures_by_user.get(user, []) if 0 <= (success_ts - t).total_seconds() <= lookback_s
        ]
        if len(preceding) >= min_failures:
            alerts.append(
                {
                    "rule": "ssh_success_after_failures",
                    "min_failures": min_failures,
                    "lookback_s": lookback_s,
                    "user": user,
                    "success_time": success_ts.isoformat(),
                    "preceding_failures": len(preceding),
                }
            )
    return alerts


def run_web_rule(matches: list[dict], rule_name: str) -> list[dict]:
    return [
        {
            "rule": rule_name,
            "doc_id": m["_id"],
            "path": m.get("path"),
            "user_agent": m.get("user_agent"),
            "src_ip": m.get("src_ip"),
            "@timestamp": m.get("@timestamp"),
        }
        for m in matches
    ]


def index_alerts(client: OpenSearch, alerts: list[dict], alerts_index: str = config.INDEX_ALERTS) -> int:
    from opensearchpy.helpers import bulk

    if not alerts:
        return 0
    actions = [{"_index": alerts_index, "_source": {"indexed_at": datetime.now(timezone.utc).isoformat(), **a}} for a in alerts]
    success, _ = bulk(client, actions, refresh=True)
    return success


def run_detection(
    client: OpenSearch,
    thresholds: list[int] = (3, 5, 10),
    timespan_s: float = 60.0,
    lookback_s: float = 30.0,
    min_failures: int = 2,
    auth_index: str = config.INDEX_AUTH,
    web_index: str = config.INDEX_WEB,
    alerts_index: str = config.INDEX_ALERTS,
) -> dict:
    queries = load_all_executable_rules()

    auth_failures = fetch_matches(client, auth_index, queries["ssh_auth_failure"])
    auth_successes = fetch_matches(client, auth_index, queries["ssh_auth_success"])
    web_traversal = fetch_matches(client, web_index, queries["web_path_traversal"])
    web_sqli = fetch_matches(client, web_index, queries["web_sqli_keywords"])
    # Requests nginx's own request-line parser rejected with a bare 400
    # before $request_uri was ever populated - these reach the access log
    # (and this index) but carry no payload for any Sigma rule to match.
    # See README Results/Limitations for what this means for traversal detection.
    web_blocked_upstream = fetch_matches(client, web_index, "status:400")

    brute_force_by_threshold = {
        t: detect_brute_force(auth_failures, threshold=t, timespan_s=timespan_s) for t in thresholds
    }
    success_after_failures = detect_success_after_failures(
        auth_failures, auth_successes, lookback_s=lookback_s, min_failures=min_failures
    )
    traversal_alerts = run_web_rule(web_traversal, "web_path_traversal")
    sqli_alerts = run_web_rule(web_sqli, "web_sqli_keywords")

    all_alerts = (
        [a for alerts in brute_force_by_threshold.values() for a in alerts]
        + success_after_failures
        + traversal_alerts
        + sqli_alerts
    )
    indexed = index_alerts(client, all_alerts, alerts_index=alerts_index)

    return {
        "queries": queries,
        "auth_failures": auth_failures,
        "auth_successes": auth_successes,
        "web_traversal_matches": web_traversal,
        "web_sqli_matches": web_sqli,
        "web_blocked_upstream": web_blocked_upstream,
        "brute_force_by_threshold": brute_force_by_threshold,
        "success_after_failures": success_after_failures,
        "traversal_alerts": traversal_alerts,
        "sqli_alerts": sqli_alerts,
        "total_alerts_indexed": indexed,
    }
