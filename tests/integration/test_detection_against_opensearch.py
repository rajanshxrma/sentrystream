"""Integration test: crafted docs indexed straight into a real (disposable)
OpenSearch, then run through the real Sigma-converted queries and the
real detection engine - proves the pySigma-generated Lucene query strings
actually execute correctly against OpenSearch's query_string endpoint, not
just that they parse in isolation."""
from datetime import datetime, timedelta, timezone

from opensearchpy.helpers import bulk

from sentrystream.detection import engine
from sentrystream.ingestion.consumer import ensure_indices

from ..conftest import TEST_INDEX_ALERTS, TEST_INDEX_AUTH, TEST_INDEX_WEB, requires_live_services

T0 = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)


def _index(client, index, docs):
    # Must go through the same explicit-mapping path production ingestion
    # uses (see consumer.ensure_indices) - otherwise OpenSearch dynamically
    # maps "path"/"user" as analyzed text and the Sigma |contains queries
    # this test is supposed to be validating silently match nothing.
    ensure_indices(client, indices=[index])
    actions = [{"_index": index, "_source": d} for d in docs]
    bulk(client, actions, refresh=True)


@requires_live_services
def test_end_to_end_detection_against_real_opensearch(os_client, clean_test_indices):
    auth_docs = (
        [
            {"@timestamp": (T0 + timedelta(seconds=i)).isoformat(), "event_type": "auth_failure", "user": "admin"}
            for i in range(6)
        ]
        + [{"@timestamp": (T0 + timedelta(seconds=7)).isoformat(), "event_type": "auth_success", "user": "admin"}]
        + [
            {"@timestamp": (T0 + timedelta(seconds=i)).isoformat(), "event_type": "auth_failure", "user": "auditor"}
            for i in range(2)
        ]
        + [{"@timestamp": (T0 + timedelta(seconds=3)).isoformat(), "event_type": "auth_success", "user": "auditor"}]
    )
    web_docs = [
        {"@timestamp": T0.isoformat(), "path": "/....//....//etc/passwd", "user_agent": "sentrystream-redteam/1.0", "status": 404},
        {"@timestamp": T0.isoformat(), "path": "/search?q=1%20union%20select%20*%20from%20users", "user_agent": "sentrystream-redteam/1.0", "status": 404},
        {"@timestamp": T0.isoformat(), "path": "/search?q=select+your+plan", "user_agent": "sentrystream-legit-browser/1.0", "status": 404},
    ]
    _index(os_client, TEST_INDEX_AUTH, auth_docs)
    _index(os_client, TEST_INDEX_WEB, web_docs)

    result = engine.run_detection(
        os_client,
        thresholds=[5],
        timespan_s=60,
        lookback_s=30,
        min_failures=2,
        auth_index=TEST_INDEX_AUTH,
        web_index=TEST_INDEX_WEB,
        alerts_index=TEST_INDEX_ALERTS,
    )

    # brute force: admin has 6 failures in-window -> alert; auditor has 2 -> no alert
    bf_users = {a["user"] for a in result["brute_force_by_threshold"][5]}
    assert bf_users == {"admin"}

    # success-after-failures: fires for BOTH admin (real attack pattern)
    # and auditor (the documented fat-finger false positive)
    saf_users = {a["user"] for a in result["success_after_failures"]}
    assert saf_users == {"admin", "auditor"}

    # web path traversal rule: catches the dot-stacking bypass payload
    traversal_paths = {a["path"] for a in result["traversal_alerts"]}
    assert "/....//....//etc/passwd" in traversal_paths

    # web sqli keyword rule: fires on both the real attack path (real TP)
    # and the benign "select your plan" search (the documented FP)
    sqli_uas = {a["user_agent"] for a in result["sqli_alerts"]}
    assert sqli_uas == {"sentrystream-redteam/1.0", "sentrystream-legit-browser/1.0"}

    # alerts actually landed in the real alerts index
    os_client.indices.refresh(index=TEST_INDEX_ALERTS)
    count = os_client.count(index=TEST_INDEX_ALERTS)["count"]
    assert count == result["total_alerts_indexed"]
    assert count > 0
