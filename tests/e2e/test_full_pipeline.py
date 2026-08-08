"""System/e2e test: the real thing, at reduced scale for CI speed. Real
paramiko SSH attempts against the real ssh-target container, real raw-socket
HTTP requests against the real web-target container, through real Redpanda
topics into real (disposable, test-suffixed) OpenSearch indices, scored by
the real detection engine. This is what scripts/run_pipeline.sh does at
full scale to produce results/report.json - this test proves the whole
chain actually works, not just its parts in isolation.
"""
import threading
import time

import pytest

from sentrystream import config
from sentrystream.detection import engine
from sentrystream.generators import ssh_traffic, web_traffic
from sentrystream.ingestion import consumer, producer

from ..conftest import TEST_INDEX_ALERTS, TEST_INDEX_AUTH, TEST_INDEX_WEB, requires_live_services
from .conftest import requires_full_stack


@requires_live_services
@requires_full_stack
@pytest.mark.slow
def test_full_pipeline_generates_expected_alert_shapes(clean_test_indices, unique_topic_suffix):
    auth_topic = f"logs.auth.e2e.{unique_topic_suffix}"
    web_topic = f"logs.web.e2e.{unique_topic_suffix}"
    index_map = {auth_topic: TEST_INDEX_AUTH, web_topic: TEST_INDEX_WEB}

    stop_event = threading.Event()
    consumer_thread = threading.Thread(
        target=consumer.consume_to_opensearch,
        args=(stop_event, [auth_topic, web_topic]),
        kwargs={"group_id": f"e2e-{unique_topic_suffix}", "idle_stop_after": 6.0, "index_map": index_map},
        daemon=True,
    )
    ssh_thread = threading.Thread(
        target=producer.stream_ssh_events, args=(stop_event,), kwargs={"topic": auth_topic}, daemon=True
    )
    web_thread = threading.Thread(
        target=producer.stream_web_events, args=(stop_event,), kwargs={"topic": web_topic}, daemon=True
    )

    consumer_thread.start()
    time.sleep(1)
    ssh_thread.start()
    web_thread.start()
    time.sleep(1)

    # Reduced scale vs. the full demo run (scripts/run_pipeline.sh) - just
    # enough real traffic to exercise every rule at least once, fast enough
    # for CI.
    ssh_traffic.benign_session(n=2, jitter=(0.2, 0.5))
    ssh_traffic.credential_stuffing(target_user="admin", n_attempts=6)
    ssh_traffic.fat_finger_logins(n=1)
    web_traffic.benign_browsing(n=3)
    web_traffic.recon_scan(n=2)
    web_traffic.path_traversal_probe(n_each=1)
    web_traffic.sqli_probe(n=2)
    # sqli_probe() alone was a real, reproduced-locally source of CI
    # flakiness: it picks randomly from a 4-item payload pool where one
    # variant is a documented, verified miss (see README Results and
    # sqli_probe_known_match's docstring), which gives a ~5.5% chance at
    # n=2 of drawing zero matching payloads and failing the assertion
    # below for reasons that have nothing to do with the pipeline being
    # broken. This smoke test should not depend on that roll.
    web_traffic.sqli_probe_known_match()

    stop_event.set()
    ssh_thread.join(timeout=30)
    web_thread.join(timeout=30)
    consumer_thread.join(timeout=30)

    client = consumer.make_os_client()
    result = engine.run_detection(
        client,
        thresholds=[3],
        auth_index=TEST_INDEX_AUTH,
        web_index=TEST_INDEX_WEB,
        alerts_index=TEST_INDEX_ALERTS,
    )

    # real signal actually made it all the way through
    assert len(result["auth_failures"]) > 0
    assert len(result["auth_successes"]) > 0

    # the credential-stuffing target (6 rapid wrong passwords against
    # "admin") should trip the threshold=3 brute-force rule
    bf_users = {a["user"] for a in result["brute_force_by_threshold"][3]}
    assert "admin" in bf_users

    # recon + sqli generated real matched web events
    assert len(result["sqli_alerts"]) > 0

    assert result["total_alerts_indexed"] > 0
