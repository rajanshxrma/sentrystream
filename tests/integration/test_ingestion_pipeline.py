"""Integration test: real messages through a real Redpanda topic, consumed
and bulk-indexed into a real (disposable, test-only) OpenSearch index.
Exercises confluent_kafka's producer/consumer wiring and the OpenSearch
bulk helper for real - not mocked."""
import json
import threading
import time

import pytest

from sentrystream import config
from sentrystream.ingestion.consumer import consume_to_opensearch, make_os_client
from sentrystream.ingestion.producer import make_producer

from ..conftest import TEST_INDEX_AUTH, TEST_INDEX_WEB, requires_live_services


@requires_live_services
def test_produced_messages_land_in_opensearch(clean_test_indices, unique_topic_suffix):
    topic = f"logs.auth.test.{unique_topic_suffix}"
    index_map = {topic: TEST_INDEX_AUTH}

    producer = make_producer()
    events = [
        {"@timestamp": "2026-08-08T00:00:00+00:00", "event_type": "auth_failure", "user": "admin", "src_ip": "1.2.3.4"},
        {"@timestamp": "2026-08-08T00:00:01+00:00", "event_type": "auth_success", "user": "opsuser", "src_ip": "1.2.3.4"},
    ]
    for ev in events:
        producer.produce(topic, value=json.dumps(ev).encode("utf-8"))
    producer.flush(10)

    stop_event = threading.Event()
    result = {}

    def run():
        result["count"] = consume_to_opensearch(
            stop_event,
            [topic],
            group_id=f"test-{unique_topic_suffix}",
            idle_stop_after=3.0,
            index_map=index_map,
        )

    t = threading.Thread(target=run)
    t.start()
    time.sleep(2)
    stop_event.set()
    t.join(timeout=20)

    assert result["count"] == 2

    client = make_os_client()
    client.indices.refresh(index=TEST_INDEX_AUTH)
    resp = client.search(index=TEST_INDEX_AUTH, body={"query": {"match_all": {}}})
    users = {h["_source"]["user"] for h in resp["hits"]["hits"]}
    assert users == {"admin", "opsuser"}


@requires_live_services
def test_consumer_survives_topic_created_after_it_subscribes(clean_test_indices, unique_topic_suffix):
    """Regression test for a real bug found while building this project's
    e2e test: a consumer subscribed to two topics, one of which doesn't
    exist yet, can permanently miss messages produced to that topic once
    it finally gets created - if creation happens after librdkafka's fast
    metadata-refresh window closes (a handful of ~250ms retries), the
    client falls back to a multi-minute slow refresh and never notices
    the topic exists. Reproduced directly by instrumenting
    consume_to_opensearch's poll loop: one topic's messages arrived, the
    other's silently never did, with zero errors surfaced anywhere.
    consumer.ensure_topics() (called from make_consumer, before subscribe)
    is the actual fix - this test proves it by using a *fresh* topic name
    the consumer subscribes to before any message is ever produced to it,
    with the produce deliberately delayed past where the bug used to bite."""
    early_topic = f"logs.auth.race.{unique_topic_suffix}"
    late_topic = f"logs.web.race.{unique_topic_suffix}"
    index_map = {early_topic: TEST_INDEX_AUTH, late_topic: TEST_INDEX_WEB}

    stop_event = threading.Event()
    result = {}

    def run():
        result["count"] = consume_to_opensearch(
            stop_event,
            [early_topic, late_topic],
            group_id=f"race-{unique_topic_suffix}",
            idle_stop_after=5.0,
            index_map=index_map,
        )

    t = threading.Thread(target=run)
    t.start()
    # Neither topic exists yet at subscribe time. Wait past the ~2-3s
    # fast-metadata-refresh window that was the actual bug before
    # producing to late_topic - this is the exact condition that used to
    # silently lose messages.
    time.sleep(4)

    producer = make_producer()
    producer.produce(late_topic, value=json.dumps({"path": "/late", "user_agent": "x"}).encode("utf-8"))
    producer.flush(10)

    stop_event.set()
    t.join(timeout=30)

    assert result["count"] == 1

    client = make_os_client()
    client.indices.refresh(index=TEST_INDEX_WEB)
    resp = client.search(index=TEST_INDEX_WEB, body={"query": {"match_all": {}}})
    assert resp["hits"]["total"]["value"] == 1
    assert resp["hits"]["hits"][0]["_source"]["path"] == "/late"
