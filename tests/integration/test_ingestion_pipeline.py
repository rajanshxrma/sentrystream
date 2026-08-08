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

from ..conftest import TEST_INDEX_AUTH, requires_live_services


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
