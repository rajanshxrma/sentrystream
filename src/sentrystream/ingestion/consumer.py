"""Consumes normalized events off Redpanda and bulk-indexes them into
OpenSearch. Uses the OpenSearch bulk helper for throughput and commits
Kafka offsets only after a successful bulk write (at-least-once - a
duplicate re-index is harmless since we don't dedupe on a business key,
but a silently dropped security event is not acceptable)."""
import json
import threading

from opensearchpy import OpenSearch
from opensearchpy.helpers import bulk
from confluent_kafka import Consumer, KafkaException
from confluent_kafka.admin import AdminClient, NewTopic

from sentrystream import config

TOPIC_TO_INDEX = {
    config.TOPIC_AUTH: config.INDEX_AUTH,
    config.TOPIC_WEB: config.INDEX_WEB,
}

# Explicit mappings, not left to dynamic detection. Hit this the hard way:
# OpenSearch's default dynamic mapping makes string fields "text" (standard
# analyzer - tokenizes on "/" and "." as word boundaries, so "path" like
# "/....//....//etc/passwd" indexes as tokens ["etc", "passwd"] with the
# slashes and dots thrown away). pySigma's `|contains` selectors compile to
# wildcard queries like `path:*....\/\/*` against the bare field name -
# against an analyzed text field those match zero documents, silently,
# because no token contains a "/" for the wildcard to hit. Dynamic mapping
# does also add a `path.keyword` exact-match subfield, but the generated
# queries target the bare field, not `.keyword`. Mapping these fields as
# `keyword` outright (we don't need relevance-scored full-text search on a
# log path or a username) is the real fix, not a query-rewrite workaround.
AUTH_MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "event_type": {"type": "keyword"},
        "user": {"type": "keyword"},
        "src_ip": {"type": "keyword"},
        "src_port": {"type": "integer"},
        "invalid_user": {"type": "boolean"},
        "raw": {"type": "keyword"},
    }
}
WEB_MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "event_type": {"type": "keyword"},
        "src_ip": {"type": "keyword"},
        "method": {"type": "keyword"},
        "path": {"type": "keyword"},
        "status": {"type": "integer"},
        "user_agent": {"type": "keyword"},
        "bytes_sent": {"type": "integer"},
        "raw": {"type": "keyword"},
    }
}


def make_os_client() -> OpenSearch:
    return OpenSearch(hosts=[config.OPENSEARCH_URL], use_ssl=False, verify_certs=False, timeout=30)


def _mapping_for_index(index: str) -> dict | None:
    if index.startswith(config.INDEX_AUTH):
        return AUTH_MAPPING
    if index.startswith(config.INDEX_WEB):
        return WEB_MAPPING
    return None  # e.g. the alerts index - fine to leave dynamic


def ensure_indices(client: OpenSearch, indices: list[str] | None = None) -> None:
    for index in indices or (config.INDEX_AUTH, config.INDEX_WEB, config.INDEX_ALERTS):
        if not client.indices.exists(index=index):
            mapping = _mapping_for_index(index)
            body = {"mappings": mapping} if mapping else None
            client.indices.create(index=index, body=body)


def ensure_topics(topics: list[str]) -> None:
    """Explicitly creates any topic that doesn't exist yet, and *waits*
    for that to actually land, before anyone subscribes.

    This is a real fix for a real, reproduced bug, not defensive
    boilerplate: relying on Redpanda's auto-topic-creation plus a
    consumer subscribed to a not-yet-existing topic is a race
    librdkafka can lose *silently*. A topic that doesn't exist at
    subscribe time gets a handful of fast metadata-refresh retries
    (~250ms apart, a small fixed count) before falling back to the slow
    refresh interval (minutes) - so if that topic's first message
    doesn't land until *after* the fast-retry window closes (which
    happened here: the web-log producer's first message can be 10-15s
    into a test, well after the ssh-log producer's, because the ssh and
    web traffic generators run sequentially), the consumer never
    rediscovers it and silently reads zero messages from it for the
    rest of its life - no error, no warning, just an empty index. Caught
    this by instrumenting consume_to_opensearch's poll loop directly and
    watching one topic's messages never arrive while the other topic's
    did, then confirming pre-creating both topics before subscribing
    fixes it outright (see tests/integration for the regression test)."""
    admin = AdminClient({"bootstrap.servers": config.KAFKA_BOOTSTRAP})
    new_topics = [NewTopic(t, num_partitions=1, replication_factor=1) for t in topics]
    futures = admin.create_topics(new_topics)
    for topic, future in futures.items():
        try:
            future.result(15)
        except KafkaException as exc:
            # already exists is fine (idempotent); anything else is real
            if "TOPIC_ALREADY_EXISTS" not in str(exc):
                raise


def make_consumer(topics: list[str], group_id: str) -> Consumer:
    ensure_topics(topics)
    consumer = Consumer(
        {
            "bootstrap.servers": config.KAFKA_BOOTSTRAP,
            "group.id": group_id,
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
    )
    consumer.subscribe(topics)
    return consumer


def consume_to_opensearch(
    stop_event: threading.Event,
    topics: list[str],
    group_id: str = "sentrystream-indexer",
    batch_size: int = 25,
    poll_timeout: float = 1.0,
    idle_stop_after: float = 8.0,
    index_map: dict[str, str] | None = None,
) -> int:
    """Runs until `stop_event` is set AND no message has arrived for
    `idle_stop_after` seconds - gives the pipeline a real drain grace
    period instead of racing the producer threads. `index_map` lets tests
    redirect topics to disposable test-only indices instead of the real
    demo indices (see tests/integration/conftest.py)."""
    import time

    index_map = index_map or TOPIC_TO_INDEX
    client = make_os_client()
    ensure_indices(client, indices=list(set(index_map.values())))
    consumer = make_consumer(topics, group_id)

    total_indexed = 0
    batch: list[dict] = []
    last_message_at = time.monotonic()

    def flush():
        nonlocal batch, total_indexed
        if not batch:
            return
        actions = [
            {"_index": index_map[topic], "_source": doc}
            for topic, doc in batch
        ]
        success, _ = bulk(client, actions, refresh=False)
        total_indexed += success
        consumer.commit(asynchronous=False)
        batch = []

    try:
        while True:
            msg = consumer.poll(poll_timeout)
            if msg is None:
                if stop_event.is_set() and (time.monotonic() - last_message_at) > idle_stop_after:
                    break
                continue
            if msg.error():
                continue
            last_message_at = time.monotonic()
            doc = json.loads(msg.value())
            batch.append((msg.topic(), doc))
            if len(batch) >= batch_size:
                flush()
        flush()
        client.indices.refresh(index=",".join(sorted(set(index_map[t] for t in topics))))
    finally:
        consumer.close()
    return total_indexed
