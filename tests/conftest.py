"""Shared fixtures for integration + e2e tests (top-level conftest so both
tests/integration and tests/e2e can see them - pytest only auto-discovers
conftest.py from a test file's own directory and its ancestors, not
siblings). These tests need a live Redpanda + OpenSearch (docker compose up
redpanda opensearch) - they're marked `integration`/`e2e` and skipped
automatically if the services aren't reachable, so `pytest` still runs
clean in an environment with no docker (unit tests only).

Everything here uses "-test" suffixed indices/topics/group-ids, separate
from the real demo indices (logs-auth, logs-web, logs-alerts) that
scripts/run_pipeline.sh writes results/report.json from - a test run must
never delete or pollute the data behind that committed artifact.
"""
import uuid

import pytest
from opensearchpy import OpenSearch

from sentrystream import config

TEST_INDEX_AUTH = "logs-auth-test"
TEST_INDEX_WEB = "logs-web-test"
TEST_INDEX_ALERTS = "logs-alerts-test"


def _opensearch_reachable() -> bool:
    try:
        OpenSearch(hosts=[config.OPENSEARCH_URL], timeout=2).info()
        return True
    except Exception:
        return False


requires_live_services = pytest.mark.skipif(
    not _opensearch_reachable(), reason="OpenSearch not reachable - run `docker compose up -d redpanda opensearch`"
)


@pytest.fixture
def os_client():
    return OpenSearch(hosts=[config.OPENSEARCH_URL], use_ssl=False, verify_certs=False, timeout=30)


@pytest.fixture
def clean_test_indices(os_client):
    """Disposable test-only indices, wiped before AND after each test so a
    failed run doesn't leak state into the next one."""
    indices = [TEST_INDEX_AUTH, TEST_INDEX_WEB, TEST_INDEX_ALERTS]
    for idx in indices:
        os_client.indices.delete(index=idx, ignore=[400, 404])
    yield indices
    for idx in indices:
        os_client.indices.delete(index=idx, ignore=[400, 404])


@pytest.fixture
def unique_topic_suffix():
    """A fresh Kafka topic name per test run so consumer groups from a
    previous (possibly failed) test run don't leave stale offsets behind."""
    return uuid.uuid4().hex[:8]
