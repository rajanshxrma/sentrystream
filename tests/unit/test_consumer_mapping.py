"""Unit test for index-mapping selection. This mapping is the fix for a
real bug hit while building this project: OpenSearch's dynamic mapping
makes "path" an analyzed text field, which silently breaks every Sigma
`|contains` wildcard query against it (see consumer.py's AUTH_MAPPING /
WEB_MAPPING docstring and tests/integration/test_detection_against_opensearch.py
for the live-OpenSearch proof)."""
from sentrystream import config
from sentrystream.ingestion.consumer import AUTH_MAPPING, WEB_MAPPING, _mapping_for_index


def test_auth_index_gets_auth_mapping():
    assert _mapping_for_index(config.INDEX_AUTH) == AUTH_MAPPING


def test_web_index_gets_web_mapping():
    assert _mapping_for_index(config.INDEX_WEB) == WEB_MAPPING


def test_test_suffixed_indices_still_match_by_prefix():
    assert _mapping_for_index("logs-auth-test") == AUTH_MAPPING
    assert _mapping_for_index("logs-web-test") == WEB_MAPPING


def test_alerts_index_has_no_explicit_mapping():
    assert _mapping_for_index(config.INDEX_ALERTS) is None


def test_mapped_fields_that_get_contains_queries_are_keyword_not_text():
    """The actual bug: any field a Sigma rule uses with |contains must be
    "keyword", not "text", or wildcard queries against it silently match
    nothing once OpenSearch's standard analyzer tokenizes on "/" and "."."""
    assert AUTH_MAPPING["properties"]["user"]["type"] == "keyword"
    assert WEB_MAPPING["properties"]["path"]["type"] == "keyword"
    assert WEB_MAPPING["properties"]["user_agent"]["type"] == "keyword"
