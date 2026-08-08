"""Unit tests for Sigma rule loading/conversion. No live services - this is
pySigma parsing YAML and converting it to a query string, entirely
in-process."""
import pytest

from sentrystream.detection.sigma_loader import (
    EXECUTABLE_RULES,
    correlation_rule_conversion_raises,
    load_all_executable_rules,
)


def test_all_executable_rules_convert_to_exactly_one_query_each():
    rules = load_all_executable_rules()
    assert set(rules.keys()) == {name.removesuffix(".yml") for name in EXECUTABLE_RULES}
    for name, query in rules.items():
        assert isinstance(query, str)
        assert len(query) > 0


def test_ssh_auth_failure_query_targets_event_type():
    rules = load_all_executable_rules()
    assert "event_type" in rules["ssh_auth_failure"]
    assert "auth_failure" in rules["ssh_auth_failure"]


def test_web_path_traversal_query_targets_traversal_sequences():
    rules = load_all_executable_rules()
    query = rules["web_path_traversal"].lower()
    assert ".." in query


def test_web_sqli_query_includes_bare_select_keyword():
    """This bare keyword is exactly what produces this project's measured
    SQLi false positive - see results/report.json and README Results."""
    rules = load_all_executable_rules()
    assert "select" in rules["web_sqli_keywords"].lower()


def test_correlation_rules_not_yet_supported_by_backend():
    """Documents real, current tooling friction rather than letting the
    README's claim about it silently go stale: pysigma-backend-opensearch
    raises NotImplementedError for Sigma `correlation:` rules as of the
    version pinned in pyproject.toml. If this starts passing, the backend
    gained support and detection/engine.py's hand-rolled threshold logic
    (and the README's Limitations section) should be revisited."""
    exc_type = correlation_rule_conversion_raises()
    assert exc_type is NotImplementedError
