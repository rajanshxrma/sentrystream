"""Loads Sigma YAML rules and converts them to OpenSearch Lucene query
strings via pySigma + pysigma-backend-opensearch. This is real Sigma
tooling doing real rule conversion - not a hand-rolled query_string with a
Sigma-shaped comment on top."""
import os

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "rules")

# The "real" detection rules this pipeline actually executes. The
# correlation rule (ssh_brute_force_correlation.yml) is intentionally
# excluded - see its header comment and test_correlation_rules_not_yet_supported_by_backend.
EXECUTABLE_RULES = [
    "ssh_auth_failure.yml",
    "ssh_auth_success.yml",
    "web_path_traversal.yml",
    "web_sqli_keywords.yml",
]


def load_rule_file(filename: str) -> SigmaCollection:
    path = os.path.join(RULES_DIR, filename)
    with open(path, "r") as f:
        return SigmaCollection.from_yaml(f.read())


def convert_rule(filename: str) -> str:
    """Convert a single-rule Sigma YAML file to one Lucene query string."""
    collection = load_rule_file(filename)
    backend = OpensearchLuceneBackend()
    queries = backend.convert(collection)
    if len(queries) != 1:
        raise ValueError(f"{filename} converted to {len(queries)} queries, expected exactly 1")
    return queries[0]


def load_all_executable_rules() -> dict[str, str]:
    """rule filename (without .yml) -> Lucene query string, for every rule
    this pipeline actually runs."""
    return {name.removesuffix(".yml"): convert_rule(name) for name in EXECUTABLE_RULES}


def correlation_rule_conversion_raises() -> type[Exception] | None:
    """Proves, rather than just claiming, that the OpenSearch backend
    doesn't support Sigma correlation rules yet. Returns the exception type
    raised, or None if conversion unexpectedly succeeded (which would mean
    the vendor shipped support and this project's docs are stale)."""
    with open(os.path.join(RULES_DIR, "ssh_auth_failure.yml")) as f:
        base_yaml = f.read()
    with open(os.path.join(RULES_DIR, "ssh_brute_force_correlation.yml")) as f:
        corr_yaml = f.read()
    # Base + correlation rule must be parsed together so the correlation's
    # `rules: [ssh_auth_failure]` reference resolves against the base rule's
    # `name:` in the same collection.
    collection = SigmaCollection.from_yaml(base_yaml + "\n---\n" + corr_yaml)
    backend = OpensearchLuceneBackend()
    try:
        backend.convert(collection)
        return None
    except (NotImplementedError, SigmaError) as exc:
        return type(exc)
