# sentrystream

SentryStream collects OpenSSH and nginx logs from Docker, streams normalized events through Redpanda, and evaluates Sigma rules against OpenSearch. Scenario accounts and User-Agents provide labels before the local traffic is generated. The services write their own logs.

## From a search request to a false positive

The benign browsing scenario includes a search for “select your subscription plan.” nginx records the request path and User-Agent. The [producer](src/sentrystream/ingestion/producer.py) tails the access log, parses the event and publishes it to `logs.web`. The [consumer](src/sentrystream/ingestion/consumer.py) indexes the event in `logs-web` with `path` mapped as a `keyword` so substring queries can inspect punctuation in the original path.

The [SQL keyword rule](rules/web_sqli_keywords.yml) matches `select` in the path. [pySigma translates the rule](src/sentrystream/detection/sigma_loader.py) to a Lucene query, and the [detector](src/sentrystream/detection/engine.py) writes the alert to `logs-alerts`. The [evaluator](src/sentrystream/evaluate.py) uses the benign User-Agent to count that alert as a false positive.

## What the labeled run caught

The [recorded run](results/report.json) indexed 49 auth events (34 failures, 15 successes) and 38 web events. SSH threshold scores count **unique users with an observed auth failure**. Web scores count **alerts** by scenario User-Agent.

| Per-user SSH threshold | True positive | False positive | False negative | True negative |
|---:|---:|---:|---:|---:|
| 3 or 5 | 1 | 1 | 8 | 0 |
| 10 | 1 | 0 | 8 | 1 |

Recall was 1/9 at all three thresholds. Counting failures per account missed all eight accounts in the distributed password-spray scenario. The false-positive rate of 1.0 at the lower thresholds comes from a single benign account in the scoring population. That same account triggered the success-after-failures detector after recovering from password typos. The run had no successful attack login to test that detector's true-positive path.

- **Traversal rule.** Three matches from six attempts and zero false positives. nginx rejected the other three before it populated the logged request path, leaving the rule without that input.
- **SQL keyword rule.** Four attack alerts and one benign alert. Two of six injection-shaped requests went unmatched. Matching is sensitive to case and to how nginx encodes the logged path.

The OpenSearch backend (minimum version `2.0.3`) converts the four selection rules. Its [correlation compatibility test](tests/unit/test_sigma_loader.py) expects the backend to reject the [Sigma event-count rule](rules/ssh_brute_force_correlation.yml), so the detector performs SSH correlation in Python over the selection results.

## Run the local lab

From the repository root, with Docker Compose, `uv`, Python 3.12 and `curl` available:

```bash
./scripts/run_pipeline.sh
```

The [runner](scripts/run_pipeline.sh) starts the two target services and the Redpanda/OpenSearch stack, provisions topics and writes `results/report.json`. It leaves the services running, with OpenSearch at `http://localhost:9200`. The Compose stack is single-node, with container memory limits of 700 MiB for Redpanda and 1.4 GiB for OpenSearch. It uses local test credentials and disables OpenSearch security. [Compose configuration](docker-compose.yml) `docker compose down` stops the stack, and adding `-v` also removes its volumes.

```bash
uv venv --python 3.12 .venv
uv pip install -e ".[dev]"
.venv/bin/pytest tests/unit

# With the stack ready and its topics provisioned by the runner
.venv/bin/pytest tests/integration -m "not slow"
.venv/bin/pytest tests/e2e -m slow
```

[CI](.github/workflows/ci.yml) provisions the same services for integration and reduced-scale end-to-end tests. The evaluation is based on a small local dataset with scenario-level labels. The detector queries a bounded set of indexed documents after ingestion. The lab produces traffic from a shared source, which limits what it can measure about source-IP correlation.

If this helped you, starring the repo is the easiest way to help others find it.

[MIT license](LICENSE)
