# sentrystream

A mini-SOC log pipeline: real auth/web traffic → Redpanda → OpenSearch → Sigma-rule detection, with the detection results scored against known ground truth instead of just described in prose.

Built to close a specific gap: SIEM / log-analysis / detection-engineering experience for a security-operations-flavored SWE role, on a 16GB M1 where Kafka+ZooKeeper and a full OpenSearch cluster are not an option.

## Why This Exists

I don't have production SOC experience, and a resume bullet claiming "familiar with SIEM tooling" is worth nothing without something to point at. The honest way to close that gap in one sitting is to build the actual pipeline shape a SOC analyst works with every day — log ingestion, a real detection-rule format (Sigma, not a hand-rolled `if` statement), and a way to measure whether a rule actually catches what it claims to — and then find out, empirically, where it breaks.

It broke in several places. That's the point. A junior detection engineer's first weeks are mostly discovering that "the log has the field I need" and "the query matches what I think it matches" are both things you have to verify, not assume. This project is that discovery process, kept honest with a committed `results/report.json` instead of a claim.

## Data

No fabricated log lines and no synthetic feature vectors. Two real target services run in Docker, and traffic against them is real:

- **`docker/ssh-target`** — actual `sshd` (OpenSSH on Debian bookworm), actual TCP + SSH-protocol handshakes, actual PAM-backed auth outcomes. `src/sentrystream/generators/ssh_traffic.py` drives it with `paramiko` doing real connect/auth attempts — nothing about the resulting `Accepted password for ...` / `Failed password for ...` lines is written by this project; they're `sshd`'s own output.
- **`docker/web-target`** — actual `nginx` (1.27), actual HTTP request/response cycles, actual JSON access logging. `src/sentrystream/generators/web_traffic.py` drives it, partly over `requests` (benign browsing) and partly over a hand-built raw socket (attack-shaped requests — see [How It Works](#how-it-works) for why).

Ground truth is established by **which account or User-Agent each scenario used**, decided before any traffic is sent, never by inspecting the resulting log text after the fact:

| SSH account | Used by |
|---|---|
| `opsuser` | benign_session — ordinary logins, correct password every time |
| `auditor` | fat_finger_logins — 2 real typo'd passwords, then the correct one |
| `admin` | credential_stuffing — one account, 12 rapid wrong-password guesses (T1110.001) |
| `deploy`, `root`, `test`, `oracle`, `backup`, `postgres`, `ftpuser`, `guest` | password_spray — 2 wrong-password guesses each, spread across all 8 (T1110.003) |

| Web User-Agent | Used by |
|---|---|
| `sentrystream-legit-browser/1.0` | benign_browsing — real pages, plus one deliberately SQL-keyword-shaped legitimate search (see Results) |
| `sentrystream-redteam/1.0` | recon_scan, path_traversal_probe, sqli_probe |

This is a purple-team-style dataset: real systems, real protocol traffic, self-labeled by design rather than by a public dataset's pre-existing labels. I considered NSL-KDD/CICIDS instead, but those are netflow-feature datasets with no username/path/User-Agent fields for Sigma rules (which are built for exactly those fields) to match against — a real SSH/web log was the more honest fit for "Sigma rule against a log," even though it meant generating the traffic myself.

## Quickstart

Needs Docker and Python 3.12 (`uv` recommended). Redpanda + OpenSearch are both memory-capped for a 16GB machine (700MB / 1.4GB); don't run other heavy processes alongside this. Measured actual usage with all four containers up and a pipeline run completed: OpenSearch ~1.0GiB, Redpanda ~174MiB, the two target containers ~2MiB each — call it 1.2GiB total, comfortably inside an 8GB Docker Desktop VM allocation.

```bash
git clone https://github.com/rajanshxrma/sentrystream
cd sentrystream
./scripts/run_pipeline.sh
```

This builds the two target containers, brings up Redpanda + OpenSearch, generates the real traffic described above, ingests it, runs the four Sigma rules in `rules/`, and writes `results/report.json`. Services are left running afterward (`http://localhost:9200` for OpenSearch) — `docker compose down -v` when done.

To run just the tests:

```bash
uv venv --python 3.12 .venv && uv pip install -e ".[dev]"
.venv/bin/pytest tests/unit                       # no infra needed
docker compose up -d redpanda opensearch
.venv/bin/pytest tests/integration -m "not slow"
docker compose up -d --build                       # full stack
.venv/bin/pytest tests/e2e -m slow
```

## Results

Everything below is read straight from a real run's [`results/report.json`](results/report.json) — regenerate it yourself with `./scripts/run_pipeline.sh` and the numbers will match (modulo the small amount of randomness in which password-spray/SQLi payload variant gets picked per run).

**Pipeline volume:** 49 real auth events ingested (34 failures, 15 successes), 38 real web events ingested.

### SSH brute-force: per-user threshold, three thresholds compared

The Sigma-correlation-shaped rule (N+ failures per user in a window) is applied to the real `ssh_auth_failure` matches at three thresholds:

| Threshold | Precision | Recall | FPR | Credential-stuffing target (`admin`) caught? | Password-spray users caught (of 8) |
|---|---|---|---|---|---|
| 3 | 0.50 | 0.11 | 1.00 | yes | 0 |
| 5 | 0.50 | 0.11 | 1.00 | yes | 0 |
| 10 | 1.00 | 0.11 | 0.00 | yes | 0 |

Two real findings here, not one:

1. **The rule reliably catches credential stuffing and reliably misses password spraying, at every threshold tested.** `admin` took 12 rapid wrong-password guesses and was flagged at 3, 5, and 10. The other 8 accounts took 2 guesses each — same attacker, same intent, same total attempt volume in aggregate — and were never flagged, because a *per-user* threshold can't see volume that's deliberately spread thin across accounts. This is exactly the real, named MITRE distinction between T1110.001 and T1110.003, reproduced empirically rather than asserted.
2. **Lowering the threshold to catch spray faster doesn't help, and costs precision.** At threshold 3 or 5, `auditor` — a real account that mistyped its own password twice before getting it right — gets flagged alongside `admin`. Recall doesn't improve (spray is still invisible; a per-user count can never see it, no matter how low you set the bar), but precision drops from 1.00 to 0.50 and FPR goes from 0.00 to 1.00. In this dataset "lower the threshold" is a strictly worse trade: same blind spot, plus a new false positive. (The 1.00 FPR is a small-sample artifact — `auditor` is the *only* benign account that ever produced an auth failure in this run — not a claim that half of all legitimate traffic gets flagged; see Limitations.)

### SSH success-after-failures

3 alerts fired, **all 3 against `auditor`, 0 true positives.** No simulated attack in this run actually guessed a real password (realistic — the passwords are 15+ characters), so there was nothing for this rule to correctly catch; its only observed behavior here is flagging a legitimate password-typo recovery as if it were a successful compromise. That's not a claim the rule is useless — it's an honest statement that *this dataset never exercised its true-positive path*, which is itself a limitation worth fixing (see below) rather than a result worth hiding.

### Web path traversal

3 real payloads got through to the log and were **all 3 caught** (3/3 true positives, 0 false positives) — but that's not the whole story: **3 of the 6 traversal attempts sent never reached the rule at all.** nginx's own HTTP request-line parser rejects a literal `../` or a single `%2f`-encoded traversal with a bare `400 Bad Request` *before* `$request_uri` is ever populated — the access log gets a real entry, but with an empty path. Verified directly (not assumed):

```
$ curl -s --path-as-is -o /dev/null -w '%{http_code}\n' 'http://localhost:8080/../../etc/passwd'
400
$ # access log entry for that request: {"path":"","status":400,...}
```

The three that *did* get through used a dot-stacking bypass (`....//....//etc/passwd`) and double URL-encoding (`..%252f`) — both real WAF-evasion techniques, and both slip past nginx's own request-line normalization intact. Detection coverage here is bounded by what the upstream server chooses to log, not by the Sigma rule's quality.

(If you try to reproduce the 400 above with a plain `curl '.../../../etc/passwd'`, you'll get a 404, not a 400 — curl normalizes `../` out of the URL client-side before it ever sends the request, same as Python's `requests`. You need `curl --path-as-is` to see nginx's real behavior; the traffic generator uses a raw socket for the same reason — see How It Works.)

### Web SQLi keywords

5 alerts, 4 true positives, 1 false positive — and, separately, 2 real attack payloads that should have been caught and weren't, for a confirmed, isolated reason:

- **The false positive** is deliberate: `benign_browsing()` sends one real, legitimate search — `?q=select+your+subscription+plan` — with the same benign User-Agent as everything else. The rule's keyword list includes a bare `select` (modeled on real public Sigma web rules, several of which do exactly this), so it fires. This is the textbook naive-keyword-rule cost: any free-text search field will eventually collide with a SQL reserved word.
- **The 2 misses** (`?q=1'%20OR%20'1'='1`, sent twice) are explained, not just observed. `$request_uri` in nginx's log keeps percent-encoding as-is — spaces are logged as `%20`, never decoded to a literal space. The rule's `or '1'='1` keyword requires a literal space character that is structurally never present in the logged text for a URL-encoded request. Verified separately: `union select`/`drop table` variants in this same run *did* get through, but only because they also happened to end in a literal `--` (the rule's case-agnostic comment-marker keyword) — a payload using `UNION SELECT` without a trailing `--` would not be caught. I confirmed this is a genuine case-sensitivity gap, not a guess: indexing `"UPPERCASE SELECT test"` and querying `path:*select*` against the `keyword`-mapped field returns zero hits (keyword fields aren't analyzed, so `query_string` wildcard matching is case-sensitive). This rule as written only reliably catches lowercase or `--`-terminated payloads.

### Sigma correlation rules: real, current tooling gap

`rules/ssh_brute_force_correlation.yml` is a spec-valid Sigma `correlation:` rule (event_count / group-by / timespan / condition — the *correct* way to express "N+ failures per user in a window"). It is not what actually runs: converting it with `pysigma-backend-opensearch==2.0.3` raises

```
NotImplementedError: Backend does not support correlation rules.
```

reproduced live in `tests/unit/test_sigma_loader.py::test_correlation_rules_not_yet_supported_by_backend` so this claim can't quietly go stale. `detection/engine.py` implements the same event-count/group-by/timespan semantics by hand in Python against the docs matched by the (backend-supported) base selection rule. If a future backend release adds correlation support, that hand-rolled logic — and this section — should be the first things revisited.

## How It Works

```
ssh-target (real sshd)  ──docker logs -f──▶  producer  ──▶  Redpanda topic logs.auth   ──▶  consumer ──▶  OpenSearch index logs-auth
web-target (real nginx) ──tail access.log──▶  producer  ──▶  Redpanda topic logs.web    ──▶  consumer ──▶  OpenSearch index logs-web
                                                                                                              │
                                                                                              detection/engine.py runs the 4 Sigma
                                                                                              rules (converted to Lucene query_string
                                                                                              via pySigma) + hand-rolled threshold logic
                                                                                                              │
                                                                                                              ▼
                                                                                                   OpenSearch index logs-alerts
                                                                                                              │
                                                                                              evaluate.py scores alerts against ground
                                                                                              truth → results/report.json
```

- **Ingestion** (`src/sentrystream/ingestion/`): `producer.py` tails `docker logs -f` for sshd and a bind-mounted `access.log` for nginx, parses each line (`parsers.py`, regexes/JSON verified against real captured output — see `tests/unit/test_parsers.py`'s fixtures), and publishes normalized JSON to Redpanda via `confluent-kafka`. `consumer.py` bulk-indexes into OpenSearch with **explicit `keyword` mappings** for every field a Sigma `|contains` rule touches (see Limitations for why this matters).
- **Detection** (`src/sentrystream/detection/`): `sigma_loader.py` loads the YAML rules in `rules/` and converts them with pySigma + `pysigma-backend-opensearch`'s `OpensearchLuceneBackend` into real Lucene `query_string` queries — not hand-written queries with a Sigma-shaped comment on top. `engine.py` runs those against OpenSearch and layers the threshold/lookback logic on top for the two rules Sigma's correlation spec would otherwise cover.
- **Scoring** (`src/sentrystream/evaluate.py`): joins alerts against the ground-truth account/User-Agent mapping and writes `results/report.json`.

### Real friction hit while building this (fixed, not hidden)

- **OpenSearch's `DISABLE_SECURITY_PLUGIN` vs. `plugins.security.disabled`**: setting both (redundantly, or so I thought) makes the container refuse to start — `ERROR: setting [plugins.security.disabled] already set, saw [true] and [true]`. `DISABLE_SECURITY_PLUGIN=true` is the one that matters; it also short-circuits the bash-level demo-cert installer that otherwise demands `OPENSEARCH_INITIAL_ADMIN_PASSWORD` before the JVM even starts.
- **Dynamic mapping silently breaks Sigma `|contains` queries.** OpenSearch's default dynamic mapping makes a field like `path` a `text` field with a standard analyzer — which tokenizes on `/` and `.` as word boundaries. A wildcard query like `path:*....//*` then matches zero documents, because no indexed *token* contains a slash for the wildcard to hit; the analyzer already threw the slashes away. Fixed with explicit `keyword` mappings in `consumer.py` (see `AUTH_MAPPING`/`WEB_MAPPING`), not by rewriting queries to target `.keyword` subfields.
- **`docker logs -f` never hits EOF, and a naive `readline()` loop deadlocks because of it.** The first version of `_tail_docker_logs` blocked on `proc.stdout.readline()` inside a `while not stop_event.is_set()` loop — but `readline()` doesn't return until the *next* line arrives, so once traffic generation stopped and the log source went quiet, the loop never got back to the top to check `stop_event`, and a non-daemon thread parked there kept the whole process alive indefinitely. Fixed by reading on a background thread into a `queue.Queue` and polling that with a timeout instead (`tests/unit/test_producer_tailing.py` reproduces the hang against a real quiet subprocess and asserts it resolves in under 5s).
- **A bind-mounted log file survives container restarts — tailing it from byte 0 replays history you didn't mean to include.** The nginx access-log tailer originally called `f.seek(0)` on the theory that each pipeline run gets a fresh log. It doesn't: the file is a host bind mount, and it kept every line from every manual `curl` I'd run against the container while debugging the mapping issue above. The first `results/report.json` I generated had 12 "blocked upstream" events from a run whose own generator only sent 3 — caught it by the arithmetic not adding up, not by inspection. Fixed by seeking to the file's *current end* before tailing, matching `--since 0s`'s semantics on the sshd side.
- **A consumer subscribed to a topic that doesn't exist yet can permanently miss it, silently, once it's created late.** This one shipped, broke CI, and took real debugging to actually find. The e2e test subscribes to two topics before either exists (auto-creation is enabled), then the ssh-side producer starts sending immediately while the web-side producer's first message doesn't land until 10-15s later (the traffic generators run sequentially). librdkafka gives a not-yet-existing subscribed topic a handful of fast metadata-refresh retries (~250ms apart) before falling back to a multi-minute slow refresh interval — so by the time the web topic actually got created, the consumer had already given up its fast retries and would only rediscover it minutes later, well past the test's lifetime. Zero errors surfaced anywhere; the symptom was just "web alerts are always empty." Found it by instrumenting `consume_to_opensearch`'s poll loop directly and watching messages arrive from one topic and never the other. Fixed with `consumer.ensure_topics()` — explicit `AdminClient.create_topics()`, waited on, before anything subscribes — not a longer timeout or a retry loop. `tests/integration/test_ingestion_pipeline.py::test_consumer_survives_topic_created_after_it_subscribes` reproduces the exact race (subscribe first, produce 4s later) and asserts the message still arrives.
- **nginx rejects the textbook path-traversal payload before it's ever logged usefully** (see Results) — not a bug, but a real, verified detection-coverage boundary worth knowing before you assume your web log has everything an attacker tried.
- **The stock `opensearchproject/opensearch` image is not just "search."** It boots with ML Commons, neural search, security analytics, reports-scheduler, SQL, and half a dozen other plugins fully initialized, none of which this pipeline uses. On this machine that's the difference between a ~15s and a ~60s cold start for a single-node dev cluster — worth knowing if you're budgeting time on constrained hardware, and a candidate for a slimmer custom image if this ever needs to start faster.

## Limitations & Roadmap

- **Case-sensitive keyword matching** (see Results, SQLi section) — either lowercase both the field (an index-time `normalizer`) and the rule values, or move to a backend/query type that supports `case_insensitive: true` wildcard queries.
- **URL-encoding is not decoded before indexing.** A rule keyword containing a literal space, or any character an attacker might encode, will structurally miss encoded variants. A real fix needs a decoding step in the ingestion parser, with the usual double-decoding caveats.
- **No successful-compromise scenario.** Every simulated attack in this dataset fails to guess the real password, which is realistic but means `ssh_success_after_failures` never gets to demonstrate a true positive — only its one measured false-positive mode. Next iteration should include a deliberately weak/leaked-password account so the rule's actual catch behavior gets measured too, not just its false-positive rate.
- **Grouping by `user`, not source IP, for the brute-force rule** — a pragmatic necessity here (every generator in this project runs from the same Docker host, so `src_ip` is constant and useless as a group-by key), but a real deployment would want source-IP (or ASN/geo) grouping as well, which would also partially address the password-spray blind spot if the spray comes from one source.
- **Single-node Redpanda and OpenSearch, capped at 700MB/1.4GB heap** — a deliberate scope decision for a 16GB laptop, not a production topology. No replication, no sharding story, no security plugin enabled.
- **Small sample size.** 9 attack accounts, 1 benign-with-failures account, tens of web requests. The FPR numbers above are exact for this dataset and should not be read as population-level false-positive rates.
- **Sigma correlation-rule backend support** (see Results) — revisit `detection/engine.py`'s hand-rolled threshold logic once `pysigma-backend-opensearch` supports `correlation:` rules natively.

## Development

```bash
uv venv --python 3.12 .venv
uv pip install -e ".[dev]"
.venv/bin/pytest tests/unit -v                    # fast, no infra
docker compose up -d redpanda opensearch
.venv/bin/pytest tests/integration -v -m "not slow"
docker compose up -d --build                       # full stack: + ssh-target, web-target
.venv/bin/pytest tests/e2e -v -m slow
```

Three real layers, all passing against live services (not mocked):

- **`tests/unit/`** — pure functions: log-line parsing against real captured `sshd`/nginx output, the Sigma-rule-to-query conversion, the hand-rolled threshold/correlation logic, the confusion-matrix scoring math, the mapping-selection fix, and a regression test for the `docker logs -f` deadlock.
- **`tests/integration/`** — real messages through a real Redpanda topic into a real (disposable, `-test`-suffixed) OpenSearch index; real Sigma-converted queries executed against real OpenSearch, not just parsed.
- **`tests/e2e/`** — the actual generators against the actual `ssh-target`/`web-target` containers, through the actual ingestion → detection → scoring chain, at reduced scale for CI speed.

CI (`.github/workflows/ci.yml`) runs unit tests unconditionally, then brings up the full `docker compose` stack on the runner itself and runs integration + e2e against it — the same commands as local dev, not a mocked CI-only path.

## License

MIT — see [LICENSE](LICENSE).
