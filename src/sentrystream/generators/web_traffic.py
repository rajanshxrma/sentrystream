"""Drives *real* HTTP traffic (real sockets, real nginx parsing/logging)
against the web-target container. Ground truth comes entirely from the
User-Agent each scenario sends (config.UA_BENIGN / config.UA_ATTACK) -
never from post-hoc inspection of the path. One benign request is
deliberately chosen to *look* attack-shaped (see benign_browsing) because
that collision is the honest negative finding this project reports for
the SQLi rule.

Attack-shaped requests are sent over a raw socket with a hand-built
request line, not through `requests`/urllib3. That's not stylistic: both
`requests` and plain `curl` silently collapse "../" segments out of a URL
*before the bytes ever leave the client* (verified while building this -
`requests.get("http://host/../../etc/passwd")` sends `GET /etc/passwd`,
not the traversal payload at all). A real scanner/exploit tool doesn't
let an HTTP client "helpfully" sanitize its payload, so neither do we.
"""
import random
import socket
import time

from sentrystream import config

RECON_PATHS = [
    "/admin", "/.env", "/wp-login.php", "/.git/config", "/phpmyadmin",
    "/server-status", "/.aws/credentials", "/config.php.bak", "/backup.sql",
    "/actuator/env",
]

# Split for a reason - see README "Results" / "Limitations": nginx's own
# request-line parser rejects the first group with a bare 400 *before*
# $request_uri is ever populated, so they never reach the access log with
# a usable payload - the Sigma rule has literally nothing to match. The
# second group (dot-stacking / double-encoding, both real WAF-bypass
# techniques) gets a 404 but the payload survives intact into the log.
TRAVERSAL_PATHS_BLOCKED_UPSTREAM = [
    "/../../../../etc/passwd",
    "/assets/../../../etc/shadow",
    "/..%2f..%2f..%2fetc%2fpasswd",
]
TRAVERSAL_PATHS_REACH_LOG = [
    "/....//....//etc/passwd",
    "/static/....//....//etc/hosts",
    "/assets/..%252f..%252fetc%252fpasswd",
]

SQLI_QUERIES = [
    "/search?q=1'%20OR%20'1'='1",
    "/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    "/search?q=admin'--",
    "/search?q=1;%20DROP%20TABLE%20users;--",
]


def _raw_get(path: str, ua: str, timeout: float = 5.0) -> int | None:
    """Sends an exact, unmangled request line over a bare TCP socket.
    Returns the HTTP status code, or None on a transport-level failure."""
    host = config.WEB_TARGET_URL.split("://", 1)[1]
    hostname, _, port_s = host.partition(":")
    port = int(port_s or 80)
    req = f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n"
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as s:
            s.sendall(req.encode("utf-8", errors="ignore"))
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        status_line = data.split(b"\r\n", 1)[0]
        parts = status_line.split(b" ")
        return int(parts[1]) if len(parts) > 1 else None
    except OSError:
        return None


def _get(path: str, ua: str) -> int | None:
    """Benign traffic goes through a normal client - real browsers don't
    hand-build request lines either."""
    import requests

    try:
        r = requests.get(config.WEB_TARGET_URL + path, headers={"User-Agent": ua}, timeout=5)
        return r.status_code
    except requests.RequestException:
        return None


def benign_browsing(n: int = 15) -> int:
    paths = ["/", "/assets/style.css", "/api/status.json", "/", "/nope-typo-page"]
    count = 0
    for _ in range(n):
        _get(random.choice(paths), config.UA_BENIGN)
        count += 1
        time.sleep(random.uniform(0.3, 1.2))
    # The deliberate collision: a real, benign, free-text search query that
    # happens to contain a SQL keyword. Same UA as every other benign
    # request - this is what makes the SQLi rule's false positive genuine
    # rather than a strawman.
    _get("/search?q=select+your+subscription+plan", config.UA_BENIGN)
    count += 1
    return count


def recon_scan(n: int = 10) -> int:
    count = 0
    for _ in range(n):
        _raw_get(random.choice(RECON_PATHS), config.UA_ATTACK)
        count += 1
        time.sleep(random.uniform(0.05, 0.2))
    return count


def path_traversal_probe(n_each: int = 3) -> int:
    """Sends both the upstream-blocked and the log-reaching traversal
    variants, in equal measure, so the eval step can measure the split for
    real instead of curating around it."""
    count = 0
    for _ in range(n_each):
        _raw_get(random.choice(TRAVERSAL_PATHS_BLOCKED_UPSTREAM), config.UA_ATTACK)
        count += 1
        time.sleep(random.uniform(0.05, 0.2))
        _raw_get(random.choice(TRAVERSAL_PATHS_REACH_LOG), config.UA_ATTACK)
        count += 1
        time.sleep(random.uniform(0.05, 0.2))
    return count


def sqli_probe(n: int = 6) -> int:
    count = 0
    for _ in range(n):
        _raw_get(random.choice(SQLI_QUERIES), config.UA_ATTACK)
        count += 1
        time.sleep(random.uniform(0.05, 0.2))
    return count


# A payload from SQLI_QUERIES verified to always match web_sqli_keywords.yml
# regardless of the case-sensitivity/URL-encoding gaps documented in the
# README (its trailing "--" hits the rule's case-agnostic comment-marker
# keyword). Exposed as a constant, not buried in a function, so
# tests/unit/test_sigma_loader.py can assert against the literal value
# instead of trusting a docstring not to go stale.
SQLI_KNOWN_MATCH_QUERY = "/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users--"
assert SQLI_KNOWN_MATCH_QUERY in SQLI_QUERIES
assert SQLI_KNOWN_MATCH_QUERY.endswith("--")


def sqli_probe_known_match() -> int:
    """Sends exactly SQLI_KNOWN_MATCH_QUERY - one payload guaranteed to
    trip the rule. For a small, fixed-size smoke test (see tests/e2e),
    relying on sqli_probe()'s random.choice across a 4-item pool where one
    item ("1' OR '1'='1", which never ends in "--" and structurally can't
    match - see README Results) is a documented miss gives a real,
    reproduced-locally ~5.5% chance of drawing zero matching payloads at
    n=2 - not a pipeline bug, but a test that shouldn't depend on that
    roll. Deliberately not used by run_all()/scripts/run_pipeline.sh - the
    full-scale real demo run stays exactly as random as its measured
    results/report.json numbers assume."""
    _raw_get(SQLI_KNOWN_MATCH_QUERY, config.UA_ATTACK)
    return 1


def run_all(seed: int | None = 42) -> dict:
    if seed is not None:
        random.seed(seed)
    stats = {}
    stats["benign_requests"] = benign_browsing()
    stats["recon_requests"] = recon_scan()
    stats["traversal_requests"] = path_traversal_probe()
    stats["sqli_requests"] = sqli_probe()
    return stats


if __name__ == "__main__":
    print(run_all())
