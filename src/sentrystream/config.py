"""Central config. Everything overridable by env var so CI and local runs
can point at the same docker-compose services without code changes."""
import os

# --- Redpanda (Kafka API) ---
KAFKA_BOOTSTRAP = os.environ.get("SENTRYSTREAM_KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC_AUTH = "logs.auth"
TOPIC_WEB = "logs.web"
TOPIC_ALERTS = "logs.alerts"

# --- OpenSearch ---
OPENSEARCH_URL = os.environ.get("SENTRYSTREAM_OPENSEARCH_URL", "http://localhost:9200")
INDEX_AUTH = "logs-auth"
INDEX_WEB = "logs-web"
INDEX_ALERTS = "logs-alerts"

# --- SSH target ---
SSH_TARGET_HOST = os.environ.get("SENTRYSTREAM_SSH_HOST", "localhost")
SSH_TARGET_PORT = int(os.environ.get("SENTRYSTREAM_SSH_PORT", "2222"))
SSH_TARGET_CONTAINER = "sentrystream-ssh-target"

# --- Web target ---
WEB_TARGET_URL = os.environ.get("SENTRYSTREAM_WEB_URL", "http://localhost:8080")
WEB_TARGET_CONTAINER = "sentrystream-web-target"
NGINX_LOG_PATH = os.environ.get(
    "SENTRYSTREAM_NGINX_LOG", os.path.join(os.path.dirname(__file__), "..", "..", "data", "nginx-logs", "access.log")
)

# --- Ground truth: username -> class, for the SSH auth log. ---
# The generator only ever authenticates as "opsuser" with the correct
# password on the benign path, and only ever guesses passwords for the
# other accounts on the attack path (including a legit-but-wrong-password
# handful against "deploy", which is a real account with a real password
# the attacker doesn't know). "auditor" is reserved for the fat-finger
# scenario: real user, mistypes their own password twice, then succeeds.
SSH_USER_CLASS = {
    "opsuser": "benign",
    "auditor": "benign_typo",
    "deploy": "attack",
    "admin": "attack",
    "root": "attack",
    "test": "attack",
    "oracle": "attack",
    "backup": "attack",
    "postgres": "attack",
    "ftpuser": "attack",
    "guest": "attack",
}

# User-Agent strings used to label web traffic ground truth. Real header,
# really sent, really logged by nginx - we just control both ends of it.
UA_BENIGN = "sentrystream-legit-browser/1.0"
UA_ATTACK = "sentrystream-redteam/1.0"
