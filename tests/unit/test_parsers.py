"""Unit tests for log-line parsing, against real lines captured from the
actual containers this project ships (see docker/ssh-target,
docker/web-target) - not hand-imagined formats. Captured while building
this project by running real paramiko/socket auth attempts against a real
sshd and reading `docker logs`."""
from sentrystream.ingestion.parsers import parse_nginx_line, parse_ssh_line

# --- real sshd -e stderr output, no syslog timestamp prefix (confirmed:
# foreground -e mode doesn't add one) ---
REAL_ACCEPTED = "Accepted password for opsuser from 192.168.65.1 port 18761 ssh2"
REAL_INVALID_USER = "Invalid user admin from 192.168.65.1 port 16072"
REAL_FAILED_INVALID = "Failed password for invalid user admin from 192.168.65.1 port 16072 ssh2"
REAL_FAILED_VALID = "Failed password for deploy from 192.168.65.1 port 63649 ssh2"
REAL_NOISE_LINES = [
    "Server listening on 0.0.0.0 port 22.",
    'Connection from 192.168.65.1 port 18761 on 172.18.0.3 port 22 rdomain ""',
    "User child is on pid 14",
    "Connection closed by 192.168.65.1 port 18761",
    "Transferred: sent 2320, received 1304 bytes",
    "Closing connection to 192.168.65.1 port 18761",
    "Connection closed by invalid user admin 192.168.65.1 port 16072 [preauth]",
]

# --- real nginx json_combined line, including a rejected (400) request
# where nginx never populated the path/method/UA fields ---
REAL_NGINX_OK = (
    '{"time":"2026-08-08T07:14:34+00:00","remote_addr":"192.168.65.1","method":"GET",'
    '"path":"/","status":200,"body_bytes_sent":252,'
    '"http_user_agent":"sentrystream-legit-browser/1.0","request_time":0.000}'
)
REAL_NGINX_BLOCKED = (
    '{"time":"2026-08-08T07:15:18+00:00","remote_addr":"192.168.65.1","method":"GET",'
    '"path":"","status":400,"body_bytes_sent":157,"http_user_agent":"","request_time":0.006}'
)


def test_parses_accepted_password():
    event = parse_ssh_line(REAL_ACCEPTED)
    assert event["event_type"] == "auth_success"
    assert event["user"] == "opsuser"
    assert event["src_ip"] == "192.168.65.1"
    assert event["src_port"] == 18761


def test_parses_invalid_user():
    event = parse_ssh_line(REAL_INVALID_USER)
    assert event["event_type"] == "invalid_user"
    assert event["user"] == "admin"


def test_parses_failed_password_for_invalid_user():
    event = parse_ssh_line(REAL_FAILED_INVALID)
    assert event["event_type"] == "auth_failure"
    assert event["user"] == "admin"
    assert event["invalid_user"] is True


def test_parses_failed_password_for_real_account():
    event = parse_ssh_line(REAL_FAILED_VALID)
    assert event["event_type"] == "auth_failure"
    assert event["user"] == "deploy"
    assert event["invalid_user"] is False


def test_ignores_non_auth_noise_lines():
    for line in REAL_NOISE_LINES:
        assert parse_ssh_line(line) is None


def test_ignores_blank_lines():
    assert parse_ssh_line("") is None
    assert parse_ssh_line("   \n") is None


def test_parses_nginx_ok_line():
    event = parse_nginx_line(REAL_NGINX_OK)
    assert event["event_type"] == "http_request"
    assert event["path"] == "/"
    assert event["status"] == 200
    assert event["user_agent"] == "sentrystream-legit-browser/1.0"


def test_parses_nginx_blocked_line_with_empty_fields():
    """nginx logs a real entry for a request its own parser rejected, but
    with method/path/UA all empty - the parser must not crash on that, and
    must not invent values for missing fields."""
    event = parse_nginx_line(REAL_NGINX_BLOCKED)
    assert event["status"] == 400
    assert event["path"] == ""
    assert event["user_agent"] == ""


def test_ignores_malformed_json():
    assert parse_nginx_line("not json at all") is None
    assert parse_nginx_line("") is None
