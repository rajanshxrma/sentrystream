"""Turns raw sshd stderr lines / nginx JSON access-log lines into the
normalized event dicts the rest of the pipeline works with. Pure
functions, no I/O - this is what tests/unit exercises directly against
real captured log line samples (see tests/unit/fixtures)."""
import json
import re
from datetime import datetime, timezone

_INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_FAILED_PW = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_PW = re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")


def parse_ssh_line(raw: str, received_at: datetime | None = None) -> dict | None:
    """Parse one line of real sshd stderr output into a normalized auth
    event. Returns None for lines that aren't an auth outcome (banners,
    connection-closed noise, key-exchange chatter, etc.) - we only index
    signal, not everything sshd ever prints."""
    received_at = received_at or datetime.now(timezone.utc)
    line = raw.strip()
    if not line:
        return None

    m = _ACCEPTED_PW.search(line)
    if m:
        return {
            "@timestamp": received_at.isoformat(),
            "event_type": "auth_success",
            "user": m.group("user"),
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "raw": line,
        }

    m = _FAILED_PW.search(line)
    if m:
        return {
            "@timestamp": received_at.isoformat(),
            "event_type": "auth_failure",
            "user": m.group("user"),
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "invalid_user": "invalid user" in line,
            "raw": line,
        }

    m = _INVALID_USER.search(line)
    if m:
        return {
            "@timestamp": received_at.isoformat(),
            "event_type": "invalid_user",
            "user": m.group("user"),
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "raw": line,
        }

    return None


def parse_nginx_line(raw: str) -> dict | None:
    """Parse one JSON line from the web-target's json_combined access log."""
    line = raw.strip()
    if not line:
        return None
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None
    return {
        "@timestamp": rec.get("time"),
        "event_type": "http_request",
        "src_ip": rec.get("remote_addr"),
        "method": rec.get("method"),
        "path": rec.get("path"),
        "status": rec.get("status"),
        "user_agent": rec.get("http_user_agent"),
        "bytes_sent": rec.get("body_bytes_sent"),
        "raw": line,
    }
