"""Drives *real* SSH traffic (real TCP connect, real SSH protocol
handshake, real auth negotiation) against the ssh-target container using
paramiko. Nothing here fabricates a log line - every event this produces
is sshd's own real reaction to a real connection attempt. Ground truth is
established only by which account/credentials each scenario uses (see
config.SSH_USER_CLASS), never by post-hoc labeling of log text.
"""
import logging
import random
import time

import paramiko

from sentrystream import config

logging.getLogger("paramiko").setLevel(logging.WARNING)

CONNECT_KWARGS = dict(
    timeout=5,
    banner_timeout=10,
    auth_timeout=10,
    look_for_keys=False,
    allow_agent=False,
)

# Real password for every legit account, keyed by username.
_REAL_PASSWORDS = {
    "opsuser": "CorrectHorse7429!",
    "deploy": "Rel3aseTrain!!",
    "auditor": "QuarterlyAudit99!",
}

# Wrong-password guesses an attacker script would plausibly try.
_GUESS_PASSWORDS = [
    "123456", "password", "admin123", "letmein", "qwerty123",
    "Password1", "welcome1", "changeme", "toor", "P@ssw0rd",
]


def _attempt(username: str, password: str) -> tuple[bool, str | None]:
    """One real SSH auth attempt. Returns (accepted, error_class)."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            config.SSH_TARGET_HOST,
            port=config.SSH_TARGET_PORT,
            username=username,
            password=password,
            **CONNECT_KWARGS,
        )
        return True, None
    except paramiko.AuthenticationException:
        return False, "auth_failed"
    except Exception as exc:  # noqa: BLE001 - real network/protocol errors are all valid outcomes here
        return False, type(exc).__name__
    finally:
        client.close()


def benign_session(n: int = 12, jitter=(1.0, 4.0)) -> int:
    """Ordinary ops-user logins spread out like a human working, not a bot."""
    count = 0
    for _ in range(n):
        ok, _ = _attempt("opsuser", _REAL_PASSWORDS["opsuser"])
        count += 1
        if not ok:
            raise RuntimeError("benign opsuser login unexpectedly failed - check ssh-target creds")
        time.sleep(random.uniform(*jitter))
    return count


def fat_finger_logins(n: int = 3) -> int:
    """Real users mistype their own password a couple times before it lands.
    This is the scenario the success-after-failures rule can legitimately
    false-positive on - see results/report.json ablation."""
    count = 0
    for _ in range(n):
        _attempt("auditor", "QuarterlyAudi99!")  # one dropped char
        count += 1
        time.sleep(random.uniform(0.3, 0.8))
        _attempt("auditor", "Quarterlyaudit99!")  # wrong case
        count += 1
        time.sleep(random.uniform(0.3, 0.8))
        ok, _ = _attempt("auditor", _REAL_PASSWORDS["auditor"])
        count += 1
        if not ok:
            raise RuntimeError("fat-finger recovery login unexpectedly failed")
        time.sleep(random.uniform(2.0, 5.0))
    return count


def credential_stuffing(target_user: str = "admin", n_attempts: int = 12) -> int:
    """T1110.001-style: one account, many passwords, rapid fire. This is
    the pattern a flat per-user failure-count threshold is built to catch."""
    count = 0
    for _ in range(n_attempts):
        pw = random.choice(_GUESS_PASSWORDS)
        _attempt(target_user, pw)
        count += 1
        time.sleep(random.uniform(0.05, 0.25))
    return count


def password_spray(attempts_per_user: int = 2) -> int:
    """T1110.003-style: a handful of passwords, spread thin across many
    accounts, specifically to stay under a per-user threshold. Every one
    of these is a real failed auth against a real account - the attack is
    just as real as credential stuffing, only shaped to evade a naive
    per-user count rule. That evasion is measured, not assumed - see
    results/report.json's password_spray_detected_by_threshold_rule."""
    attack_users = [u for u, c in config.SSH_USER_CLASS.items() if c == "attack" and u != "admin"]
    count = 0
    for _ in range(attempts_per_user):
        random.shuffle(attack_users)
        for user in attack_users:
            pw = random.choice(_GUESS_PASSWORDS)
            _attempt(user, pw)
            count += 1
            time.sleep(random.uniform(0.05, 0.2))
    return count


def run_all(seed: int | None = 42) -> dict:
    if seed is not None:
        random.seed(seed)
    stats = {}
    stats["benign_logins"] = benign_session()
    stats["fat_finger_attempts"] = fat_finger_logins()
    stats["credential_stuffing_attempts"] = credential_stuffing()
    stats["password_spray_attempts"] = password_spray()
    return stats


if __name__ == "__main__":
    print(run_all())
