import socket

import pytest

from sentrystream import config


def _tcp_reachable(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _targets_reachable() -> bool:
    return _tcp_reachable(config.SSH_TARGET_HOST, config.SSH_TARGET_PORT) and _tcp_reachable(
        config.WEB_TARGET_URL.split("://", 1)[1].split(":")[0],
        int(config.WEB_TARGET_URL.rsplit(":", 1)[1]),
    )


requires_full_stack = pytest.mark.skipif(
    not _targets_reachable(),
    reason="ssh-target/web-target not reachable - run `docker compose up -d` (full stack)",
)
