"""Tails the two real log sources (sshd's stderr via `docker logs -f`, and
the web target's mounted nginx access.log) and publishes normalized JSON
events onto Redpanda. This is the actual ingestion half of the pipeline -
everything downstream (OpenSearch, Sigma detection) only ever sees what
comes through here."""
import json
import os
import queue
import subprocess
import threading
import time
from datetime import datetime, timezone

from confluent_kafka import Producer

from sentrystream import config
from sentrystream.ingestion.parsers import parse_nginx_line, parse_ssh_line


def make_producer() -> Producer:
    return Producer({"bootstrap.servers": config.KAFKA_BOOTSTRAP, "linger.ms": 50})


def _drain_subprocess_lines(proc: subprocess.Popen, stop_event: threading.Event):
    """`proc.stdout.readline()` blocks until the *next* line arrives - with
    a never-ending stream (like `docker logs -f` while the container is
    running) that pipe never hits EOF, so a plain readline loop deadlocks
    the moment the log source goes quiet: it never re-checks stop_event
    because it's parked inside a blocking read (hit this for real - a test
    process hung well past its timeout with a non-daemon thread stuck here
    forever). Reading on a background thread into a Queue and polling that
    queue with a timeout is what actually lets this loop notice stop_event
    when nothing new is being logged. Split out from _tail_docker_logs so
    it's testable against a plain subprocess instead of a real container -
    see tests/unit/test_producer_tailing.py."""
    lines: queue.Queue = queue.Queue()

    def _reader():
        for line in iter(proc.stdout.readline, ""):
            lines.put(line)
        lines.put(None)  # sentinel: process's stdout hit EOF

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()
    try:
        while not stop_event.is_set():
            try:
                line = lines.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                break
            yield line
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _tail_docker_logs(container: str, stop_event: threading.Event):
    proc = subprocess.Popen(
        ["docker", "logs", "-f", "--since", "0s", container],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    yield from _drain_subprocess_lines(proc, stop_event)


def _tail_file(path: str, stop_event: threading.Event):
    """Seeks to the *current end* of the file before tailing, matching
    _tail_docker_logs' `--since 0s` semantics: a run should only see what
    happens during that run. Originally this called `f.seek(0)` on the
    theory that "our runs create a fresh log volume each time" - that
    assumption was wrong (the bind-mounted access.log survives container
    restarts, and does not get truncated just because a new pipeline run
    starts) and it silently replayed every request ever sent to
    web-target, including ad-hoc manual testing, into what was supposed to
    be one run's results. Caught this by noticing results/report.json had
    more blocked-upstream/traversal events than the run's own generator
    stats could account for - see README for the full story."""
    while not os.path.exists(path) and not stop_event.is_set():
        time.sleep(0.1)
    if stop_event.is_set():
        return
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            yield line


def stream_ssh_events(
    stop_event: threading.Event, producer: Producer | None = None, topic: str = config.TOPIC_AUTH
) -> int:
    producer = producer or make_producer()
    count = 0
    for raw in _tail_docker_logs(config.SSH_TARGET_CONTAINER, stop_event):
        event = parse_ssh_line(raw, received_at=datetime.now(timezone.utc))
        if event is None:
            continue
        producer.produce(topic, value=json.dumps(event).encode("utf-8"))
        producer.poll(0)
        count += 1
    producer.flush(10)
    return count


def stream_web_events(
    stop_event: threading.Event, producer: Producer | None = None, topic: str = config.TOPIC_WEB
) -> int:
    producer = producer or make_producer()
    count = 0
    for raw in _tail_file(config.NGINX_LOG_PATH, stop_event):
        event = parse_nginx_line(raw)
        if event is None:
            continue
        producer.produce(topic, value=json.dumps(event).encode("utf-8"))
        producer.poll(0)
        count += 1
    producer.flush(10)
    return count
