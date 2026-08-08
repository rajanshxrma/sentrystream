"""Regression test for a real deadlock hit while building this project:
_tail_docker_logs used to do a plain blocking `proc.stdout.readline()` in
its poll loop, which never returns while a long-lived process (like
`docker logs -f` against a running container) is simply quiet - so
stop_event was never re-checked and the generator (and the non-daemon
thread driving it) hung forever once traffic generation stopped. Uses a
real subprocess (not docker) that produces no output, so the test is fast
and has no infra dependency but still exercises the real blocking-read
hazard.
"""
import subprocess
import sys
import threading
import time

from sentrystream.ingestion.producer import _drain_subprocess_lines, _tail_file


def test_stop_event_is_honored_even_when_process_stays_silent():
    # A real subprocess that runs for a while and writes nothing to stdout -
    # the exact shape of the hazard (`docker logs -f` on a quiet container).
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    stop_event = threading.Event()
    gen = _drain_subprocess_lines(proc, stop_event)

    def stop_soon():
        time.sleep(0.5)
        stop_event.set()

    threading.Thread(target=stop_soon, daemon=True).start()

    started = time.monotonic()
    lines = list(gen)  # must return once stop_event fires, not after the 30s sleep
    elapsed = time.monotonic() - started

    assert lines == []
    assert elapsed < 5, f"generator took {elapsed:.1f}s to notice stop_event - readline is blocking again"
    assert proc.poll() is not None, "subprocess was not terminated on stop"


def test_yields_lines_as_they_arrive_and_stops_on_real_eof():
    proc = subprocess.Popen(
        [sys.executable, "-c", "print('one'); print('two')"],
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    stop_event = threading.Event()
    lines = list(_drain_subprocess_lines(proc, stop_event))
    assert [line.strip() for line in lines] == ["one", "two"]


def test_tail_file_does_not_replay_lines_written_before_it_starts(tmp_path):
    """Regression test for a real bug: _tail_file used to seek(0) and
    replay the *entire* file on every run, including everything written
    before this run started (e.g. earlier manual testing against the same
    bind-mounted nginx access.log). It must only see lines appended after
    tailing begins - the same "only what happens during this run"
    semantics _tail_docker_logs gets from `--since 0s`."""
    log_path = tmp_path / "access.log"
    log_path.write_text("old-line-from-a-previous-run\n")

    stop_event = threading.Event()
    seen = []

    def consume():
        for line in _tail_file(str(log_path), stop_event):
            seen.append(line.strip())

    t = threading.Thread(target=consume, daemon=True)
    t.start()
    time.sleep(0.3)  # let _tail_file open the file and seek to its end

    with open(log_path, "a") as f:
        f.write("new-line-from-this-run\n")

    time.sleep(0.3)
    stop_event.set()
    t.join(timeout=5)

    assert seen == ["new-line-from-this-run"]
