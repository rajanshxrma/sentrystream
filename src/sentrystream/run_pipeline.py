"""End-to-end demo run: generate real traffic against the two target
containers, ingest it through Redpanda into OpenSearch, run the Sigma-based
detection engine, score it against ground truth, and write
results/report.json. This is what `scripts/run_pipeline.sh` calls after
docker compose is up. Safe to re-run - each run creates fresh indices
against whatever's currently in the containers' logs (a real docker
compose down -v between runs gives you a clean slate; see README Quickstart).
"""
import sys
import threading
import time

from sentrystream import config, evaluate
from sentrystream.detection import engine
from sentrystream.generators import ssh_traffic, web_traffic
from sentrystream.ingestion import consumer, producer


def main() -> int:
    print("[run_pipeline] starting ingestion (producers + consumer)...")
    stop_event = threading.Event()

    consumer_thread = threading.Thread(
        target=consumer.consume_to_opensearch,
        args=(stop_event, [config.TOPIC_AUTH, config.TOPIC_WEB]),
        kwargs={"idle_stop_after": 10.0},
        daemon=True,
    )
    ssh_producer_thread = threading.Thread(target=producer.stream_ssh_events, args=(stop_event,), daemon=True)
    web_producer_thread = threading.Thread(target=producer.stream_web_events, args=(stop_event,), daemon=True)

    consumer_thread.start()
    time.sleep(1)  # let the consumer subscribe before traffic starts
    ssh_producer_thread.start()
    web_producer_thread.start()
    time.sleep(1)

    print("[run_pipeline] generating real SSH traffic (benign + fat-finger + brute force)...")
    ssh_stats = ssh_traffic.run_all()
    print(f"[run_pipeline] ssh generator stats: {ssh_stats}")

    print("[run_pipeline] generating real HTTP traffic (benign + recon + traversal + sqli)...")
    web_stats = web_traffic.run_all()
    print(f"[run_pipeline] web generator stats: {web_stats}")

    print("[run_pipeline] traffic generation done, draining ingestion pipeline...")
    stop_event.set()
    ssh_producer_thread.join(timeout=30)
    web_producer_thread.join(timeout=30)
    consumer_thread.join(timeout=30)

    print("[run_pipeline] running Sigma-based detection engine...")
    client = consumer.make_os_client()
    detection_result = engine.run_detection(client)

    web_event_count = client.count(index=config.INDEX_WEB)["count"]

    report = evaluate.build_report(detection_result)
    report["pipeline"]["ingested_web_events"] = web_event_count
    report["pipeline"]["ssh_generator_stats"] = ssh_stats
    report["pipeline"]["web_generator_stats"] = web_stats

    path = evaluate.write_report(report)
    print(f"[run_pipeline] wrote {path}")
    print(f"[run_pipeline] total alerts indexed: {detection_result['total_alerts_indexed']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
