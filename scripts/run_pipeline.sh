#!/usr/bin/env bash
# Brings up the full stack, runs one end-to-end pipeline pass (generate
# real traffic -> ingest -> detect -> score), and writes results/report.json.
# Leaves the containers running afterward so you can poke around OpenSearch
# at http://localhost:9200 - `docker compose down -v` when you're done.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== bringing up redpanda + opensearch + ssh-target + web-target =="
mkdir -p data/nginx-logs
docker compose up -d --build

echo "== waiting for redpanda =="
until docker exec sentrystream-redpanda rpk cluster health 2>/dev/null | grep -q "Healthy:.*true"; do
  sleep 2
done

echo "== waiting for opensearch =="
until curl -sf http://localhost:9200/_cluster/health >/dev/null 2>&1; do
  sleep 2
done

echo "== creating redpanda topics =="
docker exec sentrystream-redpanda rpk topic create logs.auth logs.web logs.alerts --brokers localhost:9092 || true

echo "== running pipeline =="
if [ ! -d .venv ]; then
  uv venv --python 3.12 .venv
  uv pip install -e ".[dev]"
fi
.venv/bin/python -m sentrystream.run_pipeline

echo "== done. report at results/report.json =="
echo "== services still running - 'docker compose down -v' to tear down =="
