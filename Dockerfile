# Container for the sentrystream Python app itself (generators, ingestion,
# detection engine) - separate from docker-compose.yml's infra services
# (redpanda, opensearch, ssh-target, web-target). Not part of the default
# `docker compose up` (the app talks to those over the host network during
# local dev, see scripts/run_pipeline.sh), but useful for running the
# pipeline itself as a container, e.g. in a CI job or on a box where you'd
# rather not maintain a local venv:
#
#   docker build -t sentrystream .
#   docker run --network sentrystream-net \
#     -e SENTRYSTREAM_KAFKA_BOOTSTRAP=sentrystream-redpanda:9092 \
#     -e SENTRYSTREAM_OPENSEARCH_URL=http://sentrystream-opensearch:9200 \
#     -e SENTRYSTREAM_SSH_HOST=sentrystream-ssh-target \
#     -e SENTRYSTREAM_WEB_URL=http://sentrystream-web-target:80 \
#     -v $(pwd)/data/nginx-logs:/app/data/nginx-logs:ro \
#     -v $(pwd)/results:/app/results \
#     sentrystream
FROM python:3.12-slim

# docker CLI is a real runtime dependency here, not a build artifact: the
# ssh log producer shells out to `docker logs -f` to tail sshd's output
# (see src/sentrystream/ingestion/producer.py) - the container needs the
# docker socket mounted (-v /var/run/docker.sock:/var/run/docker.sock) to
# use it that way.
RUN apt-get update \
    && apt-get install -y --no-install-recommends docker.io curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY rules ./rules
RUN pip install --no-cache-dir -e .

ENTRYPOINT ["python", "-m", "sentrystream.run_pipeline"]
