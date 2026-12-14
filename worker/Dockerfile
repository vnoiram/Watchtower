FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY worker/install-scanners.sh /tmp/install-scanners.sh
RUN sh /tmp/install-scanners.sh && rm /tmp/install-scanners.sh

WORKDIR /app
COPY worker/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock

COPY pyproject.toml README.md /app/
COPY api /app/api
COPY worker /app/worker
COPY scripts /app/scripts
RUN pip install --no-cache-dir --no-deps --no-build-isolation -e . \
    && pip check

RUN useradd --create-home --shell /usr/sbin/nologin watchtower \
    && chown -R watchtower:watchtower /app
USER watchtower
