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
    && mkdir -p /var/cache/watchtower \
    && chown -R watchtower:watchtower /app /var/cache/watchtower

# The root filesystem is read-only at runtime; every tool cache lives on this volume.
ENV HOME=/var/cache/watchtower \
    XDG_CACHE_HOME=/var/cache/watchtower/.cache \
    TRIVY_CACHE_DIR=/var/cache/watchtower/.cache/trivy \
    GRYPE_DB_CACHE_DIR=/var/cache/watchtower/.cache/grype/db \
    SYFT_CACHE_DIR=/var/cache/watchtower/.cache/syft \
    SEMGREP_SETTINGS_FILE=/var/cache/watchtower/.semgrep/settings.yml \
    SEMGREP_VERSION_CACHE_PATH=/var/cache/watchtower/.cache/semgrep_version \
    SEMGREP_LOG_FILE=/var/cache/watchtower/.semgrep/semgrep.log
USER watchtower
