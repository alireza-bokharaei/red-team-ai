# RedStrike server image.
#
#   docker build -f deploy/Dockerfile -t redstrike:2 .
#   docker run --rm -p 127.0.0.1:8787:8787 -v redstrike-data:/data redstrike:2
#
# Design notes:
#   * two stages, so the runtime image carries no build tooling or pip cache
#   * runs as an unprivileged user with a fixed uid, so volume permissions are predictable
#   * the dashboard is the default command and binds 0.0.0.0 *inside* the container only;
#     publish it to 127.0.0.1 on the host and put a proxy in front
#   * state lives in /data (config, workspaces, backups) and is the only writable path
FROM python:3.12-slim AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY redstrike ./redstrike
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

# System packages kept deliberately small: TLS trust store for outbound HTTPS, curl for
# health checks, tini for correct signal handling. Security tooling is *not* baked in —
# mount a tools image or install it per engagement so the base image stays auditable.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin redstrike

COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    REDSTRIKE_CONFIG=/data/etc/redstrike.yaml

RUN mkdir -p /data/etc /data/workspaces /data/backups /data/logs \
    && chown -R redstrike:redstrike /data
VOLUME ["/data"]
USER redstrike
WORKDIR /data

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/api/health || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["redstrike", "dashboard", "--workspace", "/data/workspaces", "--host", "0.0.0.0", "--port", "8787"]
