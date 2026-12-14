# syntax=docker/dockerfile:1
#
# Hardened image for the remote, read-only Okta MCP Server (ADR 0001 / ADR 0002).
#
# - Multi-stage: build tools (uv) never reach the runtime image.
# - Dependencies installed from uv.lock exactly (--frozen); no dev dependencies.
# - The project is installed as a normal (non-editable) package. Code is owned by
#   root, so the runtime user cannot modify it.
# - Runs as a fixed, unprivileged numeric UID/GID (10001). Kubernetes
#   `runAsNonRoot` can verify a numeric UID; it cannot verify a user name.
# - Works with a read-only root filesystem: no bytecode writes, no keyring.
# - Base images are pinned by digest. Bump them deliberately (and rescan).

ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ghcr.io/astral-sh/uv:0.11.31@sha256:ecd4de2f060c64bea0ff8ecb182ddf46ba3fcccdc8a60cfdbaf20d1a047d7437 AS uv

# ---------------------------------------------------------------------------
# Builder: resolve and install into /app/.venv
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS builder

COPY --from=uv /uv /usr/local/bin/uv

# Compile bytecode now (the runtime filesystem is read-only), copy files instead
# of hard-linking them, and never let uv download its own Python: the runtime
# stage must use the same interpreter as this one.
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /src

# Dependencies first, so this layer is cached across source-only changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Then the project itself, as a regular (non-editable) install.
COPY README.md LICENSE NOTICE.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime

LABEL org.opencontainers.image.title="Okta MCP Server (remote, read-only)" \
      org.opencontainers.image.description="Read-only Okta MCP server for Okta Agent Gateway" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="1.1.8"

# Apply Debian security updates published after the pinned base digest
# (container-scan.yml blocks on fixable HIGH/CRITICAL CVEs), then drop the apt
# lists. pip is not needed at runtime; removing it means nothing can
# pip-install packages into a running container.
RUN apt-get update \
    && apt-get upgrade --yes --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes pip \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin app

# Root-owned and therefore read-only to the app user.
COPY --from=builder --chown=root:root /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001

# Documentation only; the real bind port comes from OKTA_MCP_HTTP_PORT.
EXPOSE 8000

# Docker-level health check (Kubernetes uses its own probes on /healthz).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['OKTA_MCP_HTTP_PORT'] + '/healthz', timeout=3)"]

# All configuration comes from the environment and mounted files at runtime.
# The server refuses to start unless OKTA_MCP_TRANSPORT=streamable-http and the
# remote-mode variables are set (see README "Remote Read-Only Mode").
ENTRYPOINT ["okta-mcp-server"]
