# syntax=docker/dockerfile:1

FROM node:24.12.0-bookworm-slim AS frontend-build
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    FRONTEND_DIST_DIR=/app/frontend-dist \
    HOME=/tmp/ia-home \
    XDG_CACHE_HOME=/tmp/ia-home/.cache \
    XDG_CONFIG_HOME=/tmp/ia-home/.config \
    SCANNER_CHROMIUM_CONTAINER_MODE=true \
    PYTHONPATH=/app/backend


RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables passwd libatomic1 \
    && rm -rf /var/lib/apt/lists/*


WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid scanner --create-home --shell /usr/sbin/nologin scanner

COPY backend /app/backend
COPY fixtures /app/fixtures
COPY docker/entrypoint.py /usr/local/bin/ia-entrypoint.py
COPY --from=frontend-build /frontend/dist /app/frontend-dist

RUN chmod 0755 /usr/local/bin/ia-entrypoint.py \
    && mkdir -p /data \
    && chown -R scanner:scanner /data \
    && chmod -R a+rX /ms-playwright /app

WORKDIR /app/backend
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3)" || exit 1

# Starts as root only to install iptables rules with NET_ADMIN, then drops to
# the non-root scanner user before launching uvicorn/Chromium/fixture server.
ENTRYPOINT ["python", "/usr/local/bin/ia-entrypoint.py"]
