FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system --gid 10001 redline \
    && useradd --system --uid 10001 --gid redline --create-home --home-dir /home/redline redline

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY scenarios ./scenarios
COPY examples ./examples

RUN pip install --no-cache-dir . \
    && mkdir -p /data \
    && chown redline:redline /data

USER redline

VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=2)"]

ENTRYPOINT ["redline"]
CMD ["dashboard", "--db", "/data/redline.db", "--host", "0.0.0.0", "--port", "8765"]
