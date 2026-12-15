FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium fonts-liberation ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py README.md ./

RUN useradd -m panel && mkdir -p /data && chown -R panel:panel /app /data
USER panel

ENV CHROME_BIN=/usr/bin/chromium \
    BP_HOST=0.0.0.0 \
    BP_PORT=8080 \
    BP_CONFIG=/data/config.json \
    BP_KEYS=/data/keys.json \
    BP_STATE=/data/state.json \
    BP_COOKIES=/data/cookies.json \
    BP_PROXIES=/data/proxies.json \
    BP_USAGE=/data/usage.json \
    PYTHONUNBUFFERED=1

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD curl -fs http://127.0.0.1:8080/health || exit 1

CMD ["python", "app.py"]
