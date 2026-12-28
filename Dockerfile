FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
WORKDIR /srv/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
# The page inspector uses a real browser. Build with --build-arg BROWSER=0 for a smaller image
# that checks inline styles only.
ARG BROWSER=1
RUN if [ "$BROWSER" = 1 ]; then playwright install --with-deps --only-shell chromium && rm -rf /var/lib/apt/lists/*; fi
COPY backend/ ./
COPY --from=web /web/dist /srv/frontend/dist
RUN useradd --system --uid 10001 kaapan && mkdir -p /data /srv/backend/bench/results && chown kaapan /data /srv/backend/bench/results
USER kaapan
VOLUME /data
ENV DATABASE_PATH=/data/kaapan.db BIND_HOST=0.0.0.0 HOME=/tmp
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
CMD ["python", "-m", "app.main"]
