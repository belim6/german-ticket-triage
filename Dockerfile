FROM python:3.14-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY triage ./triage
COPY asgi_fastapi.py .

# docker build --target test .   (runs the full suite, including the FastAPI test)
FROM base AS test
COPY tests ./tests
COPY postgres-schema.sql n8n-workflow.json ./
RUN python -m unittest discover -s tests -t . -v

FROM base AS runtime
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh && mkdir /data && chown 10001:10001 /data
ENV TRIAGE_DB_PATH=/data/audit.sqlite3
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/health', timeout=4)"]
# The entrypoint fixes volume ownership, then drops to user 10001 before the app starts.
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["uvicorn", "asgi_fastapi:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
