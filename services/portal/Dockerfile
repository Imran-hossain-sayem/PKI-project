# Patient + doctor portal (FastAPI): report downloads and the /verify page (Phase 6).
# Runs as a non-root user on a read-only rootfs.
FROM python:3.13-alpine3.22

# /reports is owned by the pdf-signer user (10003), whichever container creates the shared volume first.
RUN adduser -D -H -u 10001 app \
 && mkdir -p /var/log/dhrubotara /reports \
 && chown 10001:10001 /var/log/dhrubotara \
 && chown 10003:10003 /reports
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/

USER 10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
