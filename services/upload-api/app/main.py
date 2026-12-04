"""Dhrubotara branch upload API: Phase 1 placeholder.

There is deliberately NO upload endpoint yet. Uploads are only added in Phase 4,
behind mutual TLS, so nothing can ever be uploaded over the Phase 1 plain-HTTP path.
"""
import os

from fastapi import FastAPI

UPLOAD_DIR = "/srv/uploads"

app = FastAPI(
    title="Dhrubotara upload API (lab placeholder)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.get("/healthz")
def healthz() -> dict:
    return {"service": "upload-app", "status": "ok", "phase": 1}


@app.get("/stats")
def stats() -> dict:
    """Stored-upload count. Used by the R6 tests to show that rejected uploads store nothing."""
    try:
        count = sum(1 for e in os.scandir(UPLOAD_DIR) if e.is_file())
    except FileNotFoundError:
        count = 0
    return {"service": "upload-app", "stored_uploads": count}
