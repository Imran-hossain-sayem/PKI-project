"""Dhrubotara portal: Phase 1 placeholder.

It proves routing through nginx inside the isolated lab. It holds no patient data.
Phase 3 adds the synthetic patient and doctor pages and the report-verification page.
"""
from fastapi import FastAPI, Request

app = FastAPI(
    title="Dhrubotara portal (lab placeholder)",
    docs_url=None,       # no interactive API docs exposed
    redoc_url=None,
    openapi_url=None,
)


@app.get("/healthz")
def healthz() -> dict:
    return {"service": "portal-app", "status": "ok", "phase": 1}


@app.get("/")
def index(request: Request) -> dict:
    return {
        "service": "portal-app",
        "host": request.headers.get("host", ""),
        "message": "Phase 1 placeholder. Fictional organization, synthetic data only.",
    }
