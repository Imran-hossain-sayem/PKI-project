"""Dhrubotara portal (lab). Fictional organization, synthetic data only.

Phase 6 (R8) adds:
  GET  /reports/<R-nnnn>.pdf   download a signed SYNTHETIC report (patient download; lab: no login)
  GET  /verify                 the doctor's report check page (docs/doctor-verification-guide.md)
  POST /verify                 upload a PDF -> GREEN / RED / AMBER verdict in plain words
                               (Accept: application/json returns the full result, for tests)
Verification logic: app/reportcheck.py. Events: /var/log/dhrubotara/verify-events.jsonl
(verdict, reason, signer, report hash; never the file content).
"""
import html
import json
import os
import re
from datetime import datetime, timezone

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from app import reportcheck

REPORTS = os.environ.get("REPORTS_DIR", "/reports")
LOG = "/var/log/dhrubotara/verify-events.jsonl"
ID_RE = re.compile(r"^R-[0-9]{4}$")

app = FastAPI(title="Dhrubotara portal (lab)", docs_url=None, redoc_url=None, openapi_url=None)


def log_event(**fields) -> None:
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **fields}) + "\n")
    except OSError:
        pass


@app.get("/healthz")
def healthz() -> dict:
    return {"service": "portal-app", "status": "ok", "phase": 6}


@app.get("/")
def index(request: Request) -> dict:
    return {"service": "portal-app", "host": request.headers.get("host", ""),
            "message": "Fictional organization, synthetic data only. Doctors: check a report at /verify"}


@app.get("/reports/{name}")
def report(name: str):
    rid = name[:-4] if name.endswith(".pdf") else ""
    path = f"{REPORTS}/signed/{rid}.pdf"
    if not ID_RE.match(rid) or not os.path.isfile(path):
        return JSONResponse({"detail": "not found"}, status_code=404)
    return FileResponse(path, media_type="application/pdf", filename=f"{rid}.pdf")


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Check a Dhrubotara report</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/static/verify.css"></head><body>
<h1>Check a Dhrubotara report</h1>
<p>Choose the PDF report you received, then press <b>Check report</b>. Nothing else is needed.</p>
<form method="post" action="/verify" enctype="multipart/form-data">
<input type="file" name="file" accept="application/pdf" required> <button type="submit">Check report</button></form>
{result}
<p><small>Lab phone for questions: see the contact on your referral letter. Fictional lab exercise: synthetic data only.</small></p>
</body></html>"""

WORDS = {"GREEN": "GENUINE", "RED": "DO NOT TRUST", "AMBER": "CANNOT CONFIRM NOW"}


def render(res: dict | None) -> str:
    if res is None:
        return PAGE.format(result="")
    notes = "".join(f"<p>{html.escape(res[k])}</p>" for k in ("signer_note", "tsa_note") if res.get(k))
    who = (f"<p><small>Pathologist: {html.escape(res.get('signer', ''))} · Signed: {html.escape(res.get('signed_at', ''))}</small></p>"
           if res.get("signed_at") else "")
    box = (f'<div class="box {res["verdict"]}"><div class="v">{WORDS[res["verdict"]]}</div>'
           f'<p>{html.escape(res["headline"])}</p>{notes}<p><b>{html.escape(res["advice"])}</b></p>{who}</div>')
    return PAGE.format(result=box)


# Served as a file (not inline) so nginx's Content-Security-Policy "default-src 'self'" stays strict.
CSS = """body{font-family:system-ui,sans-serif;max-width:640px;margin:2rem auto;padding:0 1rem;line-height:1.5}
.box{border-radius:8px;padding:1rem 1.2rem;margin:1rem 0;border:2px solid}
.GREEN{background:#e7f6ec;border-color:#1e7b3a}.RED{background:#fdeaea;border-color:#b3261e}
.AMBER{background:#fff4dc;border-color:#9a6700}.v{font-size:1.4rem;font-weight:700}
small{color:#555}"""


@app.get("/static/verify.css")
def verify_css():
    return Response(CSS, media_type="text/css")


@app.get("/verify", response_class=HTMLResponse)
def verify_form():
    return render(None)


@app.post("/verify")
async def verify(request: Request, file: UploadFile = File(...)):
    data = await file.read(reportcheck.MAX_PDF + 1)
    # pyHanko's synchronous API runs its own asyncio loop: do it in a worker thread, not in this event loop.
    res = await run_in_threadpool(reportcheck.check, data)
    log_event(event="report.verify", verdict=res["verdict"], reason=res.get("reason"), signer=res.get("signer"),
              signer_serial=res.get("signer_serial"), pdf_sha256=res.get("pdf_sha256"),
              client=request.headers.get("x-forwarded-for", ""), request_id=request.headers.get("x-request-id", ""))
    if "application/json" in request.headers.get("accept", ""):
        return JSONResponse(res)
    return HTMLResponse(render(res))
