"""Dhrubotara PKI lab: READ-ONLY dashboard (shown only on the host's loopback, 127.0.0.1:6081).

Shows the whole project in one place for the team, the demo video and the presentation.
It can NOT issue, revoke, approve or change anything: there is no POST handler, and every mount is read-only.

Data it reads (all public or synthetic; mounts are read-only):
  /data/ca          PUBLIC status exported every minute by the issuing CA (pki/scripts/export-dashboard.sh):
                    index.txt, ca-events.jsonl, alerts.jsonl, expiry-report.txt, approvals-used.txt
  /data/pki-public  root / issuing CA certificates and CRLs (the same files served at ca.dhrubotara.test)
  /data/approvals   approval requests, approval signatures and approver PUBLIC keys (no private key: APR-L1c)
  /data/reports     names of the signed synthetic reports
  /data/evidence    test logs and the evidence index (E-01...)
  /data/docs        requirements traceability (status of R1-R18, X1-X6)
It never mounts issuing-ca-state, so the issuing-CA private key is out of its reach.
"""
import html
import json
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, NameOID

CA, PUB, APR, REP, EV, DOCS = ("/data/ca", "/data/pki-public", "/data/approvals", "/data/reports",
                               "/data/evidence", "/data/docs")
E = html.escape
NOW = lambda: datetime.now(timezone.utc)  # noqa: E731


# ----------------------------------------------------------------------------------------------- data
def read(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def jsonl(path: str) -> list[dict]:
    out = []
    for line in read(path).splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def idx_time(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def certificates() -> list[dict]:
    """Issued certificates from the CA database (index.txt): public facts only."""
    rows = []
    for line in read(f"{CA}/index.txt").splitlines():
        p = line.split("\t")
        if len(p) < 6:
            continue
        st, exp, rev, serial, subject = p[0], idx_time(p[1]), p[2], p[3], p[5]
        cn = subject.split("/CN=")[-1]
        ou = re.search(r"/OU=([^/]+)", subject)
        reason = rev.split(",", 1)[1] if "," in rev else ""
        if st == "R" and reason == "certificateHold":
            status = "ON HOLD"
        elif st == "R":
            status = "REVOKED"
        elif exp and exp < NOW():
            status = "EXPIRED"
        else:
            status = "VALID"
        days = (exp - NOW()).days if exp else None
        rows.append({"cn": cn, "ou": ou.group(1) if ou else "", "serial": serial, "status": status,
                     "expires": exp.strftime("%Y-%m-%d") if exp else "?", "days": days, "reason": reason,
                     "revoked": idx_time(rev.split(",")[0]).strftime("%Y-%m-%d %H:%M") if rev else ""})
    return rows


def kind(c: dict) -> str:
    n = c["cn"]
    if n.startswith("BR-9"):
        return "test identity"
    if n.startswith("BR-"):
        return "branch device"
    if n.startswith("PATH-"):
        return "pathologist signing"
    if n.startswith("TSA-"):
        return "timestamp authority"
    return "web server"


def load_cert(path: str):
    try:
        with open(path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return None


def cert_facts(c) -> list[tuple[str, str]]:
    if c is None:
        return [("status", "not found")]
    def ext(oid):
        try:
            return c.extensions.get_extension_for_oid(oid).value
        except x509.ExtensionNotFound:
            return None
    bc, nc = ext(ExtensionOID.BASIC_CONSTRAINTS), ext(ExtensionOID.NAME_CONSTRAINTS)
    pk = c.public_key()
    alg = f"ECDSA {pk.curve.name}" if hasattr(pk, "curve") else type(pk).__name__
    facts = [("Subject", c.subject.rfc4514_string()), ("Issuer", c.issuer.rfc4514_string()),
             ("Valid from", c.not_valid_before_utc.strftime("%Y-%m-%d")),
             ("Valid until", c.not_valid_after_utc.strftime("%Y-%m-%d")), ("Key", alg),
             ("Signature", c.signature_hash_algorithm.name.upper() if c.signature_hash_algorithm else "?")]
    if bc:
        facts.append(("Basic constraints", f"CA={bc.ca}" + (f", pathlen={bc.path_length}" if bc.path_length is not None else "")))
    if nc and nc.permitted_subtrees:
        facts.append(("Name constraints", ", ".join(str(g.value) for g in nc.permitted_subtrees)))
    facts.append(("SHA-256 fingerprint", c.fingerprint(hashes.SHA256()).hex(":").upper()))
    return facts


def crl_info() -> dict:
    try:
        with open(f"{PUB}/crl/issuing-ca.crl.pem", "rb") as f:
            crl = x509.load_pem_x509_crl(f.read())
    except (OSError, ValueError) as e:
        return {"error": type(e).__name__}
    num = crl.extensions.get_extension_for_oid(ExtensionOID.CRL_NUMBER).value.crl_number
    entries = []
    for r in crl:
        try:
            reason = r.extensions.get_extension_for_oid(x509.oid.CRLEntryExtensionOID.CRL_REASON).value.reason.name
        except x509.ExtensionNotFound:
            reason = "unspecified"
        entries.append({"serial": f"{r.serial_number:X}", "date": r.revocation_date_utc.strftime("%Y-%m-%d %H:%M"),
                        "reason": reason})
    nxt = crl.next_update_utc
    return {"number": f"0x{num:X}", "last": crl.last_update_utc.strftime("%Y-%m-%d %H:%M UTC"),
            "next": nxt.strftime("%Y-%m-%d %H:%M UTC"), "fresh": nxt > NOW(),
            "hours_left": int((nxt - NOW()).total_seconds() // 3600), "entries": entries}


def evidence() -> list[dict]:
    """Evidence index rows from evidence/README.md, with the PASS/FAIL summary read from each log."""
    rows = []
    for line in read(f"{EV}/README.md").splitlines():
        m = re.match(r"^\| (E-\d+) \| ([^|]+) \| ([^|]+) \| [^|]+ \| `evidence/raw/([A-Za-z0-9._-]+)` \| ([^|]+) \|", line)
        if not m:
            continue
        log = read(f"{EV}/raw/{m.group(4)}")
        s = re.findall(r"SUMMARY\s+pass=(\d+)\s+fail=(\d+)", log)
        p, f = (int(s[-1][0]), int(s[-1][1])) if s else (None, None)
        rows.append({"id": m.group(1), "tests": m.group(2).strip(), "date": m.group(3).strip(),
                     "file": m.group(4), "desc": m.group(5).strip(), "pass": p, "fail": f})
    return rows


def requirements() -> list[dict]:
    rows, txt = [], read(f"{DOCS}/requirements-traceability.md")
    part = txt.split("## 3.")[0]
    for line in part.splitlines():
        m = re.match(r"^\| ((?:R|X)\d+) \| ([^|]+) \|", line)
        if m:
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            rows.append({"id": m.group(1), "name": m.group(2).strip(), "status": cols[-1]})
    return rows


def approval_requests() -> list[dict]:
    used = set(read(f"{CA}/approvals-used.txt").split())
    refused = {a.get("request") for a in jsonl(f"{CA}/alerts.jsonl") if a.get("request")}
    try:
        sigs = os.listdir(f"{APR}/signatures")
    except OSError:
        sigs = []
    out = []
    try:
        names = sorted(os.listdir(f"{APR}/requests"), reverse=True)
    except OSError:
        names = []
    for n in names:
        if not re.match(r"^REQ-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}\.json$", n):
            continue
        try:
            r = json.loads(read(f"{APR}/requests/{n}"))
        except ValueError:
            continue
        rid = r.get("id", n[:-5])
        roles = sorted(s[len(rid) + 1:-4] for s in sigs if s.startswith(rid + ".") and s.endswith(".sig"))
        if rid in used:
            st = "CARRIED OUT"
        elif rid in refused:
            st = "REFUSED"
        elif int(r.get("expires_epoch", 0)) < NOW().timestamp():
            st = "EXPIRED"
        else:
            st = "OPEN"
        op = r.get("op", {})
        out.append({"id": rid, "action": op.get("action", "?"), "cn": op.get("cn", "?"),
                    "by": r.get("requested_by", "?"), "channel": r.get("channel", "?"), "why": r.get("why", ""),
                    "needed": r.get("approvals_needed", "?"), "roles": roles, "status": st,
                    "created": r.get("created", "")})
    return out


def approver_keys() -> list[tuple[str, str]]:
    out = []
    try:
        names = sorted(os.listdir(f"{APR}/keys"))
    except OSError:
        names = []
    for n in names:
        if not n.endswith(".pub.pem"):
            continue
        try:
            with open(f"{APR}/keys/{n}", "rb") as f:
                k = serialization.load_pem_public_key(f.read())
            der = k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            h = hashes.Hash(hashes.SHA256()); h.update(der)
            out.append((n[:-8], h.finalize().hex()))
        except (OSError, ValueError):
            out.append((n[:-8], "unreadable"))
    return out


# ----------------------------------------------------------------------------------------------- HTML
NAV = [("/", "Home"), ("/ca", "CA hierarchy"), ("/certificates", "Certificates"), ("/branches", "Branches & mTLS"),
       ("/reports", "Signed reports"), ("/ai", "AI-impersonation defence"), ("/tests", "Tests & evidence"),
       ("/requirements", "Requirements"), ("/activity", "CA activity")]


def badge(s: str) -> str:
    cls = {"VALID": "ok", "PASS": "ok", "CARRIED OUT": "ok", "fresh": "ok", "OPEN": "info",
           "ON HOLD": "warn", "EXPIRED": "warn", "PENDING": "warn", "REVOKED": "bad", "REFUSED": "bad", "FAIL": "bad", "STALE": "bad"}
    return f'<span class="b {cls.get(s, "info")}">{E(s)}</span>'


def table(head: list[str], rows: list[list[str]], raw: bool = False) -> str:
    if not rows:
        return '<p class="muted">Nothing yet.</p>'
    th = "".join(f"<th>{E(h)}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{c if raw else E(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table>"


def tests_for(prefixes: list[str]) -> str:
    rows = []
    for e in evidence():
        if any(p in e["tests"] for p in prefixes):
            res = "PASS" if e["fail"] == 0 else ("FAIL" if e["fail"] else "PENDING")
            rows.append([f'<a href="/evidence/{E(e["id"])}">{E(e["id"])}</a>', E(e["tests"]), E(e["desc"]),
                         badge(res) + (f' {e["pass"]}/{e["pass"] + e["fail"]}' if e["pass"] is not None else "")])
    return table(["Evidence", "Test", "What it shows", "Result"], rows, raw=True)


def page(path: str, title: str, body: str) -> str:
    nav = "".join(f'<a href="{h}"{" class=on" if h == path else ""}>{E(t)}</a>' for h, t in NAV)
    stamp = E(read(f"{CA}/exported_at.txt", "not yet").strip())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="60"><title>{E(title)}: Dhrubotara PKI lab</title>
<link rel="stylesheet" href="/style.css"></head><body>
<header><div class="brand"><span class="logo">D</span><div><b>Dhrubotara Diagnostics</b><br>
<small>PKI lab dashboard · read-only · fictional company, synthetic data</small></div></div><nav>{nav}</nav></header>
<main><h1>{E(title)}</h1>{body}</main>
<footer>CA status exported {stamp} · page refreshes every minute · CSE487 Track 2 · nothing on this page can change the lab</footer>
</body></html>"""


def card(title: str, value: str, note: str, href: str, state: str = "info") -> str:
    return (f'<a class="card {state}" href="{href}"><div class="ct">{E(title)}</div>'
            f'<div class="cv">{E(value)}</div><div class="cn">{E(note)}</div></a>')


def home() -> str:
    certs, crl, ev, reqs = certificates(), crl_info(), evidence(), requirements()
    alerts = jsonl(f"{CA}/alerts.jsonl")
    n = {s: sum(1 for c in certs if c["status"] == s) for s in ("VALID", "REVOKED", "ON HOLD", "EXPIRED")}
    passed = sum(1 for e in ev if e["fail"] == 0)
    done = sum(1 for r in reqs if r["id"].startswith("R") and re.search(r"TESTED|PASS|DRAFTED|OUTLINE|RESEARCH|BUILT|TESTS RUN", r["status"]))
    crl_state = ("ok" if crl.get("fresh") else "bad") if "error" not in crl else "bad"
    cards = "".join([
        card("Certificates valid", str(n["VALID"]), f'{n["REVOKED"]} revoked · {n["ON HOLD"]} on hold · {n["EXPIRED"]} expired', "/certificates", "ok"),
        card("Revocation list (CRL)", crl.get("number", "?"), (f'fresh, {crl.get("hours_left")} h left' if crl.get("fresh") else "STALE: uploads refused") if "error" not in crl else "not readable", "/ca", crl_state),
        card("Test runs passing", f"{passed}/{len(ev)}", "final run of each test, with evidence ID", "/tests", "ok" if passed == len(ev) else "warn"),
        card("Security alerts", str(len(alerts)), "refused attacks and odd requests, logged", "/ai", "warn" if alerts else "ok"),
        card("Requirements R1-R18", f"{done}/18", "with work done (see status)", "/requirements", "info"),
        card("Approval requests", str(len(approval_requests())), "two-person rule for CA operations", "/ai", "info"),
    ])
    flow = """<div class="flow">
<div class="node root">Root CA<br><small>offline, no network</small></div><div class="arrow">signs</div>
<div class="node">Issuing CA 1<br><small>2 approvals per operation</small></div><div class="arrow">signs</div>
<div class="leaves"><div class="node leaf">Web server<br><small>portal · doctor · upload</small></div>
<div class="node leaf">Branch devices<br><small>mTLS uploads</small></div>
<div class="node leaf">Pathologists<br><small>signed PDF reports</small></div>
<div class="node leaf">Timestamp authority<br><small>trusted signing time</small></div></div></div>"""
    return f"""<p class="lead">What this lab protects: the patient portal, the branch uploads and the laboratory
reports of the fictional Dhrubotara Diagnostics, against <b>wrongly issued certificates</b>, <b>expired or revoked
certificates</b>, <b>protocol downgrade</b> and <b>AI-driven impersonation</b>. Everything below is read live from
the lab.</p><div class="cards">{cards}</div><h2>Chain of trust</h2>{flow}
<h2>The three incidents and what answers them</h2>{table(["Incident (scenario)", "What the lab does now", "Shown by"], [
        ["2025: portal certificate expired, portal down for a day", "Expiry warnings 30 days ahead; CRL warning 12 h ahead", "TC-12"],
        ["Early 2026: an edited report reached an employer", "Every report signed by its pathologist and timestamped; a verify page says GREEN / RED / AMBER", "TC-13, TC-14"],
        ["2026: a cloned 'MD' voice asked for the certificate files", "No key can be exported; issuance needs two signed approvals; alerts", "TC-05, TC-15"]])}"""


def ca_page() -> str:
    crl = crl_info()
    serial_cn = {c["serial"].lstrip("0"): c["cn"] for c in certificates()}
    out = ""
    for label, f in (("Root CA (offline)", "root-ca.pem"), ("Issuing CA 1 (online, CA container)", "issuing-ca.pem")):
        out += f"<h2>{E(label)}</h2>" + table(["", ""], [[k, v] for k, v in cert_facts(load_cert(f"{PUB}/certs/{f}"))])
    if "error" in crl:
        out += f'<h2>Revocation list</h2><p>{badge("STALE")} CRL not readable ({E(crl["error"])})</p>'
    else:
        out += (f'<h2>Revocation list (CRL) {badge("fresh" if crl["fresh"] else "STALE")}</h2>'
                + table(["", ""], [["CRL number", crl["number"]], ["Last update", crl["last"]],
                                   ["Next update", crl["next"] + f' ({crl["hours_left"]} h left)'],
                                   ["Rule", "Uploads are refused if this passes without a re-signed CRL (fail-closed on a stale CRL, D-05)"]])
                + table(["Serial", "Certificate", "Revoked at", "Reason"],
                        [[e["serial"], serial_cn.get(e["serial"].lstrip("0"), "?"), e["date"], e["reason"]] for e in crl["entries"]]))
    return out + "<h2>Tests</h2>" + tests_for(["TC-23", "TC-25", "TC-26", "TC-27", "TC-11"])


def certs_page() -> str:
    rows = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["expires"]),
             E(str(c["days"]) if c["status"] == "VALID" else "-"), E(c["reason"] or "-"), f'<code>{E(c["serial"][:12])}…</code>']
            for c in sorted(certificates(), key=lambda c: (kind(c), c["cn"]))]
    rep = E(read(f"{CA}/expiry-report.txt", "not exported yet"))
    return (table(["Name", "Type", "Status", "Expires", "Days left", "Revocation reason", "Serial"], rows, raw=True)
            + f"<h2>Expiry check (same report the CA's hourly monitor prints)</h2><pre>{rep}</pre>"
            + "<h2>Tests</h2>" + tests_for(["TC-12", "TC-04", "TC-16"]))


def branches_page() -> str:
    rows = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["expires"]), E(c["reason"] or "-")]
            for c in certificates() if c["cn"].startswith("BR-")]
    return ("""<p class="lead">Each branch upload PC holds its <b>own</b> certificate (no shared password). nginx accepts
an upload only if the certificate chains to the lab root, is a branch-client certificate, is not expired and is not
on the CRL. A refused upload is logged and nothing is stored.</p>"""
            + table(["Device", "Type", "Status", "Expires", "Reason"], rows, raw=True)
            + "<h2>Tests (missing, untrusted, expired, revoked, wrong-type, valid)</h2>"
            + tests_for(["TC-06", "TC-07", "TC-08", "TC-11", "TC-16", "TC-19", "TC-21", "REV-"]))


def reports_page() -> str:
    try:
        names = sorted(n for n in os.listdir(f"{REP}/signed") if n.endswith(".pdf"))
    except OSError:
        names = []
    signers = [[E(c["cn"]), E(kind(c)), badge(c["status"]), E(c["reason"] or "-")]
               for c in certificates() if c["cn"].startswith(("PATH-", "TSA-"))]
    return ("""<p class="lead">Each report is signed by the pathologist who approved it (PAdES) and timestamped by the
lab's timestamp authority. A doctor or employer checks a forwarded report at
<code>https://doctor.dhrubotara.test/verify</code> (inside the lab: open it in the doctor's PC at
<code>http://127.0.0.1:6080</code>): <b>GREEN</b> genuine, <b>RED</b> do not trust, <b>AMBER</b> cannot confirm now.</p>"""
            + "<h2>Signers</h2>" + table(["Certificate", "Type", "Status", "Reason"], signers, raw=True)
            + "<h2>Signed reports in the lab</h2>" + table(["File"], [[n] for n in names])
            + "<h2>Tests</h2>" + tests_for(["TC-13", "TC-14", "TC-21 (PDF)"])
            + '<p class="muted">TC-22 (a non-technical tester follows the guide) is PENDING until a tester session is run.</p>')


def ai_page() -> str:
    reqs = approval_requests()
    rows = [[f"<code>{E(r['id'])}</code>", E(r["action"]), E(r["cn"]), E(f"{r['by']} ({r['channel']})"),
             E(", ".join(r["roles"]) or "none") + f" <small>of {E(str(r['needed']))} needed</small>", badge(r["status"])]
            for r in reqs]
    alerts = [[E(a.get("ts", "")), badge("FAIL") + " " + E(a.get("alert", "")), E(a.get("action", a.get("requested_action", ""))),
               E(a.get("requested_by", "")), E(a.get("valid_approvals", a.get("why", "")))]
              for a in reversed(jsonl(f"{CA}/alerts.jsonl"))]
    keys = [[E(r), f"<code>{E(fp[:16])}…{E(fp[-8:])}</code>"] for r, fp in approver_keys()]
    return ("""<p class="lead">A cloned voice, a deepfake video or an AI-written e-mail can sound exactly like the managing
director. None of them can make a <b>signature with an approver's own key</b>. The issuing CA does nothing unless two
registered approvers (never the requester) have signed the exact request; one approver may only put a certificate
<b>on hold</b> (reversible). There is no operation that exports a private key.</p>"""
            + table(["Operation", "Approvals needed"], [["Issue a certificate", "2"], ["Revoke permanently", "2"],
                                                        ["Put on hold (emergency, reversible)", "1"], ["Release a hold", "2"],
                                                        ["Send / export a private key", "does not exist"]])
            + "<h2>Registered approvers (public keys only)</h2>" + table(["Role", "Public-key SHA-256"], keys, raw=True)
            + "<h2>Approval requests (role-plays RP-1..3 and the positive control)</h2>"
            + table(["Request", "Action", "Certificate", "Requested by", "Signed by", "Status"], rows, raw=True)
            + "<h2>Security alerts</h2>" + table(["Time (UTC)", "Alert", "Action", "Requested by", "Detail"], alerts, raw=True)
            + "<h2>Tests</h2>" + tests_for(["TC-05", "TC-15"]))


def tests_page() -> str:
    rows = [[f'<a href="/evidence/{E(e["id"])}">{E(e["id"])}</a>', E(e["tests"]), E(e["desc"]), E(e["date"]),
             (badge("PASS" if e["fail"] == 0 else "FAIL") + f' {e["pass"]}/{e["pass"] + e["fail"]}') if e["pass"] is not None else badge("PENDING")]
            for e in evidence()]
    return ('<p class="lead">Final passing run of each test, with its evidence ID (course spec §6). Failed or invalid '
            'earlier runs are kept and explained in the build log. Click an ID to read the log.</p>'
            + table(["Evidence", "Test IDs", "What it shows", "Date", "Result"], rows, raw=True)
            + '<p class="muted">Still pending: TC-22 (non-technical tester), the recorded video.</p>')


def requirements_page() -> str:
    return table(["ID", "Requirement", "Status"], [[r["id"], r["name"], r["status"]] for r in requirements()])


def activity_page() -> str:
    ev = [[E(x.get("ts", "")), E(x.get("action", "")), badge("PASS" if x.get("result") == "ok" else "FAIL"),
           E(x.get("cn", x.get("subject", ""))), E(x.get("request", "")), E(x.get("approved_by", ""))]
          for x in reversed(jsonl(f"{CA}/ca-events.jsonl")[-60:])]
    return ('<p class="lead">Every operation of the issuing CA, newest first, with the approval request and the '
            'approvers. Copied from the CA\'s own log; no key or passphrase is ever logged.</p>'
            + table(["Time (UTC)", "Action", "Result", "Certificate", "Request", "Approved by"], ev, raw=True))


def evidence_page(eid: str) -> str | None:
    for e in evidence():
        if e["id"] == eid:
            return (f'<p>{E(e["tests"])}: {E(e["desc"])}</p><p class="muted">evidence/raw/{E(e["file"])}</p>'
                    f'<pre>{E(read(f"{EV}/raw/{e["file"]}", "log not found"))}</pre>')
    return None


CSS = """*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#1d2433;background:#f5f7fb;line-height:1.5}
header{background:#fff;border-bottom:1px solid #e2e6ee;padding:.6rem 1.5rem;display:flex;flex-wrap:wrap;align-items:center;gap:1rem;justify-content:space-between;position:sticky;top:0}
.brand{display:flex;gap:.6rem;align-items:center}.logo{background:#1d2433;color:#fff;border-radius:8px;width:36px;height:36px;display:grid;place-items:center;font-weight:700}
nav a{color:#3b4660;text-decoration:none;margin:0 .45rem;font-size:.92rem;padding:.2rem 0}nav a.on{color:#1e5aa8;border-bottom:2px solid #1e5aa8;font-weight:600}
main{max-width:1150px;margin:0 auto;padding:1.2rem 1.5rem 3rem}h1{font-size:1.6rem;margin:.6rem 0 1rem}h2{font-size:1.1rem;margin:2rem 0 .6rem}
.lead{font-size:1.02rem;max-width:860px}.muted,small{color:#667085}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:1rem}
.card{background:#fff;border:1px solid #e2e6ee;border-left:5px solid #98a2b3;border-radius:10px;padding:1rem;text-decoration:none;color:inherit}
.card.ok{border-left-color:#1e7b3a}.card.warn{border-left-color:#b7791f}.card.bad{border-left-color:#b3261e}.card.info{border-left-color:#1e5aa8}
.ct{font-size:.85rem;color:#667085}.cv{font-size:1.8rem;font-weight:700}.cn{font-size:.85rem;color:#475467}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e6ee;border-radius:8px;margin:.4rem 0 1rem;font-size:.9rem}
th,td{text-align:left;padding:.45rem .7rem;border-bottom:1px solid #eef1f5;vertical-align:top}th{background:#f0f3f8;font-weight:600}
code{font-size:.85em;word-break:break-all}pre{background:#0f172a;color:#e2e8f0;padding:1rem;border-radius:8px;overflow:auto;font-size:.8rem;white-space:pre-wrap}
.b{display:inline-block;padding:.05rem .5rem;border-radius:99px;font-size:.78rem;font-weight:600}
.b.ok{background:#e7f6ec;color:#1e7b3a}.b.warn{background:#fff4dc;color:#8a5a00}.b.bad{background:#fdeaea;color:#b3261e}.b.info{background:#e8f0fb;color:#1e5aa8}
.flow{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}.node{background:#fff;border:2px solid #1e5aa8;border-radius:10px;padding:.6rem .9rem;text-align:center;min-width:150px}
.node.root{border-color:#1d2433;background:#1d2433;color:#fff}.node.root small{color:#cbd5e1}.arrow{color:#667085;font-size:.85rem}.arrow::after{content:" \\2192"}
.leaves{display:grid;grid-template-columns:repeat(2,minmax(160px,1fr));gap:.5rem}.node.leaf{border-color:#98a2b3}
footer{text-align:center;color:#667085;font-size:.8rem;padding:1rem}a{color:#1e5aa8}"""

ROUTES = {"/": ("Lab overview", home), "/ca": ("CA hierarchy", ca_page), "/certificates": ("Certificates", certs_page),
          "/branches": ("Branches & mutual TLS", branches_page), "/reports": ("Signed reports", reports_page),
          "/ai": ("AI-impersonation defence", ai_page), "/tests": ("Tests & evidence", tests_page),
          "/requirements": ("Requirements R1-R18 and extensions", requirements_page), "/activity": ("CA activity", activity_page)}


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-dashboard"
    sys_version = ""

    def send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802  (only GET exists: the dashboard cannot change anything)
        path = self.path.split("?", 1)[0]
        if path == "/style.css":
            return self.send(200, CSS, "text/css; charset=utf-8")
        if path in ROUTES:
            title, fn = ROUTES[path]
            try:
                return self.send(200, page(path, title, fn()))
            except Exception as e:  # noqa: BLE001  (show the problem, never a blank page)
                return self.send(500, page(path, title, f"<p>Could not read lab data: {E(type(e).__name__)}: {E(str(e))}</p>"))
        m = re.fullmatch(r"/evidence/(E-\d{2,3})", path)
        if m and (body := evidence_page(m.group(1))) is not None:
            return self.send(200, page("/tests", f"Evidence {m.group(1)}", body))
        self.send(404, page("", "Not found", '<p><a href="/">Back to the overview</a></p>'))

    def log_message(self, fmt: str, *args) -> None:  # keep container logs short
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
