# Design decisions

> **Part A** lists decisions **proposed in Phase 0 and awaiting the team's approval.**
> Once approved, each trade-off becomes a formal A4 record in Part B with its linked test.
> Tests listed here are planned; none has been run.

## Part A: decisions needing approval before or during Phase 1

| ID | Decision | Options | Recommendation and reason | Needs your input? |
|---|---|---|---|---|
| D-01 | Lab platform | (a) **Docker Desktop, WSL 2** · (b) VirtualBox VMs · (c) Hyper-V (not on Windows 11 Home) | **(a).** Lighter on 7.8 GB RAM, reproducible with one `docker-compose.yml`, and gives a true no-network root container. Install with `--installation-dir` and `--wsl-default-data-root` on **E:**, because C: has 2.2 GB free. Cap WSL at about 4 GB RAM | **Yes: you must install Docker** (commands in the Phase 0 summary) |
| D-02 | Repo layout and Git | (a) **this folder is the repo root** · (b) nested `dhrubotara-pki-project/` | **(a)** and run `git init` locally, with no remote and no commits until you ask. That lets us test `.gitignore` (TC-20) before any key exists | Yes (approve `git init`) |
| D-03 | Algorithms | (a) **ECDSA**: P-384/SHA-384 for root and issuing, P-256/SHA-256 for leaves · (b) RSA-3072/SHA-256 throughout | **(a).** Matches NIST SP 800-57 strength guidance, gives small fast handshakes, and is supported by nginx, OpenSSL and pyHanko. RSA is unnecessary because the old PC won't connect directly (D-06) | Default OK? |
| D-04 | Validity periods | Lab-scaled values | Root **5 y** · issuing **2 y** · server **90 d** · branch client **180 d** · document-signing **1 y** · CRL `nextUpdate` **48 h**, re-published on every revocation and hourly. Short server lifetime addresses the 2025 expiry incident only together with expiry warnings and a scripted renewal | Default OK? |
| D-05 | Revocation and failure behavior | CRL · OCSP · both; fail-open · fail-closed | **CRL (core)**, OCSP only if X6 is chosen. **Upload endpoint: fail-closed on a *stale* CRL** (nginx refuses when the CRL is past `nextUpdate`). Branch link loss doesn't affect this, because the CRL is checked at head office and the branch queues locally. **PDF verification: embed revocation info at signing time (LTV); a verifier without fresh status gets an explicit "status unknown, call the lab" result, never a silent pass.** Emergency-report availability is protected because report delivery doesn't depend on branch links | Default OK? |
| D-06 | Old branch PC (TLS 1.0 only) | (a) re-enable TLS 1.0 globally ✗ · (b) separate legacy endpoint · (c) **branch-side TLS gateway**: the old PC talks only to a small modern device on the branch LAN, which holds the branch client cert and speaks TLS 1.3 mTLS upstream · (d) withdraw the PC from upload duty until replaced | **(c) designed, (d) as the operational fallback.** Head-office TLS policy is never weakened. In the lab, (c) can be an optional `stunnel` gateway container | Choose (c) or (d) for implementation |
| D-07 | PDF signing certificates | (a) **one per pathologist** · (b) one organization cert · (c) both | **(a).** It identifies who approved the result, and a single compromised key (the Eid dilemma) can be revoked without stopping every report. Cost: 12 certs to manage, which is scriptable. Each key is stored as an encrypted PKCS#12 file (software-token stand-in, limitation documented) | Default OK? |
| D-08 | Who runs key ceremonies | (a) **student runs root and issuing-CA ceremonies in their own terminal; Claude writes the scripts only** · (b) Claude runs them | **(a).** OpenSSL prompts for passphrases interactively, so they never pass through an AI tool (course spec §14). Leaf keys for services (nginx, branches) are generated inside containers without passphrases so services restart unattended, protected by `0600` permissions (documented trade-off) | **Yes** |
| D-09 | Dual approval for CA operations (R13) | (a) checkbox or second prompt ✗ (not real dual control) · (b) **signed approval records**: each approver has their own Ed25519 key; the issuing script requires two valid signatures from two *different* registered roles (requester ≠ approver) · (c) full RA software | **(b).** Real enough to demonstrate, simple to operate. Missing or duplicated approval means refused issuance plus an alert event. Approver private keys are kept out of the CA container | Default OK? |
| D-10 | Group size and extensions | 3 → 1 · 4 → 2 · 5 → 3 extensions | Recommended order by effort and value: **X4** (reuses the R13 workflow) → **X3** (OpenSSL 3.5 hybrid ML-KEM) → **X6** (strengthens D-05). Built only after the core is stable | **Yes: how many members?** |
| D-11 | Demo browser | (a) **CLI only** (`curl -v`, `openssl s_client`) from lab containers · (b) add a containerized Firefox (noVNC on `127.0.0.1` only) that trusts the lab root | **(a)** for tests; **(b)** optional for the video, because it shows the padlock and chain visually without touching your real browser | Your choice |
| D-12 | nginx → app hop | (a) **plain HTTP on internal `ho-net`** · (b) re-encrypt with internal TLS | **(a)** for simplicity, recorded as a remaining risk. Branches can't reach `ho-net` | Default OK? |

### Decision outcomes (recorded 2026-12-04)

| ID | Outcome | Decided by |
|---|---|---|
| D-01 | Docker Desktop on WSL 2, data on E: — **approved; installation pending** | Team |
| D-02 | **Approved.** `git init -b main` done 2026-12-04; no remote; no commits without team request | Team |
| D-03, D-04, D-05, D-07, D-09, D-11, D-12 | Recommended defaults **accepted (no objection raised)**. They can still be revisited before the phase that implements them | Team (by non-objection) |
| D-06 | **Option (d): the old branch PC is withdrawn from upload duty until it's replaced next year.** Branch staff upload from a supported PC. Head-office TLS policy is never weakened. Option (c), the branch gateway, stays documented as the alternative | Team |
| D-08 | **Approved.** A student runs the root and issuing CA key ceremonies in their own terminal and types the passphrases. Claude only writes the scripts | Team |
| D-10 | **Group of 5 → three extensions required** for the Excellent band. Tentative selection: **X4, X3, X6** (team to confirm before starting them, after the core is stable) | Team |

## Part B: A4 design decision records (filled in after approval and testing)

| ID | Decision | Options | Choice and reason | Remaining risk | Test |
|---|---|---|---|---|---|
| *(empty until Part A is approved and the linked tests are run)* | | | | | |
