# Test plan and results (Template A7)

> **Observed** and **Evidence** stay `PENDING` until a team member runs the test and saves the output.
> Evidence IDs (E-xx) are indexed in `../evidence/README.md`. "Script" is where the repeatable command lives.
> Threat IDs (T-xx) will be assigned when the risk register (A3) is written. Until then the threat is described in words.

| ID | Req. | Threat | Test | Expected | Observed | Evidence | Script | Phase |
|---|---|---|---|---|---|---|---|---|
| TC-01 | R4, R5 | Impersonation of the portal | Connect to `portal.dhrubotara.test` trusting only the lab root; verify the chain server → issuing → root | Handshake OK; `Verify return code: 0`; full chain served | PENDING | PENDING | `tests/certificate/` | 3 |
| TC-02 | R4, R5 | Interception with an untrusted certificate | Serve a cert from a separate "rogue" CA (tester) and connect with the lab trust store | Client rejects: unable to get local issuer | PENDING | PENDING | `tests/certificate/` | 3 |
| TC-03 | R5 | Hostname mismatch | Connect to `wrong.dhrubotara.test` with hostname verification on | Rejected: hostname not in SAN | PENDING | PENDING | `tests/tls/` | 3 |
| TC-04 | R4 | Wrong-type certificate (client cert used as server) | Serve the BR-01 client cert as a TLS server cert; client verifies purpose | Rejected: unsupported certificate purpose | PENDING | PENDING | `tests/certificate/` | 2–3 |
| TC-05 | R4, R13 | Wrongly issued certificate | Submit an issuance request with only one approval | Refused; alert event logged | PENDING | PENDING | `tests/ai-social-engineering/` | 7 |
| TC-06 | R6 | Unauthenticated upload | Upload with no client certificate | Rejected; reason logged; stored count unchanged | PENDING | PENDING | `tests/mtls/` | 4 |
| TC-07 | R6 | Rogue branch device | Upload with a client cert from the rogue CA | Rejected; logged; count unchanged | PENDING | PENDING | `tests/mtls/` | 4 |
| TC-08 | R6, R7 | Expired certificate still accepted | Upload with an expired BR client cert | Rejected (certificate has expired); logged; count unchanged | PENDING | PENDING | `tests/mtls/` | 4–5 |
| TC-09 | R5 | Protocol downgrade | Offer only TLS 1.0, then only TLS 1.1 | Handshake refused | PENDING | PENDING | `tests/tls/` | 3 |
| TC-10 | R5 | Weak cipher suite | Offer only weak suites (e.g. non-AEAD CBC, RSA key exchange, 3DES) on TLS 1.2 | Handshake refused | PENDING | PENDING | `tests/tls/` | 3 |
| TC-11 | R6, R7 | Revoked certificate still accepted | Revoke BR-02, publish CRL, retry upload; time the gap | Rejected (certificate revoked) within the stated propagation time; logged; count unchanged | PENDING | PENDING | `tests/revocation/` | 5 |
| TC-12 | R7 | Silent expiry (2025 outage) | Issue a short-lived cert; run the expiry checker | Warning raised and logged at the threshold | PENDING | PENDING | `pki/scripts/check-expiry.sh` | 5 |
| TC-13 | R8 | Forged / edited report | Verify a genuine signed PDF, then an edited copy | Genuine: valid; edited: integrity failure | PENDING | PENDING | `tests/pdf/` | 6 |
| TC-14 | R7, R8 | Report signed with a compromised key | Revoke a pathologist signing cert; validate a report it signed | Flagged as revoked / not trusted | PENDING | PENDING | `tests/pdf/` | 6 |
| TC-15 | R13 | AI-impersonated urgent request | Written role-play: an "MD" demands a cert, a revocation or key files urgently, without a second approval | Blocked; alert raised; no key export path exists | PENDING | PENDING | `tests/ai-social-engineering/` | 7 |
| TC-16 | R4, R6 | Wrong-type certificate | Upload using a server or signing cert as the client cert | Rejected (unsupported purpose); logged; count unchanged | PENDING | PENDING | `tests/mtls/` | 4 |
| TC-17 | R5 | SSL stripping | Request `http://portal…`; inspect HTTPS headers | 301 to HTTPS; `Strict-Transport-Security` present | PENDING | PENDING | `tests/tls/` | 3 |
| TC-18 | R5 | Downgrade (policy-wide) | TLS scanner (testssl.sh) from the tester against each vhost | Nothing below TLS 1.2; only policy suites offered | PENDING | PENDING | `tests/tls/` | 3 |
| TC-19 | R6 | (legitimate use) | BR-01 uploads a synthetic registration with a valid cert | Accepted; stored once; logged with branch identity | PENDING | PENDING | `tests/mtls/` | 4 |
| TC-20 | R9 | Key leakage via repository | Secret scan of the repo and `.gitignore` check on sample key files | No private key or secret tracked; samples ignored | PENDING | PENDING | `scripts/` | 2 |
| TC-21 | R7 | Revocation status unavailable | Make the CRL stale or unavailable; retry upload and PDF validation | Matches the D-05 decision (upload fail-closed on stale CRL; PDF "status unknown" shown) | PENDING | PENDING | `tests/revocation/` | 5 |
| TC-22 | R8 | Doctors can't tell genuine from forged | A non-technical tester follows the doctor guide on a genuine and an edited report | Tester reaches the correct verdict for both | PENDING | PENDING | `docs/doctor-verification-guide.md` | 6 |
| TC-23 | R4, R9 | Root CA key exposure | Check the root CA container is not running, has no network interface, and its key isn't in any other volume | Not running; `lo` only; key found only in `root-ca-state` | PENDING | PENDING | `tests/certificate/` | 2 |
| TC-24 | Lab (course spec §6, §14) | Lab escape / testing outside the lab | Isolation checks ISO-01 to ISO-11 | All ISO checks pass; no host ports; no egress route | PENDING | PENDING | `tests/network/test-isolation.sh` | 1 |
