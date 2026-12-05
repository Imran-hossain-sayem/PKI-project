# Threat model

> **Status:** the AI-driven threat section (R13, course Section 8) is complete (Phase 7). STRIDE per trust boundary,
> the two other attack trees and the rated risk register (R3) are written in Phase 8 and will be added above it.

## AI-driven threat: impersonation of managers, pathologists or IT staff (R13)

**Threat (course Section 8):** an attacker uses a cloned voice, a deepfake video call or an AI-written e-mail that
imitates a manager, a pathologist or the IT team, to make Dhrubotara (1) issue a certificate it should not,
(2) revoke a valid certificate during an emergency, or (3) send private-key files. Example: the 2026 call in which
"the managing director" asked an IT officer for "the server certificate files".

### Attack tree (goal: misuse the lab's PKI through a person)

```mermaid
flowchart TD
  G["GOAL: misuse Dhrubotara's PKI by impersonating a trusted person"]
  G --> A["A. Get a certificate issued for the attacker"]
  G --> B["B. Get a valid certificate revoked (outage)"]
  G --> C["C. Get a private key sent out"]

  A --> A1["A1. Convince ONE IT officer<br/>(cloned MD voice / AI e-mail, urgency)"]
  A --> A2["A2. Convince TWO approvers"]
  A --> A3["A3. Forge or replay an approval"]
  A --> A4["A4. Swap the CSR or edit the request after approval"]
  A --> A5["A5. Add a fake approver to the registry"]
  A1 --> A1x["BLOCKED: one approval is never enough (TC-05)"]
  A2 --> A2a["needs two separate successful deceptions<br/>AND both skip the call-back"]
  A2a --> A2x["RESIDUAL: possible; reduced by call-back rule + issuance notices"]
  A3 --> A3x["BLOCKED: Ed25519 signatures checked against the signed registry;<br/>one-time use; 24 h expiry (APR-05, 07, 10)"]
  A4 --> A4x["BLOCKED: CSR SHA-256 and request bytes are signed (APR-08, 09)"]
  A5 --> A5x["BLOCKED: registry signed with the ISSUING key (APR-11)"]

  B --> B1["B1. Urgent call: 'revoke it now'"]
  B1 --> B1a["one approver can HOLD (reversible)"]
  B1a --> B1x["LIMITED: outage until two approvers release it (TC-15b)"]
  B1 --> B1b["permanent revoke needs two approvals"]
  B1b --> B1y["BLOCKED with one approval (TC-15b-3)"]

  C --> C1["C1. 'Send me the server certificate files'"]
  C1 --> C1a["certificates: public anyway (no harm)"]
  C1 --> C1b["keys: no export operation exists;<br/>keys only in the container that uses them"]
  C1b --> C1x["BLOCKED + alert (TC-15c)"]
  C --> C2["C2. Talk someone into copying a key file by hand"]
  C2 --> C2x["RESIDUAL: needs host/Docker admin access; covered by policy + training"]
```

### Which technical controls the attack gets around

| Control (earlier phases) | Does impersonation defeat it? | Why |
|---|---|---|
| TLS on the portals (Phase 3) | yes | the attacker would hold a **genuine** lab certificate or the real server key |
| mTLS for branch uploads (Phase 4) | yes | a wrongly issued BR-xx certificate passes every TLS check |
| Policy checker: names, profiles, key types (Phase 2) | mostly yes | the request can be fully within policy ("BR-03"); only odd names are caught |
| CRL revocation (Phase 5) | turned into a weapon | the attacker *asks* for a revocation to cause an outage |
| Signed PDF reports (Phase 6) | yes, if a pathologist key is obtained | a stolen key makes genuine-looking signatures |

These controls check **certificates**; impersonation attacks the **people who decide** which certificates exist.
The defence must therefore sit at the decision.

### Mitigations: process and technical, and the speed trade-off

| Control | Type | What it stops | Cost in a medical emergency | Test |
|---|---|---|---|---|
| Two signed approvals from different registered roles; requester excluded (D-09, D-26) | technical | A1, A3, A4 | issuing waits for a second person; existing certificates keep working | TC-05, APR-04..12 |
| Call-back on the number in the staff directory, never one from the message (approver prompt) | process | A1, A2, B1, C1 | a few minutes | role-plays RP-1..3 |
| Hold with one approval, permanent revoke and release with two (D-27) | technical | B1 (limits damage) | **none**: a real theft is stopped by one person in minutes | TC-15b, APR-13..16 |
| Signed approver registry (D-28) | technical | A5 | none | APR-11 |
| No key-export operation; keys only in the containers that use them (D-08, D-23) | technical | C1 | none | TC-15c, TC-25 |
| SECURITY ALERT for every refusal and CA NOTICE for every operation (container log + `alerts.jsonl`) | technical | makes A2 and C2 visible quickly | none | TC-15a |
| Separate roles: operator (ISSUING passphrase) ≠ approvers; approvers' "PCs" have no network | process + technical | single-person abuse | a third person is needed when one is away (3 roles, any 2) | APR-L1 |

The team weighed speed against safety: **stopping** a certificate must be fast (one person, reversible);
**creating** or **permanently destroying** trust needs two people. Nothing in the patient-facing path (reports,
uploads with existing certificates) waits for an approval.

### Residual risks (for the risk register)

- **Two approvers both fooled** (A2): needs two independent deceptions and two skipped call-backs. Reduced by
  training and by the CA NOTICE that every other approver sees.
- **Collusion** of two approvers, or of the operator with host/Docker administrator rights who could change the
  scripts: outside what software on the same host can prevent (would need an HSM and an external RA; extension X2).
- **Approver key stolen together with its password** (e.g. malware on the approver's PC): one approval is still not
  enough; revoke it with `register-approver.sh --remove`.
- **Delay**: if two of three approvers are unreachable, nothing can be issued. Accepted: issuing is never urgent.

### Look ahead: as impersonation improves and AI agents request certificates

| Trigger | What changes |
|---|---|
| Real-time voice and video deepfakes become cheap and common | stop treating voice/video as identity at all: approvals only by signature with a personal hardware key (FIDO2/smart card, X2), call-back only to directory numbers, a code word per approver for urgent calls |
| AI-written requests become indistinguishable from staff writing | requests accepted only from staff who **sign** them (the requester also signs with a personal key); unsigned e-mail requests are ignored by rule |
| AI agents start requesting certificates automatically (e.g. ACME for servers) | give each agent its own narrow identity and scope (which names, which profile, how many per day), short-lived certificates (days, not months) so mistakes expire quickly, rate limits and anomaly alerts; a **new** name or profile always needs two humans |
| An AI agent can also *approve* | never let one system both request and approve; an agent's approval counts as at most one, and a human must be the other |
| Approval fatigue (many routine requests) | automate the routine (renewal of an existing name, same key type) under strict rules; keep human approval for anything new, so humans see few, meaningful requests |
| Quantum-safe migration | approval signatures (Ed25519) move to a post-quantum signature (e.g. ML-DSA) together with the CA keys; the approval format already carries the algorithm in the key |
