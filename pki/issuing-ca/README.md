# Online issuing CA

**Status: not created yet (Phase 2).**

- Runs in the `issuing-ca` container on the internal `ho-net` network. It has no listening service and is operated with `docker compose exec`.
- It issues server, branch-client and document-signing certificates using the profiles in `../profiles/`.
  Each issuance requires two signed approvals (decision D-09).
- It keeps the OpenSSL CA database (`index.txt`, `serial`, `crlnumber`) and an issuance/revocation event log in the volume `issuing-ca-state`.
- It publishes its certificate and CRL to the `pki-public` volume, which nginx serves at `http://ca.dhrubotara.test/`.
- This folder holds documentation only. **No key, certificate or CA database file is committed here.**
