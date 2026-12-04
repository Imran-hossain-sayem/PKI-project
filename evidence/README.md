# Evidence

Label every screenshot and log extract **E-01, E-02, …** (course spec §6) and index it here.

## Rules
- **Never** capture private keys, passphrases, PKCS#12 contents or approval private keys.
- Certificates are recorded as `openssl x509 -noout -subject -issuer -serial -dates -fingerprint -sha256 -ext …` output, not raw key files.
- Logs are sanitized before they're committed: synthetic data only, no unnecessary identifiers.
- Raw captures go in `evidence/raw/` (git-ignored) until they've been reviewed and sanitized.
- Only add an entry after the test has actually been run.

## Index

| Evidence ID | Test ID | Date captured | Captured by | File | Description |
|---|---|---|---|---|---|
| *(none yet)* | | | | | |
