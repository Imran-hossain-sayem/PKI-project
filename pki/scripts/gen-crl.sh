#!/usr/bin/env bash
# =====================================================================
# Sign and publish a new issuing-CA CRL (run by a STUDENT; asks for the ISSUING passphrase)
#
#   docker compose exec issuing-ca bash /pki/scripts/gen-crl.sh
#
# The CRL is valid for 48 h (D-04). It must be re-signed before nextUpdate; after that
# nginx refuses uploads (fail-closed on a stale CRL, D-05, TC-21).
# =====================================================================
source /pki/scripts/lib.sh
need_tty
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."

say "Signing a new issuing-CA CRL (nextUpdate in 48 h). Enter the ISSUING passphrase."
new="$ISSUING_DIR/crl/issuing-ca.crl.pem.new"
openssl ca -config "$PROFILES/issuing-ca.cnf" -gencrl -out "$new"
openssl crl -in "$new" -CAfile "$ISSUING_DIR/certs/ca-chain.pem" -noout 2>&1 | grep -q 'verify OK' \
  || { rm -f "$new"; die "new CRL does not verify."; }
mv -f "$new" "$ISSUING_DIR/crl/issuing-ca.crl.pem"

num="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -crlnumber | cut -d= -f2)"
next="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -nextupdate | cut -d= -f2)"
revoked="$(openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -text | grep -c 'Serial Number:' || true)"
log_event crl_published ok crl_number="$num" next_update="$next" revoked_count="$revoked"

bash /pki/scripts/publish.sh
say "CRL $num published: $revoked revoked certificate(s); nextUpdate $next"
