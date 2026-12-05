#!/usr/bin/env bash
# =====================================================================
# Revoke ONE leaf certificate and publish a new CRL (run by a STUDENT; asks for the ISSUING passphrase twice:
# once to record the revocation in the CA database, once to sign the new CRL)
#
#   docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --cn BR-02 --reason keyCompromise
#   docker compose exec issuing-ca bash /pki/scripts/revoke-cert.sh --serial 3D2781E7... --reason superseded
#
#   --cn      revoke the newest VALID certificate issued to this name (BR-02, portal.dhrubotara.test, PATH-01 ...)
#   --serial  revoke exactly this serial (hex, as printed by issue-cert.sh)
#   --reason  keyCompromise | affiliationChanged | superseded | cessationOfOperation | unspecified
#             (certificate policy section 6: compromise, device lost/retired, role change, replacement, end of use)
#
# Only certificates issued by this CA and still valid in its database can be revoked; CA certificates
# cannot (the issuing CA is revoked only on the ROOT CRL, at a root ceremony).
# After the CRL is published, nginx picks it up automatically (nginx/bin/crl-watch.sh, D-19):
# new connections with the revoked certificate are refused. The time is measured in TC-11.
# =====================================================================
source /pki/scripts/lib.sh

cn="" serial="" reason=""
while [ $# -gt 0 ]; do
  case "$1" in
    --cn)     cn="$2"; shift 2 ;;
    --serial) serial="$(printf '%s' "$2" | tr 'a-f' 'A-F' | tr -d ':')"; shift 2 ;;
    --reason) reason="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done

case "$reason" in
  keyCompromise|affiliationChanged|superseded|cessationOfOperation|unspecified) ;;
  *) die "--reason must be one of keyCompromise, affiliationChanged, superseded, cessationOfOperation, unspecified" ;;
esac
{ [ -n "$cn" ] && [ -z "$serial" ]; } || { [ -z "$cn" ] && [ -n "$serial" ]; } || die "give exactly one of --cn or --serial."
[ -s "$ISSUING_DIR/certs/issuing-ca.cert.pem" ] || die "issuing CA not installed yet."

db="$ISSUING_DIR/index.txt"
# index.txt columns (tab separated): status, notAfter, revocationDate, serial, file, subject
if [ -n "$cn" ]; then
  # newest valid entry for this CN (entries are appended in issue order)
  serial="$(awk -F'\t' -v cn="$cn" '$1=="V" && $6 ~ ("/CN=" cn "$") {s=$4} END{print s}' "$db")"
  [ -n "$serial" ] || { log_event revoke refused cn="$cn" reason="no valid certificate for this name"; die "no VALID certificate issued to CN=$cn."; }
fi
[[ "$serial" =~ ^[0-9A-F]+$ ]] || die "serial '$serial' is not hexadecimal."
status="$(awk -F'\t' -v s="$serial" '$4==s {print $1}' "$db")"
case "$status" in
  V) ;;
  R) log_event revoke refused serial="$serial" reason="already revoked"; die "serial $serial is already revoked." ;;
  *) log_event revoke refused serial="$serial" reason="not issued by this CA"; die "serial $serial was not issued by this CA (or is expired in its database)." ;;
esac
cert="$ISSUING_DIR/newcerts/$serial.pem"
[ -s "$cert" ] || die "the CA's copy of $serial ($cert) is missing."
openssl x509 -in "$cert" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' && die "refusing to revoke a CA certificate here."

say "Certificate to revoke (reason: $reason):"
openssl x509 -in "$cert" -noout -subject -serial -enddate | sed 's/^/    /'
info "SHA-256: $(cert_fp "$cert")"
need_tty
confirm_yes "This cannot be undone: every new connection with this certificate will be refused."

say "Recording the revocation in the CA database. Enter the ISSUING passphrase."
with_retries openssl ca -config "$PROFILES/issuing-ca.cnf" -revoke "$cert" -crl_reason "$reason"
[ "$(awk -F'\t' -v s="$serial" '$4==s {print $1}' "$db")" = R ] || die "the CA database does not show $serial as revoked."
log_event revoke ok serial="$serial" subject="$(openssl x509 -in "$cert" -noout -subject -nameopt compat | cut -d= -f2-)" \
  reason="$reason" sha256="$(cert_fp "$cert")"

say "Signing and publishing the new CRL (second passphrase prompt)."
bash /pki/scripts/gen-crl.sh
openssl crl -in "$ISSUING_DIR/crl/issuing-ca.crl.pem" -noout -text | grep -q "Serial Number: $serial" \
  || die "the new CRL does not list $serial. Investigate before relying on it."
say "Revoked $serial ($reason) and published it on the CRL."
info "nginx reloads the CRL within about 10 seconds; check: docker compose exec nginx tail -n 3 /var/log/nginx/crl-reload.jsonl"
