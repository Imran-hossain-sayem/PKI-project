#!/usr/bin/env bash
# =====================================================================
# Issue ONE leaf certificate from a validated CSR (run by a STUDENT; asks for the ISSUING passphrase)
#
#   docker compose exec issuing-ca bash /pki/scripts/issue-cert.sh \
#       --profile server --csr /ca/issuing/requests/portal.csr.pem \
#       --cn portal.dhrubotara.test --san portal.dhrubotara.test --san doctor.dhrubotara.test
#
#   --profile  server | branch-client | doc-signing
#   --days     optional, at most the profile maximum (90 / 180 / 365)
#
# Controls, in order (certificate policy, "Issuance rules"):
#   1. policy-check.sh: profile, naming rule, SAN allow-list, CSR signature, ECDSA P-256/P-384
#   2. the CA certificate must outlive the new certificate
#   3. the SUBJECT and EXTENSIONS come from this script and the profile, never from the CSR
#      (openssl ca -subj, copy_extensions = none)
#   4. OpenSSL asks for the passphrase and for y/y confirmation (a human decision)
# Every refusal and every issuance is written to /ca/issuing/log/ca-events.jsonl.
#
# Phase 7 (R13, D-09) adds the two-signed-approvals gate in front of step 4.
# =====================================================================
source /pki/scripts/lib.sh

profile="" csr="" cn="" days=""
sans=()
args=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) profile="$2"; shift 2 ;;
    --csr)     csr="$2"; shift 2 ;;
    --cn)      cn="$2"; shift 2 ;;
    --san)     sans+=("$2"); shift 2 ;;
    --days)    days="$2"; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done

ca_cert="$ISSUING_DIR/certs/issuing-ca.cert.pem"
[ -s "$ca_cert" ] || die "issuing CA not installed yet."

# ---- 1. policy -------------------------------------------------------
if ! decision="$(bash /pki/scripts/policy-check.sh "${args[@]}")"; then
  log_event issue refused profile="$profile" cn="$cn" reason="${decision#REFUSED: }"
  die "$decision"
fi
info "$decision"
case "$profile" in
  server)        section=server_cert;        ou="Head Office Services";  : "${days:=90}"  ;;
  branch-client) section=branch_client_cert; ou="Branch Upload Devices"; : "${days:=180}" ;;
  doc-signing)   section=doc_signing_cert;   ou="Pathology";             : "${days:=365}" ;;
esac

# ---- 2. CA lifetime --------------------------------------------------
if ! openssl x509 -in "$ca_cert" -noout -checkend $((days * 86400)) >/dev/null; then
  log_event issue refused profile="$profile" cn="$cn" reason="issuing CA expires before the requested certificate"
  die "the issuing CA expires within $days days. Renew the issuing CA first."
fi

need_tty

# ---- 3. build the per-request config (validated SANs only) ----------
tmpdir="$(mktemp -d "$ISSUING_DIR/tmp/issue.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT
cnf="$tmpdir/issue.cnf"
cat "$PROFILES/issuing-ca.cnf" > "$cnf"
printf '\n[ san_names ]\n' >> "$cnf"
if [ "${#sans[@]}" -eq 0 ]; then
  printf 'DNS.1 = unused.dhrubotara.test\n' >> "$cnf"   # section must exist; not referenced by this profile
else
  i=1; for s in "${sans[@]}"; do printf 'DNS.%d = %s\n' "$i" "$s" >> "$cnf"; i=$((i+1)); done
fi

subj="$SUBJ_PREFIX/OU=$ou/CN=$cn"
say "Issuing: profile=$profile  subject=$subj  days=$days"
info "Enter the ISSUING passphrase, then answer y and y."

# ---- 4. sign ---------------------------------------------------------
openssl ca -config "$cnf" -extensions "$section" -days "$days" -notext \
  -subj "$subj" -in "$csr" -out "$tmpdir/cert.pem"

openssl verify -CAfile "$ISSUING_DIR/certs/ca-chain.pem" "$tmpdir/cert.pem" >/dev/null \
  || die "issued certificate does not verify against the CA chain."
serial="$(openssl x509 -in "$tmpdir/cert.pem" -noout -serial | cut -d= -f2)"
fp="$(cert_fp "$tmpdir/cert.pem")"
out="$ISSUING_DIR/issued/${cn}.${serial}.cert.pem"
install -m 0644 "$tmpdir/cert.pem" "$out"
install -m 0644 "$tmpdir/cert.pem" "$ISSUING_DIR/issued/${cn}.cert.pem"     # "latest" for this name

log_event issue ok profile="$profile" cn="$cn" serial="$serial" sha256="$fp" days="$days" \
  sans="${sans[*]:-}" not_after="$(openssl x509 -in "$out" -noout -enddate | cut -d= -f2)"

say "Issued:"
openssl x509 -in "$out" -noout -subject -serial -enddate -ext subjectAltName,extendedKeyUsage 2>/dev/null | sed 's/^/    /'
info "SHA-256: $fp"
info "File:    $out"
