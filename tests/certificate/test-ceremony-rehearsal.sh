#!/usr/bin/env bash
# =====================================================================
# Ceremony rehearsal (Phase 2, BEFORE the real key ceremony)
#
# Runs the REAL ceremony scripts (pki/scripts/*.sh) end to end, in the real order,
# so that a script bug is found here and not halfway through the students' ceremony.
#
# How it avoids passphrases entirely: a shim placed first on PATH removes the
# `-aes-256-cbc` flag from `openssl genpkey`, so the THROWAWAY rehearsal keys are created
# unencrypted and OpenSSL never asks for a passphrase. Nobody types or chooses one.
# Everything else (prompts, fingerprint confirmation, y/n signing questions) is real,
# driven through a pseudo-terminal (`script`).
#
# Safety: disposable container, --network none, read-only root filesystem, NO Docker
# volumes; all CA material lives on a tmpfs and disappears when the container exits.
#
#   REH-01..12  ceremony steps and refusal paths
#
# Usage (Git Bash, project root):  bash tests/certificate/test-ceremony-rehearsal.sh
# =====================================================================
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

HOSTDIR="$(pwd -W 2>/dev/null || pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p evidence/raw
OUT="evidence/raw/REH-ceremony-rehearsal-${TS}.log"

docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /ca:rw,mode=700 --tmpfs /tmp:rw,exec \
  --mount "type=bind,source=${HOSTDIR}/pki/profiles,target=/pki/profiles,readonly" \
  --mount "type=bind,source=${HOSTDIR}/pki/scripts,target=/pki/scripts,readonly" \
  dhrubotara-lab/pki-tools:local bash -s <<'INNER' > "$OUT" 2>&1
set -uo pipefail
PASS=0; FAIL=0
pass() { echo "RESULT PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "RESULT FAIL  $1"; FAIL=$((FAIL+1)); }
echo "Ceremony rehearsal  $(date -u +%Y-%m-%dT%H:%M:%SZ)  $(openssl version)  net: $(ls /sys/class/net | tr '\n' ' ')"

# --- rehearsal-only shim: no key encryption, therefore no passphrase prompts --------
mkdir -p /tmp/shim /tmp/w
cat > /tmp/shim/openssl <<'S'
#!/bin/bash
a=(); for x in "$@"; do [ "$x" = "-aes-256-cbc" ] || a+=("$x"); done
exec /usr/bin/openssl "${a[@]}"
S
chmod 755 /tmp/shim/openssl
export PATH="/tmp/shim:$PATH" CA_OPERATOR="rehearsal"

# step <name> <typed input> <script and args...>  -> runs it on a pseudo-terminal
step() { local n="$1" in="$2"; shift 2
  echo; echo "######## $n: $*"
  printf '%b' "$in" | script -qefc "$*" /dev/null; }
fp8() { printf '%s' "$1" | tr -d ':' | tr 'a-f' 'A-F' | tail -c 8; }
pubfp() { openssl req -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
S=/pki/scripts

# REH-01 root init
step REH-01 'yes\n' bash $S/root-init.sh   # lowercase on purpose: confirm_yes is case-insensitive
[ -s /ca/root/certs/root-ca.cert.pem ] && [ -s /ca/transfer/from-root/root-ca.cert.pem ] && [ -s /ca/transfer/from-root/root-ca.crl.pem ] \
  && [ "$(stat -c %a /ca/root/private)" = 700 ] && [ "$(stat -c %a /ca/root/private/root-ca.key.pem)" = 400 ] \
  && pass "REH-01 root-init: root cert + CRL created, private/ 700, key 400, public copies in transfer" || fail "REH-01 root-init"

# REH-02 root-init refuses to overwrite
step REH-02 'YES\n' bash $S/root-init.sh && fail "REH-02 root-init ran twice" || pass "REH-02 root-init refuses to overwrite an existing root"

# REH-02b resume: key exists but the certificate step never completed (e.g. mistyped passphrase)
keyhash="$(sha256sum /ca/root/private/root-ca.key.pem | cut -d' ' -f1)"
rm -f /ca/root/certs/root-ca.cert.pem
step REH-02b 'yes\n' bash $S/root-init.sh
[ -s /ca/root/certs/root-ca.cert.pem ] && [ "$(sha256sum /ca/root/private/root-ca.key.pem | cut -d' ' -f1)" = "$keyhash" ] \
  && cmp -s /ca/root/certs/root-ca.cert.pem /ca/transfer/from-root/root-ca.cert.pem \
  && pass "REH-02b root-init resumes after an interrupted run: same key kept, certificate created" || fail "REH-02b resume"

# REH-03 issuing init
step REH-03 'YES\n' bash $S/issuing-init.sh
[ -s /ca/transfer/to-root/issuing-ca.csr.pem ] && [ "$(stat -c %a /ca/issuing/private/issuing-ca.key.pem)" = 400 ] \
  && pass "REH-03 issuing-init: key 400, CSR in transfer" || fail "REH-03 issuing-init"

# REH-04 root refuses to sign when the typed fingerprint is wrong
step REH-04 '00000000\n' bash $S/root-sign-issuing.sh && fail "REH-04 signed despite wrong fingerprint" \
  || { [ ! -e /ca/root/certs/issuing-ca.cert.pem ] && pass "REH-04 wrong CSR fingerprint typed: root refuses, nothing signed" || fail "REH-04 cert exists"; }

# REH-05 root signs with the correct fingerprint
step REH-05 "$(fp8 "$(pubfp /ca/transfer/to-root/issuing-ca.csr.pem)")\ny\ny\n" bash $S/root-sign-issuing.sh
[ -s /ca/transfer/from-root/issuing-ca.cert.pem ] && pass "REH-05 root-sign-issuing: issuing-CA cert signed and placed in transfer" || fail "REH-05 root-sign-issuing"

# REH-06 install refuses a wrong root fingerprint
step REH-06 '00000000\n' bash $S/issuing-install.sh && fail "REH-06 installed despite wrong root fingerprint" \
  || { [ ! -e /ca/issuing/certs/issuing-ca.cert.pem ] && pass "REH-06 wrong ROOT fingerprint typed: install refused" || fail "REH-06 installed"; }

# REH-07 install with the correct root fingerprint
rootfp="$(openssl x509 -in /ca/transfer/from-root/root-ca.cert.pem -noout -fingerprint -sha256 | cut -d= -f2)"
step REH-07 "$(fp8 "$rootfp")\n" bash $S/issuing-install.sh
[ -s /ca/public/certs/root-ca.crt ] && [ -s /ca/public/certs/ca-chain.pem ] && [ -s /ca/public/crl/root-ca.crl ] \
  && pass "REH-07 issuing-install: chain installed and published" || fail "REH-07 issuing-install"

# REH-08 first issuing CRL
step REH-08 '' bash $S/gen-crl.sh
[ -s /ca/public/crl/issuing-ca.crl ] && [ "$(grep -c 'BEGIN X509 CRL' /ca/public/crl/crl-bundle.pem)" = 2 ] \
  && pass "REH-08 gen-crl: issuing CRL published; bundle has root + issuing CRL" || fail "REH-08 gen-crl"

# REH-09 issue a server and a branch certificate (keys made in a "requester" dir, like nginx/branch would)
cd /tmp/w
/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out srv.key 2>/dev/null
/usr/bin/openssl req -new -key srv.key -subj "/CN=x" -out /ca/issuing/requests/portal.csr.pem
/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out br.key 2>/dev/null
/usr/bin/openssl req -new -key br.key -subj "/CN=x" -out /ca/issuing/requests/br-01.csr.pem
step REH-09a 'y\ny\n' bash $S/issue-cert.sh --profile server --csr /ca/issuing/requests/portal.csr.pem \
  --cn portal.dhrubotara.test --san portal.dhrubotara.test --san doctor.dhrubotara.test
step REH-09b 'y\ny\n' bash $S/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/br-01.csr.pem --cn BR-01
chain=/ca/issuing/certs/ca-chain.pem
/usr/bin/openssl verify -CAfile $chain -purpose sslserver -verify_hostname doctor.dhrubotara.test /ca/issuing/issued/portal.dhrubotara.test.cert.pem >/dev/null 2>&1 \
  && /usr/bin/openssl verify -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-01.cert.pem >/dev/null 2>&1 \
  && pass "REH-09 issue-cert: server (portal+doctor) and BR-01 client issued and verify" || fail "REH-09 issue-cert"

# REH-09c --test-expired: allowed only for reserved test identities BR-90..BR-99; result is expired
/usr/bin/openssl req -new -key br.key -subj "/CN=x" -out /ca/issuing/requests/br-90.csr.pem
step REH-09c 'y\ny\n' bash $S/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/br-90.csr.pem --cn BR-90 --test-expired
e90="$(/usr/bin/openssl verify -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-90.cert.pem 2>&1)"
grep -q 'certificate has expired' <<<"$e90" \
  && /usr/bin/openssl verify -no_check_time -CAfile $chain -purpose sslclient /ca/issuing/issued/BR-90.cert.pem >/dev/null 2>&1 \
  && jq -e 'select(.action=="issue" and .result=="ok" and .cn=="BR-90" and .test_expired=="yes")' /ca/issuing/log/ca-events.jsonl >/dev/null \
  && pass "REH-09c --test-expired BR-90: issued already expired, valid in every other respect, logged test_expired=yes" || fail "REH-09c test-expired: $e90"
step REH-09d 'y\ny\n' bash $S/issue-cert.sh --profile branch-client --csr /ca/issuing/requests/br-01.csr.pem --cn BR-02 --test-expired \
  && fail "REH-09d --test-expired accepted for a real branch id" \
  || { [ ! -e /ca/issuing/issued/BR-02.cert.pem ] && pass "REH-09d --test-expired refused for real branch id BR-02; nothing issued" || fail "REH-09d BR-02 issued"; }

# REH-10 refused request is logged and never reaches the CA key
step REH-10 'y\ny\n' bash $S/issue-cert.sh --profile server --csr /ca/issuing/requests/portal.csr.pem \
  --cn wrong.dhrubotara.test --san wrong.dhrubotara.test && fail "REH-10 out-of-policy request issued" \
  || { jq -e 'select(.action=="issue" and .result=="refused")' /ca/issuing/log/ca-events.jsonl >/dev/null \
       && pass "REH-10 out-of-policy SAN refused before signing; refusal logged" || fail "REH-10 refusal not logged"; }

# REH-11 root CRL ceremony + import on publish
before="$(/usr/bin/openssl crl -in /ca/public/crl/root-ca.crl.pem -noout -crlnumber)"
step REH-11a '' bash $S/root-gen-crl.sh
step REH-11b '' bash $S/publish.sh
after="$(/usr/bin/openssl crl -in /ca/public/crl/root-ca.crl.pem -noout -crlnumber)"
[ "$before" != "$after" ] && pass "REH-11 new root CRL carried by transfer volume and published ($before -> $after)" || fail "REH-11 root CRL not imported"

# REH-12 hygiene: no private key in transfer/public, permissions, event log
echo; echo "######## REH-12 hygiene"
leaks="$(grep -rlE -- '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----' /ca/transfer /ca/public 2>/dev/null || true)"
badperm="$(find /ca/public -type f ! -perm 644; find /ca/public -type d ! -perm 755)"
jq -e . /ca/issuing/log/ca-events.jsonl >/dev/null 2>&1; logok=$?
echo "event log actions: $(jq -r '.action+":"+.result' /ca/issuing/log/ca-events.jsonl | tr '\n' ' ')"
[ -z "$leaks" ] && [ -z "$badperm" ] && [ $logok -eq 0 ] \
  && pass "REH-12 no private key in transfer/public; public files 644/dirs 755; event log is valid JSON Lines" \
  || fail "REH-12 hygiene leaks='$leaks' badperm='$badperm' logok=$logok"

echo; echo "SUMMARY  pass=$PASS  fail=$FAIL"
[ "$FAIL" -eq 0 ]
INNER
rc=$?
grep -E '^(RESULT|SUMMARY|event log)' "$OUT" | sed 's/^RESULT //'
echo "full transcript: $OUT"
exit "$rc"
