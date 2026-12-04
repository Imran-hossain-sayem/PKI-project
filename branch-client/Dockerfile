# Lab client image, used by branch-01, branch-02 and tester.
# These containers sit only on wan-net and can reach nothing except nginx.
# Phase 2 installs the lab root CA as an explicit trust anchor (curl/openssl --cacert),
# Phase 3 adds testssl.sh to the tester, and Phase 4 adds the upload client.
FROM alpine:3.22

# nmap + nmap-scripts: ssl-enum-ciphers TLS scan for TC-18 (testssl.sh is not packaged for Alpine).
RUN apk add --no-cache bash curl openssl python3 bind-tools iproute2 jq nmap nmap-scripts \
 && mkdir -p /branch /tester /lab/trust

WORKDIR /work
