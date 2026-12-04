# Response headers for every HTTPS virtual host (included from 20-https.conf).
# HSTS: one year, WITHOUT includeSubDomains, because ca.dhrubotara.test must stay reachable over
# plain HTTP for CRL downloads (see 10-http.conf). No `preload`: lab names are never public.
add_header Strict-Transport-Security "max-age=31536000" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "no-referrer" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'" always;
