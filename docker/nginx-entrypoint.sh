#!/bin/sh
# nginx web server for the lab. Hybrid mode is hostname VIVEKA-WEB.
# The other modes keep their own viveka- hostnames.
# The certificate is generated at start and is never committed.
set -eu
umask 077

MODE="${MODE:-hybrid}"
if [ "$#" -ge 1 ]; then
  MODE="$1"
fi

CERT=/tmp/cert.pem
KEY=/tmp/key.pem
openssl req -x509 -newkey rsa:2048 -keyout "$KEY" -out "$CERT" -days 2 -nodes \
  -subj "/CN=web.viveka.lab" >/dev/null

# OpenSSL 3.5: ":" is one security tier (the client's first key share wins).
# "/" starts a lower tier. ssl_prefer_server_ciphers does not change this.
case "$MODE" in
  hybrid)
    CURVES="X25519MLKEM768/X25519:secp256r1"
    PROTOCOLS="TLSv1.3"
    ;;
  classical)
    CURVES="X25519:secp256r1:secp384r1"
    PROTOCOLS="TLSv1.3"
    ;;
  capable)
    CURVES="X25519:secp256r1/X25519MLKEM768"
    PROTOCOLS="TLSv1.3"
    ;;
  *)
    echo "unknown MODE: $MODE" >&2
    exit 64
    ;;
esac

cat > /tmp/nginx.conf <<EOF
worker_processes 1;
error_log /tmp/nginx.err info;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
  client_body_temp_path /tmp/client_body;
  proxy_temp_path /tmp/proxy_temp;
  fastcgi_temp_path /tmp/fastcgi_temp;
  uwsgi_temp_path /tmp/uwsgi_temp;
  scgi_temp_path /tmp/scgi_temp;
  server {
    listen 4433 ssl;
    server_name web.viveka.lab;
    ssl_certificate ${CERT};
    ssl_certificate_key ${KEY};
    ssl_protocols ${PROTOCOLS};
    ssl_ecdh_curve ${CURVES};
    location / { }
  }
}
EOF

exec nginx -c /tmp/nginx.conf -g "daemon off;"
