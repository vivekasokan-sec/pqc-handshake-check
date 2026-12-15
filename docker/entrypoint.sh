#!/bin/sh
# Ephemeral lab certificate. Generated at start, never committed.
set -eu
umask 077

MODE="${MODE:-classical-only}"
if [ "$#" -ge 1 ]; then
  MODE="$1"
fi

CERT=/tmp/cert.pem
KEY=/tmp/key.pem
openssl req -x509 -newkey rsa:2048 -keyout "$KEY" -out "$CERT" -days 2 -nodes \
  -subj "/CN=openssl.viveka.lab" >/dev/null

# OpenSSL 3.5 treats a colon-separated -groups list as one security tuple and,
# by default, accepts the client's first key share in that tuple. -serverpref
# makes the list order the selection order, which is what the mode names mean.
common="-accept 0.0.0.0:4433 -cert ${CERT} -key ${KEY} -quiet -ign_eof -www -serverpref"

case "$MODE" in
  hybrid-only)
    exec openssl s_server $common -groups X25519MLKEM768
    ;;
  hybrid-preferred)
    exec openssl s_server $common -groups X25519MLKEM768:X25519:secp256r1
    ;;
  classical-preferred)
    exec openssl s_server $common -groups X25519:secp256r1:X25519MLKEM768
    ;;
  classical-only)
    exec openssl s_server $common -groups X25519:secp256r1:secp384r1
    ;;
  tls12-only)
    exec openssl s_server $common -groups X25519:secp256r1 -tls1_2
    ;;
  *)
    echo "unknown MODE: $MODE" >&2
    exit 64
    ;;
esac
