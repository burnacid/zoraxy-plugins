#!/bin/sh
# Generates test certificates (idempotent).
#   runtime/config/conf/certs/test.pem|key : server cert for *.test hosts (Zoraxy store)
#   runtime/pki/ext-ca.*                   : an "external" client CA
#   runtime/pki/ext-client.*               : client cert signed by ext-ca
#   runtime/pki/rogue-*                    : self-made CA + client the gateway must reject
set -eu
cd "$(dirname "$0")"
CERTS=runtime/config/conf/certs
PKI=runtime/pki
mkdir -p "$CERTS" "$PKI"

if [ ! -f "$CERTS/test.pem" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=app.test" \
    -addext "subjectAltName=DNS:app.test,DNS:open.test,DNS:hard.test,DNS:ext.test" \
    -keyout "$CERTS/test.key" -out "$CERTS/test.pem" 2>/dev/null
fi

mkca() { # name
  [ -f "$PKI/$1.pem" ] && return 0
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=$1" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -keyout "$PKI/$1.key" -out "$PKI/$1.pem" 2>/dev/null
}
mkclient() { # ca name
  [ -f "$PKI/$2.pem" ] && return 0
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2/OU=ops" \
    -keyout "$PKI/$2.key" -out "$PKI/$2.csr" 2>/dev/null
  printf "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\n" > "$PKI/$2.ext"
  openssl x509 -req -in "$PKI/$2.csr" -CA "$PKI/$1.pem" -CAkey "$PKI/$1.key" -CAcreateserial \
    -days 30 -extfile "$PKI/$2.ext" -out "$PKI/$2.pem" 2>/dev/null
  rm -f "$PKI/$2.csr" "$PKI/$2.ext"
}
mkca ext-ca
mkclient ext-ca ext-client
mkca rogue-ca
mkclient rogue-ca rogue-client
chmod -R a+rX runtime
echo "certificates ready"
