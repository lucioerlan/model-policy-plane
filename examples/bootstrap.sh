#!/bin/sh
# Create a disposable loopback identity and one short-lived signed snapshot.
set -eu
umask 077
mkdir .local
mkdir .local/trust .local/tls .local/bundle
(
  cd .local
  openssl req -newkey rsa:3072 -nodes -x509 -sha256 -days 1 \
    -subj '/CN=Local demo root' -keyout ca.key -out trust/client-ca.crt \
    -addext 'basicConstraints=critical,CA:TRUE'
  issue() {
    name="$1"
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" \
      -keyout "$name.key" -out "$name.csr"
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$2" "$3" >ext
    openssl x509 -req -in "$name.csr" -CA trust/client-ca.crt -CAkey ca.key \
      -CAcreateserial -days 1 -sha256 -extfile ext -out "$name.crt"
  }
  issue server serverAuth IP:127.0.0.1
  issue router clientAuth URI:spiffe://example.org/ns/inference/sa/router
  mv server.crt tls/tls.crt
  mv server.key tls/tls.key
  rm ext ca.key
)
go run ./cmd/policyctl -generate -seed .local/signer.seed >.local/trust/public.hex
sh examples/publish.sh 1 0
