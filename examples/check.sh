#!/bin/sh
set -eu
case "${1:-tool}" in
  model) tuple=0 ;;
  tool) tuple=1 ;;
  *) echo "Expected model or tool" >&2; exit 2 ;;
esac
body=$(jq -c ".stable[$tuple] | del(.subject)" examples/bundle.json)
response=$(curl --silent --show-error --fail --max-time 2 \
  --cacert .local/trust/client-ca.crt --key .local/router.key --cert .local/router.crt \
  -H 'Content-Type: application/json' --data "$body" https://127.0.0.1:8443/v1/authorize)
printf '%s\n' "$response" >&2
printf '%s\n' "$response" | jq -e -s 'length == 1 and .[0].allow == true' >/dev/null
