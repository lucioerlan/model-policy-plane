#!/bin/sh
# GNU date, jq and Go. Atomic replacement on the same filesystem.
set -eu
umask 077
jq --argjson revision "${1:?revision}" --argjson percent "${2:?percentage}" \
  --arg begin "$(date -u -d '1 minute ago' '+%FT%TZ')" \
  --arg end "$(date -u -d '2 hours' '+%FT%TZ')" \
  '.starts=$begin | .expires=$end | .revision=$revision | .canary_percent=$percent' \
  examples/bundle.json >.local/unsigned.json
go run ./cmd/policyctl -seed .local/signer.seed -in .local/unsigned.json >.local/bundle/next
mv .local/bundle/next .local/bundle/signed.json
