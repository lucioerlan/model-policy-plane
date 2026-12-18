#!/bin/sh
# Local rehearsal only. Never grant a deployment reviewer the signing seed.
set -eu
umask 077
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
jq --arg begin "$(date -u -d '1 minute ago' '+%FT%TZ')" \
   --arg end "$(date -u -d '2 hours' '+%FT%TZ')" \
   '.starts=$begin | .expires=$end | .revision=2 | .canary_percent=100' \
   examples/bundle.json >"$scratch/input.json"
go run ./cmd/policyctl -seed .local/signer.seed -in "$scratch/input.json" >"$scratch/proposed"
go run ./cmd/policyreview -audience inference -public-key .local/trust/public.hex \
  -before .local/bundle/signed.json -after "$scratch/proposed"
