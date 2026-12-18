# 0.2.0 · Signed policy review

- A standalone [review command](cmd/policyreview) evaluates the enforced grants of two live, signed revisions with one trust root.
- Release automation can block new grants by default while retaining a redacted summary. Count removals separately to assess availability.
- The wire format, serving image entry point, trust configuration and Helm resources remain compatible. The review binary belongs on the release host.
- Before connecting the gate to promotion, rehearse the [local removal](examples/review.sh) and an expansion using disposable keys.
