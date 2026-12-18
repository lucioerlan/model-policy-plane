# Deployment and incident response

## Trust prerequisites

Build the [image](../Dockerfile) in your own registry. The chart defaults to a placeholder. Supply a reviewed immutable image reference. The production signer belongs outside the cluster. The signing seed and private certificate authority keys must never enter the container build context or a ConfigMap.

Create these objects in the target namespace with your secret and configuration delivery tools.

| Object | Contents | Reload behavior |
| --- | --- | --- |
| Secret `authorizer-tls` | `tls.crt` and `tls.key` for the Service DNS name | Restart |
| ConfigMap `authorizer-trust` | Hex Ed25519 public key in `public.hex`, workload roots in `client-ca.crt` | Restart |
| ConfigMap `authorizer-policy` | Signed envelope in `signed.json` | Directory mount polled every 10 seconds |
| Optional ConfigMap `authorizer-rego` | [guard.rego](../examples/guard.rego) or reviewed equivalent | Restart |

Separate permissions for publishing bundles from modifying trust anchors, workload specs, Rego and minimum revisions. The public key needs integrity protection. A valid signature does not encrypt the grant list. Restrict reads on the projected policy as well.

```sh
helm upgrade --install plane ./chart --namespace authorization \
  --set-string image="$IMAGE_DIGEST_REF" --set audience=inference \
  --set floor=12 --set opa.enabled=true --wait --timeout 5m
kubectl -n authorization rollout status deploy/plane
```

Use a current bundle at revision 12 or later for this example. Replace all local bootstrap certificates. Give the gateway a client-auth certificate with exactly one URI SAN and a separate trust bundle for validating the server DNS name. The app requires TLS 1.3. Terminating TLS in a shared proxy changes the identity seen by the authorizer.

## Networking and capacity

The gateway pods in namespace `inference` require the label `policy-client=true` and connect to `https://plane.authorization.svc:8443`. Scrapers in `monitoring` require `policy-monitor=true` and reach port 9090. Keep the admin port private. Use a CNI enforcing NetworkPolicy, review any additive allow policies and check probe reachability in your cluster. The authorizer needs no outbound network connections beyond pod loopback.

Optional OPA binds its policy API to loopback. An affirmative result is required after the signed policy grants access. Unavailable, oversized, unexpected or undefined gate responses fail closed. Health checks do not establish that every rule is correct. Include a synthetic allow and deny pair using a dedicated identity in deployment verification.

A replica admits up to 128 simultaneous handlers. The OPA client allows 64 connections and a 200 ms request budget. Tune upstream concurrency and deadlines against measurements. Plan for handshake and audit I/O costs. Handler slots exclude TLS handshakes. The HPA requires a working resource metrics API. The disruption budget covers voluntary disruptions only.

## Operational signals

Scrape each replica separately at `/metrics` using a unique job per deployment. Import [Prometheus rules](../deploy/alerts.yml). Monitor target absence independently since missing samples cannot satisfy threshold rules. Readiness follows snapshot validity. Liveness stays positive during a policy outage so an expired bundle can recover without restarting the pod.

| Incident | Triage and recovery |
| --- | --- |
| Revision skew | Compare each replica with the approved envelope. Inspect volume projection and clocks. Block sensitive routes during convergence if mixed decisions are unacceptable. |
| Rejected reloads | Check projection size, signer, audience, window and floor. Issue a fresh higher revision. Keep the last valid snapshot in service only within its window. |
| Expired or absent snapshot | Restore a valid signed bundle. Confirm TTL and readiness on every pod before admitting traffic. |
| Gate errors | Check sidecar readiness and the boolean result of `data.plane.allow`. Roll back to a reviewed Rego configuration and restart the deployment. |
| Unintended access | Pause the route at the gateway, issue a higher revision revoking access, verify every pod, raise the floor and inspect correlated decisions. |
| Signing key exposure | Pause traffic, replace the trust anchor and issue a higher revision under a new signer. Roll replicas and verify the old signer is rejected before reopening. |

For planned key rotation, deploy a separate release with new trust and bundle objects, verify it, then switch gateway routing and retire the old release. Each process trusts a single signer. Rotate short-lived TLS certificates with controlled restarts. Coordinate root changes with the gateway fleet.

## Review a signed update

Build the standalone reviewer on the release host. Keep the signing seed offline. Supply two **signed** envelopes and a public key obtained from the deployment trust configuration. Pin the base artifact to the revision currently serving and compare the proposed artifact that will actually ship. Record its checksum in the release manifest.

```sh
go build -o ./policyreview ./cmd/policyreview
./policyreview -public-key trust/public.hex -audience inference -floor 41 \
  -before releases/41/signed.json -after releases/42/signed.json
```

| Exit | Output | Action |
| --- | --- | --- |
| 0 | JSON counts | No new effective grants, unless report-only mode was explicitly requested |
| 1 | JSON counts | New effective grants require review. Stop automatic promotion |
| 2 | Diagnostic on stderr | Check trust, revision, validity window, file bounds and arguments |

Use a compiled binary when branching on the exit code. The Go runner can wrap nonzero exits. `-report-only` permits expansion for inspection. Any failed execution, absent summary or unverifiable artifact must block unattended rollout.

The [comparison contract](specs/review.md) uses one clock reading and the same cohort selection as the running authorizer. Both envelopes must be live at that instant. Review again once a future bundle becomes valid. Increasing the rollout percentage can activate dormant grants. Removing a restrictive candidate can reactivate stable grants. The gate counts additions and revocations separately, even when the total number of grants stays constant.

Review the signed source diff privately to identify the precise changes. This aggregate report deliberately omits individual identities and resources. Inspect changes to OPA, certificate issuance, the target registry and classification separately. A passing review cannot attest to the state of running pods. Verify revision convergence and expiry after publication.
