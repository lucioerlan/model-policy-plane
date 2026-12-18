# Model Policy Plane

A gateway can be allowed to call a model and still lack permission to execute a tool the model selects. This service makes those decisions separately. Each decision binds a verified workload to a tenant, action, destination, data classification and region.

[Trust and rollout design](docs/design.md) · [Deployment and incidents](docs/operations.md) · [Helm chart](chart) · [Alert rules](deploy/alerts.yml)

```mermaid
flowchart LR
    S[Offline signer] -->|Ed25519 envelope| B[Projected bundle]
    B -->|Verify and index| A[Authorizer replicas]
    G[Inference gateway] -->|mTLS and metadata| A
    A -->|Optional additional check| O[Local OPA]
    O --> A
    A -->|Decision and revision| G
    G -->|Authorized invocation| M[Model or tool]
    P[Prometheus] -->|Private port| A
```

## A change worth rehearsing

A team needs to suspend a read tool while its inventory data is being reclassified. The model should keep working. The [example bundle](examples/bundle.json) grants both operations in the stable policy and only the model in the candidate.

Use a disposable checkout on Linux with Go 1.25+, OpenSSL 3, GNU date, curl and jq. The bootstrap script creates new local keys under `.local` and refuses to reuse an existing directory. Keep these identities on the development machine.

```sh
sh examples/bootstrap.sh
sh examples/review.sh
go run ./cmd/authorizer -dir .local -audience inference
```

The [review step](examples/review.sh) signs a temporary proposal and compares it against revision 1. The serving process keeps revision 1. This is the expected summary for the example.

```json
{
  "from": 1,
  "to": 2,
  "model_invoke": { "added": 0, "removed": 0, "retained": 1 },
  "tool_call": { "added": 0, "removed": 1, "retained": 0 },
  "changed_subjects": 1
}
```

The two rule arrays are unchanged. Moving the canary to 100% removes the inventory grant from the router. A [review gate](docs/operations.md#review-a-signed-update) can stop the inverse change before the bundle reaches a pod.

In a second terminal, send both decisions and inspect the shadow counter.

```sh
sh examples/check.sh model
sh examples/check.sh tool
curl -fsS http://127.0.0.1:9090/metrics
sh examples/publish.sh 2 100
```

Wait for `mpp_policy_revision 2` on the metrics endpoint, then repeat both checks. The tool command should exit with a nonzero status. The decision endpoint returns HTTP 200 for either policy outcome. The caller must check the `allow` field. To restore the original grants, publish a higher revision with `sh examples/publish.sh 3 0`.

| Revision | Model | Inventory tool | Reason |
| --- | --- | --- | --- |
| 1 | Allow | Allow | Compare both policies, enforce stable |
| 2 | Allow | Deny | Enforce candidate for every subject |
| 3 | Allow | Allow | Restore stable at a new revision |
| After expiration | Unavailable | Unavailable | Reject calls until a fresh bundle arrives |

## Calling the API

Send `POST /v1/authorize` with mutual TLS, `Content-Type: application/json` and a body of at most 2,048 bytes.

```json
{
  "tenant": "north",
  "action": "tool.call",
  "target": "inventory-read",
  "region": "sa-east-1",
  "class": "public"
}
```

The client certificate supplies the subject. The response contains a boolean `allow`, numeric `revision` and random `decision_id`. Invalid metadata returns 400. Missing workload identity returns 403 after a successful handshake. Unavailable policy, overload and gate failures return 503. Treat any transport, parsing or status error as a denial.

The gateway resolves each target against a trusted destination registry and obtains classifications from its data pipeline. It should keep user text, tool arguments and model responses out of this API. [Integration requirements](docs/design.md#enforcement-boundary) describe redaction, retries and fallback routing.

## Engineering checks

```sh
go test -race ./...
go vet ./...
helm lint ./chart --strict
helm template plane ./chart --set opa.enabled=true
promtool check rules deploy/alerts.yml
```

The [policy tests](internal/policy/policy_test.go) cover competing updates, trust, tuple isolation and expiry. [Handler tests](internal/api/api_test.go) cover audit minimization and a policy change during an external check. The walkthrough uses an actual TLS listener. These checks leave traffic capacity, certificate operations and cluster network enforcement for validation in the target environment.
