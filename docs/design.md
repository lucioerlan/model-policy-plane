# Trust and rollout design

## Enforcement boundary

A signed grant protects a single invocation. The authorizer has no model credentials, access to prompts or ability to execute tools. Place it before quota reservation and provider dispatch. Only the gateway should have permission to contact the actual upstreams.

1. Authenticate the caller, resolve tenant membership and check ownership of the requested resource. An object authorization service such as OpenFGA can perform this step.
2. Resolve the requested alias to an immutable deployment, region and approved operation. Restrict tool names and validate arguments separately. An agent proposal alone cannot establish permission.
3. Determine classification using trusted source metadata and the output of the redaction pipeline. A detector such as Presidio can assist with discovery. A negative detection alone is insufficient to establish public status. Reject unknown or conflicting classifications at the gateway.
4. Send only the exact tuple over mTLS. Require status 200, one valid response and an affirmative boolean. Keep the revision and decision ID for correlation. Use a local deadline and a bounded queue.
5. Execute the exact resolved operation with the same input. Check each subsequent tool invocation, retry, region change or fallback model separately. If a stream already started, end it on failure and report the interruption.

A compromised gateway could misrepresent a classification or ignore a decision. Isolate destination credentials, enforce egress controls at that gateway and restrict what each workload identity may claim. This component authenticates the workload. End-user authentication, prompt classification, resource ownership and in-flight cancellation remain gateway responsibilities.

## Signed snapshots

The [offline CLI](../cmd/policyctl/main.go) signs the ASCII string `model-policy-plane/v1`, one zero byte and the original UTF-8 JSON payload with Ed25519. The outer JSON object contains standard base64 strings `payload` and `signature`. Formatting changes to the payload require a new signature. Keep the entire envelope below 1 MiB and allow headroom for Kubernetes object metadata.

A [store](../internal/policy/policy.go) validates the signature, deployment audience, window, revision and exact grant schema. Duplicate keys, duplicate grants within a set, unknown fields, nulls and deep nesting fail validation. Each subject URI has the form `spiffe://example.org/ns/inference/sa/router`. Use a dedicated certificate authority with tightly controlled URI issuance. This is a certificate naming convention. The process does not implement the SPIFFE Workload API.

Actions are `model.invoke` and `tool.call`. Classes are `public`, `internal` and `personal`. Each is distinct. A public grant does not imply authorization for internal data. Tenant, target and region are lowercase identifiers of up to 63 characters with digits and hyphens allowed after the first letter.

The service indexes rules in immutable maps. An atomic pointer swap publishes an entire revision to readers. Concurrent writers retry the swap only if their revision still exceeds the observed revision. Identical payloads can be projected repeatedly. A different payload with the same revision is rejected on an already initialized replica. Use a single writer for each audience, since independent cold replicas cannot detect conflicting signatures at the same revision.

## Managing a rollout

| Change | Expected behavior |
| --- | --- |
| Candidate omitted | Evaluate stable only |
| Candidate present, percentage 0 | Count disagreements and enforce stable |
| Percentage 1–99 | Hash the certificate URI into one of 100 buckets |
| Percentage 100 | Enforce candidate for all subjects |
| Explicit empty candidate and 100 | Deny every tuple |
| Rejected reload | Retain the previously validated snapshot until its own expiry |

The cohort is the first four bytes of SHA-256 of the subject URI interpreted as a big-endian integer, modulo 100. A cohort covers all tenants served by that identity. A deployment sharing one certificate identity will move together. Compare absolute decision counts and disagreements before expanding access. The difference counter compares the two signed policies before OPA. Use separate identities for independent canaries.

```mermaid
sequenceDiagram
    participant G as Gateway
    participant A as Authorizer
    participant O as OPA
    participant R as Reload worker
    G->>A: Check tuple
    A->>A: Evaluate revision 40
    A->>O: Ask for additional approval
    R->>A: Install revision 41
    O-->>A: Approved
    A-->>G: 503 superseded, allow false
```

After a potentially slow gate call, the handler rechecks the snapshot and certificate validity. A change following that final check can still race dispatch. Existing calls may continue. Use an independent emergency stop at the gateway for immediate containment.

## Consistency and privacy

A valid window lasts at most 24 hours and excludes the end instant. All replicas need reliable clocks. The in-memory high-water mark is lost on restart. Maintain an independently controlled minimum revision with `-floor`. Tighten it after verifying convergence. File projection and polling do not provide cluster-wide atomic activation.

Metrics use fixed outcome values. Logs contain the revision, decision ID, reason, cohort and outcome. No tenant, subject, target, text, tool argument or certificate is logged by the decision handler. Protect the gateway's correlation records separately. Stdout does not guarantee durable audit delivery. Use a trusted collector and restricted retention where required.
