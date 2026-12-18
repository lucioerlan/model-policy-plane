# Review changes to enforced grants before distribution

A release can grant access to a tool by increasing the canary percentage while leaving every rule unchanged. A text diff cannot tell the operator whether a particular subject is now included.

## Scope

An offline reviewer with a public key, audience and two signed envelopes needs a machine-readable gate. Reuse the authorizer's signature, expiry, revision, exact tuple and subject-bucketing logic at a single instant. Reject equal revisions, stale input, mismatched trust or invalid data. Never mutate the live store.

Enumerate the union of both snapshots' stable and candidate tuples. Count effective additions, removals and unchanged grants separately. A tuple that is denied twice does not count. Report counts by action, the two revisions and the number of distinct affected subjects. Never print a subject, tenant, tool name or payload. Apply limits to file reads. The algorithm must scale with the number of stored tuples.

## Acceptance cases

- A shadow-only grant remains absent at zero percent. A later cutover that replaces a tool with a model counts one addition and one removal, even for the same subject.
- Compare intermediate cohorts using runtime evaluation. An explicit empty candidate at full rollout revokes every stable grant.
- Reject bad signatures, different audiences, replays, expired policies and excessive input. An invalid review must not look like an empty successful diff.
- The default command fails on any expansion and emits the summary. An explicit report-only switch changes this behavior for analysis. A pure removal succeeds.
- The report covers local signed policy only. Review external OPA, identity issuance and registry changes separately.
