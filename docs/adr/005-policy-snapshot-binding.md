# ADR 005: bind approval requests to a validated policy snapshot

## Decision

A new freeze request records a SHA-256 fingerprint of the gateway's entire validated startup policy. The request, binding and initial audit event commit in one SQLite write transaction. The canonical input has contract `gateway-policy-snapshot-v1`, the version label and every parsed action rule, including scope, risk, approver scope and approval TTL. JSON keys are sorted and separators are fixed. Whitespace and source key order do not change the fingerprint. Any rule or version-label change does.

Approve and execute admission require the stored fingerprint to equal the active snapshot. Check this after tenant/scope authorization, under `BEGIN IMMEDIATE`, before changing state or claiming a lease. A version label alone is insufficient because an operator can edit a file without updating its label. Hashing all rules is deliberately conservative, so changing a read rule also invalidates pending mutation authority.

The binding is server-owned. It is not a tool argument, a human assertion of approval, or a token claim. The model cannot select or replace it. The fingerprint identifies contents, not their author or review history. It is not a signature, deployment attestation, policy distribution mechanism or protection against a database administrator.

## Outcomes

- Mismatch returns `approval_policy_changed`. No request-state or lease change and no upstream call occur. The correlated denial event records both fingerprints with the active version label.
- A request without a binding returns `approval_policy_binding_missing`. Do not infer its contents from the old version label or backfill today's policy as historical provenance.
- Idempotent request replay returns the same request without changing its binding. A new key creates a new request under the active policy and still requires independent human approval.
- An authorized human may reject a still-pending mismatched or unbound request. Existing expiry and transition rules still apply. The active policy's approver scope remains required.
- Status and audit reads remain available with their ordinary authorization. An authorized replay of an already `executed` request still returns `already_executed` without upstream I/O.
- An `executing` request with an unknown upstream outcome cannot resume under different policy contents. It stays `executing`; a denial must not be presented as evidence that the upstream effect did not happen. Restoring the exact reviewed snapshot allows idempotent recovery. Otherwise the operator must reconcile externally. There is no automated override, rebinding or reconciliation command.

## Upgrade and operational limits

The additive `approval_policy_bindings` table has no backfill. Stop all old MCP and operator processes before upgrading. An old binary does not enforce this check and can still create unbound requests. Legacy pending requests can be rejected and replaced after review. Legacy approved/executing requests require external reconciliation because their original contents cannot be proven from their labels. Never create a replacement for an unknown-outcome request without checking the existing upstream effect.

This is admission control against the current process's immutable startup snapshot, not global policy revocation. Editing a file does not update a running gateway. Stop old workers before policy rollout, especially those that have already admitted an upstream call. A call in flight can finish under its original snapshot, and this feature does not cancel it or fence its upstream effect. The durable execution lease and upstream idempotency contract from ADR 004 remain required. No execution deadline or PostgreSQL support is added.

## Evidence

`tests/test_policy_binding.py` covers version and same-label rule edits, canonical layout independence, binding persistence, replay without rebinding, fresh requests, authorized rejection/reads, completed replay, unknown-outcome recovery, unbound legacy states, atomic audit rollback, duplicate binding rejection, authorization ordering, existing-lease preservation and real operator subprocesses with a throwaway JWT issuer. The existing real MCP/operator demo remains a happy-path transport check. All data and upstream effects are synthetic.
