"""Synthetic policy changes cannot silently reuse pending or approved authority."""

from __future__ import annotations

import json
import sqlite3
import time
from importlib.resources import files

import pytest
from test_approvals import (
    AGENT,
    APPROVE,
    HUMAN,
    Clock,
    TimeoutAfterApply,
    cli,
    issuer,  # noqa: F401 - shared throwaway JWT issuer fixture
    request,
)

from mcp_policy_gateway.models import Principal
from mcp_policy_gateway.policy import PolicyEngine, load_policy
from mcp_policy_gateway.service import GatewayService
from mcp_policy_gateway.store import ApprovalState, ApprovalStore, SyntheticFreezeUpstream


def policy_data():
    return json.loads(files("mcp_policy_gateway").joinpath("policy-v2.json").read_text())


def policy(tmp_path, edit=None, *, pretty=False):
    data = policy_data()
    if edit:
        edit(data)
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data, sort_keys=pretty, indent=2 if pretty else None))
    return PolicyEngine(load_policy(path))


def service(db, snapshot=None, upstream=None, clock=None):
    return GatewayService(
        policy=snapshot, store=ApprovalStore(db),
        upstream=upstream if upstream is not None else SyntheticFreezeUpstream(db),
        clock=clock if clock is not None else Clock(),
    )


def changed_ttl(data):
    data["actions"]["request_account_freeze"]["approval_ttl_seconds"] = 600


def approve(gateway, request_id):
    return gateway.decide_freeze(HUMAN, request_id, approve=True, note="synthetic check")


@pytest.mark.parametrize("edit", [
    lambda d: d.update(version="different-label"),
    changed_ttl,
    lambda d: d["actions"]["get_case"].update(scope="gateway:case.new"),
    lambda d: d["actions"]["request_account_freeze"].update(scope="gateway:request.new"),
])
@pytest.mark.parametrize("stage", ["requested", "approved"])
def test_changed_snapshot_denies_approval_and_execution(tmp_path, edit, stage):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    if stage == "approved":
        assert approve(original, request_id)["ok"]
    restarted = service(db, policy(tmp_path, edit))
    result = (
        approve(restarted, request_id) if stage == "requested"
        else restarted.execute_freeze(HUMAN, request_id)
    )
    assert (result["ok"], result["reason"]) == (False, "approval_policy_changed")
    assert restarted.store.get(request_id).state.value == stage
    assert restarted.store.execution_lease(request_id) is None
    assert restarted.upstream.apply_calls(request_id) == 0
    event = restarted.audit_log(request_id)[-1]
    assert event["reason"] == "approval_policy_changed"
    assert event["metadata"]["request_policy_fingerprint"] == original.policy.fingerprint
    assert event["metadata"]["active_policy_fingerprint"] == restarted.policy.fingerprint
    assert event["metadata"]["request_policy_fingerprint"] != (
        event["metadata"]["active_policy_fingerprint"]
    )


def test_fingerprint_ignores_json_layout_and_survives_restart(tmp_path):
    db = tmp_path / "state.db"
    original = service(db, policy(tmp_path))
    request_id = request(original)["request_id"]
    canonical = original.policy.fingerprint
    assert len(canonical) == 64
    int(canonical, 16)
    original.store.close()
    restarted = service(db, policy(tmp_path, pretty=True))
    assert restarted.policy.fingerprint == canonical
    assert restarted.store.policy_fingerprint(request_id) == canonical
    assert approve(restarted, request_id)["ok"]
    assert restarted.execute_freeze(HUMAN, request_id)["reason"] == "executed"


def test_request_replay_never_rebinds_to_changed_policy(tmp_path):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    changed = service(db, policy(tmp_path, changed_ttl))
    replay = request(changed)
    assert (replay["request_id"], replay["replayed"]) == (request_id, True)
    assert changed.store.policy_fingerprint(request_id) == original.policy.fingerprint
    assert approve(changed, request_id)["reason"] == "approval_policy_changed"
    # A new request under the reviewed new policy can be approved normally.
    new_id = request(changed, key="fresh-policy-request")["request_id"]
    assert changed.store.policy_fingerprint(new_id) == changed.policy.fingerprint
    assert approve(changed, new_id)["ok"]
    assert changed.execute_freeze(HUMAN, new_id)["reason"] == "executed"


def test_changed_policy_keeps_rejection_status_and_audit_available(tmp_path):
    db = tmp_path / "state.db"
    request_id = request(service(db))["request_id"]
    changed = service(db, policy(tmp_path, changed_ttl))
    reader = Principal("agent-01", "tenant_red", frozenset({"gateway:get_freeze_request"}))
    assert changed.get_freeze_request(reader, request_id)["request"]["state"] == "requested"
    assert changed.read_audit_trail(HUMAN, request_id)["ok"]
    rejected = changed.decide_freeze(HUMAN, request_id, approve=False, note="policy superseded")
    assert rejected["request"]["state"] == "rejected"
    assert changed.execute_freeze(HUMAN, request_id)["reason"] == "invalid_transition"


def test_completed_replay_under_changed_policy_never_calls_upstream(tmp_path):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    assert approve(original, request_id)["ok"]
    assert original.execute_freeze(HUMAN, request_id)["ok"]
    changed = service(db, policy(tmp_path, changed_ttl))
    assert changed.execute_freeze(HUMAN, request_id)["reason"] == "already_executed"
    assert changed.upstream.apply_calls(request_id) == 1


def test_unknown_upstream_outcome_cannot_resume_under_changed_policy(tmp_path):
    db = tmp_path / "state.db"
    original = service(db, upstream=TimeoutAfterApply(db))
    request_id = request(original)["request_id"]
    assert approve(original, request_id)["ok"]
    assert original.execute_freeze(HUMAN, request_id)["reason"] == "upstream_outcome_unknown"
    changed = service(db, policy(tmp_path, changed_ttl))
    assert changed.execute_freeze(HUMAN, request_id)["reason"] == "approval_policy_changed"
    assert changed.store.get(request_id).state is ApprovalState.EXECUTING
    assert changed.upstream.apply_calls(request_id) == 1
    assert changed.upstream.effect_count("acct_red") == 1
    # Restoring the exact reviewed snapshot permits idempotent reconciliation.
    restored = service(db)
    assert restored.execute_freeze(HUMAN, request_id)["reason"] == "executed"
    assert restored.upstream.apply_calls(request_id) == 2
    assert restored.upstream.effect_count("acct_red") == 1


@pytest.mark.parametrize("stage", ["requested", "approved", "executing"])
def test_legacy_rows_are_not_backfilled_with_invented_policy_provenance(tmp_path, stage):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    if stage != "requested":
        assert approve(original, request_id)["ok"]
    if stage == "executing":
        with original.store.transaction():
            original.store.transition(request_id, ApprovalState.APPROVED, ApprovalState.EXECUTING)
    original.store.close()
    with sqlite3.connect(db) as connection:
        connection.execute("DROP TABLE approval_policy_bindings")
    upgraded = service(db)
    assert upgraded.store.policy_fingerprint(request_id) is None
    assert request(upgraded)["request_id"] == request_id
    assert upgraded.store.policy_fingerprint(request_id) is None
    result = (
        approve(upgraded, request_id) if stage == "requested"
        else upgraded.execute_freeze(HUMAN, request_id)
    )
    assert result["reason"] == "approval_policy_binding_missing"
    assert upgraded.store.get(request_id).state.value == stage
    assert upgraded.upstream.apply_calls(request_id) == 0
    assert upgraded.read_audit_trail(HUMAN, request_id)["ok"]
    fresh = request(upgraded, key="post-upgrade")["request_id"]
    assert approve(upgraded, fresh)["ok"]


def test_request_binding_and_audit_roll_back_together(tmp_path, monkeypatch):
    db = tmp_path / "state.db"
    gateway = service(db)
    original = gateway.store.append_audit

    def fail_audit(event, recorded_at):
        raise RuntimeError("synthetic audit unavailable")

    monkeypatch.setattr(gateway.store, "append_audit", fail_audit)
    with pytest.raises(RuntimeError, match="synthetic audit unavailable"):
        request(gateway)
    with sqlite3.connect(db) as connection:
        assert connection.execute("SELECT COUNT(*) FROM approval_requests").fetchone()[0] == 0
        count = connection.execute("SELECT COUNT(*) FROM approval_policy_bindings").fetchone()[0]
        assert count == 0
    monkeypatch.setattr(gateway.store, "append_audit", original)
    request_id = request(gateway)["request_id"]
    assert gateway.store.policy_fingerprint(request_id) == gateway.policy.fingerprint


def test_authorization_precedes_policy_binding_details(tmp_path):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    assert approve(original, request_id)["ok"]
    changed = service(db, policy(tmp_path, changed_ttl))
    blue = Principal("human-blue", "tenant_blue", HUMAN.scopes)
    for principal, reason in [(AGENT, "missing_approver_scope"), (blue, "cross_tenant_access")]:
        assert approve_as(changed, principal, request_id)["reason"] == reason
        result = changed.execute_freeze(principal, request_id)
        assert result["reason"] == reason
        assert "fingerprint" not in json.dumps(result)
        assert "fingerprint" not in json.dumps(changed.audit_log(request_id)[-1]["metadata"])
    assert changed.store.execution_lease(request_id) is None


def approve_as(gateway, principal, request_id):
    return gateway.decide_freeze(principal, request_id, approve=True, note="synthetic check")


def test_changed_approver_scope_is_checked_before_snapshot_mismatch(tmp_path):
    db = tmp_path / "state.db"
    request_id = request(service(db))["request_id"]
    changed = service(db, policy(tmp_path, lambda d: d["actions"][
        "request_account_freeze"
    ].update(approver_scope="gateway:new_approver")))
    assert approve(changed, request_id)["reason"] == "missing_approver_scope"
    new_human = Principal("human-new", "tenant_red", frozenset({"gateway:new_approver"}))
    assert approve_as(changed, new_human, request_id)["reason"] == "approval_policy_changed"


def test_real_operator_process_refuses_changed_snapshot(tmp_path, issuer):  # noqa: F811
    db = tmp_path / "state.db"
    altered = policy(tmp_path, changed_ttl)
    # The actual CLI loads the default snapshot, not this request's altered snapshot.
    gateway = service(db, altered, clock=time.time)
    request_id = request(gateway)["request_id"]
    denied = cli(issuer, db, HUMAN.subject, APPROVE, "approve", request_id, "--note", "check")
    assert denied.returncode == 1, denied.stderr
    assert json.loads(denied.stdout)["reason"] == "approval_policy_changed"
    assert gateway.store.get(request_id).state is ApprovalState.REQUESTED
    assert approve(gateway, request_id)["ok"]
    denied = cli(issuer, db, HUMAN.subject, APPROVE, "execute", request_id)
    assert denied.returncode == 1, denied.stderr
    assert json.loads(denied.stdout)["reason"] == "approval_policy_changed"
    assert gateway.upstream.apply_calls(request_id) == 0


def test_policy_denial_does_not_replace_or_release_an_existing_execution_lease(tmp_path):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    assert approve(original, request_id)["ok"]
    with original.store.transaction():
        original.store.transition(request_id, ApprovalState.APPROVED, ApprovalState.EXECUTING)
        assert original.store.claim_execution(request_id, "original-worker", original.clock(), 30)
    lease = original.store.execution_lease(request_id)
    changed = service(db, policy(tmp_path, changed_ttl))
    assert changed.execute_freeze(HUMAN, request_id)["reason"] == "approval_policy_changed"
    assert changed.store.execution_lease(request_id) == lease
    assert changed.upstream.apply_calls(request_id) == 0


def test_unbound_legacy_request_can_be_rejected_but_never_rebound(tmp_path):
    db = tmp_path / "state.db"
    original = service(db)
    request_id = request(original)["request_id"]
    original.store.close()
    with sqlite3.connect(db) as connection:
        connection.execute("DROP TABLE approval_policy_bindings")
    upgraded = service(db)
    assert upgraded.decide_freeze(HUMAN, request_id, approve=False, note="legacy request")["ok"]
    assert upgraded.store.get(request_id).state is ApprovalState.REJECTED
    assert upgraded.store.policy_fingerprint(request_id) is None


def test_duplicate_binding_is_rejected_without_overwriting_original(tmp_path):
    gateway = service(tmp_path / "state.db")
    request_id = request(gateway)["request_id"]
    with pytest.raises(sqlite3.IntegrityError), gateway.store.transaction():
        gateway.store.bind_policy(request_id, "not-the-original-snapshot")
    assert gateway.store.policy_fingerprint(request_id) == gateway.policy.fingerprint


@pytest.mark.parametrize("stage", ["requested", "approved"])
def test_policy_binding_is_checked_under_the_write_transaction(tmp_path, monkeypatch, stage):
    gateway = service(tmp_path / "state.db")
    request_id = request(gateway)["request_id"]
    if stage == "approved":
        assert approve(gateway, request_id)["ok"]
    original = gateway.store.policy_fingerprint
    checks = []

    def checked(request_id):
        assert gateway.store._db.in_transaction
        checks.append(request_id)
        return original(request_id)

    monkeypatch.setattr(gateway.store, "policy_fingerprint", checked)
    result = (
        approve(gateway, request_id) if stage == "requested"
        else gateway.execute_freeze(HUMAN, request_id)
    )
    assert result["ok"]
    assert checks == [request_id]
