"""Rollback targets are immutable snapshots, including the first edit of a pre-audit rule."""
from dataclasses import replace
from uuid import uuid4

import pytest

from knowgate.status.learned import RuleConflict
from knowgate.status.rules import InMemoryOperatingRulesStore


def test_restore_older_version_preserves_identity_and_supports_undo():
    store = InMemoryOperatingRulesStore()
    first = store.create_rule(tenant_id="one", title="First", tags=["a"], enabled=False)
    store._history["one"].clear()  # This rule predates the audit table.
    store.update_rule(tenant_id="one", rule_id=first.id, title="Middle")
    latest = store.update_rule(
        tenant_id="one", rule_id=first.id, title="Last", description="Details", tags=["b", "c"],
        category="ops", target="ci", priority=7, match_mode="all", enabled=True,
    )
    changes = store.history("one")
    event = changes[-1]
    args = dict(change_id=event["id"], expected_updated_at=latest.updated_at)
    assert store.restore_rule(tenant_id="other", rule_id=first.id, **args) is None
    assert store.restore_rule(tenant_id="one", rule_id=uuid4(), **args) is None
    restored = store.restore_rule(tenant_id="one", rule_id=first.id, **args)
    assert restored == replace(first, updated_at=restored.updated_at)
    assert restored.updated_at > latest.updated_at
    for stamp in (None, latest.updated_at, restored.updated_at):
        with pytest.raises(RuleConflict):
            store.restore_rule(tenant_id="one", rule_id=first.id, change_id=event["id"], expected_updated_at=stamp)
    rollback, *earlier = store.history("one")
    assert earlier == changes and rollback["before_rule"] == latest.snapshot()
    assert rollback["after_rule"] == restored.snapshot()
    assert rollback["actor"] == {
        "source": "manual", "restored_from": event["id"], "restored_version_at": first.updated_at.isoformat(),
    }
    undone = store.restore_rule(tenant_id="one", rule_id=first.id, change_id=rollback["id"],
                                expected_updated_at=restored.updated_at)
    assert undone == replace(latest, updated_at=undone.updated_at)


def test_delete_restore_does_not_replay_or_overwrite_reused_key():
    store = InMemoryOperatingRulesStore()
    rule = store.create_rule(tenant_id="one", title="Initial", rule_key="sample")
    store.create_rule(tenant_id="other", title="Another", rule_key=rule.rule_key)
    args = dict(tenant_id="one", rule_id=rule.id)
    with pytest.raises(RuleConflict):
        store.restore_rule(**args, change_id=1, expected_updated_at=rule.updated_at)
    assert store.delete_rule(**args)
    change = store.history("one")[0]["id"]
    restored = store.restore_rule(**args, change_id=change, expected_updated_at=None)
    assert restored == replace(rule, updated_at=restored.updated_at)
    assert store.delete_rule(**args)
    latest = store.history("one")[0]["id"]
    with pytest.raises(RuleConflict):
        store.restore_rule(**args, change_id=change, expected_updated_at=None)
    other = store.create_rule(tenant_id="one", title="New", rule_key=rule.rule_key)
    for deleted in (False, True):
        if deleted:
            assert store.delete_rule(tenant_id="one", rule_id=other.id)
        before = store.history("one")
        with pytest.raises(RuleConflict):
            store.restore_rule(**args, change_id=latest, expected_updated_at=None)
        assert store.history("one") == before
        assert store.list_rules("one") == ([] if deleted else [other])


@pytest.mark.parametrize("corrupt", [
    {"title": " leading space"}, {"description": "x" * 601}, {"enabled": 1}, {"priority": False},
    {"target": "invalid"}, {"rule_key": "other"}, {"id": str(uuid4())}, {"tags": ["a", "a"]},
    {"category": None}, {"created_at": "invalid"}, {"match_mode": "other"},
])
def test_restore_fails_closed_for_invalid_or_lossy_history(corrupt):
    store = InMemoryOperatingRulesStore()
    initial = store.create_rule(tenant_id="one", title="Initial")
    latest = store.update_rule(tenant_id="one", rule_id=initial.id, title="Last")
    event = store._history["one"][-1]
    event["before_rule"].update(corrupt)
    with pytest.raises(RuleConflict):
        store.restore_rule(tenant_id="one", rule_id=initial.id, change_id=event["id"],
                           expected_updated_at=latest.updated_at)
    assert store.list_rules("one") == [latest]
    assert len(store.history("one")) == 2
