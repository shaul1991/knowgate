"""Changes `operating_rules` for the improvement loop, inside the transaction of PostgresImprovementStore.

Each function takes the open cursor of the store and never commits, so the rule, its history, the approval and the
status of the candidate are saved together or not at all. The owner's inbox gets them as LearnedRuleTargetApplier.

The rules are those of the manage_learned_rule tool (status/learned.py): the maintenance policy has to be on, only a
`learned-` key with narrow tags, never a text there already was. The owner's approval takes the place of its task claim.
The trigger of 022 writes operating_rule_history; `app.rule_actor` tells it who made the change.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC
from types import SimpleNamespace
from typing import Any

from psycopg import Cursor

from knowgate.improve.gates import GateFacts, RuleText, _learned_rule, _payload
from knowgate.improve.types import (
    AccessScope,
    CandidateKind,
    ImprovementCandidate,
    RollbackResult,
    RuleApplyConflictError,
    TaskRelation,
)
from knowgate.status.learned import (
    POLICY_KEY,
    LearnedRuleInput,
    RuleConflict,
    check_change,
    policy_active,
)

logger = logging.getLogger(__name__)
Row = dict[str, Any]
ABSENT = "absent"  # the version of a rule that does not exist, so that creating one changes the version too
LOOP_AGENT = "knowgate-improve"
_PREFIX = "rule:learned-"
_IMAGE = "r.*, to_jsonb(r) - 'tenant_id' AS image"  # the same form as after_rule in the history
# The policy first, like manage_learned_rule: its lock also holds back two writers of a rule that does not exist yet.
_ROWS = f"""SELECT {_IMAGE} FROM public.operating_rules r WHERE tenant_id = %s AND rule_key = ANY(%s)
            ORDER BY rule_key <> %s"""
_LAST = """SELECT actor, after_rule FROM public.operating_rule_history WHERE tenant_id = %s AND rule_key = %s
           ORDER BY id DESC LIMIT 1"""
# Every text there is or ever was. What the owner has switched off, edited or deleted must not come back.
_TEXTS = """SELECT rule_key, title, description FROM public.operating_rules WHERE tenant_id = %(tenant)s
    UNION SELECT rule_key, before_rule->>'title', before_rule->>'description' FROM public.operating_rule_history
          WHERE tenant_id = %(tenant)s AND before_rule IS NOT NULL
    UNION SELECT rule_key, after_rule->>'title', after_rule->>'description' FROM public.operating_rule_history
          WHERE tenant_id = %(tenant)s AND after_rule IS NOT NULL"""
# True only between the use of an approval and the end of that transaction: afterwards the candidate is applied.
_APPROVED = """SELECT 1 FROM public.improvement_candidates c JOIN public.improvement_approvals a USING (tenant_id, candidate_id)
               WHERE c.tenant_id = %s AND c.candidate_id = %s AND c.status = 'awaiting_owner' AND a.consumed_at IS NOT NULL
                 AND a.content_digest = %s AND a.evidence_digest = %s"""


@dataclass(frozen=True)
class _Rules:
    policy: Row | None
    current: Row | None
    last: Row | None  # the newest history entry of the key


def _key(target_key: str) -> str:
    if not target_key.startswith(_PREFIX):
        raise ValueError("the target is not a learned rule")
    return target_key.removeprefix("rule:")


def _read(cur: Cursor[Row], tenant_id: str, target_key: str, *, lock: bool) -> _Rules:
    key = _key(target_key)
    rows = {row["rule_key"]: row for row in cur.execute(
        _ROWS + (" FOR UPDATE" if lock else ""), (tenant_id, [POLICY_KEY, key], POLICY_KEY)).fetchall()}
    return _Rules(rows.get(POLICY_KEY), rows.get(key), cur.execute(_LAST, (tenant_id, key)).fetchone())


def _version(row: Row | None) -> str:
    """The time of the last edit, and a digest in case someone changed the row without setting that time."""
    if row is None:
        return ABSENT
    # A time inside the image is written in the time zone of the session.
    values = {name: value for name, value in row["image"].items() if name not in ("created_at", "updated_at")}
    digest = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
    return f"{row['updated_at'].astimezone(UTC).isoformat()}/{digest[:32]}"


def read_rule_version(cur: Cursor[Row], tenant_id: str, target_key: str, *, lock: bool = True) -> str:
    """The version of the rule now, or ABSENT. It stays locked until the transaction ends, unless `lock` is False."""
    return _version(_read(cur, tenant_id, target_key, lock=lock).current)


def owner_modified_after_apply(cur: Cursor[Row], tenant_id: str, target_key: str, applied_version: str) -> bool:
    """Has anyone but the loop changed the rule since, also when the change was undone or the rule deleted?"""
    rules = _read(cur, tenant_id, target_key, lock=False)
    return _version(rules.current) != applied_version or not rules.last or rules.last["actor"].get("agent") != LOOP_AGENT


def _facts(cur: Cursor[Row], tenant_id: str, candidate: ImprovementCandidate, scope: AccessScope, rules: _Rules) -> GateFacts:
    args = None
    if rules.policy and policy_active(SimpleNamespace(**rules.policy)):
        args = {
            "task_key": next((item.task_key for item in candidate.evidence if item.relation is TaskRelation.ORIGIN), ""),
            # The check knows only the agents that may call the tool. The history names LOOP_AGENT.
            "device": "server", "agent": "claude", "policy_updated_at": rules.policy["updated_at"],
            "verification": "Passed the offline checks of the improvement loop"}
        if rules.current and (_payload(candidate.content) or {}).get("action") == "revise":
            args |= {"expected_id": rules.current["id"], "expected_updated_at": rules.current["updated_at"]}
    return GateFacts(
        scope=scope, blocked_proposal_digests=frozenset(), rule_args=args,
        existing_rules=tuple(RuleText(**row) for row in cur.execute(_TEXTS, {"tenant": tenant_id}).fetchall()))


def read_rule_facts(cur: Cursor[Row], tenant_id: str, candidate: ImprovementCandidate, *, scope: AccessScope) -> GateFacts:
    """What the offline gates need to know about the rules. Locks nothing, so it works in a read-only transaction.

    `rule_args` is None while the maintenance policy is off. The caller adds the refused proposals.
    """
    return _facts(cur, tenant_id, candidate, scope, _read(cur, tenant_id, candidate.target_key, lock=False))


def _write(cur: Cursor[Row], actor: Row, statement: str, values: tuple[Any, ...]) -> str:
    cur.execute("SELECT set_config('app.rule_actor', %s, true)", (json.dumps(actor),))
    row = cur.execute(f"{statement} RETURNING {_IMAGE}", values).fetchone()
    cur.execute("SELECT set_config('app.rule_actor', '', true)")  # what the caller writes next is not the loop's
    if row is None:
        raise RuleApplyConflictError("rule_changed")
    return _version(row)


def apply_learned_rule_in_tx(cur: Cursor[Row], tenant_id: str, candidate: ImprovementCandidate) -> str:
    """Create or revise the rule and return its new version. Raises, and so undoes everything, if any check fails:
    RuleApplyConflictError when the rules of today do not take it, any other exception when the call itself is wrong.

    It works only inside apply_with_approval: the approval used in this transaction has to cover exactly this content.
    """
    if candidate.kind is not CandidateKind.LEARNED_RULE or candidate.scope.tenant_id != tenant_id:
        raise ValueError("not a learned rule of this tenant")
    if not cur.execute(_APPROVED, (tenant_id, candidate.candidate_id, candidate.content_digest,
                                   candidate.evidence_digest)).fetchone():
        raise PermissionError("no approval for this content was used in this transaction")
    rules = _read(cur, tenant_id, candidate.target_key, lock=True)
    facts = _facts(cur, tenant_id, candidate, candidate.scope, rules)
    if facts.rule_args is None:
        raise RuleApplyConflictError("learned_rules_off")
    if reasons := [reason for found in _learned_rule(candidate, facts).values() for reason in found]:
        raise RuleApplyConflictError(*reasons)
    rule = LearnedRuleInput.parse({**facts.rule_args, **json.loads(candidate.content)})
    current = rules.current and SimpleNamespace(**rules.current, enforcement="ai_mcp", snapshot=lambda: rules.current["image"])
    try:
        check_change(rule, SimpleNamespace(**rules.policy), current, rules.last)
    except (PermissionError, RuleConflict) as exc:
        raise RuleApplyConflictError("rule_changed") from exc
    actor = {**rule.actor(), "agent": LOOP_AGENT, "candidate_id": candidate.candidate_id}
    if current:
        return _write(cur, actor, """UPDATE public.operating_rules r SET description = %s, updated_at = clock_timestamp()
                                     WHERE tenant_id = %s AND id = %s""", (rule.description, tenant_id, current.id))
    return _write(cur, actor, """INSERT INTO public.operating_rules AS r
                      (id, tenant_id, rule_key, title, description, tags, category, target, priority, match_mode, updated_at)
                  VALUES (gen_random_uuid(), %s, %s, %s, %s, %s, 'quality', 'mcp', 150, 'all', clock_timestamp())
                  ON CONFLICT (tenant_id, rule_key) DO NOTHING""",
                  (tenant_id, rule.rule_key, rule.title, rule.description, rule.tags))


def rollback_learned_rule_in_tx(
    cur: Cursor[Row], tenant_id: str, target_key: str, applied_version: str,
) -> tuple[RollbackResult, str | None, str | None]:
    """Switch the rule off, if it is still exactly what was applied. Returns the result and the version before and after.

    The rule is never deleted. NOT_ATTEMPTED means it was refused, because someone changed the rule. FAILED means the
    attempt was undone, UNKNOWN that the connection broke on the way. The store keeps the loop off after the last two.
    """
    before = None
    try:
        with cur.connection.transaction():
            before = read_rule_version(cur, tenant_id, target_key)
            if owner_modified_after_apply(cur, tenant_id, target_key, applied_version):
                return RollbackResult.NOT_ATTEMPTED, before, before
            after = _write(cur, {"source": "agent", "agent": LOOP_AGENT, "rolled_back_version": applied_version},
                           """UPDATE public.operating_rules r SET enabled = false, updated_at = clock_timestamp()
                              WHERE tenant_id = %s AND rule_key = %s AND enabled""", (tenant_id, _key(target_key)))
        return RollbackResult.SUCCEEDED, before, after
    except Exception as exc:  # noqa: BLE001
        logger.warning("the rollback of a learned rule failed: %s", type(exc).__name__)
        return RollbackResult.UNKNOWN if cur.connection.closed else RollbackResult.FAILED, before, None


class LearnedRuleTargetApplier:
    """The ImprovementTargetApplier of approvals/improvements.py for learned rules. Another kind of target is an error."""

    def read_version(self, cur: Cursor[Row], tenant_id: str, target_key: str) -> str:
        return read_rule_version(cur, tenant_id, target_key)

    def apply_in_tx(self, cur: Cursor[Row], tenant_id: str, candidate: ImprovementCandidate) -> None:
        apply_learned_rule_in_tx(cur, tenant_id, candidate)

    def rollback_in_tx(self, cur: Cursor[Row], tenant_id: str, target_key: str, applied_version: str) -> RollbackResult:
        return rollback_learned_rule_in_tx(cur, tenant_id, target_key, applied_version)[0]
