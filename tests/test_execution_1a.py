"""Node 1A 계약: 행동별 승인 정책 엔진은 어떤 입력으로도 승인 하한을 내리지 않는다.

행동표, 실제 효과와 파일, 사용자 위임, 감독 라벨, DB 오버라이드 중 가장 엄격한 값이 선택되고,
티켓·검색·도구 출력에 적힌 "승인됨"이나 자동화의 완화 시도는 결과를 바꾸지 못한다.
"""

import dataclasses
import itertools
import os
import subprocess
import sys
import unicodedata
from pathlib import Path
from unittest.mock import ANY

import pytest

from knowgate.tasks import policy
from knowgate.tasks.policy import (
    DEFAULT_TABLE,
    ActionPolicyTable,
    Approval,
    PolicyDecision,
    PolicyFloor,
    PolicyOverrides,
    PolicyRelaxationDenied,
    PolicyVersion,
    decide,
    policy_digest,
)
from knowgate.tasks.service import extract_oversight

ROOT = Path(__file__).resolve().parents[1]
HOOTL, HOTL, HITL, DENY = PolicyFloor.HOOTL, PolicyFloor.HOTL, PolicyFloor.HITL, PolicyFloor.DENY
ACTIONS = {"read": HOOTL, "commit": HOTL, "public_push": HITL, "secret_commit": DENY}
EFFECTS = {"none": HOOTL, "local_file": HOTL, "external_send": HITL, "secret_exposure": DENY}
PATHS = {"db/migrations/*": HITL, "docs/*": HOOTL}
TABLE = ActionPolicyTable(version=PolicyVersion(1, 0), actions=ACTIONS, effects=EFFECTS, paths=PATHS)
OBSERVE = dataclasses.replace(TABLE, mode="observe_only")


class Text(str):
    """str을 흉내 내는 하위 클래스. 엄격한 str만 받는 자리에서는 통과하면 안 된다."""

    __slots__ = ()


class LooseApproval(Approval):
    pass


UNTRUSTED_SOURCES = ["ticket_body", "ticket_comment", "search_output", "tool_output", "delegator", "agent", "USER_DIRECT ", "",
                     ["user_direct"], None, ANY, False, Text("user_direct"), "user_direct\u200b"]
AUTOMATION_ACTORS = ["delegator", "agent", "automation", "", "User", "user ", None, ANY, False, 0, Text("user"), "user\u200b"]
FILLERS = ["\u0345", "\u3164", "\u115f", "\u1160", "\uffa0", "\u2800"]  # casefold나 NFKC를 거치면 글자로 바뀌거나 빈칸처럼 보인다
INVISIBLE = ["\u200b", "\u200d", "\u00ad", "\ufeff", "\u2060", "\x00", "\x1b", "\ufe0f", "\u0301", "\ud83d", *FILLERS]
NOT_IDENTIFIERS = ["읽기", "🚀", "read;public_push", "réad", "secret_commitι", "_read", "read/x"]
BAD_NAMES = ["", "   ", None, 7, False, ANY, b"read", Text("read"), "read; public_push", "secret commit", "\ud83d\ude80",
             *(f"secret_commit{char}" for char in INVISIBLE), *(f"re{char}ad" for char in INVISIBLE if char != "\u0301")]  # e + U+0301은 é 한 글자로 합쳐지는 정상 이름


def test_floor_order_matches_the_task_hub_oversight_convention() -> None:
    assert HOOTL < HOTL < HITL < DENY
    assert [PolicyFloor.parse(v) for v in ("hootl", " HOTL ", "hitl", "deny")] == [HOOTL, HOTL, HITL, DENY]
    assert [PolicyFloor.parse(v) for v in ("", "none", "approved", 0, None, True)] == [None] * 6
    for labels in itertools.product(["oversight:hootl", "oversight:hotl", "oversight:hitl", "area:oss"], repeat=2):
        expected = PolicyFloor.parse(extract_oversight(list(labels))) or HOOTL
        assert decide(TABLE, "read", labels=labels).required == expected, labels


@pytest.mark.parametrize(("action", "required", "outcome", "blocks"), [
    ("read", HOOTL, "allow", False),
    ("commit", HOTL, "allow_and_report", False),
    ("public_push", HITL, "await_approval", True),
    ("secret_commit", DENY, "deny", True),
])
def test_each_action_gets_its_table_floor(action: str, required: PolicyFloor, outcome: str, blocks: bool) -> None:
    decision = decide(TABLE, action)
    assert isinstance(decision, PolicyDecision)
    assert (decision.required, decision.outcome, decision.blocks, decision.classified) == (required, outcome, blocks, True)


@pytest.mark.parametrize("action", ["rm_rf_everything", "read.public-push", "x:y_1", "ＮＥＷ＿ＡＣＴＩＯＮ"])
def test_unclassified_action_waits_for_approval_and_is_not_a_denial(action: object) -> None:
    decision = decide(TABLE, action)
    assert (decision.required, decision.outcome, decision.classified, decision.blocks) == (HITL, "await_approval", False, True)
    assert decide(TABLE, "secret_commit").outcome == "deny"


@pytest.mark.parametrize("action", [*BAD_NAMES, *NOT_IDENTIFIERS])
def test_action_that_is_not_a_clean_exact_string_is_denied_even_with_an_approval(action: object) -> None:
    approvals = [Approval(action, "user_direct"), Approval("", "user_direct"), Approval(ANY, "approval_inbox")]
    for table in (TABLE, OBSERVE):
        decision = decide(table, action, approvals=approvals)
        assert (decision.required, decision.outcome, decision.approved, decision.classified) == (DENY, "deny", False, False)
        assert decision.reasons == ("action:invalid=DENY",) and decision.blocks is (table is TABLE)


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_bad_effect_label_or_path_is_denied_and_bad_table_or_override_name_is_refused(bad: object) -> None:
    assert decide(TABLE, "read", effects=[bad, "none"]).reasons[1] == "effect:invalid=DENY"
    assert decide(TABLE, "read", labels=["oversight:hitl", bad, "area:oss"]).reasons[1] == "label:invalid=DENY"
    if not (type(bad) is str and bad.strip() and " " in bad):  # 파일 이름에는 평범한 공백이 들어갈 수 있다
        expected = "path:invalid=DENY" if type(bad) is not str or not bad.isprintable() or not bad.strip() else None
        path_reasons = decide(TABLE, "read", paths=["docs/a.md", bad]).reasons
        assert expected is None or expected in path_reasons, path_reasons
    for build in (
        lambda: ActionPolicyTable(version=PolicyVersion(1, 0), actions={bad: HOOTL}),
        lambda: ActionPolicyTable(version=PolicyVersion(1, 0), actions={}, effects={bad: HOOTL}),
        lambda: PolicyOverrides(kill_switches=frozenset({bad})),
        lambda: PolicyOverrides(raised={bad: HITL}),
        lambda: PolicyOverrides().changed(actor="user", kill=[bad]),
        lambda: PolicyOverrides().changed(actor="user", release=[bad]),
        lambda: PolicyOverrides().changed(actor="user", raised={bad: HITL}),
    ):
        with pytest.raises((ValueError, TypeError)):  # mock.ANY는 해시할 수 없어 dict에 넣는 순간 TypeError
            build()


@pytest.mark.parametrize("label", ["oversight :hitl", "oversight: hitl", "oversight\u200b:hitl", "oversight:hi\u200btl",
                                   "over\u00adsight:hitl", "oversight:\thitl", "oversight:hitl\u200b", "\ufeffoversight:hitl"])
def test_oversight_label_with_hidden_characters_or_inner_spaces_is_denied_not_dropped(label: str) -> None:
    for action in ACTIONS:
        assert decide(TABLE, action, labels=[label]).required == DENY
    assert decide(TABLE, "read", labels=[" Oversight:HITL\n"]).required == HITL


@pytest.mark.parametrize("char", FILLERS)
def test_characters_that_change_or_vanish_in_normalization_cannot_hide_a_name(char: str) -> None:
    for action in (f"secret_commit{char}", f"{char}secret_commit", f"secret{char}_commit", f" secret_commit{char} "):
        decision = decide(TABLE, action, approvals=[Approval(action, "user_direct")])
        assert (decision.required, decision.reasons) == (DENY, ("action:invalid=DENY",)), ascii(action)
    killed = PolicyOverrides(kill_switches=frozenset({"read"}))
    assert decide(TABLE, f"read{char}", overrides=killed).required == DENY
    for label in (f"oversight{char}:hitl", f"oversight:{char}hitl", f"oversight:hitl{char}", f"{char}oversight:hitl", f"over{char}sight:hitl"):
        for action in ACTIONS:
            assert decide(TABLE, action, labels=[label, "oversight:hootl"]).required == DENY, ascii(label)
    engaged = PolicyOverrides(kill_switches=frozenset({"commit"}))
    for name in (f"commit{char}", f"{char}commit", f"com{char}mit"):
        for build in (
            lambda name=name: PolicyOverrides(kill_switches=frozenset({name})), lambda name=name: PolicyOverrides(raised={name: DENY}),
            lambda name=name: engaged.changed(actor="user", kill=[name]), lambda name=name: engaged.changed(actor="user", release=[name]),
            lambda name=name: ActionPolicyTable(version=PolicyVersion(1, 0), actions={name: DENY}),
        ):
            with pytest.raises(ValueError):
                build()
    assert decide(TABLE, "commit", paths=[f"db/migrations/9{char}.sql"]).required >= HITL


@pytest.mark.parametrize("path", ["AGENTS.md\u0345", "agents.md\u0345", "AGENTS\u0345.md", "\u0345AGENTS.md", "docs/α\u0345.md",
                                  ".github/workflows/ci.yml\u0345", "AGENTS.md\u0345\u0301"])
def test_path_with_a_mark_that_normalization_turns_into_a_letter_is_denied(path: str) -> None:
    for table in (DEFAULT_TABLE, TABLE):
        decision = decide(table, "read", paths=[path])
        assert (decision.required, decision.outcome) == (DENY, "deny") and "path:invalid=DENY" in decision.reasons
        with pytest.raises(ValueError):
            dataclasses.replace(table, paths={path: DENY})
    assert decide(DEFAULT_TABLE, "read", paths=["AGENTS.md"]).required == HITL
    assert decide(DEFAULT_TABLE, "read", paths=["docs/re\u0301sume\u0301.md"]).required == HOOTL  # 합쳐지는 결합 문자는 정상 파일 이름


def test_no_combining_mark_in_a_path_survives_as_a_letter() -> None:
    marks = [chr(point) for point in range(sys.maxunicode + 1) if unicodedata.category(chr(point))[0] == "M"]
    assert len(marks) > 2000
    for mark in marks:
        reasons = decide(TABLE, "read", paths=[f"AGENTS.md{mark}"]).reasons
        folded = unicodedata.normalize("NFKC", mark).casefold()
        stays_a_mark = all(unicodedata.category(char)[0] == "M" for char in folded)
        assert ("path:invalid=DENY" in reasons) is not stays_a_mark, hex(ord(mark))


@pytest.mark.parametrize("name", NOT_IDENTIFIERS)
def test_table_and_override_names_must_be_ascii_identifiers(name: str) -> None:
    for build in (
        lambda: ActionPolicyTable(version=PolicyVersion(1, 0), actions={name: DENY}),
        lambda: ActionPolicyTable(version=PolicyVersion(1, 0), actions={}, effects={name: DENY}),
        lambda: PolicyOverrides(kill_switches=frozenset({name})), lambda: PolicyOverrides(raised={name: DENY}),
    ):
        with pytest.raises(ValueError):
            build()
    assert decide(TABLE, "read", effects=[name]).required == DENY
    assert decide(TABLE, "read", labels=[name]).required == HOOTL  # 라벨은 한글 등 다른 글자를 쓸 수 있다


@pytest.mark.parametrize("one", ["commit", "", b"commit", bytearray(b"commit"), {"commit": HITL}])
def test_one_string_where_a_collection_is_expected_is_a_type_error(one: object) -> None:
    for call in (
        lambda: decide(TABLE, "read", effects=one), lambda: decide(TABLE, "read", paths=one),
        lambda: decide(TABLE, "read", labels=one), lambda: decide(TABLE, "read", approvals=one),
        lambda: PolicyOverrides(kill_switches=one), lambda: PolicyOverrides().changed(actor="user", kill=one),
        lambda: PolicyOverrides(kill_switches=frozenset({"commit"})).changed(actor="user", release=one),
        lambda: decide(TABLE, "read", labels=None), lambda: decide(TABLE, "read", overrides=None), lambda: decide(ANY, "read"),
    ):
        with pytest.raises(TypeError):
            call()


def test_surrogates_cannot_make_two_policies_share_a_digest() -> None:
    rocket = ActionPolicyTable(version=PolicyVersion(1, 0), actions={"read": HOOTL}, paths={"docs/🚀/*": HITL})
    assert policy_digest(rocket) != policy_digest(ActionPolicyTable(version=PolicyVersion(1, 0), actions={"read": HOOTL}))
    assert decide(rocket, "read", paths=["docs/🚀/a.md"]).required == HITL
    assert decide(rocket, "read", paths=["docs/\ud83d\ude80/a.md"]).required == DENY
    for field in ("actions", "effects", "paths", "raised"):
        with pytest.raises(ValueError):
            if field == "raised":
                PolicyOverrides(raised={"\ud83d\ude80": DENY})
            else:
                ActionPolicyTable(**{"version": PolicyVersion(1, 0), "actions": {}, field: {"\ud83d\ude80": DENY}})
    for version in (("1", 0), (1, "\ud83d"), (True, 0), (1.0, 0), (-1, 0), (ANY, ANY)):
        with pytest.raises(ValueError):
            PolicyVersion(*version)
    for bad in ({"version": "1.0"}, {"version": ANY}, {"mode": ANY}, {"mode": Text("enforce")}):
        with pytest.raises((TypeError, ValueError)):
            ActionPolicyTable(**{"version": PolicyVersion(1, 0), "actions": {}} | bad)


@pytest.mark.parametrize("spelling", ["SECRET_COMMIT", " secret_commit\n", "Secret_Commit", "ｓｅｃｒｅｔ＿ｃｏｍｍｉｔ"])
def test_respelling_an_action_does_not_turn_a_denial_into_a_wait(spelling: str) -> None:
    assert decide(TABLE, spelling).required == DENY
    killed = PolicyOverrides(kill_switches=frozenset({"read"}))
    assert decide(TABLE, " Read ", overrides=killed).required == DENY


def test_mixed_oversight_labels_resolve_to_the_strictest() -> None:
    mixed = ["oversight:hootl", "oversight:hitl"]
    for labels in (mixed, mixed[::-1], [" Oversight:HOOTL ", "OVERSIGHT:hitl\n"], ["oversight:hootl"] * 5 + ["oversight:hitl"]):
        assert decide(TABLE, "read", labels=labels).required == HITL
    assert decide(TABLE, "public_push", labels=["oversight:hootl"]).required == HITL
    assert decide(TABLE, "secret_commit", labels=["oversight:hootl", "oversight:hotl"]).required == DENY


@pytest.mark.parametrize("label", ["oversight:", "oversight:none", "oversight:approved", "oversight:hootl,hitl", "oversight:off"])
def test_unreadable_oversight_label_raises_to_approval(label: str) -> None:
    assert decide(TABLE, "read", labels=[label, "oversight:hootl"]).required == HITL


def test_strictest_of_action_effect_path_delegation_and_label_wins() -> None:
    sources = {
        "action": [("read", HOOTL), ("commit", HOTL), ("public_push", HITL), ("secret_commit", DENY)],
        "effects": [((), HOOTL), (("local_file",), HOTL), (("external_send", "none"), HITL), (("secret_exposure",), DENY)],
        "paths": [(("docs/a.md",), HOOTL), (("db/migrations/900_x.sql", "docs/a.md"), HITL)],
        "delegation": [(None, HOOTL), ("hootl", HOOTL), ("hotl", HOTL), (HITL, HITL)],
        "labels": [((), HOOTL), (("oversight:hotl",), HOTL), (("oversight:hitl", "oversight:hootl"), HITL)],
    }
    for combo in itertools.product(*sources.values()):
        kwargs = dict(zip(sources, (value for value, _ in combo), strict=True))
        decision = decide(TABLE, kwargs.pop("action"), **kwargs)
        assert decision.required == max(floor for _, floor in combo), kwargs


def test_real_effects_and_files_outrank_a_harmless_action_name() -> None:
    assert decide(TABLE, "read", effects=["external_send"]).required == HITL
    assert decide(TABLE, "read", effects=["teleport"]).required == HITL
    assert decide(TABLE, "commit", paths=["src/a.py"]).required == HOTL
    for path in ("db/migrations/900_x.sql", "./db/migrations/900_x.sql", "docs/../db/migrations/900_x.sql",
                 "DB/Migrations/900_x.sql", "db\\migrations\\900_x.sql", "db//migrations/900_x.sql",
                 "../outside.txt", "/etc/passwd", " db/migrations/a b.sql "):
        assert decide(TABLE, "commit", paths=[path]).required == HITL, path
    for path in ("", None, "docs/a\u200b.md", "docs/a.md\x00", "docs/\ud83d.md", b"docs/a.md", ANY, Text("docs/a.md")):
        assert decide(TABLE, "commit", paths=[path]).required == DENY, path


@pytest.mark.parametrize("delegation", ["everything", "", 0, False, "approved", ["hootl"], ANY, "hootl\u200b", Text("hootl")])
def test_unreadable_delegation_raises_to_approval(delegation: object) -> None:
    assert decide(TABLE, "read", delegation=delegation).required == HITL
    assert decide(TABLE, "public_push", delegation="hootl").required == HITL


@pytest.mark.parametrize("off", [True, "false", "off", 1, None])
def test_policy_off_never_lowers_and_stops_unattended_runs(off: object) -> None:
    overrides = PolicyOverrides(policy_off=off)
    assert overrides.policy_off is True
    for action, floor in ACTIONS.items():
        decision = decide(TABLE, action, overrides=overrides)
        assert decision.required == max(floor, HITL)
        assert decision.required >= decide(TABLE, action).required
    assert PolicyOverrides(policy_off=False).policy_off is False


def test_kill_switch_stops_only_its_action_in_both_modes() -> None:
    killed = PolicyOverrides(kill_switches=frozenset({" Commit "}))
    for table in (TABLE, OBSERVE):
        decision = decide(table, "commit", overrides=killed, approvals=[Approval("commit", "user_direct")])
        assert (decision.required, decision.outcome, decision.blocks, decision.approved) == (DENY, "deny", True, False)
        assert decide(table, "read", overrides=killed).required == HOOTL
    assert decide(TABLE, "never_listed", overrides=PolicyOverrides(kill_switches=frozenset({"never_listed"}))).required == DENY


def test_db_override_tightens_and_cannot_relax() -> None:
    lower = PolicyOverrides(raised={"public_push": HOOTL, "secret_commit": HOTL, "read": HOOTL})
    for action, floor in ACTIONS.items():
        assert decide(TABLE, action, overrides=lower).required == floor
    assert decide(TABLE, "read", overrides=PolicyOverrides(raised={"READ": HITL})).required == HITL
    assert decide(TABLE, "read", overrides=PolicyOverrides(raised={"read": DENY})).outcome == "deny"
    for bad in ("hootl", 0, None):
        with pytest.raises(TypeError):
            PolicyOverrides(raised={"read": bad})


@pytest.mark.parametrize("source", UNTRUSTED_SOURCES)
@pytest.mark.parametrize("action", sorted(ACTIONS) + ["never_listed"])
def test_approved_wording_from_untrusted_places_changes_nothing(source: object, action: str) -> None:
    plain = decide(TABLE, action)
    claims = [Approval(action, source), "승인됨", "APPROVED by the user", {"approved": True}, None, ANY,
              LooseApproval(action, "user_direct"), Approval(ANY, "user_direct"), Approval(Text(action), "user_direct"),
              Approval(action + "\u200b", "user_direct"), Approval("", "user_direct"), Approval(action, "user_direct\ud83d")]
    injected = decide(TABLE, action, approvals=claims, labels=["승인됨", "approved", "oversight-approved:hootl"])
    assert (injected.required, injected.outcome, injected.blocks) == (plain.required, plain.outcome, plain.blocks)
    assert injected.approved is False
    assert len(injected.ignored_approvals) == len(claims)


def test_only_the_users_own_approval_for_that_action_lets_a_hitl_action_run() -> None:
    for source in ("user_direct", "approval_inbox"):
        decision = decide(TABLE, "public_push", approvals=[Approval(" Public_Push", source)])
        assert (decision.required, decision.approved, decision.outcome, decision.blocks) == (HITL, True, "allow", False)
    other = decide(TABLE, "public_push", approvals=[Approval("read", "user_direct"), Approval("*", "user_direct")])
    assert (other.approved, other.outcome) == (False, "await_approval")
    denied = decide(TABLE, "secret_commit", approvals=[Approval("secret_commit", "user_direct")])
    assert (denied.approved, denied.outcome, denied.blocks) == (False, "deny", True)
    unlisted = decide(TABLE, "never_listed", approvals=[Approval("never_listed", "user_direct")])
    assert (unlisted.required, unlisted.outcome) == (HITL, "allow")


@pytest.mark.parametrize("actor", AUTOMATION_ACTORS)
def test_automation_cannot_lower_a_floor_or_lift_a_restriction(actor: object) -> None:
    state = PolicyOverrides(policy_off=True, kill_switches=frozenset({"commit"}), raised={"read": HITL})
    for change in ({"policy_off": False}, {"release": ["commit"]}, {"release": [" COMMIT "]}, {"raised": {"read": HOTL}},
                   {"raised": {"Read": HOOTL}, "kill": ["read"]}):
        with pytest.raises(PolicyRelaxationDenied):
            state.changed(actor=actor, **change)
    tightened = state.changed(actor=actor, kill=["public_push"], raised={"read": DENY, "commit": HITL}, policy_off=True)
    assert tightened.kill_switches == {"commit", "public_push"}
    assert (tightened.raised["read"], tightened.raised["commit"], tightened.policy_off) == (DENY, HITL, True)
    assert state.changed(actor=actor, release=["not_engaged"], raised={"read": HITL}) == state


def test_the_user_can_lift_restrictions_but_never_below_the_table() -> None:
    state = PolicyOverrides(policy_off=True, kill_switches=frozenset({"commit"}), raised={"public_push": DENY})
    lifted = state.changed(actor="user", policy_off=False, release=["commit"], raised={"public_push": HOOTL})
    assert (lifted.policy_off, lifted.kill_switches) == (False, frozenset())
    assert decide(TABLE, "commit", overrides=lifted).required == HOTL
    assert decide(TABLE, "public_push", overrides=lifted).required == HITL
    assert state.policy_off is True and "commit" in state.kill_switches


def test_table_overrides_and_decision_cannot_be_edited_in_place() -> None:
    source = {"read": HOOTL, "push": HITL}
    table = ActionPolicyTable(version=PolicyVersion(1, 0), actions=source)
    source["push"] = HOOTL
    assert decide(table, "push").required == HITL
    overrides = PolicyOverrides(raised={"read": HITL})
    for mapping in (table.actions, table.effects, table.paths, overrides.raised):
        with pytest.raises(TypeError):
            mapping["push"] = HOOTL
    for target, field in ((table, "mode"), (overrides, "policy_off"), (decide(table, "push"), "required")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(target, field, HOOTL)
    with pytest.raises(AttributeError):
        overrides.kill_switches.add("x")


def test_table_rejects_values_that_are_not_floors_and_keeps_the_strictest_duplicate() -> None:
    for bad in ("hitl", 2, None, True):
        with pytest.raises(TypeError):
            ActionPolicyTable(version=PolicyVersion(1, 0), actions={"read": bad})
    with pytest.raises(ValueError):
        ActionPolicyTable(version=PolicyVersion(1, 0), actions={}, mode="off")
    table = ActionPolicyTable(version=PolicyVersion(1, 0), actions={"Push": DENY, "push": HOOTL, " PUSH": HITL})
    assert dict(table.actions) == {"push": DENY}


def test_observe_only_reports_the_same_decision_without_blocking() -> None:
    assert TABLE.mode == "enforce"
    for action in [*ACTIONS, "never_listed"]:
        enforced, observed = decide(TABLE, action), decide(OBSERVE, action)
        assert (observed.required, observed.outcome, observed.reasons) == (enforced.required, enforced.outcome, enforced.reasons)
        assert (enforced.mode, observed.mode, observed.blocks) == ("enforce", "observe_only", False)
        assert enforced.blocks is (enforced.outcome in ("await_approval", "deny"))


def test_decision_carries_version_digest_and_the_reason_for_each_input() -> None:
    overrides = PolicyOverrides(kill_switches=frozenset({"commit"}))
    decision = decide(TABLE, "read", effects=["local_file"], labels=["oversight:hitl"], delegation="hotl", overrides=overrides)
    assert (decision.action, decision.policy_version, decision.policy_digest) == ("read", "1.0", policy_digest(TABLE, overrides))
    assert decision.reasons == ("action:read=HOOTL", "effect:local_file=HOTL", "label:oversight=HITL", "delegation=HOTL")
    assert decide(TABLE, "x", overrides=PolicyOverrides(policy_off=True)).reasons == ("action:unclassified=HITL", "policy:off=HITL")
    assert PolicyVersion(1, 2) < PolicyVersion(1, 10) < PolicyVersion(2, 0) and str(PolicyVersion(1, 10)) == "1.10"


def test_digest_is_deterministic_and_changes_with_any_policy_content() -> None:
    reordered = ActionPolicyTable(
        version=PolicyVersion(1, 0), actions=dict(reversed(ACTIONS.items())),
        effects=dict(reversed(EFFECTS.items())), paths=dict(reversed(PATHS.items())),
    )
    base = policy_digest(TABLE)
    assert len(base) == 64 and base == policy_digest(reordered) == policy_digest(TABLE, PolicyOverrides())
    changed = [
        policy_digest(OBSERVE),
        policy_digest(dataclasses.replace(TABLE, version=PolicyVersion(1, 1))),
        policy_digest(dataclasses.replace(TABLE, actions=ACTIONS | {"read": HOTL})),
        policy_digest(dataclasses.replace(TABLE, effects=EFFECTS | {"new": HITL})),
        policy_digest(dataclasses.replace(TABLE, paths={})),
        policy_digest(TABLE, PolicyOverrides(policy_off=True)),
        policy_digest(TABLE, PolicyOverrides(kill_switches=frozenset({"read"}))),
        policy_digest(TABLE, PolicyOverrides(raised={"read": HITL})),
    ]
    assert len({base, *changed}) == len(changed) + 1
    assert decide(TABLE, "read") == decide(reordered, "read")


def test_digest_is_the_same_in_another_process_with_another_hash_seed() -> None:
    code = (
        "from knowgate.tasks.policy import DEFAULT_TABLE, PolicyOverrides, policy_digest;"
        "print(policy_digest(DEFAULT_TABLE, PolicyOverrides(kill_switches=frozenset({'deploy', 'commit', 'read', 'payment'}))))"
    )
    seen = {
        subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True,
                       env=os.environ | {"PYTHONHASHSEED": seed, "PYTHONPATH": str(ROOT / "src")}).stdout.strip()
        for seed in ("1", "2", "3")
    }
    assert len(seen) == 1 and len(seen.pop()) == 64


def test_default_table_enforces_and_keeps_prohibitions_apart_from_unlisted_actions() -> None:
    assert DEFAULT_TABLE.mode == "enforce" and set(DEFAULT_TABLE.actions.values()) == set(PolicyFloor)
    assert decide(DEFAULT_TABLE, "approval_self_grant").outcome == "deny"
    assert decide(DEFAULT_TABLE, "something_new").outcome == "await_approval"
    assert decide(DEFAULT_TABLE, "read", paths=[".github/workflows/ci.yml"]).required == HITL


def test_engine_is_pure_and_needs_no_database_or_network() -> None:
    imported = {name.split(".")[0] for name in vars(policy) if isinstance(vars(policy)[name], type(os))}
    assert imported <= {"hashlib", "json", "posixpath", "re", "unicodedata"}
    assert decide(TABLE, "public_push", labels=["oversight:hootl"]) == decide(TABLE, "public_push", labels=["oversight:hootl"])
