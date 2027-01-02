"""The contract of record_project_log, the rule for state changes, and when the project log is on. No database."""

from __future__ import annotations

import copy
import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from test_status_page import _base_settings

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.domain.project_log import STATES, Batch, may_set
from knowgate.status.project_log import build_project_log

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/example/demo/"
AT = "2026-01-02T09:00:05+09:00"
TOKEN = "gh" + "p_" + "A1b2" * 9  # split, so that this file holds no token, address or local path
MAIL = "someone" + "@example.com"
HOME = "/Us" + "ers/someone/x"
BATCH: dict[str, Any] = {"project": "demo", "agent": "bot-a", "device": "laptop", "entries": [
    {"kind": "owner_request", "source": f"chat:room-1@{AT}", "said_at": AT, "text": "목록으로 보여줘\n둘째 줄 ", "origin": "said"},
    {"kind": "ai_decision", "source": REPO + "pull/12", "said_at": AT, "text": "최신순", "title": "정렬", "reason": " ",
     "rejected": "x", "revert": "y"},
    {"kind": "ai_decision", "source": REPO + "pull/12", "item": 2, "said_at": AT, "text": "글자 크기", "about": 9, "sets": "replaced"},
    {"kind": "update", "source": REPO + "pull/12", "said_at": AT, "about": 3, "sets": "done"},
    {"kind": "update", "source": "orca:item-5@77", "said_at": AT, "about": 4, "sets": "deferred", "origin": "chose", "text": "다음에"},
]}


def _batch(index: int = 0, **changes: Any) -> dict[str, Any]:
    made = copy.deepcopy(BATCH)
    made.update({name: changes.pop(name) for name in ("project", "agent", "device") if name in changes})
    made["entries"][index].update(changes)
    return made


def test_a_valid_batch_keeps_the_text_as_it_is() -> None:
    entries = Batch.parse(copy.deepcopy(BATCH)).entries
    assert len(entries) == 5 and entries[0].text == "목록으로 보여줘\n둘째 줄 "
    assert entries[1].reason is None, "a blank field is unknown"


@pytest.mark.parametrize(("index", "changes"), [
    *((1, {"text": text}) for text in (
        "react@19.1.0으로 고정", "actions/checkout@v4.1.0", "v1.2.3.4", "@types/node", REPO + "pull/3 참고",
        "design.md와 config.py", "비율 3:2", "map://zone_01", "a" * 2000, "1.2.3.4.5", "src/pages/home/index.tsx",
        "src/home/a", "my-a/home/x", "max_tokens는 1024",
        "서버는 [가림], 폴더는 [가림], 설정은 [가림]")),
    (1, {"source": "https://github.com/example/home/pull/12"}),
    (3, {"sets": "replaced", "text": "새 정렬 결정으로 바뀜"}),
    (4, {"sets": "replaced"}),
])
def test_accepted(index: int, changes: dict[str, Any]) -> None:
    Batch.parse(_batch(index, **changes))


@pytest.mark.parametrize(("index", "changes", "why"), [
    (0, {"origin": None}, "owner_request needs origin"),
    (1, {"origin": "said"}, "origin is not for ai_decision"),
    (0, {"text": "a" * 2001}, "entries.0.text (string_too_long)"),
    (0, {"text": None}, "text is missing"),
    (0, {"text": "  "}, "text is missing"),
    (0, {"text": "a\x00b"}, "control characters"),
    (0, {"text": "a\ud800b"}, "entries.0.text"),
    (0, {"reason": "z"}, "only for ai_decision"),
    (0, {"source": "https://jira.example.test/X-1"}, "entries.0.source"),
    (0, {"source": "http://github.com/a"}, "entries.0.source"),
    (0, {"source": "https://github.com/a?token=b"}, "entries.0.source"),
    (0, {"source": "file:/var/x"}, "entries.0.source"),
    (0, {"source": "mail:" + MAIL}, "entries.0.source"),
    (0, {"source": "wiki:intra.corp.example"}, "entries.0.source"),
    (0, {"source": f"chat:intra.corp.example@{AT}"}, "entries.0.source"),
    (0, {"source": "chat:a@2026-01-02T09:00+09:00"}, "entries.0.source"),
    (0, {"said_at": "2026-01-02T09:00:05"}, "timezone_aware"),
    (0, {"said_at": "2099-01-02T09:00:05+09:00"}, "said_at is in the future"),
    (0, {"item": True}, "entries.0.item"),
    (0, {"item": 51}, "entries.0.item"),
    (2, {"item": 1}, "different item numbers"),
    (2, {"sets": "done"}, "can only set replaced"),
    (2, {"sets": None}, "about and sets go together"),
    (3, {"about": None, "sets": None}, "update needs both"),
    (3, {"sets": "replaced"}, "text is missing"),
    (4, {"text": None}, "text is missing"),
    (0, {"SECRETname": "v"}, "extra_forbidden"),
    (0, {"project": "Demo App"}, "project (string_pattern_mismatch)"),
    (0, {"agent": TOKEN}, "agent looks like"),
    (0, {"device": TOKEN}, "device looks like"),
    (0, {"device": "10.1.2.3"}, "device looks like"),
    (0, {"text": "x " * 1100 + "password: hunter2zz"}, "entries.0.text"),
    (0, {"text": "x " * 900 + "1234567890" * 15 + " password: hunter2zz"}, "entries.0.text"),
    (0, {"text": "x" * 1900 + " password: hunter2zz"}, "entries.0.text looks like"),
    (0, {"text": "비밀번호: abcd1234"}, "entries.0.text looks like"),
    (0, {"text": HOME}, "entries.0.text looks like"),
    (0, {"text": MAIL + "으로"}, "entries.0.text looks like"),
    (0, {"text": "서버10.1.2.3"}, "entries.0.text looks like"),
    (1, {"reason": "http://jira.example.test/X-1 참고"}, "entries.1.reason looks like"),
    (1, {"rejected": "HTTPS://jira.example/a"}, "entries.1.rejected looks like"),
    (1, {"revert": "https://github.com.jira.example/a"}, "entries.1.revert looks like"),
    (1, {"title": MAIL}, "entries.1.title looks like"),
    (1, {"source": REPO + "blob/" + TOKEN}, "entries.1.source looks like"),
    (0, {"text": "경로는/ho" + "me/someone/x"}, "entries.0.text looks like"),
    (0, {"text": "-I/ho" + "me/someone/include"}, "entries.0.text looks like"),
    (0, {"text": "C:\\Us" + "ers\\someone"}, "entries.0.text looks like"),
    (0, {"text": "~/someone"}, "entries.0.text looks like"),
    (0, {"text": "c:\\us" + "ers\\someone"}, "entries.0.text looks like"),
    (0, {"text": "C:\\\\Us" + "ers\\\\someone"}, "entries.0.text looks like"),
    (0, {"text": "서버는 10.1.2.3."}, "entries.0.text looks like"),
    (0, {"source": "orca:item@１"}, "entries.0.source"),
    (0, {"source": "chat:a@２026-01-02T09:00:05+09:00"}, "entries.0.source"),
    (0, {"said_at": 1767343920}, "entries.0.said_at"),
    (0, {"said_at": "1767343920"}, "entries.0.said_at"),
])
def test_refused_without_repeating_the_input(index: int, changes: dict[str, Any], why: str) -> None:
    with pytest.raises(ValueError) as refused:
        Batch.parse(_batch(index, **changes))
    said = str(refused.value)
    assert said.startswith("Nothing was saved. ") and why in said
    for leak in ("hunter2", "abcd1234", "SECRETname", "jira.example", "corp.example", "someone", "10.1.2.3", TOKEN):
        assert leak not in said


def test_every_wrong_place_is_named_at_once_up_to_ten() -> None:
    made = _batch(1, reason=MAIL, device=TOKEN)
    made["entries"][0]["text"] = HOME
    with pytest.raises(ValueError, match=r"^Nothing was saved\. device, entries\.0\.text, entries\.1\.reason looks like") as refused:
        Batch.parse(made)
    for advice in ("the whole address, path or name=value with [가림]", "A name=value that is no secret can be said in words, without ':' or '='.",
                   "origin=summary", "A source, agent or device cannot be masked: name another original, or use a plain name"):
        assert advice in str(refused.value)
    many = [BATCH["entries"][1] | {"item": n, "text": MAIL} for n in range(1, 13)]
    with pytest.raises(ValueError, match=r"entries\.9\.text looks like"):
        Batch.parse(BATCH | {"entries": many})


@pytest.mark.parametrize("entries", [[], [BATCH["entries"][0]] * 21, None, "x"])
def test_a_batch_has_1_to_20_entries(entries: Any) -> None:
    with pytest.raises(ValueError, match="^Nothing was saved. "):
        Batch.parse({**BATCH, "entries": entries})


def test_only_the_owners_words_put_a_request_off_withdraw_or_replace_it() -> None:
    table = {
        ("owner_request", True, "owner_request"): {"replaced"},
        ("owner_request", True, "ai_decision"): {"replaced"},
        ("ai_decision", False, "ai_decision"): {"replaced"},
        ("update", True, "owner_request"): set(STATES),
        ("update", False, "owner_request"): {"active", "done"},
        ("update", True, "ai_decision"): {"active", "reverted", "replaced"},
        ("update", False, "ai_decision"): {"active", "reverted", "replaced"},
    }
    for kind in ("owner_request", "ai_decision", "update"):
        for by_owner in (True, False):
            for target in ("owner_request", "ai_decision", "update"):
                if (kind, by_owner) not in {("owner_request", False), ("ai_decision", True)}:  # the contract refuses these
                    assert may_set(kind, by_owner, target) == table.get((kind, by_owner, target), set()), (kind, by_owner, target)


ON = {
    "knowgate_project_log_owner": " owner@example.com ".upper(),
    "knowgate_project_log_projects": '{"sample-game": "예시 게임", "demo": "Demo"}',
    "knowgate_status_page_enabled": True,
    "knowgate_status_cf_access_team_domain": "example.cloudflareaccess.com",
    "knowgate_status_cf_access_aud": "aud-1",
    "knowgate_status_allowed_emails": "other@example.com,owner@example.com",
}


def test_on_only_when_every_condition_holds(caplog: pytest.LogCaptureFixture) -> None:
    repo = Mock(spec=PostgresKnowledgeRepository)
    log = build_project_log(_base_settings(**ON), repo)
    assert log is not None and not caplog.records
    assert log.owner == "owner@example.com" and log.projects == {"sample-game": "예시 게임", "demo": "Demo"}

    assert build_project_log(_base_settings(**ON), object()) is None, "needs PostgreSQL"
    for name, value in [
        ("knowgate_project_log_owner", ""), ("knowgate_project_log_owner", "stranger@example.com"),
        ("knowgate_status_page_enabled", False), ("knowgate_status_cf_access_team_domain", "evil.example.com"),
        ("knowgate_status_cf_access_aud", " "), ("knowgate_status_allowed_emails", "owner@example.com,broken"),
        ("knowgate_jev_profile", "company"), ("knowgate_auth_mode", "demo"),
        *(("knowgate_project_log_projects", value) for value in (
            "", "{", "[]", "{}", '{"a":1}', '{"a":" "}', '{"Bad Name":"x"}', '{"a\\n":"x"}', '{"a":"x","a":"y"}',
            json.dumps({"a": "x" * 41}), json.dumps({f"p{n}": "x" for n in range(51)}), "[" * 100_000)),
    ]:
        caplog.clear()
        assert build_project_log(_base_settings(**{**ON, name: value}), repo) is None, (name, value)
        said = caplog.text
        assert len(caplog.records) == 1 and caplog.records[0].levelno == logging.WARNING
        for leak in ("example.com", "sample-game", "Bad Name", "broken"):
            assert leak not in said

    caplog.clear()
    assert build_project_log(_base_settings(), repo) is None and not caplog.records, "off by default, silently"


@pytest.mark.parametrize("projects", ["", "{", '{"a":1}', ON["knowgate_project_log_projects"]])
def test_the_app_starts_with_any_setting_and_memory_storage_keeps_it_off(projects: str) -> None:
    app = create_app(_base_settings(**{**ON, "knowgate_project_log_projects": projects}))
    assert app.state.project_log is None


def test_nothing_that_decides_or_runs_work_reads_the_log() -> None:
    """A copied sentence of the owner must never count as an approval."""
    for block in ("tasks", "approvals", "healing", "improve"):
        files = list((ROOT / "src" / "knowgate" / block).rglob("*.py"))
        assert files and not [path.name for path in files if "project_log" in path.read_text(encoding="utf-8")]
