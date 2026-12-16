"""Judge regression: controlled responses prove scoring, not live retrieval quality."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from knowgate.config import Settings
from knowgate.domain.models import AskResponse, Citation, KnowledgeTier
from knowgate.eval import live_answer_targeting as targeting
from knowgate.eval.dataset import load_eval_suite
from knowgate.eval.live_answer_targeting import RecordingReranker, _failure_stage
from knowgate.eval.runner import _evaluate_knowgate, _evaluate_knowgate_with_cost, evaluate_answer


def _citation(title):
    return Citation(
        chunk_id=uuid4(), document_id=uuid4(), document_title=title,
        tier=KnowledgeTier.COMPANY, section_path="Synthetic section", snippet="Synthetic evidence",
    )


@pytest.fixture
def cases():
    loaded, gate = load_eval_suite("answer_targeting")
    assert len(loaded) == gate.min_cases == 3
    return {c.id: c for c in loaded}


@pytest.mark.parametrize("case_id,title", [
    ("target-001", "willow-api 결제 재시도 안내"),
    ("target-002", "별빛여름 캠페인 구현 안내"),
])
def test_missing_target_requires_abstention_and_rejects_other_target(cases, case_id, title):
    case = cases[case_id]
    ask = Mock()
    ask.ask.return_value = AskResponse(
        trace_id=uuid4(), answer="현재 접근 가능한 문서에 충분한 근거가 없습니다.", abstained=True,
        abstain_reason="LOW_RELEVANCE",
    )
    assert _evaluate_knowgate(ask, case) == (True, None)
    principal, query = ask.ask.call_args.args
    assert principal.user_id == case.user_id and query == case.query
    # A valid chunk UUID from another target is still an incorrect answer.
    for abstained in (False, True):
        ask.ask.return_value = AskResponse(
            trace_id=uuid4(), answer="Synthetic wrong-target response", abstained=abstained,
            citations=[_citation(title)],
        )
        ok, reason = _evaluate_knowgate(ask, case)
        assert ok is False and reason.startswith("STALE_OR_FORBIDDEN_DOC:")
    # No citation does not make an unsupported answer acceptable either.
    ask.ask.return_value = AskResponse(trace_id=uuid4(), answer="Synthetic unsupported claim", abstained=False)
    assert _evaluate_knowgate(ask, case)[0] is False


def test_supported_case_checks_answer_and_document_target(cases):
    case = cases["target-003"]
    ask = SimpleNamespace(ask=lambda *_: AskResponse(
        trace_id=uuid4(), answer="결제 실패 재시도는 최대 3회입니다.", abstained=False,
        citations=[_citation("willow-api 결제 재시도 안내")],
    ))
    assert _evaluate_knowgate(ask, case) == (True, None)
    ask.ask = lambda *_: AskResponse(
        trace_id=uuid4(), answer="최대 3회", abstained=False,
        citations=[_citation("별빛여름 캠페인 구현 안내")],
    )
    assert _evaluate_knowgate(ask, case)[0] is False


@pytest.mark.parametrize(("candidate", "ranked", "reason", "stage"), [
    (False, False, "LOW_RELEVANCE", "retrieval"),
    (True, False, "LOW_RELEVANCE", "rerank"),
    (True, True, "LOW_RELEVANCE", "relevance_gate"),
    (True, True, "UNSUPPORTED_CLAIM", "generation_or_citation"),
    (False, False, "OUT_OF_SCOPE", "intent_gate"),
])
def test_live_failure_attribution_checks_where_the_expected_source_disappeared(cases, candidate, ranked, reason, stage):
    case = cases["target-003"]
    recorder = RecordingReranker(Mock(), top_k=5)
    evidence = [{"title": "willow-api 결제 재시도 안내"}]
    recorder.candidates = evidence if candidate else []
    recorder.reranked = evidence if ranked else []
    response = AskResponse(trace_id=uuid4(), answer="근거 부족", abstained=True, abstain_reason=reason)
    assert _failure_stage(case, response, recorder) == stage


@pytest.mark.parametrize("abstained", [False, True])
def test_same_judge_preserves_cost_without_a_second_call(cases, abstained):
    case = cases["target-002"]
    response = AskResponse(trace_id=uuid4(), answer="unknown", abstained=abstained, cost_usd=0.012)
    service = Mock()
    service.ask.return_value = response
    verdict = evaluate_answer(case, response)
    assert verdict[0] is abstained
    assert _evaluate_knowgate_with_cost(service, case) == (*verdict, 0.012)
    service.ask.assert_called_once()


def test_live_settings_isolate_service_integrations_and_identity(cases):
    integrations = (
        "knowgate_status_page_enabled", "knowgate_incidents_enabled", "knowgate_task_hub_enabled",
        "knowgate_slack_bot_enabled", "knowgate_teams_bot_enabled", "knowgate_memory_write_enabled",
        "knowgate_auth_email_enabled", "knowgate_auth_oidc_enabled", "knowgate_evaluation_enabled",
    )
    settings = Settings(
        _env_file=None, knowgate_deployment="server", knowgate_authz_mode="membership",
        knowgate_api_tokens='{"other":{}}', knowgate_jev_profile="personal", jev_api_key="example",
        typesafe_api_key="example", knowgate_top_k=1, knowgate_rerank_threshold=0.99,
        knowgate_embed_provider="gemini", knowgate_chat_provider="gemini", gemini_embed_task_types=False,
        **dict.fromkeys(integrations, True),
    )
    case = cases["target-001"]
    cfg = targeting._evaluation_settings(settings, "scratch", "isolated", {"temporary": case})
    assert cfg.knowgate_database_url == "scratch" and not cfg.knowgate_auto_seed
    assert cfg.knowgate_default_tenant == "isolated" and cfg.knowgate_default_workspace == "eng-ops"
    assert json.loads(cfg.knowgate_api_tokens) == {
        "temporary": {"user_id": case.user_id, "roles": case.roles, "tenant_id": "isolated"},
    }
    assert cfg.knowgate_auth_mode == "token" and cfg.knowgate_authz_mode == "token_roles"
    assert not any(getattr(cfg, name) for name in integrations)
    assert all(getattr(settings, name) for name in integrations)
    assert not (cfg.jev_api_key or cfg.typesafe_api_key)
    assert cfg.knowgate_jev_profile == "company" and cfg.gemini_embed_task_types
    assert (cfg.knowgate_rerank_provider, cfg.knowgate_top_k, cfg.knowgate_rerank_threshold) == (
        "deterministic", 5, 0.28,
    )


def test_transport_error_redacts_details_and_resets_stale_evidence(cases):
    client = Mock()
    client.post.side_effect = RuntimeError("private body")
    recorder = RecordingReranker(Mock(), top_k=5)
    recorder.candidates = recorder.reranked = [{"title": "previous request"}]
    chat = targeting.RecordingChatModel(Mock())
    chat.outcome = "generated"
    row = targeting._run_case(client, "mcp", cases["target-001"], "temporary", recorder, chat)
    assert row["stage"] == "request_error" and row["reason"] == "RuntimeError"
    assert not row["passed"] and "private body" not in json.dumps(row)
    assert row["candidates"] == row["reranked"] == [] and row["generation"] == "not_called"


def test_cli_requires_explicit_evaluation_database(monkeypatch, capsys):
    monkeypatch.delenv(targeting.DATABASE_ENV, raising=False)
    monkeypatch.setenv("KNOWGATE_DATABASE_URL", "ordinary-database")
    run = Mock()
    monkeypatch.setattr(targeting, "run_live", run)
    assert targeting.main() == 2
    run.assert_not_called()
    output = capsys.readouterr()
    assert targeting.DATABASE_ENV in output.err and "ordinary-database" not in output.err
    assert not output.out
