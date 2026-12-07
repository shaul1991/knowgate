"""Judge regression: controlled responses prove scoring, not live retrieval quality."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from knowgate.domain.models import AskResponse, Citation, KnowledgeTier
from knowgate.eval.dataset import load_eval_suite
from knowgate.eval.live_answer_targeting import RecordingReranker, _failure_stage
from knowgate.eval.runner import _evaluate_knowgate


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
