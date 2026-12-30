"""Cases of the paid JSON adapter and its bridge next to their frozen contract tests. No network, no paid call."""

from __future__ import annotations

import json
from decimal import Decimal as D

import httpx
import pytest
from test_hub744_pr6_paid_adapter_contract import (
    FAKE_GEMINI_KEY,
    NOW,
    TEST_MODEL,
    TEST_RATE_KEY,
    _gemini_ok_body,
    _make_guard,
    _make_monthly_approval,
    _make_pair,
    _sample_paid_request,
)

from knowgate.adapters.ai.gemini_json import GeminiJsonAdapter, GeminiJsonError
from knowgate.domain import budget as core_budget
from knowgate.metabolism import composter as composter_mod
from knowgate.metabolism.model_bridge import ComposterModelBridge

RATES = (D("0.30"), D("2.50"))
ANSWER = {"verdict": "no_contradiction", "summary_lines": ["Consistent."], "citations": ["doc-1"],
          "contradicting_document_ids": [], "rationale": ""}


def adapter(reply, sent=None, **kwargs):
    """`reply` is the body of a 200 answer, a response or an error."""
    def handler(request):
        if sent is not None:
            sent.append(request)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply)

    settings = {"model": TEST_MODEL, "api_key": FAKE_GEMINI_KEY, "usage_rates": {TEST_RATE_KEY: RATES}, "krw_per_usd": D(1450)} | kwargs
    return GeminiJsonAdapter(transport=httpx.MockTransport(handler), **settings)


def compost(reply, guard):
    return composter_mod.SecondPassComposter(
        budget=guard, model=ComposterModelBridge(adapter(reply)), mode="propose",
    ).propose(_make_pair(), monthly_approval=_make_monthly_approval(), now=NOW)


def test_answer_in_several_parts_is_joined_without_the_thoughts():
    body = _gemini_ok_body({})
    body["candidates"][0]["content"]["parts"] = [
        {"text": "let me think", "thought": True}, {"text": '{"a": '}, {"text": "1}"}]
    assert adapter(body).generate_json(_sample_paid_request()).payload == {"a": 1}


@pytest.mark.parametrize("usage", [
    {"thoughtsTokenCount": "many"}, {"thoughtsTokenCount": None}, {"promptTokenCount": -1},
    {"candidatesTokenCount": True}, {"candidatesTokenCount": 1.5}])
def test_unreadable_token_count_leaves_the_cost_unknown(usage):
    body = _gemini_ok_body(ANSWER)
    body["usageMetadata"] |= usage
    response = adapter(body).generate_json(_sample_paid_request())
    assert (response.actual_cost_krw, response.input_tokens, response.output_tokens) == (None, None, None)


def test_model_that_does_not_reason_has_a_known_cost():
    response = adapter(_gemini_ok_body(ANSWER, thoughts_tokens=None)).generate_json(_sample_paid_request())
    assert response.actual_cost_krw == core_budget.max_cost_krw(1000, 200, RATES, D(1450))


def test_estimate_covers_every_byte_that_is_sent():
    sent, request = [], _sample_paid_request(user_prompt='한글 "따옴표"\n' * 50)
    model = adapter(_gemini_ok_body(ANSWER), sent)
    model.generate_json(request)
    assert model.estimate_max_cost_krw(request) == core_budget.max_cost_krw(
        len(sent[0].content), request.max_output_tokens, RATES, D(1450))


@pytest.mark.parametrize("case", ["secret in schema", "key with line break", "key outside ASCII", "schema without JSON"])
def test_request_that_cannot_be_sent_is_refused_and_not_recorded(case):
    sent, recorded, request, key = [], [], _sample_paid_request(), FAKE_GEMINI_KEY
    if case == "secret in schema":
        request = request.model_copy(update={"response_schema": {"description": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2"}})
    elif case == "schema without JSON":
        request = request.model_copy(update={"response_schema": {"maximum": float("nan")}})
    else:
        key += "\n" if case == "key with line break" else "키"
    with pytest.raises(core_budget.PaidCallNotStartedError) as caught:
        adapter({}, sent, api_key=key, recorder=recorded.append).generate_json(request)
    assert sent == recorded == []
    assert FAKE_GEMINI_KEY not in str(caught.value)


def refused_before_sending(request, *, estimate_too=True, **settings):
    sent, recorded = [], []
    model = adapter(_gemini_ok_body(ANSWER), sent, recorder=recorded.append, **settings)
    if estimate_too:
        with pytest.raises(core_budget.EstimateUnknownError):
            model.estimate_max_cost_krw(request)
    with pytest.raises(core_budget.PaidCallNotStartedError):
        model.generate_json(request)
    assert sent == recorded == []


@pytest.mark.parametrize("name", [
    "", "../../v1/files", "a/b", "a..b", ".hidden", "gemini-3.8-flash?alt=sse#", "gemini-3.8-flash%2F", "gemini-3.8-flash ",
    "gemini-3.8-flash\n", "모델", "a" * 129, None])
def test_model_name_that_could_change_the_address_is_refused(name):
    refused_before_sending(_sample_paid_request(), model=name, usage_rates={f"gemini/{name}": RATES})


def test_address_of_the_provider_is_fixed():
    with pytest.raises(TypeError):
        adapter({}, base_url="https://example.com")
    sent = []
    adapter(_gemini_ok_body(ANSWER), sent).generate_json(_sample_paid_request())
    assert str(sent[0].url) == (
        f"https://generativelanguage.googleapis.com/v1beta/models/{TEST_MODEL}:generateContent")


@pytest.mark.parametrize("change", [
    {"max_output_tokens": 0}, {"max_output_tokens": True}, {"response_schema": {}}, {"response_schema": {"x": object()}},
    {"system_prompt": "   "}, {"user_prompt": "\n"}, {"temperature": float("nan")}])
def test_request_changed_after_its_validation_is_refused(change):
    request = _sample_paid_request()
    refused_before_sending(request.model_copy(update=change))
    refused_before_sending(core_budget.PaidJsonRequest.model_construct(**dict(request) | change))


@pytest.mark.parametrize("rates", [(D("0.3"),), (), RATES + RATES, "12", D("0.3"), None])
def test_price_that_is_not_a_pair_is_refused(rates):
    refused_before_sending(_sample_paid_request(), usage_rates={TEST_RATE_KEY: rates})


@pytest.mark.parametrize("settings", [
    {"api_key": None}, {"api_key": 12345}, {"api_key": FAKE_GEMINI_KEY.encode()},
    *({"timeout": value} for value in (None, 0, -1, float("nan"), float("inf"), True, "30"))])
def test_unusable_key_or_timeout_is_refused(settings):
    refused_before_sending(_sample_paid_request(), estimate_too=False, **settings)


@pytest.mark.parametrize("reply", [
    httpx.Response(400, json={"error": {"message": "echo of the prompt"}}),
    httpx.Response(200, text="echo of the prompt"),
    httpx.Response(302, headers={"location": "https://example.com/"}),
    httpx.ReadError("echo of the prompt")])
def test_failed_call_is_recorded_once_and_shows_no_text_of_the_provider(reply):
    sent, recorded = [], []
    with pytest.raises(GeminiJsonError) as caught:
        adapter(reply, sent, recorder=recorded.append).generate_json(_sample_paid_request())
    assert len(sent) == 1 and [call.failed for call in recorded] == [True]
    assert "echo" not in str(caught.value) and caught.value.__suppress_context__


@pytest.mark.parametrize("answer", [
    {"verdict": "maybe"}, {"summary_lines": "one text"}, {"citations": ["doc-9"]}, {"extra": 1}])
def test_refused_answer_with_a_known_cost_is_settled_and_allows_the_next_call(answer):
    guard, _ = _make_guard()
    with pytest.raises(composter_mod.InvalidModelOutputError):
        compost(_gemini_ok_body(ANSWER | answer), guard)
    cost = core_budget.max_cost_krw(1000, 300, RATES, D(1450))
    status = guard.snapshot()
    assert (status.actual_spent_krw, status.held_krw, status.has_unsettled) == (cost, D(0), False)
    assert compost(_gemini_ok_body(ANSWER), guard).paid_calls == 1


@pytest.mark.parametrize("usage", [True, False])
def test_model_cannot_state_its_own_cost(usage):
    guard, _ = _make_guard()
    report = compost(_gemini_ok_body(ANSWER | {"actual_cost_krw": "0"}, include_usage=usage), guard)
    assert report.proposal.actual_cost_krw == (
        core_budget.max_cost_krw(1000, 300, RATES, D(1450)) if usage else None)
    assert guard.snapshot().has_unsettled is not usage


def test_bridge_asks_for_exactly_the_fields_that_the_composter_reads():
    sent = []
    bridge = ComposterModelBridge(adapter(_gemini_ok_body(ANSWER), sent))
    bridge.analyze(composter_mod.build_compost_model_request(_make_pair(), model_id=TEST_MODEL))
    schema = json.loads(sent[0].content)["generationConfig"]["responseSchema"]
    ours = {"actual_cost_krw", "proposed_access"}  # never asked of the model
    assert set(schema["properties"]) == set(schema["required"]) == set(composter_mod.CompostModelResponse.model_fields) - ours
    assert set(schema["properties"]["verdict"]["enum"]) == set(composter_mod.ContradictionVerdict)
