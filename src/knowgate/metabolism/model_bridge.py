"""Lets the composter use any PaidJsonModelPort."""

from __future__ import annotations

import json
from decimal import Decimal

from pydantic import ValidationError

from knowgate.domain.budget import PaidJsonModelPort, PaidJsonRequest
from knowgate.metabolism.composter import (
    CompostModelRequest,
    CompostModelResponse,
    ContradictionVerdict,
)

_TEXTS = {"type": "ARRAY", "items": {"type": "STRING"}}
_RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "verdict": {"type": "STRING", "enum": [verdict.value for verdict in ContradictionVerdict]},
        "summary_lines": _TEXTS,
        "citations": _TEXTS,
        "contradicting_document_ids": _TEXTS,
        "rationale": {"type": "STRING"},
    },
    "required": ["verdict", "summary_lines", "citations", "contradicting_document_ids", "rationale"],
}


class ComposterModelBridge:
    # Reasoning tokens count against max_output_tokens: with 1024 they could cut off the JSON of the answer.
    def __init__(self, model: PaidJsonModelPort, *, max_output_tokens: int = 2048, temperature: float = 0.0) -> None:
        self._model, self._max_output_tokens, self._temperature = model, max_output_tokens, temperature

    @property
    def model_id(self) -> str:
        return self._model.model_id

    def estimate_max_cost_krw(self, request: CompostModelRequest) -> Decimal:
        return self._model.estimate_max_cost_krw(self._paid_request(request))

    def analyze(self, request: CompostModelRequest) -> CompostModelResponse:
        answer = self._model.generate_json(self._paid_request(request))
        cost = answer.actual_cost_krw
        # As JSON, because the strict model takes lists and enum values only from there. The cost is never the model's.
        content = json.dumps(answer.payload | {"actual_cost_krw": None if cost is None else str(cost)})
        try:
            return CompostModelResponse.model_validate_json(content)
        except ValidationError:
            # Raising would lose the cost. The composter refuses this incomplete answer and settles what it cost.
            return CompostModelResponse.model_construct(actual_cost_krw=cost)

    def _paid_request(self, request: CompostModelRequest) -> PaidJsonRequest:
        return PaidJsonRequest(
            system_prompt=request.system_prompt, user_prompt=request.user_prompt, response_schema=_RESPONSE_SCHEMA,
            max_output_tokens=self._max_output_tokens, temperature=self._temperature)
