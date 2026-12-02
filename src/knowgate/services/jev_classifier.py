from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field

from knowgate.adapters.ai.jev_client import JevSystemOneClient
from knowgate.domain.models import KnowledgeTier

INTENT_CONFIDENCE_THRESHOLD = 0.70
DOC_AUTO_CONFIDENCE_THRESHOLD = 0.85
MAX_DOC_EXCERPT_CHARS = 1200


class QueryIntent(StrEnum):
    FACT_LOOKUP = "FACT_LOOKUP"
    POLICY_COMPARE = "POLICY_COMPARE"
    INCIDENT_ANALYSIS = "INCIDENT_ANALYSIS"
    LIVE_METRICS = "LIVE_METRICS"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNKNOWN = "UNKNOWN"


class QueryIntentResult(BaseModel):
    intent: QueryIntent = QueryIntent.UNKNOWN
    confidence: float | None = None
    source: str = "fallback"  # jev | fallback:<reason> | low_confidence


class DocumentClassificationRecommendation(BaseModel):
    recommended_tier: KnowledgeTier = KnowledgeTier.PERSONAL
    recommended_scope_labels: dict[str, str] = Field(default_factory=dict)
    tier_confidence: float | None = None
    domain_confidence: float | None = None
    requires_human_approval: bool = True
    approval_reason: str = "Fail-Closed 기본값: 담당자 검토 후 승인 필요"
    source: str = "fallback"


_QUERY_INTENT_QUESTIONS = {
    "query_intent": {
        "type": "choice",
        "instructions": "Classify the user's intent for an internal engineering/operations knowledge base query.",
        "criteria": {
            "FACT_LOOKUP": "Single-fact lookup such as an error code, table name, port number, threshold, or one policy rule.",
            "POLICY_COMPARE": "Comparing multiple policies, exceptions, or summarizing a multi-step operational procedure.",
            "INCIDENT_ANALYSIS": "Root cause troubleshooting, postmortem analysis, security/break-glass impact, or architecture review.",
            "LIVE_METRICS": "Asking for real-time production metrics, current error rate, live traffic, or current server status.",
            "OUT_OF_SCOPE": "Casual chitchat or general questions unrelated to internal company/engineering knowledge.",
        },
    }
}

_DOC_CLASSIFICATION_QUESTIONS = {
    "tier": {
        "type": "choice",
        "instructions": "Recommend the knowledge visibility tier for this internal document.",
        "criteria": {
            "company": "Company-wide official policy, standard error catalog, or architecture baseline applicable to all teams.",
            "group": "Team-specific or role-restricted operational runbook, on-call guide, security policy, or project exception.",
            "personal": "Individual local notes, personal debugging tips, sandbox ports, or draft memos.",
        },
    },
    "domain": {
        "type": "choice",
        "instructions": "Identify the primary technical/business domain of this document.",
        "criteria": {
            "payment": "Coupons, discounts, pricing, refunds, or payment gateways.",
            "settlement": "Settlement batches, reconciliation, accounting adjustments, or payout jobs.",
            "order": "Order lifecycle, shipping fees, cancellations, or checkout errors.",
            "infra": "Traffic fallback, caching, Kubernetes, databases, or incident postmortems.",
            "security": "Production DB access, break-glass approvals, credentials, or access control policies.",
            "general": "General notes or cross-cutting topics with no single domain.",
        },
    },
}

_VALID_DOMAINS = {"payment", "settlement", "order", "infra", "security", "general"}


class KnowGateJevClassifier:
    """순수 JevSystemOneClient 기반 KnowGate 2축 분류 서비스.

    1. 질의 의도 분류 (`classify_query_intent`)
    2. 문서 계층·도메인 스코프 자동 분류 추천 (`recommend_document_classification`, Fail-Closed)
    """

    def __init__(self, jev_client: JevSystemOneClient) -> None:
        self.jev_client = jev_client

    def classify_query_intent(self, query: str) -> QueryIntentResult:
        res = self.jev_client.decide(query, _QUERY_INTENT_QUESTIONS)
        if not res.ok:
            return QueryIntentResult(intent=QueryIntent.UNKNOWN, confidence=None, source=f"fallback:{res.reason}")

        ans = res.answers.get("query_intent")
        if not ans or not ans.choice:
            return QueryIntentResult(intent=QueryIntent.UNKNOWN, confidence=None, source="fallback:missing_answer")

        try:
            intent = QueryIntent(ans.choice.upper())
        except ValueError:
            return QueryIntentResult(intent=QueryIntent.UNKNOWN, confidence=ans.confidence, source="fallback:unknown_choice")

        if ans.confidence is None or ans.confidence < INTENT_CONFIDENCE_THRESHOLD:
            return QueryIntentResult(intent=QueryIntent.UNKNOWN, confidence=ans.confidence, source="low_confidence")

        return QueryIntentResult(intent=intent, confidence=ans.confidence, source="jev")

    def recommend_document_classification(
        self,
        title: str,
        excerpt: str,
        source_hint: str = "",
    ) -> DocumentClassificationRecommendation:
        state_parts = [f"Title: {title.strip()}"]
        if source_hint.strip():
            state_parts.append(f"Source: {source_hint.strip()}")
        state_parts.append(f"Excerpt:\n{excerpt.strip()[:MAX_DOC_EXCERPT_CHARS]}")
        state = "\n".join(state_parts)

        res = self.jev_client.decide(state, _DOC_CLASSIFICATION_QUESTIONS)
        if not res.ok:
            return DocumentClassificationRecommendation(
                recommended_tier=KnowledgeTier.PERSONAL,
                recommended_scope_labels={},
                requires_human_approval=True,
                approval_reason=f"Fail-Closed({res.reason}): 자동 분류 불가로 개인/초안 격리 후 담당자 확인 필요",
                source=f"fallback:{res.reason}",
            )

        tier_ans = res.answers.get("tier")
        dom_ans = res.answers.get("domain")

        raw_tier = (tier_ans.choice or "").lower() if tier_ans else ""
        tier_conf = tier_ans.confidence if tier_ans else None
        raw_dom = (dom_ans.choice or "").lower() if dom_ans else ""
        dom_conf = dom_ans.confidence if dom_ans else None

        try:
            rec_tier = KnowledgeTier(raw_tier)
        except ValueError:
            rec_tier = KnowledgeTier.PERSONAL
            tier_conf = None

        domain_confident = (
            raw_dom in _VALID_DOMAINS
            and dom_conf is not None
            and dom_conf >= INTENT_CONFIDENCE_THRESHOLD
        )
        scope_labels: dict[str, str] = {}
        if domain_confident and raw_dom != "general":
            scope_labels["domain"] = raw_dom

        # Fail-Closed 거버넌스 불변식:
        # 1) tier 신뢰도 미달 시 personal로 보수 격리 + 사람 승인 필수
        # 2) company(전사 공개) 또는 security 도메인(신뢰도 무관)은 영구 사람 승인 필수
        # 3) domain이 누락·미인식·신뢰도 미달(<0.70)이면 자동 승인 금지(사람 승인 필수)
        if tier_conf is None or tier_conf < DOC_AUTO_CONFIDENCE_THRESHOLD:
            return DocumentClassificationRecommendation(
                recommended_tier=KnowledgeTier.PERSONAL,
                recommended_scope_labels=scope_labels,
                tier_confidence=tier_conf,
                domain_confidence=dom_conf,
                requires_human_approval=True,
                approval_reason="신뢰도 기준(0.85) 미달로 personal 격리 — 담당자 승인 필요",
                source="jev:low_confidence",
            )

        if rec_tier == KnowledgeTier.COMPANY or raw_dom == "security":
            return DocumentClassificationRecommendation(
                recommended_tier=rec_tier,
                recommended_scope_labels=scope_labels,
                tier_confidence=tier_conf,
                domain_confidence=dom_conf,
                requires_human_approval=True,
                approval_reason="전사 공개(company) 또는 보안(security) 경계 문서 — 영구 사람 승인 필수",
                source="jev",
            )

        if not domain_confident:
            return DocumentClassificationRecommendation(
                recommended_tier=rec_tier,
                recommended_scope_labels=scope_labels,
                tier_confidence=tier_conf,
                domain_confidence=dom_conf,
                requires_human_approval=True,
                approval_reason="도메인 분류 누락·미인식 또는 신뢰도 기준(0.70) 미달 — 담당자 승인 필요",
                source="jev:low_confidence",
            )

        return DocumentClassificationRecommendation(
            recommended_tier=rec_tier,
            recommended_scope_labels=scope_labels,
            tier_confidence=tier_conf,
            domain_confidence=dom_conf,
            requires_human_approval=False,
            approval_reason="고신뢰(>=0.85) 보수 경계 분류 — 자동 추천 적용 가능",
            source="jev",
        )
