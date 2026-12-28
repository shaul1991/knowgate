from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from knowgate.domain.models import KnowledgeTier

INTENT_CONFIDENCE_THRESHOLD = 0.70
DOC_AUTO_CONFIDENCE_THRESHOLD = 0.85
PERSONAL_ROUTE_CONFIDENCE_THRESHOLD = 0.70
MAX_DOC_EXCERPT_CHARS = 1200


class JevAnswerView(Protocol):
    @property
    def choice(self) -> str | None: ...
    @property
    def confidence(self) -> float | None: ...


class JevDecisionView(Protocol):
    @property
    def ok(self) -> bool: ...
    @property
    def reason(self) -> str: ...
    @property
    def answers(self) -> Mapping[str, JevAnswerView]: ...


class JevDecider(Protocol):
    """분류기가 호출하는 부분만 정한 계약. 구현은 adapters.ai.jev_client.JevSystemOneClient."""

    def decide(self, state: str, questions: dict[str, Any]) -> JevDecisionView: ...


class QueryIntent(StrEnum):
    FACT_LOOKUP = "FACT_LOOKUP"
    POLICY_COMPARE = "POLICY_COMPARE"
    INCIDENT_ANALYSIS = "INCIDENT_ANALYSIS"
    LIVE_METRICS = "LIVE_METRICS"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNKNOWN = "UNKNOWN"


class PersonalQueryIntent(StrEnum):
    FACT_LOOKUP = "FACT_LOOKUP"
    TIMELINE_EVENT = "TIMELINE_EVENT"
    RESUME_CAREER = "RESUME_CAREER"
    TASK_HISTORY = "TASK_HISTORY"
    BROAD_SYNTHESIS = "BROAD_SYNTHESIS"
    UNKNOWN = "UNKNOWN"


class PersonalMemoryType(StrEnum):
    SSOT = "ssot"
    EVENT_LOG = "event_log"
    CAREER_NOTE = "career_note"
    RESEARCH = "research"
    RAW_SKIP = "raw_skip"


class QueryIntentResult(BaseModel):
    intent: QueryIntent = QueryIntent.UNKNOWN
    confidence: float | None = None
    source: str = "fallback"  # jev | fallback:<reason> | low_confidence


class PersonalQueryRoutingResult(BaseModel):
    target_workspace: str = "all"  # one of allowed workspaces or "all"
    intent: PersonalQueryIntent = PersonalQueryIntent.UNKNOWN
    workspace_confidence: float | None = None
    intent_confidence: float | None = None
    source: str = "fallback"


class PersonalDocumentClassification(BaseModel):
    workspace: str = "main"
    memory_type: PersonalMemoryType = PersonalMemoryType.EVENT_LOG
    sensitivity: Literal["safe", "work_meta_only"] = "safe"
    requires_abstraction: bool = False
    workspace_confidence: float | None = None
    memory_type_confidence: float | None = None
    suggested_tags: list[str] = Field(default_factory=list)
    source: str = "fallback"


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

_PERSONAL_WORKSPACE_DESCRIPTIONS: dict[str, str] = {
    "main": (
        "Career notes, resume achievements, technical research, security baselines, software architecture, "
        "and completed task worklogs (커리어, 이력서, 기술 리서치, 아키텍처, 완료 작업 기록)."
    ),
    "family": (
        "Family health records, child medication/fever logs, hospital visits, insurance claims, and family schedules "
        "(가족, 아이, 바다, 병원, 해열제, 약, 실손 보험, 진료 기록)."
    ),
    "personal": (
        "Personal daily journal, life reflections, personal profile, preferences, personal decisions, and to-do history "
        "(일기, 저널, 개인 프로필, 선호, 개인 결정 기록)."
    ),
    "ops": (
        "Devices (workstations, home-lab, cloud-servers), SSH/Docker/Caddy/Cloudflare Access/MCP configuration, "
        "KnowGate server deployment, backup/sync cron, monitoring status, and server infrastructure "
        "(서버 배포, 맥북, 도커, 설정, 인프라, 모니터링)."
    ),
    "all": "Cross-domain query spanning multiple areas, broad life/work history, or ambiguous workspace.",
}


def _build_personal_query_questions(allowed_workspaces: list[str]) -> dict[str, dict[str, object]]:
    ws_criteria: dict[str, str] = {}
    for ws in allowed_workspaces:
        ws_criteria[ws] = _PERSONAL_WORKSPACE_DESCRIPTIONS.get(
            ws, f"Personal knowledge documents stored in workspace '{ws}'."
        )
    ws_criteria["all"] = _PERSONAL_WORKSPACE_DESCRIPTIONS["all"]
    return {
        "target_workspace": {
            "type": "choice",
            "instructions": "Select the best personal second-brain workspace to answer this user query, or 'all' if it spans multiple domains.",
            "criteria": ws_criteria,
        },
        "personal_intent": {
            "type": "choice",
            "instructions": "Classify the user's intent for a personal second-brain knowledge search.",
            "criteria": {
                "FACT_LOOKUP": "Looking up a specific fact, config value, dosage, address, rule, or setting.",
                "TIMELINE_EVENT": "Searching a date-based event, journal entry, medical visit, or chronological log.",
                "RESUME_CAREER": "Drafting a resume, summarizing career impact, tech stack choices, or engineering projects.",
                "TASK_HISTORY": "Reviewing past completed tasks, decisions, PRs, handoffs, or work history.",
                "BROAD_SYNTHESIS": "General open-ended synthesis, brainstorming, or multi-document summary.",
            },
        },
    }


def _build_personal_doc_questions(allowed_workspaces: list[str]) -> dict[str, dict[str, object]]:
    ws_criteria: dict[str, str] = {}
    for ws in allowed_workspaces:
        ws_criteria[ws] = _PERSONAL_WORKSPACE_DESCRIPTIONS.get(
            ws, f"Personal knowledge documents stored in workspace '{ws}'."
        )
    return {
        "workspace": {
            "type": "choice",
            "instructions": "Select the target workspace for storing this personal second-brain note.",
            "criteria": ws_criteria,
        },
        "memory_type": {
            "type": "choice",
            "instructions": "Classify how this note should be curated in the second brain.",
            "criteria": {
                "ssot": "Current baseline, configuration, profile, architecture rule, or living reference that supersedes prior state.",
                "event_log": "Dated event, journal entry, family health/visit/claim record, or worklog appended over time.",
                "career_note": "Technical implementation, architecture decision, troubleshooting, or measurable engineering impact for resume/career.",
                "research": "Market, competitor, technology, or structured comparative investigation with sources.",
                "raw_skip": "Ephemeral chitchat, temporary scratch text, or low-signal noise not worth indexing.",
            },
        },
        "sensitivity": {
            "type": "choice",
            "instructions": "Detect whether this text contains proprietary employer secrets (internal URLs, confidential source code, customer data, credentials) that must be abstracted.",
            "criteria": {
                "safe": "Personal, family, public/open-source, or already properly abstracted technical note safe for personal storage.",
                "work_meta_only": "Contains concrete employer proprietary names, internal URLs, private client data, or confidential business figures requiring abstraction.",
            },
        },
    }


class KnowGateJevClassifier:
    """순수 JevSystemOneClient 기반 KnowGate 분류 서비스 (company / personal 프로필 지원).

    - company 프로필: 사내 질의 의도 분류 + 문서 계층·도메인 Fail-Closed 추천
    - personal 프로필: 개인 세컨드브레인 워크스페이스 라우팅 + 메모리 유형/민감도 분류
    """

    def __init__(
        self,
        jev_client: JevDecider,
        *,
        profile: Literal["company", "personal"] = "company",
    ) -> None:
        self.jev_client = jev_client
        self.profile = profile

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

    def classify_personal_query(
        self,
        query: str,
        allowed_workspaces: list[str] | None = None,
    ) -> PersonalQueryRoutingResult:
        """개인 세컨드브레인 질의를 워크스페이스·검색 의도로 자동 라우팅한다."""
        workspaces = [w.strip() for w in (allowed_workspaces or ["main", "family", "personal", "ops"]) if w.strip()]
        if not workspaces:
            workspaces = ["main"]
        questions = _build_personal_query_questions(workspaces)
        res = self.jev_client.decide(query, questions)
        if not res.ok:
            return PersonalQueryRoutingResult(
                target_workspace="all" if len(workspaces) > 1 else workspaces[0],
                intent=PersonalQueryIntent.UNKNOWN,
                source=f"fallback:{res.reason}",
            )

        ws_ans = res.answers.get("target_workspace")
        intent_ans = res.answers.get("personal_intent")

        raw_ws = (ws_ans.choice or "").strip() if ws_ans else ""
        ws_conf = ws_ans.confidence if ws_ans else None
        if raw_ws in workspaces and ws_conf is not None and ws_conf >= PERSONAL_ROUTE_CONFIDENCE_THRESHOLD:
            target_ws = raw_ws
        else:
            target_ws = "all" if len(workspaces) > 1 else workspaces[0]

        raw_intent = (intent_ans.choice or "").strip().upper() if intent_ans else ""
        intent_conf = intent_ans.confidence if intent_ans else None
        try:
            parsed_intent = PersonalQueryIntent(raw_intent)
        except ValueError:
            parsed_intent = PersonalQueryIntent.UNKNOWN
        if intent_conf is None or intent_conf < INTENT_CONFIDENCE_THRESHOLD:
            parsed_intent = PersonalQueryIntent.UNKNOWN

        return PersonalQueryRoutingResult(
            target_workspace=target_ws,
            intent=parsed_intent,
            workspace_confidence=ws_conf,
            intent_confidence=intent_conf,
            source="jev",
        )

    def classify_personal_document(
        self,
        title: str,
        excerpt: str,
        *,
        source_hint: str = "",
        allowed_workspaces: list[str] | None = None,
        default_workspace: str = "main",
    ) -> PersonalDocumentClassification:
        """개인 세컨드브레인 노트/이벤트의 워크스페이스·저장 유형·민감도를 판별한다."""
        workspaces = [w.strip() for w in (allowed_workspaces or ["main", "family", "personal", "ops"]) if w.strip()]
        fallback_ws = default_workspace if default_workspace in workspaces else (workspaces[0] if workspaces else "main")

        state_parts = [f"Title: {title.strip()}"]
        if source_hint.strip():
            state_parts.append(f"Source: {source_hint.strip()}")
        state_parts.append(f"Excerpt:\n{excerpt.strip()[:MAX_DOC_EXCERPT_CHARS]}")
        state = "\n".join(state_parts)

        questions = _build_personal_doc_questions(workspaces or [fallback_ws])
        res = self.jev_client.decide(state, questions)
        if not res.ok:
            # 시크릿이 감지돼 차단된 경우 Fail-Closed로 추상화/차단 플래그를 켠다.
            return PersonalDocumentClassification(
                workspace=fallback_ws,
                memory_type=PersonalMemoryType.EVENT_LOG,
                sensitivity="work_meta_only" if res.reason == "blocked_secret" else "safe",
                requires_abstraction=(res.reason == "blocked_secret"),
                source=f"fallback:{res.reason}",
            )

        ws_ans = res.answers.get("workspace")
        mem_ans = res.answers.get("memory_type")
        sens_ans = res.answers.get("sensitivity")

        raw_ws = (ws_ans.choice or "").strip() if ws_ans else ""
        ws_conf = ws_ans.confidence if ws_ans else None
        chosen_ws = (
            raw_ws
            if raw_ws in workspaces and ws_conf is not None and ws_conf >= PERSONAL_ROUTE_CONFIDENCE_THRESHOLD
            else fallback_ws
        )

        raw_mem = (mem_ans.choice or "").strip().lower() if mem_ans else ""
        mem_conf = mem_ans.confidence if mem_ans else None
        try:
            chosen_mem = PersonalMemoryType(raw_mem)
        except ValueError:
            chosen_mem = PersonalMemoryType.EVENT_LOG
        if mem_conf is None or mem_conf < INTENT_CONFIDENCE_THRESHOLD:
            chosen_mem = PersonalMemoryType.EVENT_LOG

        raw_sens = (sens_ans.choice or "").strip().lower() if sens_ans else ""
        sens_conf = sens_ans.confidence if sens_ans else None
        if raw_sens == "work_meta_only" and (sens_conf is None or sens_conf >= 0.60):
            sensitivity: Literal["safe", "work_meta_only"] = "work_meta_only"
            requires_abstraction = True
        else:
            sensitivity = "safe"
            requires_abstraction = False

        suggested_tags: list[str] = [chosen_mem.value]
        if chosen_ws not in suggested_tags:
            suggested_tags.append(chosen_ws)
        if requires_abstraction:
            suggested_tags.append("work-meta")

        return PersonalDocumentClassification(
            workspace=chosen_ws,
            memory_type=chosen_mem,
            sensitivity=sensitivity,
            requires_abstraction=requires_abstraction,
            workspace_confidence=ws_conf,
            memory_type_confidence=mem_conf,
            suggested_tags=suggested_tags,
            source="jev" if raw_sens in ("safe", "work_meta_only") else "fallback:missing_sensitivity",
        )
