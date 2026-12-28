from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from knowgate.adapters.ai.failure import collect
from knowgate.adapters.tools.empty_registry import is_live_query
from knowgate.domain.knowledge_engine import (
    RESERVED_WORKSPACES,
    LiveToolError,
    checked_reading,
)
from knowgate.domain.models import (
    AbstainReason,
    AskResponse,
    Citation,
    DriftStatus,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)
from knowgate.domain.ports import (
    ChatModelPort,
    EmbeddingPort,
    KnowledgeRepositoryPort,
    RerankerPort,
    ToolRegistryPort,
    embed_for_query,
)
from knowgate.services.jev_classifier import (
    KnowGateJevClassifier,
    PersonalQueryRoutingResult,
    QueryIntent,
    QueryIntentResult,
)
from knowgate.services.prompt_builder import build_grounded_chat_request

UUID_CITE_RE = re.compile(
    r"\[([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\]"
)
_BRACKET_GROUP_RE = re.compile(r"\[([^\[\]\n]{36,400})\]")
_RAW_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
NEUTRAL_ABSTAIN_MSG = (
    "현재 접근 가능한 사내 문서에서 충분한 근거를 찾을 수 없습니다. "
    "담당 부서 또는 운영 채널에 확인해 주세요."
)
OUT_OF_SCOPE_LIVE_MSG = (
    "KnowGate 1차 MVP는 사내 정적 문서(정책·런북·스펙) 기반 검색만 지원하며, "
    "실시간 모니터링·라이브 지표 조회(L4_LIVE)는 아직 연결되어 있지 않습니다. "
    "실시간 상태는 Grafana/Datadog 등 모니터링 대시보드를 확인해 주세요."
)
LIVE_UNAVAILABLE_MSG = (
    "지금 확인할 수 있는 실시간 값이 없습니다. 문서의 값은 현재 상태가 아닐 수 있어 대신 안내하지 않습니다. "
    "모니터링 대시보드를 확인해 주세요."
)
OUT_OF_SCOPE_MSG = (
    "KnowGate는 사내 기술·운영 문서(정책·런북·아키텍처·에러 코드) 기반 질의응답 전용입니다. "
    "사내 업무·시스템과 관련된 질문을 입력해 주세요."
)


class AskService:
    """질의 오케스트레이션: Scope/Intent Gate → RLS Pre-filter → Hybrid+RRF → Rerank Gate → Grounded 생성 + Citation Verifier."""

    def __init__(
        self,
        repo: KnowledgeRepositoryPort,
        embedder: EmbeddingPort,
        reranker: RerankerPort,
        chat_model: ChatModelPort,
        tools: ToolRegistryPort,
        rerank_threshold: float = 0.28,
        top_k: int = 5,
        jev_classifier: KnowGateJevClassifier | None = None,
        *,
        jev_profile: str = "company",
        personal_workspaces: list[str] | None = None,
        bracket_group_citations_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.repo = repo
        self.embedder = embedder
        self.reranker = reranker
        self.chat_model = chat_model
        self.tools = tools
        self.rerank_threshold = rerank_threshold
        self.top_k = top_k
        self.jev_classifier = jev_classifier
        self.jev_profile = jev_profile
        self.personal_workspaces = list(personal_workspaces or ["main", "family", "personal", "ops"])
        self.bracket_group_citations_fn = bracket_group_citations_fn

    def _call_hybrid_search(
        self,
        principal: Principal,
        query: str,
        q_vec: list[float],
        filters: SearchFilters | None,
    ) -> list[RetrievedChunk]:
        if filters is None:
            return self.repo.hybrid_search(
                principal,
                query,
                q_vec,
                embedding_model=self.embedder.model_id,
                top_k=20,
            )
        return self.repo.hybrid_search(
            principal,
            query,
            q_vec,
            embedding_model=self.embedder.model_id,
            top_k=20,
            filters=filters,
        )

    def ask(
        self,
        principal: Principal,
        query: str,
        *,
        filters: SearchFilters | None = None,
    ) -> AskResponse:
        with collect() as failures:
            response = self._ask(principal, query, filters=filters)
        response.ai_failures = failures
        return response

    def _answer_live(
        self,
        principal: Principal,
        query: str,
        t0: float,
        *,
        intent_ms: float | None = None,
        detection_failed: bool = False,
        **intent: Any,
    ) -> AskResponse:
        """실시간 질문은 도구의 신선한 값으로만 답한다. 값이 없으면 기권하고 정적 문서 검색으로 넘기지 않는다."""
        answer, message = None, LIVE_UNAVAILABLE_MSG
        audit: dict[str, object] = {}
        try:
            if not self.tools.available_tools():
                message = OUT_OF_SCOPE_LIVE_MSG
            if detection_failed:
                raise LiveToolError("failed")
            if principal.workspace_id in RESERVED_WORKSPACES:
                raise LiveToolError("denied")
            spec = self.tools.find_live_tool(principal, query)
            if spec is None:
                raise LiveToolError("no_tool")
            audit["live_tool"] = spec.name
            reading = self.tools.read_live(principal, spec.name, {})
            reading = checked_reading(spec, reading, datetime.now(UTC))
            answer = f"{spec.title}: {reading.describe()}"
        except Exception as error:  # noqa: BLE001 - 도구 쪽의 어떤 실패도 기권이다
            audit["live_failure"] = error.code if isinstance(error, LiveToolError) else "failed"
        abstain_reason = AbstainReason.OUT_OF_SCOPE_LIVE.value if answer is None else None
        latency = {
            **({"intent_ms": intent_ms} if intent_ms is not None else {}),
            "total_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
        trace = self.repo.save_trace(
            QueryTrace(
                tenant_id=principal.tenant_id,
                workspace_id=principal.workspace_id,
                user_id=principal.user_id,
                user_roles=principal.roles,
                query_text=query,
                abstained=answer is None,
                abstain_reason=abstain_reason,
                latency_breakdown=latency,
                token_usage={"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, **audit},
            )
        )
        return AskResponse(
            trace_id=trace.trace_id,
            answer=message if answer is None else answer,
            abstained=answer is None,
            abstain_reason=abstain_reason,
            **intent,
            knowledge_layers_used=[] if answer is None else ["L4_LIVE"],
            latency_ms=latency,
            cost_usd=0.0,
        )

    def _ask(
        self,
        principal: Principal,
        query: str,
        *,
        filters: SearchFilters | None = None,
    ) -> AskResponse:
        t0 = time.perf_counter()

        # 1a. Fast Deterministic L4_LIVE Scope Gate (zero-cost regex guard)
        # 기본 규칙은 등록된 도구와 무관하게 적용하고, 레지스트리는 자기 도구의 질문을 더할 수만 있다.
        detection_failed = False
        try:
            live = is_live_query(query) or self.tools.is_live_query(query)
        except Exception:  # noqa: BLE001 - 실시간 질문인지 모르면 문서로 답하지 않는다
            live = detection_failed = True
        if live:
            return self._answer_live(
                principal,
                query,
                t0,
                detection_failed=detection_failed,
                query_intent=QueryIntent.LIVE_METRICS.value,
                query_intent_source="rule:live_query",
            )

        # 1b. Optional Jev System One Gate / Personal Workspace Router
        intent_res: QueryIntentResult | None = None
        personal_route: PersonalQueryRoutingResult | None = None
        intent_ms: float | None = None
        effective_profile = (
            getattr(self.jev_classifier, "profile", self.jev_profile)
            if self.jev_classifier is not None
            else self.jev_profile
        )

        # 허용된 다중 워크스페이스 목록 계산 (filters.workspaces가 주어지면 그것을 상한으로 존중)
        candidate_workspaces = (
            list(filters.workspaces)
            if filters is not None and filters.workspaces
            else list(self.personal_workspaces)
        )
        wants_auto_route = principal.workspace_id == "auto"
        wants_all_workspaces = principal.workspace_id == "all"

        if self.jev_classifier is not None:
            t_intent0 = time.perf_counter()
            if effective_profile == "personal":
                try:
                    personal_route = self.jev_classifier.classify_personal_query(
                        query, allowed_workspaces=candidate_workspaces
                    )
                except Exception:  # noqa: BLE001 - 분류기 실패는 대체 경로로 간다
                    personal_route = PersonalQueryRoutingResult(
                        target_workspace="all" if len(candidate_workspaces) > 1 else candidate_workspaces[0],
                        source="fallback:classifier_error",
                    )
                intent_ms = round((time.perf_counter() - t_intent0) * 1000, 2)
            else:
                try:
                    intent_res = self.jev_classifier.classify_query_intent(query)
                except Exception:  # noqa: BLE001 - 분류기 실패는 대체 경로로 간다
                    intent_res = QueryIntentResult(
                        intent=QueryIntent.UNKNOWN,
                        confidence=None,
                        source="fallback:classifier_error",
                    )
                intent_ms = round((time.perf_counter() - t_intent0) * 1000, 2)

                if intent_res.intent == QueryIntent.LIVE_METRICS:
                    return self._answer_live(
                        principal,
                        query,
                        t0,
                        intent_ms=intent_ms,
                        query_intent=intent_res.intent.value,
                        query_intent_confidence=intent_res.confidence,
                        query_intent_source=intent_res.source,
                    )

                if intent_res.intent == QueryIntent.OUT_OF_SCOPE:
                    latency = {
                        "intent_ms": intent_ms,
                        "total_ms": round((time.perf_counter() - t0) * 1000, 2),
                    }
                    trace = self.repo.save_trace(
                        QueryTrace(
                            tenant_id=principal.tenant_id,
                            workspace_id=principal.workspace_id,
                            user_id=principal.user_id,
                            user_roles=principal.roles,
                            query_text=query,
                            abstained=True,
                            abstain_reason=AbstainReason.OUT_OF_SCOPE.value,
                            latency_breakdown=latency,
                            token_usage={"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0},
                        )
                    )
                    return AskResponse(
                        trace_id=trace.trace_id,
                        answer=OUT_OF_SCOPE_MSG,
                        abstained=True,
                        abstain_reason=AbstainReason.OUT_OF_SCOPE.value,
                        query_intent=intent_res.intent.value,
                        query_intent_confidence=intent_res.confidence,
                        query_intent_source=intent_res.source,
                        latency_ms=latency,
                        cost_usd=0.0,
                    )

        if personal_route is not None:
            intent_kwargs = {
                "query_intent": personal_route.intent.value,
                "query_intent_confidence": personal_route.intent_confidence,
                "query_intent_source": personal_route.source,
            }
        elif intent_res is not None:
            intent_kwargs = {
                "query_intent": intent_res.intent.value,
                "query_intent_confidence": intent_res.confidence,
                "query_intent_source": intent_res.source,
            }
        else:
            intent_kwargs = {}

        # 1c. 워크스페이스 라우팅 결정
        active_filters = filters.model_copy(deep=True) if filters is not None else None
        routed_workspaces: list[str]
        can_broaden_fallback = False

        if wants_all_workspaces:
            routed_workspaces = list(candidate_workspaces)
            active_filters = (active_filters or SearchFilters()).model_copy(
                update={"workspaces": routed_workspaces}
            )
        elif wants_auto_route:
            if (
                personal_route is not None
                and personal_route.target_workspace != "all"
                and personal_route.target_workspace in candidate_workspaces
            ):
                routed_workspaces = [personal_route.target_workspace]
                can_broaden_fallback = len(candidate_workspaces) > 1
            else:
                routed_workspaces = list(candidate_workspaces)
            active_filters = (active_filters or SearchFilters()).model_copy(
                update={"workspaces": routed_workspaces}
            )
        elif active_filters is not None and active_filters.workspaces:
            routed_workspaces = list(active_filters.workspaces)
        else:
            routed_workspaces = [principal.workspace_id]

        applied_filters_meta: dict[str, object] = {}
        if active_filters is not None:
            if active_filters.tags:
                applied_filters_meta["tags"] = list(active_filters.tags)
                applied_filters_meta["tag_match"] = active_filters.tag_match
            if active_filters.date_from is not None:
                applied_filters_meta["date_from"] = active_filters.date_from.isoformat()
            if active_filters.date_to is not None:
                applied_filters_meta["date_to"] = active_filters.date_to.isoformat()

        # 2. Embed + RLS Pre-filtered Hybrid Search (with Embedding Space Guard)
        t_emb0 = time.perf_counter()
        q_vec = embed_for_query(self.embedder, query)
        embed_ms = round((time.perf_counter() - t_emb0) * 1000, 2)

        t_ret0 = time.perf_counter()
        candidates = self._call_hybrid_search(principal, query, q_vec, active_filters)
        retrieve_ms = round((time.perf_counter() - t_ret0) * 1000, 2)

        # 3. Rerank + 1차 기권 게이트 (LLM 호출 전 차단)
        t_rr0 = time.perf_counter()
        ranked = self.reranker.rerank(query, candidates)[: self.top_k]
        rerank_ms = round((time.perf_counter() - t_rr0) * 1000, 2)
        top_score = ranked[0].rerank_score if ranked else 0.0

        # Personal auto-route에서 단일 워크스페이스가 근거 부족이면 허용된 전체 워크스페이스로 1회 자동 확장
        already_broadened = False
        if (not ranked or top_score < self.rerank_threshold) and can_broaden_fallback:
            already_broadened = True
            broad_filters = (active_filters or SearchFilters()).model_copy(
                update={"workspaces": list(candidate_workspaces)}
            )
            t_ret1 = time.perf_counter()
            broad_candidates = self._call_hybrid_search(principal, query, q_vec, broad_filters)
            retrieve_ms = round(retrieve_ms + (time.perf_counter() - t_ret1) * 1000, 2)
            t_rr1 = time.perf_counter()
            broad_ranked = self.reranker.rerank(query, broad_candidates)[: self.top_k]
            rerank_ms = round(rerank_ms + (time.perf_counter() - t_rr1) * 1000, 2)
            broad_top = broad_ranked[0].rerank_score if broad_ranked else 0.0
            if broad_top > top_score:
                ranked = broad_ranked
                top_score = broad_top
                routed_workspaces = list(candidate_workspaces)

        if not ranked or top_score < self.rerank_threshold:
            # 내부 감사 로그에만 DENIED_ACL 구분 기록 (사용자에겐 Existence Leakage 방지를 위해 동일 중립 응답)
            blocked_cnt = self.repo.count_acl_blocked_hits(principal, query)
            internal_reason = (
                AbstainReason.DENIED_ACL.value if blocked_cnt > 0 else AbstainReason.LOW_RELEVANCE.value
            )
            latency = {
                **({"intent_ms": intent_ms} if intent_ms is not None else {}),
                "embed_ms": embed_ms,
                "retrieve_ms": retrieve_ms,
                "rerank_ms": rerank_ms,
                "generate_ms": 0.0,
                "total_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            trace = self.repo.save_trace(
                QueryTrace(
                    tenant_id=principal.tenant_id,
                    workspace_id=principal.workspace_id,
                    user_id=principal.user_id,
                    user_roles=principal.roles,
                    query_text=query,
                    abstained=True,
                    abstain_reason=internal_reason,
                    retrieved_chunk_ids=[r.chunk.id for r in ranked],
                    acl_blocked_count=blocked_cnt,
                    rerank_top_score=top_score,
                    latency_breakdown=latency,
                    token_usage={"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0},
                )
            )
            # 사용자 응답의 abstain_reason도 존재 노출 방지를 위해 LOW_RELEVANCE로 통일
            return AskResponse(
                trace_id=trace.trace_id,
                answer=NEUTRAL_ABSTAIN_MSG,
                abstained=True,
                abstain_reason=AbstainReason.LOW_RELEVANCE.value,
                **intent_kwargs,
                routed_workspaces=routed_workspaces,
                applied_filters=applied_filters_meta,
                latency_ms=latency,
                cost_usd=0.0,
            )

        # 4 & 5. Grounded Generation + Deterministic Citation Verifier
        # (단일 워크스페이스 auto 라우팅에서 UNSUPPORTED_CLAIM 기권 시 허용 전체 워크스페이스로 1회 확장 재시도)
        def _generate_and_verify(
            target_ranked: list[RetrievedChunk],
        ) -> tuple[str, dict[str, object], float, dict[UUID, RetrievedChunk], list[UUID], bool]:
            t_g = time.perf_counter()
            c_req = build_grounded_chat_request(query, target_ranked)
            c_res = self.chat_model.complete(c_req)
            g_ms = round((time.perf_counter() - t_g) * 1000, 2)
            u_info: dict[str, object] = {
                "provider": c_res.provider,
                "model_id": c_res.model_id,
                "input_tokens": c_res.input_tokens,
                "output_tokens": c_res.output_tokens,
                "cost_usd": c_res.cost_usd,
            }
            a_map: dict[UUID, RetrievedChunk] = {item.chunk.id: item for item in target_ranked}
            c_ids: list[UUID] = []
            hallucinated = False
            # 표준 [uuid] 뿐 아니라 /status 규칙(quality-citation-abstention)이 ON이면
            # [uuid1, uuid2] / [chunk_id=uuid] 등 대괄호 묶음도 안전 파싱한다.
            # 어느 모드에서든 allowed_map에 없는 UUID가 하나라도 나오면 즉시 hallucinated로 차단한다.
            use_group_parse = (
                self.bracket_group_citations_fn(principal.tenant_id)
                if self.bracket_group_citations_fn is not None
                else True
            )
            raw_cited: list[str] = []
            if use_group_parse:
                for bm in _BRACKET_GROUP_RE.finditer(c_res.text):
                    raw_cited.extend(_RAW_UUID_RE.findall(bm.group(1)))
            else:
                raw_cited.extend(m.group(1) for m in UUID_CITE_RE.finditer(c_res.text))
            for raw_uuid in raw_cited:
                cid = UUID(raw_uuid)
                if cid in a_map:
                    if cid not in c_ids:
                        c_ids.append(cid)
                else:
                    hallucinated = True
            return c_res.text, u_info, g_ms, a_map, c_ids, hallucinated

        raw_answer, usage, generate_ms, allowed_map, cited_ids, has_hallucinated_cite = _generate_and_verify(ranked)
        unsupported = "INSUFFICIENT_EVIDENCE" in raw_answer or not cited_ids or has_hallucinated_cite

        if unsupported and can_broaden_fallback and not already_broadened:
            already_broadened = True
            broad_filters = (active_filters or SearchFilters()).model_copy(
                update={"workspaces": list(candidate_workspaces)}
            )
            t_ret2 = time.perf_counter()
            broad_candidates = self._call_hybrid_search(principal, query, q_vec, broad_filters)
            retrieve_ms = round(retrieve_ms + (time.perf_counter() - t_ret2) * 1000, 2)
            t_rr2 = time.perf_counter()
            broad_ranked = self.reranker.rerank(query, broad_candidates)[: self.top_k]
            rerank_ms = round(rerank_ms + (time.perf_counter() - t_rr2) * 1000, 2)
            broad_top = broad_ranked[0].rerank_score if broad_ranked else 0.0
            prev_chunk_ids = {item.chunk.id for item in ranked}
            broad_chunk_ids = {item.chunk.id for item in broad_ranked}
            routed_workspaces = list(candidate_workspaces)
            if broad_ranked and broad_top >= self.rerank_threshold and bool(broad_chunk_ids - prev_chunk_ids):
                ranked = broad_ranked
                top_score = broad_top
                raw2, usage2, gen_ms2, map2, cited2, hall2 = _generate_and_verify(ranked)
                generate_ms = round(generate_ms + gen_ms2, 2)
                usage = {
                    "provider": usage2.get("provider", usage.get("provider")),
                    "model_id": usage2.get("model_id", usage.get("model_id")),
                    "input_tokens": int(usage.get("input_tokens") or 0) + int(usage2.get("input_tokens") or 0),
                    "output_tokens": int(usage.get("output_tokens") or 0) + int(usage2.get("output_tokens") or 0),
                    "cost_usd": round(
                        float(usage.get("cost_usd") or 0) + float(usage2.get("cost_usd") or 0), 6
                    ),
                }
                raw_answer, allowed_map, cited_ids, has_hallucinated_cite = raw2, map2, cited2, hall2
                unsupported = "INSUFFICIENT_EVIDENCE" in raw_answer or not cited_ids or has_hallucinated_cite

        latency = {
            **({"intent_ms": intent_ms} if intent_ms is not None else {}),
            "embed_ms": embed_ms,
            "retrieve_ms": retrieve_ms,
            "rerank_ms": rerank_ms,
            "generate_ms": generate_ms,
            "total_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

        if unsupported:
            trace = self.repo.save_trace(
                QueryTrace(
                    tenant_id=principal.tenant_id,
                    workspace_id=principal.workspace_id,
                    user_id=principal.user_id,
                    user_roles=principal.roles,
                    query_text=query,
                    abstained=True,
                    abstain_reason=AbstainReason.UNSUPPORTED_CLAIM.value,
                    retrieved_chunk_ids=[r.chunk.id for r in ranked],
                    rerank_top_score=top_score,
                    latency_breakdown=latency,
                    token_usage=usage,
                )
            )
            return AskResponse(
                trace_id=trace.trace_id,
                answer=NEUTRAL_ABSTAIN_MSG,
                abstained=True,
                abstain_reason=AbstainReason.UNSUPPORTED_CLAIM.value,
                **intent_kwargs,
                routed_workspaces=routed_workspaces,
                applied_filters=applied_filters_meta,
                latency_ms=latency,
                cost_usd=float(usage.get("cost_usd", 0.0)),
            )

        # 6. Build Citations + Drift Warnings + LLM 컨텍스트에 투입된 전체 계층 기록(사이드채널 유출 방어)
        citations: list[Citation] = []
        drift_warnings: list[str] = []
        layers_used: list[str] = []
        context_layers_seen: list[str] = []
        for item in ranked:
            ctx_tier = item.document.tier.value
            ctx_layer = (
                f"L3_{ctx_tier.upper()}"
                if ctx_tier == "company"
                else (f"L2_{ctx_tier.upper()}" if ctx_tier == "group" else "L1_PERSONAL")
            )
            if ctx_layer not in context_layers_seen:
                context_layers_seen.append(ctx_layer)
        for cid in cited_ids:
            item = allowed_map[cid]
            doc = item.document
            layer_label = f"L3_{doc.tier.value.upper()}" if doc.tier.value == "company" else (
                f"L2_{doc.tier.value.upper()}" if doc.tier.value == "group" else "L1_PERSONAL"
            )
            if layer_label not in layers_used:
                layers_used.append(layer_label)
            citations.append(
                Citation(
                    chunk_id=cid,
                    document_id=doc.id,
                    document_title=doc.title,
                    tier=doc.tier,
                    section_path=item.chunk.section_path,
                    page_number=item.chunk.page_number,
                    snippet=item.chunk.raw_text[:240],
                    drift_status=doc.drift_status,
                    drift_summary=doc.drift_summary,
                    drift_pr_url=doc.drift_pr_url,
                )
            )
            if doc.drift_status != DriftStatus.SYNCED:
                msg = f"[{doc.title}] 코드 변경 감지({doc.drift_summary or doc.drift_status.value}) — 최신 코드와 다를 수 있습니다."
                if msg not in drift_warnings:
                    drift_warnings.append(msg)

        trace = self.repo.save_trace(
            QueryTrace(
                tenant_id=principal.tenant_id,
                workspace_id=principal.workspace_id,
                user_id=principal.user_id,
                user_roles=principal.roles,
                query_text=query,
                abstained=False,
                retrieved_chunk_ids=[r.chunk.id for r in ranked],
                cited_chunk_ids=cited_ids,
                rerank_top_score=top_score,
                latency_breakdown=latency,
                token_usage=usage,
            )
        )
        return AskResponse(
            trace_id=trace.trace_id,
            answer=raw_answer,
            abstained=False,
            **intent_kwargs,
            routed_workspaces=routed_workspaces,
            applied_filters=applied_filters_meta,
            knowledge_layers_used=layers_used,
            context_layers_seen=context_layers_seen,
            citations=citations,
            drift_warnings=drift_warnings,
            latency_ms=latency,
            cost_usd=float(usage.get("cost_usd", 0.0)),
        )
