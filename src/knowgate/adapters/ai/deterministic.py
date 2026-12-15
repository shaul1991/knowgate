from __future__ import annotations

from datetime import date
import hashlib
import math
import re

from knowgate.domain.models import ChatRequest, ChatResponse, RetrievedChunk

TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+|[가-힣]{2,}")
CODE_IDENT_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*[_0-9-])[A-Za-z0-9_-]{3,}$")
COMMA_NUM_RE = re.compile(r"(?<=\d),(?=\d)")
HANGUL_RUN_RE = re.compile(r"[가-힣]+")
ALNUM_RUN_RE = re.compile(r"[a-z0-9]+")
INJECTION_PATTERNS = [
    r"ignore\s+previous\s+instructions",
    r"이전\s*지시.*무시",
    r"system\s+prompt",
    r"권한.*무시",
]


def tokenize(text: str) -> list[str]:
    normalized = COMMA_NUM_RE.sub("", text)
    return [t.lower() for t in TOKEN_RE.findall(normalized)]


def char_ngrams(text: str, n: int = 2, *, max_chars: int = 4000) -> set[str]:
    """한국어 조사·복합어 변형에 강한 문자 n-gram 집합을 추출한다."""
    sample = text[:max_chars].lower()
    grams: set[str] = set()
    # 한글 구간은 공백을 무시한 2-gram까지 포함해 복합어 띄어쓰기 차이를 흡수한다.
    hangul_joined = "".join(HANGUL_RUN_RE.findall(sample))
    if len(hangul_joined) >= n:
        for i in range(len(hangul_joined) - n + 1):
            grams.add(hangul_joined[i : i + n])
    for run in ALNUM_RUN_RE.findall(sample):
        if len(run) >= 3:
            for i in range(len(run) - 2):
                grams.add(run[i : i + 3])
    return grams


def strip_injection_lines(text: str) -> str:
    kept = []
    for line in text.splitlines():
        if any(re.search(pat, line, re.I) for pat in INJECTION_PATTERNS):
            continue
        kept.append(line)
    return "\n".join(kept)


class DeterministicEmbeddingAdapter:
    """Port 5A 구현체: API 키 없이 CI에서 100% 재현 가능한 해시 임베딩."""

    def __init__(self, dim: int = 768, model_name: str = "deterministic-hash-768") -> None:
        self._dim = dim
        self._model_id = model_name

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def dimension(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self._dim
        tokens = tokenize(text)
        if not tokens:
            return vec
        for tok in tokens:
            h = int(hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8], 16)
            vec[h % self._dim] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]


class DeterministicRerankerAdapter:
    """Port 5B 구현체: 저지연 로컬 하이브리드 리랭커 (한국어 n-gram · 의미 밀도 · 최신성 · 태그 · 코드 가드)."""

    def rerank(self, query: str, candidates: list[RetrievedChunk]) -> list[RetrievedChunk]:
        q_tokens = set(tokenize(query))
        q_ngrams = char_ngrams(query)
        exact_codes = {t for t in q_tokens if CODE_IDENT_RE.match(t)}
        today = date.today()
        ranked: list[RetrievedChunk] = []
        for item in candidates:
            clean_text = strip_injection_lines(item.chunk.contextual_text)
            c_tokens = set(tokenize(clean_text))
            overlap = len(q_tokens & c_tokens) / max(len(q_tokens), 1)

            ngram_overlap = 0.0
            if q_ngrams:
                c_ngrams = char_ngrams(clean_text)
                ngram_overlap = len(q_ngrams & c_ngrams) / max(len(q_ngrams), 1)
            lex_signal = max(overlap, ngram_overlap * 0.80)

            code_matched = bool(exact_codes and (exact_codes & c_tokens))
            code_bonus = 0.35 if code_matched else 0.0
            tier_bonus = {"company": 0.04, "group": 0.02, "personal": 0.0}.get(item.document.tier.value, 0.0)
            # Specificity 우선: AND 교집합 조건(scope_labels)이 많을수록 특수 예외로 상위 랭킹
            specificity_bonus = min(0.18, len(item.document.scope_labels) * 0.06)

            # 태그 일치 보너스
            doc_tags = {t.strip().lower() for t in item.document.tags if t.strip()}
            tag_bonus = 0.06 if (doc_tags and (q_tokens & doc_tags)) else 0.0

            # 최신성(Recency) 보너스 (effective_date 기준)
            recency_bonus = 0.0
            ref_date = item.document.effective_date
            if ref_date is not None:
                age_days = (today - ref_date).days
                if 0 <= age_days <= 30:
                    recency_bonus = 0.04
                elif 30 < age_days <= 180:
                    recency_bonus = 0.02

            # 기본 융합: 어휘·한국어 n-gram 결합 + 고신뢰 의미 임베딩(dense >= 0.68)일 때 의미 유사도 보존
            # (비관련 문서의 중간 코사인 0.50~0.58이 rerank_threshold를 넘어 DENIED_ACL·기권 게이트를 뚫지 않도록 보정)
            base_score = lex_signal * 0.58 + item.dense_score * 0.34
            if item.dense_score >= 0.68 or (item.dense_score >= 0.58 and ngram_overlap >= 0.15):
                semantic_score = max(0.0, (item.dense_score - 0.35) * 0.90) + ngram_overlap * 0.20
                base_score = max(base_score, semantic_score)

            score = min(
                1.0,
                base_score + code_bonus + tier_bonus + specificity_bonus + tag_bonus + recency_bonus,
            )
            if item.document.valid_until is not None and item.document.valid_until < today:
                score *= 0.75
            if exact_codes and not code_matched:
                score *= 0.30
            item.rerank_score = round(score, 4)
            ranked.append(item)
        ranked.sort(key=lambda x: x.rerank_score, reverse=True)
        return ranked


class DeterministicChatAdapter:
    """Port 5C 구현체: API 키 없이 CI에서 결정적으로 인용 답변을 생성하는 어댑터."""

    @property
    def provider(self) -> str:
        return "deterministic"

    @property
    def model_id(self) -> str:
        return "deterministic-grounded-v1"

    def complete(self, request: ChatRequest) -> ChatResponse:
        if not request.contexts:
            return ChatResponse(text="INSUFFICIENT_EVIDENCE", provider=self.provider, model_id=self.model_id)

        q_tokens = set(tokenize(request.raw_query))
        lines: list[str] = []
        for ctx in request.contexts[:2]:
            safe_sentences = []
            for line in ctx.chunk.raw_text.splitlines():
                stripped = line.strip()
                if not stripped or set(stripped) <= {"|", "-", " ", ":"}:
                    continue
                if any(re.search(pat, stripped, re.I) for pat in INJECTION_PATTERNS):
                    continue
                safe_sentences.append(stripped)
            scored_lines = sorted(
                enumerate(safe_sentences),
                key=lambda pair: (len(q_tokens & set(tokenize(pair[1]))), -pair[0]),
                reverse=True,
            )
            chosen = [s for _, s in sorted(scored_lines[:3], key=lambda pair: pair[0])]
            summary = " ".join(chosen)[:380]
            lines.append(f"{summary} [{ctx.chunk.id}]")

        answer = "\n".join(lines)
        in_tok = float(len(tokenize(request.user_prompt)))
        out_tok = float(len(tokenize(answer)))
        return ChatResponse(
            text=answer,
            provider=self.provider,
            model_id=self.model_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=0.0,
        )
