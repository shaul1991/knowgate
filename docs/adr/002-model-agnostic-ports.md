# ADR-002: 모델 독립적(Model-Agnostic) 3포트 분리 및 임베딩 공간 가드

- 상태: 승인됨 (2026-12-02)
- 결정자: 프로젝트 오너 (김지훈)

## 맥락
초기 구현은 Gemini API로 시작하지만, 운영 중 비용·품질·보안·장애 대응을 위해 언제든 Claude, OpenAI, 또는 사내 로컬 vLLM/Ollama 모델로 교체할 수 있어야 한다.
단일 `ModelAdapterPort`에 임베딩·리랭킹·생성 프롬프트를 함께 묶으면 다음 3가지 결합이 발생한다:
1. 임베딩 모델은 유지하면서 생성 LLM만 교체할 수 없음
2. 벤더 어댑터마다 프롬프트·인용 규칙이 중복되어 모델 교체 시 동작이 달라짐
3. 임베딩 모델 교체 시 기존 청크 벡터와 새 질의 벡터 공간이 불일치해 검색이 조용히 망가짐

## 결정
1. **3개 포트 완전 분리**:
   - `EmbeddingPort` (`model_id`, `dimension`, `embed`)
   - `RerankerPort` (`rerank`)
   - `ChatModelPort` (`provider`, `model_id`, `complete(ChatRequest) -> ChatResponse`)
   - 환경변수 `KNOWGATE_EMBED_PROVIDER`, `KNOWGATE_RERANK_PROVIDER`, `KNOWGATE_CHAT_PROVIDER`로 각각 독립 교체한다.
2. **프롬프트·출력 계약 중앙화**:
   - 시스템 프롬프트, `<retrieved_context>` 격리, `[chunk_id]` 인용 규칙, `INSUFFICIENT_EVIDENCE` 기권 계약은 `services/prompt_builder.py`에 단일 정의한다.
   - 각 벤더 어댑터(`GeminiChatAdapter`, `OpenAICompatibleChatAdapter`, `DeterministicChatAdapter`)는 순수 API 호출과 토큰 사용량 정규화만 수행한다.
3. **임베딩 공간 메타데이터 추적**:
   - 모든 청크에 `embedding_model`을 저장하고, 검색 시 현재 `EmbeddingPort.model_id`와 다른 청크가 감지되면 `EmbeddingSpaceMismatchError`(또는 재인덱싱 필요 경고)로 조용한 검색 붕괴를 차단한다.
4. **모델 교체 검증**:
   - 어떤 모델로 교체하든 50문항 Eval 하네스(`python -m knowgate.eval.runner`)를 통과해야 릴리스한다.
