# ADR-003: 일직선 계층 대신 ABAC(AuthZ) × Scope AND 교집합 + Specificity 모델 채택

- 상태: 승인됨 (2026-12-02)
- 결정자: 프로젝트 오너 (김지훈)

## 맥락
`Project > Company > Group > Personal` 같은 일직선 계층은 환경(`env=staging/prod`), 실험(`experiment=canary`), 프로젝트(`project=bigsmile-2026`), 고객사, 개별 예외가 동시에 겹칠 때 계층이 폭발하며 깨진다.

## 결정
1. **2개의 직교 축으로 분리**:
   - **축 A (AuthZ — 접근 제어)**: "이 사용자가 볼 자격이 있는가?" (`doc_status='active'`, `owner_id`, `allowed_roles` — PostgreSQL Forced RLS 불변식)
   - **축 B (Scope — `AND` 교집합)**: "지금 이 상황(`request_context`)에 해당하는 문서인가?" (`request_context @> doc.scope_labels` — JSONB 포함 연산자 + GIN 인덱스)
2. **충돌 해결은 구체성(Specificity) 우선**:
   - 문서의 `scope_labels` 조건 개수(`len(scope_labels)`)가 많을수록 더 구체적인 특수 예외로 간주해 리랭킹 우선순위를 부여한다.
   - `{}`(전사 기본) < `{"domain":"payment"}` < `{"env":"prod","project":"bigsmile-2026","domain":"payment"}`.
3. **테스트/환경 오염 0%**:
   - `{"env":"staging"}` 문서는 `env=prod` 질의 시 `AND` 교집합 조건에서 자동 탈락해 프로덕션 답변에 절대 섞이지 않는다.
