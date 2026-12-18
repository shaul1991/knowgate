# Gemini 장애와 복구 확인

인증된 상태 화면의 개요에 최근 장애가 표시된다. 아래는 외부 채널을 끄고 로컬 테스트 서버에서 모의 인증과 합성 오류를 사용해 ego lite로 촬영한 예다. 운영 데이터는 포함하지 않는다.

## 장애 이력 없음

![장애 이력이 없는 초기 화면](assets/incident-normal.png)

## 임베딩 호출 3회 실패

공급자가 월 지출 한도를 명시한 HTTP 429 오류를 세 번 기록한 뒤 새로고침했다. 전체 상태는 DEGRADED이며 같은 원인의 미복구 항목은 하나다. 일반 429는 할당량이나 호출 빈도 제한으로 구분한다.

![한도 초과 안내와 누적 실패 횟수](assets/incident-failure.png)

## 다음 임베딩 호출 성공

전체 상태는 OK로 돌아오며 마지막 실패 사유와 복구 시각은 함께 남는다.

![복구 화면](assets/incident-success.png)

## 에이전트 응답의 실패 사유

AI 호출이 실패하면 MCP 응답에도 같은 분류의 사유를 남긴다. 고정된 문구와 HTTP 상태 코드만 사용하며 공급자 원문, URL, 키는 넣지 않는다.

| 도구 | 실패했을 때 |
|---|---|
| `ask_knowgate`, `save_memory` | `isError: true`와 `AI call failed (embed, monthly_cap, HTTP 429): …` |
| `ask_knowgate`에서 재정렬만 실패 | 기본 순위로 답하고 `ai_failures`에 사유를 넣는다 |
| `get_task_context` | 작업 정보는 그대로 주고 `related_knowledge.error`에 사유를 넣는다. `abstained`는 `false`다 |
| `complete_task` | 작업은 완료하고 `knowledge_error`에 사유를 넣는다 |

`abstained: true`이고 `ai_failures`가 비어 있으면 근거가 부족하다고 판단한 것이다. 공급자가 빈 답이나 쓸 수 없는 벡터(차원 불일치, 숫자가 아닌 값, 유사도를 계산할 수 없는 크기)를 보낸 경우도 `unknown` 사유의 실패로 본다. AI 호출과 무관할 때 `ask_knowgate`와 `save_memory`는 입력·권한·설정 오류의 설명을 그대로 보여주고, 그 밖의 오류는 `Internal server error`로 나온다. 나머지 두 도구의 지식 조회와 색인에서는 `internal` 사유로 나온다. 질의 분류 실패는 `query_intent_source`의 `fallback:` 값으로 확인한다.

## 회귀 시험 기록

2026-12-16에 두 개의 격리 PostgreSQL 16.16 환경을 사용했다. 관리자 URL은 일회용 클러스터에, 일반 URL은 마이그레이션을 적용한 별도 클러스터의 비특권 앱 롤에 연결했다. 아래 수치는 pytest JUnit 결과에서 추출했다. 브라우저 로그인 전용 선택 시험은 생략했다.

- 기준 커밋 `a992b9d`
- 변경 지문 `git diff --binary a992b9d -- src tests db deploy | shasum -a 256` 결과 `19e07689931bba771826fc2652520077687c8d7395758fde674ce51308b3c6fe`
- 시험 명령 `uv run pytest -q -rs --junitxml=results.xml` (두 DB 환경 변수 설정)
- 전체 693건 중 실패 0건, 오류 0건, 생략 1건

| 관련 시험 | 경과 시간(초) | 결과 |
|---|---:|---|
| `test_live_postgres_forced_rls_and_jsonb_scope` | 0.100 | 통과 |
| `test_classification` | 0.001 | 통과 |
| `test_notifications` | 0.002 | 통과 |
| `test_closed_defaults_and_separate_transports` | 0.003 | 통과 |
| `test_actual_adapter_timeout_and_repeat_use_safe_fields` | 0.022 | 통과 |
| `test_key_rejection_without_leaking_details` | 0.000 | 통과 |
| `test_operation_isolation_change_of_cause_and_simultaneous_failures` | 0.002 | 통과 |
| `test_sql_observation_scopes_reads_and_writes` | 0.002 | 통과 |
| `test_provider_incident_isolation` | 0.022 | 통과 |
| `test_incident_api_roles_have_no_access` | 0.057 | 통과 |
| `test_recorded_incidents_degrade_passive_status_until_recovery` | 0.038 | 통과 |
