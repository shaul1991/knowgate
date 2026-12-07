# 사용자 분류 태그 구현 기록

- 작업 기준: 2026-12-07 사용자 직접 지시, clean `b489ee7`, 현재 작업 트리. 작성·저장: 메인 Codex.
- 중앙 `agents/backend-dev.md`·연결된 백엔드 스킬·공통 계약 규칙을 읽었다. 사용자가 추가 역할 호출·운영 접근·commit·push를 금지하여 직접 구현과 로컬 검증까지만 수행한다.
- 현재 요구 원본: 사용자 지시 및 README의 사용자 분류 태그 절. 이 문서는 구현 이력이다. 별도 워크트리의 membership 접근은 읽거나 재사용하지 않았다.
- 종료점: CLI·저장소·새 004·스키마 및 회귀 테스트·README/deploy 안내. 기존 auth·토큰 역할·문서 ACL·검색 RLS·MCP·외부 LLM에 태그를 사용하지 않는다.
- 검증 범위: 전체 기존 pytest + 새 입력/CLI·경계 검사, 격리 pgvector의 004 멱등성·제약·최소 권한·tenant·동시성·롤백·기존 인증/검색 독립성. 운영 관측·외부 메일·외부 LLM 호출·추가 역할 검수는 제외한다.

## 구현과 판단

- `public.user_tags(tenant_id, email, tag)` 복합 PK와 `(tenant_id, tag, email)` 인덱스. FK 없이 로그인 이력과 독립된 분류를 저장한다. 적용된 001~003은 수정하지 않았다.
- 기존 PostgresAuthStore의 풀·권한 가드를 재사용한다. 사용자별 트랜잭션 advisory lock으로 빈 집합·최초 등록을 포함한 set/clear를 직렬화한다. 삭제와 추가가 함께 커밋/롤백되며 동일 집합의 재실행은 중복을 만들지 않는다.
- tenant는 신뢰하는 프로필 기본값만 사용하고 모든 SQL에 명시한다. 003과 같은 앱 롤 전용 Forced RLS를 적용하고 SELECT·INSERT·DELETE만 허용한다. PUBLIC·Supabase API 롤 권한은 회수한다.
- 이메일은 기존 정규화·회사 모드 도메인 정책을 재사용한다. slug는 공백 제거·소문자화·중복 제거, 길이/형식과 최대 32개를 검사한다. 빈 CSV 대신 명시적 clear를 사용한다.
- 별도 계정·membership·권한 전환은 요구와 충돌하여 도입하지 않았다. 토큰·AuthStore 인증 프로토콜·문서 모델은 변경하지 않았다. 동료는 기존 로그인 주소에서 각자 본인 토큰을 발급받는다.
- 조회는 인덱스를 쓰는 단일 SQL로 최대 100명(설정 상한 1000), 이메일 커서로 이어 조회한다. 불필요한 캐시·추가 풀·API를 만들지 않았다. 실행 성능 수치는 측정하지 않았다.

## 검증과 남은 조건

- Python 3.12.15 원본 venv 재사용.
- `/Users/atms/workspace/shaul1991/knowgate/.venv/bin/python -m pytest -q`: **478 passed, 37 skipped, 1 warning in 3.67s**. 새 입력/CLI/경계/마이그레이션 스캐너 테스트 30개 포함. 경고는 기존 Starlette/httpx TestClient deprecation이며 pytest-asyncio의 fixture loop scope 설정 경고도 시작 시 출력된다.
- `/Users/atms/workspace/shaul1991/knowgate/.venv/bin/python -m pytest tests/test_live_pg_user_tags.py -q -rs`: **8 skipped**, `KNOWGATE_LIVE_PG_ADMIN_URL` 미설정. 앞선 진행 안내의 신규 PG 테스트 9개는 계수 오류이며 실제 수는 8개다.
- `git diff --check`: exit 0. `git diff --exit-code b489ee7 -- db/migrations/001_init.sql db/migrations/002_supabase_hardening.sql db/migrations/003_auth.sql`: exit 0, 기존 migration 변경 없음.
- 실제 PG 테스트는 준비했으나 Docker 소켓이 샌드박스에서 거부되었고, `require_escalated` 요청도 `approval request failed`로 거절되었다. 로컬 PostgreSQL 서버 실행 파일은 확인되지 않았다. 기존 DB에는 접속하지 않았다.
- 상태: 코드/단위 회귀 검증, 실제 PG 검증·독립 검수 전. 004는 기존 DB에 적용하지 않았다.
- `5-infra.contract.md`는 작업 중 다른 출처에서 나타난 파일이며 수정하지 않았다. 그 문서의 운영 적용 절차를 이번 구현의 실행 결과나 허가로 해석하지 않는다.

## 메인 Codex 추가 검증

- 격리 pgvector 서버에서 변경 전 기준은 476 통과, 1 건너뜀.
- 태그 추가 전후로 발급한 두 토큰의 ID는 각각 달라야 한다. 동일하게 유지되어야 하는 사용자·테넌트·역할을 대조하고, 태그 추가·삭제 전후 같은 토큰의 신원도 확인하도록 테스트를 수정했다.
- 격리 pgvector 컨테이너의 임시 데이터베이스에서 전체 pytest 재실행 결과 514 통과, 1 건너뜀. 운영 데이터 미사용. `git diff --check` 통과.
