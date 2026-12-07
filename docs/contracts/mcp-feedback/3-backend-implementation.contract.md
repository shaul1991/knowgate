# MCP 오답 신고와 공개 대상 혼동 회귀 구현 기록

이 문서는 작업 당시의 구현 기록이다. 이후 확인한 PostgreSQL 검증과 REST 호환성은 마지막 인수 검증 절에 기록했다.

- 기준: 사용자 직접 지시, clean `c9942a3b1696c5a37c6f221a037a7876f40c5802` 작업 트리. 작성: 메인 Codex. 추가 역할 호출 없음.
- 현재 요구 원본: 사용자 지시 및 README의 MCP 오답 신고·공개 오답 회귀 절. 이 문서는 구현 이력이다.
- 중앙 backend-dev 역할 파일·backend-engineering·공통 계약 규칙·agent-team 스킬을 읽었다. 로컬 AGENTS.md·CLAUDE.md는 없으며 대화에 제공된 지침을 따른다.
- 소유 범위: MCP 어댑터, 공통 trace 서비스와 REST 연결, FeedbackRequest 길이 검증, 평가기·가상 EvalCase/시드·테스트·README. 운영·배포·commit·push·추가 역할 호출은 수행하지 않는다.
- 상태: **테스트 통과, 검수 전**. 실제 PG 검증은 미실행. 공개 검색 회귀는 품질 실패를 검출한 상태다.

## 구현과 판단

- FB-1: `report_knowgate_wrong_answer(trace_id, reason, note?)`를 기존 HTTP/stdio 어댑터에 추가했다. 기존 도구의 목록 순서를 유지하고 새 도구를 끝에 추가했다.
- FB-2: 기존 QueryTrace·FeedbackRequest·repo의 update_feedback을 사용한다. down만 저장하고 반복 요청은 한 trace의 원인·메모를 교체한다. 메모 생략은 이전 메모 삭제다. 동시 요청은 마지막 반영 값이 남는 기존 단일 행 UPDATE 의미를 유지한다.
- FB-3: TraceService가 tenant·소유자/기존 sec_admin 인가와 응답 마스킹을 공유한다. REST의 기존 403/404 및 up/down 동작은 유지한다. MCP는 모든 모드에서 caller 신원 또는 서버 기본 신원만 사용하고 도구 인자의 user_id·roles·tenant_id·feedback을 신뢰하지 않는다. 역할·태그·회원 체계는 확장하지 않았다.
- FB-4: MCP 성공은 reported·trace_id만 반환하며, 미존재·타인·다른 tenant에는 동일한 Trace not found 오류를 반환한다. 원문·소유자·인가 구분·ACL 차단 수를 내보내지 않는다. 원인 64자·메모 2000자·UUID 문자열 36자 상한을 검증한다. 입력 검증과 저장소 오류 응답에 원문을 넣지 않는다.
- EV-1: 기존 EvalCase 스키마 그대로 별도 answer_targeting suite와 가상 시드 문서 2개를 추가했다. 잘못된 저장소·유사 이름 캠페인 대체 인용은 실패, 근거가 없는 질문은 기권 기대다. 정상 대상의 답과 필수 인용을 확인하는 사례도 포함한다. 공개 자료에 실제 조직·경로·질문자·질의/답변 원문을 복사하지 않았다.
- EV-2: 평가기는 기권 표시가 있는 응답도 forbidden_doc_substrings를 검사한다. 통제된 응답의 평가기 회귀 pass와 실제 검색/생성 성능 검증을 구분한다. 기존 eng_ops suite에는 새 사례를 섞지 않았다.
- 기존 DB schema·migration·repo·AskService·EvalCase 스키마는 변경하지 않았다. FK·신고 테이블·전체 답변 보관·검색 품질 보정·운영 설정 변경을 도입하지 않았다. 별도 신고 저장소와 새 권한 모델은 기존 구조 재사용 범위를 벗어나므로 선택하지 않았다.
- 조회 1회 + UPDATE 1회의 기존 패턴과 trace PK를 재사용하며 N+1·추가 인덱스·새 풀·캐시는 없다. 성능 실측은 하지 않았다. 원자적인 단일 행 갱신은 기존 저장소에 위임한다.

## 실제 검증

- 기존 Python 3.12 venv를 읽기 전용으로 재사용했다. `env -i`로 외부 환경변수를 제거하고 PATH만 시스템 경로로 설정했다. `PYTHONDONTWRITEBYTECODE=1`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `-p no:cacheprovider`로 작업공간 밖 캐시 쓰기를 피하고 pytest_asyncio.plugin만 명시 로드했다. 외부 API·메일·배포 DB를 사용하지 않았다.
- 관련 테스트: `python -m pytest -q -p pytest_asyncio.plugin -p no:cacheprovider tests/test_mcp_feedback.py tests/test_answer_targeting_eval.py tests/test_mcp_adapter.py tests/test_mcp_http_transport.py tests/test_knowgate_m1.py tests/test_eval_gate.py` → **82 passed, 1 warning**.
- 전체 테스트 첫 실행: 목록 선두에 새 도구를 넣어 기존 도구 순서 호환 검사 1건 실패. 목록 끝으로 이동한 뒤 전체 재실행했다.
- 최종 전체 테스트: `python -m pytest -q -p pytest_asyncio.plugin -p no:cacheprovider` → **517 passed, 39 skipped, 1 warning in 4.15s**. 기존 Starlette/httpx deprecation 및 시작 시 pytest-asyncio scope 설정 경고. 새 테스트는 단위/전송/평가기 39건 통과, live PG 2건 건너뜀이다.
- FB-1~4: HTTP TestClient·실제 run_stdio 루프, 질의 후 신고, 반복 갱신, 동일 tenant 관리자, 타인/다른 tenant·권한 인자 위조, 누락/형식/길이 경계, 저장소 오류 마스킹, REST 조회·마스킹·up 호환을 검증했다.
- EV-1~2: 통제된 기권은 pass, 다른 대상 인용은 기권 표시 유무와 관계없이 fail, 근거 없이 답하면 fail, 정상 답·인용은 pass를 확인했다. 기존 eng_ops 평가 게이트도 전체 pytest에서 통과했다.
- 실제 결정적 파이프라인: `PYTHONPATH=src python -m knowgate.eval.runner --suite answer_targeting` → **1/3 pass, exit 1**. target-002·target-003에서 STALE_OR_FORBIDDEN_DOC:별빛여름을 검출했다. 실패를 숨기거나 기대값/게이트/검색 임계값을 완화하지 않았다. 실제 외부 임베딩·LLM·운영 retrieval 개선을 입증하는 결과가 아니다.
- `git diff --check` → exit 0. `git diff --exit-code c9942a3 -- db src/knowgate/adapters/storage src/knowgate/services/ask_service.py src/knowgate/eval/dataset.py` → exit 0.

## 남은 검증과 인계

- Docker 소켓 읽기가 sandbox에서 permission denied였다. `docker info`의 require_escalated 재시도도 `approval request failed`로 실패했다. 실행 중 컨테이너나 기존 DB에 접속하지 않았다.
- `tests/test_live_pg_feedback.py`는 기존 격리 fixture로 plain/Supabase 흉내 DB에서 앱 롤 저장·재조회, REST/MCP 공유, tenant/소유자 차단, 반복·동시 갱신 후 단일 행 유지를 확인하도록 준비했다. **아직 실행된 증거가 없다.** 메인이 버려도 되는 pgvector 클러스터의 KNOWGATE_LIVE_PG_ADMIN_URL을 설정하고 `python -m pytest -q -rs tests/test_live_pg_feedback.py`로 실행한다.
- 검색/생성 품질 수정은 이번 구현에 포함하지 않았다. 새 suite의 두 실패가 다음 품질 개선 검증 기준이다. 독립 QA·배포·운영 반영은 수행하지 않았다.
- 경력 노트 경로는 허용된 writable roots 밖이다. 기존 동일 주제 노트에 직접 쓰지 않았으며 최종 답변에 비식별 기록용 요약을 제공한다.

## 메인 Codex 인수 검증

- MCP에만 문자열 길이 제한을 적용하고, 기존 REST가 더 긴 사유나 메모를 받던 계약과 해당 회귀 검증을 유지했다.
- 격리 pgvector의 실제 PostgreSQL 테스트를 포함해 전체 pytest 555 통과, 1 건너뜀. 새 PostgreSQL 피드백 테스트 2건을 포함한다.
- 기존 `eng_ops` 평가 80/80 통과. 신규 `answer_targeting` 평가 1/3으로 대상 혼동 2건이 드러났다. 평가기 자체의 통제된 입력 테스트는 통과했다.
- 실제 파일럿 사례는 별도의 비공개 평가 자료에 기록했다. 이 작업공간의 구현에서 배포·병합이나 운영 권한 변경은 하지 않았다.
