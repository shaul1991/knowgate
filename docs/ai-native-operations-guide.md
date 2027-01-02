# AI-Native 실행 기반 운영 가이드 (Milestone 1)

Milestone 1이 추가한 두 가지 옵트인 기능과, 그 위에서 도는 실행 사이클(7장)·자가개선 루프(8장)·지식 대사 승인함(9장)·자가회복(10장)의 운영 절차입니다.

- **실행 러너**(`src/knowgate/tasks/runner.py`): 계획·정책·증거·승인 증표·외부 효과·완료 게이트를 하나로 묶습니다. `EXECUTION_MODE`로 켭니다.
- **격리 rustsso NHI 읽기 경로**(`src/knowgate/api/agent_read.py`): rustsso가 발급한 기계 신원(NHI) 토큰으로 `list_tasks` 하나만 읽습니다. `AGENT_NHI_READ_ENABLED`로 켭니다.

서버 준비·마이그레이션·백업의 기본 절차는 [deploy/README.md](../deploy/README.md)가 기준이며, 이 문서는 그 위에 얹는 차이만 적습니다. `<...>`는 자리표시자이고 `https://knowgate.example.com`은 예시 주소입니다. 실제 비밀값·도메인은 저장소에 쓰지 않습니다.

## 1. 개요와 기본 안전 경계

두 기능 모두 기본값이 꺼짐이고, 설정하지 않으면 기존 동작이 그대로입니다.

### `EXECUTION_MODE`

| 값 | 러너 | 원장·Jira·외부 시스템 쓰기 | 기동 조건 |
| --- | --- | --- | --- |
| `off` (기본) | 만들지 않음(`ExecutionRunner.from_settings`가 `None`) | 없음 | 없음 |
| `observe` | 계획·정책·보여 준 증거를 평가해 결과를 메모리에만 보관(최근 256건) | 없음. 쓰기가 필요한 호출은 모두 `RunnerRefused` | 없음(메모리 저장소에서도 기동) |
| `enforce` | 전체 게이트 적용. Task Hub 완료 게이트를 `PlanAwareGate`로 교체 | 원장 5개 테이블에 기록 | `EXECUTION_SIGNING_KEY` 필수, PostgreSQL 원장 필수(`KNOWGATE_STORAGE_BACKEND=postgres`) |

- 값은 앞뒤 공백을 지우고 소문자로 바꿔 읽습니다. 세 값이 아니면 기동하지 않습니다.
- `enforce`인데 서명 키가 없으면 `EXECUTION_MODE=enforce requires EXECUTION_SIGNING_KEY`, PostgreSQL 원장이 없으면 `EXECUTION_MODE=enforce needs the PostgreSQL execution ledger (KNOWGATE_STORAGE_BACKEND=postgres).`로 기동을 거부합니다.
- **이 릴리스에서 러너의 `register`·`dispatch`·`issue_decision`·`perform_effect`는 프로세스 안의 Python API입니다**(`app.state.execution_runner`). 이를 부르는 HTTP 경로·MCP 도구·CLI 명령은 없습니다. 네트워크에서 러너와 닿는 지점은 MCP `complete_task` 하나입니다: `observe`·`enforce`에서 결과를 관찰 기록에 남기고(`watching`), `enforce`에서는 관리 대상 작업을 게이트로 판정합니다.

### `AGENT_NHI_READ_ENABLED`

| 값 | 경로 | 신원 |
| --- | --- | --- |
| `false` (기본) | `POST /api/v1/agent-read/list_tasks`를 등록하지 않음 → **404** | 나머지 `AGENT_NHI_*` 값은 읽지 않음 |
| `true` | 위 경로 하나가 열림. 다른 도구 이름은 403 | rustsso `/oauth2/introspect` 결과로만 정함. KnowGate 세션·API 토큰·demo 헤더는 읽지 않음 |

`true`인데 필수 값이 빠지거나 틀리면 `AgentNhiConfigError`로, Task Hub가 꺼져 있으면 `AGENT_NHI_READ_ENABLED requires the Task Hub (KNOWGATE_TASK_HUB_ENABLED)`로 기동을 거부합니다.

### 하위 호환 경계

- **OpenAPI 경로**: 기본 설정의 `app.openapi()["paths"]`는 16개입니다(`/api/v1/ask`, `/api/v1/classify/*` 2개, `/api/v1/documents*` 4개, `/api/v1/evals/*` 2개, `/api/v1/signals/git-sync`, `/api/v1/skills/catalog/sync`, `/api/v1/traces*` 3개, `/health`, `/mcp`). `EXECUTION_MODE`를 바꿔도 같습니다. `AGENT_NHI_READ_ENABLED=true`일 때만 `/api/v1/agent-read/{tool}` 하나가 더해집니다.
- **MCP 도구**: 목록은 `tools/check_invariants.py`의 `REGISTERED_TOOLS`에 고정돼 있고 두 기능은 도구를 추가하지 않습니다. 항상 4개(`ask_knowgate`, `list_knowgate_documents`, `verify_knowgate_document`, `report_knowgate_wrong_answer`), Task Hub를 켜면 6개(`list_tasks`, `get_task_context`, `create_task`, `claim_task`, `handoff_task`, `complete_task`), 나머지(`get_knowgate_skills`, `save_memory`, `get_operating_rules`, `manage_learned_rule`, `record_project_log`)는 각 기능을 켰을 때만 나옵니다. 인스턴스마다 개수가 다르므로 배포 전 `tools/list` 결과를 저장해 배포 후와 비교합니다(3장).
- **비관리 작업**: 실행 원장(`task_execution_nodes`)에 노드가 없는 작업은 완료 게이트가 `Unmanaged`로 판정해 기존 `complete_task` 흐름 그대로 끝납니다. 응답의 `completion.asserted_by`는 `caller`입니다.
- **주의 — 완료 게이트는 모드와 무관합니다.** Task Hub 상태가 PostgreSQL에 있으면 `CompletionGate`는 항상 켜져 있고, 원장에 노드가 있는 작업을 관리 대상으로 봅니다. `off`·`observe`에서는 원장에 쓰는 코드가 없어 노드가 생기지 않으므로 영향이 없지만, `enforce`에서 만든 노드는 `off`로 되돌려도 남아 그 작업의 완료를 계속 막습니다(5장).

## 2. 환경변수와 시크릿

`src/knowgate/config.py` 기준입니다. 모든 이름은 `KNOWGATE_` 접두사를 붙인 별칭도 받습니다(예: `KNOWGATE_EXECUTION_MODE`). 서버 배포는 `deploy/.env.server`, 자체 호스팅은 `deploy/.env.selfhost`에 적고 `deploy/compose.sh up -d api`로 반영합니다(`restart`는 env 파일을 다시 읽지 않습니다).

### 실행 러너

| 변수 | 기본값 | 규칙 |
| --- | --- | --- |
| `EXECUTION_MODE` | `off` | `off` \| `observe` \| `enforce` |
| `EXECUTION_SIGNING_KEY` | 없음 | 승인 증표 HMAC-SHA256 서명 키. 32바이트 이상. `enforce`에서 필수 |
| `EXECUTION_POLICY_KILL_SWITCHES` | 빈 값 | 즉시 거부할 정책 액션 이름 목록 |

**`EXECUTION_SIGNING_KEY`**

```bash
openssl rand -hex 32     # 출력 앞에 hex: 를 붙여 EXECUTION_SIGNING_KEY=hex:<64자리> 로 넣는다
```

- `hex:<16진수>`와 `base64:<값>`은 디코드한 바이트를, 접두사가 없으면 UTF-8 바이트를 그대로 키로 씁니다. 디코드 결과가 32바이트 미만이거나 디코드에 실패하면 `ExecutionConfigError`(`invalid execution_signing_key: ...`)로 기동을 거부합니다. `openssl rand -hex 32` 출력을 접두사 없이 넣으면 64바이트 텍스트 키가 되어 통과하지만, 형식을 섞으면 다른 키가 되므로 한 가지로 고정합니다.
- 키는 env 파일에만 둡니다. env 파일 권한은 `chmod 600`(`deploy/README.md` 4장), 사본은 서버 밖 비밀번호 관리자에 보관합니다. DB 백업에는 들어 있지 않습니다.
- 오류 문구·`repr`·`status()`에는 키 값이 나오지 않습니다(`status()`는 `signing_key`를 `set`/`unset`으로만 표시). `deploy/compose.sh config` 출력에는 그대로 나오므로 붙여 넣지 않습니다.
- **교체 영향**: 증표의 `proof`는 이 키로 만든 HMAC이고 원장 행을 읽기 전에 먼저 검증합니다. 키를 바꾸면 그 전에 발급한 증표는 모두 `UntrustedApproval`로 거부되고, 그 증표로 `intended` 상태에 머문 외부 효과도 재시도할 수 없습니다. 교체 전에 5장의 미확정 효과 조회가 0행인지 확인하고, 교체 후에는 필요한 승인을 다시 받습니다.

**`EXECUTION_POLICY_KILL_SWITCHES`**

- 쉼표 구분(`deploy,payment`) 또는 JSON 배열(`["deploy","payment"]`). 이름은 `[a-z0-9][a-z0-9_.:-]*`만 허용하고 중복은 하나로 합칩니다.
- 빈 문자열과 빈 배열만 "스위치 없음"입니다. 빈 조각(`deploy,`·`,`), `null`·`none`, 문자열이 아닌 항목, 대문자·공백이 든 이름은 버리지 않고 `ExecutionConfigError`로 기동을 거부합니다.
- 이름은 정책표(`src/knowgate/tasks/policy.py`의 `DEFAULT_TABLE`, 버전 `1.0`)의 액션 이름입니다. 표에 없는 이름을 넣어도 오류가 아니며 아무 액션도 막지 않으므로 아래 표와 대조합니다.

| 기본 요구 수준 | 액션 |
| --- | --- |
| `HOOTL`(묻지 않고 실행) | `read`, `draft`, `ci_test` |
| `HOTL`(실행 후 보고) | `local_test`, `file_edit`, `commit`, `private_push`, `cleanup_own` |
| `HITL`(사용자 승인 후 실행) | `public_push`, `merge_main`, `deploy`, `schema_change`, `instruction_change`, `automation_change`, `external_message`, `release_publish`, `data_delete`, `permission_grant`, `secret_read`, `payment` |
| `DENY`(실행 안 함) | `secret_commit`, `approval_self_grant`, `policy_relax` |

표에 없는 액션은 `HITL`입니다. 효과(`public_remote`·`external_send`·`production_change`·`data_loss`·`spend`는 `HITL`, `secret_exposure`는 `DENY`)와 경로(`db/migrations/*`, `.github/workflows/*`, `agents.md`, `.env*`는 `HITL`), 티켓의 `oversight:*` 라벨은 요구 수준을 올리기만 합니다.

### 격리 NHI 읽기 (옵트인)

`AGENT_NHI_READ_ENABLED=true`이면 아래 일곱 값이 모두 필요합니다. 하나라도 비면 `AGENT_NHI_READ_ENABLED requires <빠진 이름들>`로 기동을 거부합니다.

| 변수 | 규칙 |
| --- | --- |
| `AGENT_NHI_INTROSPECTION_URL` | rustsso의 `<issuer>/oauth2/introspect`. `https`만(루프백 `localhost`·`127.0.0.1`·`::1`은 `http` 허용). 자격 증명·쿼리·프래그먼트·공백 금지, 호스트는 IP 또는 253바이트 이하 DNS 이름 |
| `AGENT_NHI_RESOURCE_SECRET` | introspection에 보내는 리소스 서버 Bearer 비밀값. 공백·제어 문자가 있으면 거부. 오류·로그에 나오지 않음 |
| `AGENT_NHI_EXPECTED_ISSUER` | 토큰의 `iss`와 정확히 일치. `.../realms/<realm>` 꼴이어야 하고 realm은 `admin`일 수 없음. URL 규칙은 위와 같음 |
| `AGENT_NHI_EXPECTED_AUDIENCE` | 토큰의 `aud`와 정확히 일치(예: `api:knowgate-agent-read`) |
| `AGENT_NHI_ALLOWED_TENANTS` | 쉼표 구분 또는 JSON 배열. 빈 항목·`null`·`none`·공백이 든 이름은 거부 |
| `AGENT_NHI_BOUND_WORKSPACE` | 이 경로가 여는 워크스페이스 **하나**. 공백 없는 이름 |
| `AGENT_NHI_SUBJECT_MAP_JSON` | rustsso 신원 → KnowGate 신원 표(아래) |
| `AGENT_NHI_INTROSPECT_TIMEOUT_SECONDS` | 선택. 기본 `3.0`, 0 초과 10 이하 |

**`AGENT_NHI_SUBJECT_MAP_JSON`** — 비어 있지 않은 JSON 배열이고, 한 줄은 정확히 아래 여섯 개의 문자열 필드를 가집니다(다른 필드·빠진 필드·문자열이 아닌 값은 거부).

```json
[{"iss": "https://auth.example.com/realms/<realm>",
  "client_id": "<nhi-id>",
  "sub": "<nhi-id>",
  "tenant_id": "<테넌트-ID>",
  "workspace_id": "<워크스페이스-ID>",
  "principal_id": "<Task Hub-사용자-ID>"}]
```

- `iss`는 `AGENT_NHI_EXPECTED_ISSUER`와, `client_id`는 `sub`와 같아야 합니다(rustsso NHI 토큰은 둘이 같습니다).
- `tenant_id`는 `AGENT_NHI_ALLOWED_TENANTS` 안에, `workspace_id`는 `AGENT_NHI_BOUND_WORKSPACE`와 같아야 합니다. `(iss, client_id, sub)`가 겹치는 줄이 있으면 전체를 거부합니다.
- **단일 테넌트 제약**: 경로가 부르는 `TaskHubService.list_tasks`는 인스턴스 기본 테넌트(`KNOWGATE_DEFAULT_TENANT`)만 받습니다. 허용 목록과 표에 다른 테넌트를 넣으면 설정 검증은 통과하지만 요청은 403(`task_hub_denied`)입니다. 따라서 `tenant_id`는 그 인스턴스의 기본 테넌트 하나여야 하고, 격리하려면 **테넌트 자체가 시험용인 별도 인스턴스**에서 켭니다.
- `principal_id`는 Task Hub의 사용자 검사를 그대로 받습니다. Task Hub가 허용하지 않는 사용자면 403입니다.
- Task Hub는 워크스페이스를 나누지 않습니다. 묶인 워크스페이스는 표의 일관성 검사일 뿐, 읽히는 범위는 기본 프로젝트(`KNOWGATE_JIRA_DEFAULT_PROJECT`)의 과제입니다(필터가 없으면 완료되지 않은 과제 전부).

## 3. 릴리스와 배포 절차

순서는 **사전 점검 → 백업·복원 점검 → 마이그레이션 → `off` 배포와 스모크 체크**입니다. 앞 단계가 실패하면 다음 단계로 가지 않습니다.

### 3-1. 사전 점검

배포할 커밋에서 CI의 세 작업이 통과했는지 확인합니다(6장). 저장소 체크아웃에서 기본 설정의 OpenAPI 경로가 16개인지 봅니다(메모리 저장소로 앱을 만들 뿐 서버에 접속하지 않습니다).

```bash
uv run python -c "from knowgate.config import Settings; from knowgate.api.app import create_app; print(len(create_app(Settings(_env_file=None, knowgate_auto_seed=False)).openapi()['paths']))"
```

서버에서는 배포 전 기준값을 저장해 둡니다.

```bash
cd /opt/knowgate
git rev-parse HEAD                                  # 롤백할 현재 커밋. 적어 둔다
read -rs KNOWGATE_TOKEN && export KNOWGATE_TOKEN    # 기존 MCP 토큰
curl -fsS -X POST https://knowgate.example.com/mcp \
  -H "Authorization: Bearer $KNOWGATE_TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | python3 -c 'import json,sys; print("\n".join(sorted(t["name"] for t in json.load(sys.stdin)["result"]["tools"])))' >/tmp/tools-before.txt
```

### 3-2. 백업과 복원 점검

```bash
sudo deploy/backup.sh --env-file /etc/knowgate/admin.env
sudo deploy/restore-check.sh          # 가장 최근 백업을 일회용 DB에 복원해 .counts와 비교
```

- `backup.sh`는 `pg_dump -Fc`로 public 스키마를 `knowgate-<UTC시각>.dump`에 저장하고 같은 스냅샷의 표별 행 수를 `.counts`에 적습니다. `restore-check.sh`는 먼저 `pg_restore --list`로 목차를 읽고, 네트워크 없는 일회용 컨테이너에 복원한 뒤 행 수를 비교합니다. `행 수 일치`와 종료 코드 0이 통과입니다.
- 목차만 따로 보려면 `sudo deploy/pg-client.sh --env-file /etc/knowgate/admin.env pg_restore -l <백업.dump`를 씁니다.
- 백업은 마이그레이션이 도는 시간을 피해 먼저 끝냅니다(`deploy/README.md` 10장).

### 3-3. 마이그레이션 `038_task_execution.sql`

추가 전용입니다. 기존 테이블에는 Nullable 열 하나만 더합니다.

| 대상 | 내용 | `knowgate_app` 권한 |
| --- | --- | --- |
| `task_hub_state.worklog_attempt_expires_at` | Nullable `TIMESTAMPTZ` 열 추가. 이전 버전은 무시 | 기존 그대로 |
| `task_execution_nodes` | 계획 노드와 lease(`lease_id`, `holder`, `lease_expires_at`, `attempt`, `head_sha`) | SELECT, INSERT, UPDATE |
| `task_execution_path_locks` | 실행 중인 노드가 예약한 쓰기 경로. 기본 키가 중복 예약을 막음 | SELECT, INSERT, DELETE |
| `task_execution_evidence` | 검증 증거. 추가 전용 | SELECT, INSERT |
| `task_execution_decisions` | 일회용 승인 증표 | SELECT, INSERT, 열 UPDATE(`consumed_at`, `consumed_by_effect_key`) |
| `task_execution_effects` | 외부 효과 의도와 영수증(`intended` → `confirmed`) | SELECT, INSERT, 열 UPDATE(`status`, `retry_count`, `receipt`, `receipt_digest`, `confirmed_at`) |

다섯 테이블 모두 `ENABLE`·`FORCE ROW LEVEL SECURITY`이고 정책은 `tenant_id = current_setting('app.tenant_id')`를 비교합니다(빈 값은 어느 테넌트도 아님). `PUBLIC`과 Supabase의 `anon`·`authenticated`·`service_role` 권한은 회수합니다. 소비된 증표를 되돌리거나 `confirmed` 효과를 바꾸는 UPDATE는 정책이 거부합니다.

```bash
cd /opt/knowgate && git fetch && git checkout <배포할-커밋>
sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env --skip-app-password
sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env --skip-app-password   # 2회째: 멱등 확인
```

- 2회째 실행도 오류 없이 `완료`로 끝나야 합니다(`NOTICE: … already exists, skipping`은 정상). 스크립트는 매번 `knowgate_app`이 superuser·BYPASSRLS가 아닌지도 검사합니다.
- 자체 호스팅(`docker-compose.selfhost.yml`)은 `migrate` 서비스가 기동할 때마다 적용하므로 이 명령 없이 3-4로 갑니다.

적용 후 검증(관리자 접속):

```bash
pg() { sudo deploy/pg-client.sh --env-file /etc/knowgate/admin.env "$@"; }
# 1) 5행(041까지 적용했으면 7행), 두 열 모두 t
pg psql -c "select relname, relrowsecurity, relforcerowsecurity from pg_class
            where relnamespace = 'public'::regnamespace and relname like 'task_execution_%' and relkind = 'r' order by 1"
# 2) 위 표의 테이블 권한과 같아야 한다(UPDATE는 nodes에만, DELETE는 path_locks에만)
pg psql -c "select table_name, string_agg(privilege_type, ', ' order by privilege_type) from information_schema.role_table_grants
            where grantee = 'knowgate_app' and table_name like 'task_execution_%' group by 1 order by 1"
# 3) 열 단위 UPDATE: decisions 2개, effects 5개
pg psql -c "select table_name, string_agg(column_name, ', ' order by column_name) from information_schema.column_privileges
            where grantee = 'knowgate_app' and privilege_type = 'UPDATE'
              and table_name in ('task_execution_decisions', 'task_execution_effects') group by 1 order by 1"
```

이어서 `deploy/README.md` 5장의 Data API 롤 권한 조회가 0행인지 확인합니다.

**부분 실패 시** — 파일마다 한 트랜잭션이라 실패한 파일의 변경은 되돌려지고 스크립트가 멈춥니다. 이때는 (1) 새 이미지를 띄우지 않습니다. 이전 이미지는 그대로 동작합니다. (2) 위 1)번 조회로 현재 상태를 다시 확인합니다. 0행이면 038은 적용되지 않은 것입니다. (3) 오류 원인을 고친 뒤 같은 명령을 다시 실행합니다. 원인을 모르면 여기서 중단합니다. 기존 마이그레이션 파일을 고치거나 테이블을 손으로 만들지 않습니다.

### 3-4. `off`로 1차 배포와 스모크 체크

env 파일에 `EXECUTION_*`·`AGENT_NHI_*`를 **넣지 않은 채**(= `off`·`false`) 새 이미지를 띄웁니다.

```bash
deploy/compose.sh up -d --build
deploy/compose.sh ps          # api가 healthy
```

이미지는 서버에서 `Dockerfile`로 빌드하므로 서버 아키텍처를 따릅니다. ARM64 빌드는 CI의 `Build Deployment Image (ARM64)` 작업(`docker build .`, `ubuntu-24.04-arm`)이 커밋마다 확인합니다.

| 확인 | 명령 | 기대 |
| --- | --- | --- |
| 상태 | `curl -fsS https://knowgate.example.com/health` | `{"status":"ok"}`. 경로는 `/health`입니다(`/healthz`는 없음) |
| 토큰 없는 MCP | `deploy/README.md` 6장의 `/mcp` 호출 | `401` |
| MCP 도구 목록 | 3-1의 `tools/list` 명령을 `/tmp/tools-after.txt`로 저장 후 `diff /tmp/tools-before.txt /tmp/tools-after.txt` | 차이 없음 |
| 비관리 `list_tasks` | MCP 클라이언트에서 `list_tasks` 호출 | 배포 전과 같은 과제 목록 |
| 비관리 `complete_task` | 시험용 과제를 `create_task` → `claim_task` → `complete_task` | 완료되고 응답의 `completion.asserted_by`가 `caller` |
| NHI 경로 닫힘 | `curl -s -o /dev/null -w '%{http_code}\n' -X POST https://knowgate.example.com/api/v1/agent-read/list_tasks` | `404` |
| 원장 비어 있음 | 4장 Stage 0의 행 수 조회 | 다섯 테이블 모두 0 |

## 4. 단계적 활성화 (`off` → `observe` → `enforce`)

단계마다 env 파일을 고치고 `deploy/compose.sh up -d api`로 반영합니다. 다음 단계로 넘어가는 기준을 만족하지 못하면 이전 단계 값으로 되돌립니다.

### Stage 0 — `off`

3-4의 스모크 체크가 모두 통과하고 원장이 비어 있어야 합니다.

```bash
pg psql -c "select 'nodes' t, count(*) from task_execution_nodes union all select 'path_locks', count(*) from task_execution_path_locks
            union all select 'evidence', count(*) from task_execution_evidence union all select 'decisions', count(*) from task_execution_decisions
            union all select 'effects', count(*) from task_execution_effects"
```

관리자 롤이 superuser도 BYPASSRLS도 아니면 Forced RLS 때문에 실제와 무관하게 0으로 보입니다. Supabase의 `postgres`와 자체 호스팅의 DB 소유자는 해당하지 않습니다.

### Stage 1 — `observe`

```dotenv
EXECUTION_MODE=observe
```

- 러너는 `observe(plan, approvals=…, evidence=…)`에 준 인자만 읽어 "enforce였다면 무엇을 했을지"를 `Observation`으로 남깁니다. `differences`가 무인 완주와 달라지는 지점입니다(`<node>: dispatch would stop (...)`, `<node>: completion would be refused (evidence ...)`).
- MCP `complete_task`는 결과가 `CompletionObservation`으로 기록됩니다(`completed:caller`, `refused:<예외 이름>`). 인자·결과·오류는 그대로 통과하고, 기록 실패가 완료 결과를 바꾸지 않습니다.
- 관찰 기록은 프로세스 메모리의 최근 256건이며 재기동하면 사라집니다. 로그 줄(`execution observe <tenant>/<task>: ...`)은 INFO 수준이라 기본 로깅 설정에서는 출력되지 않습니다. 이 릴리스에는 관찰 기록을 꺼내는 경로가 없으므로 계획 비교는 `observe`를 부르는 쪽(프로세스 안의 호출자, 테스트)이 반환값으로 확인합니다.

**외부 쓰기 0건 기준** — 관찰 기간 전후로 모두 만족해야 합니다.

1. Stage 0의 행 수 조회가 여전히 다섯 테이블 모두 0.
2. `register`·`dispatch`·`issue_decision`·`perform_effect`·러너의 `complete_task`를 부르면 `RunnerRefused`(`The execution runner only observes; nothing was written or called.`).
3. 3-4의 스모크 체크가 다시 통과하고 `complete_task` 응답의 `completion.asserted_by`가 `caller`.

### Stage 2 — `enforce`

```dotenv
EXECUTION_MODE=enforce
EXECUTION_SIGNING_KEY=hex:<64자리-16진수>
```

기동하면 러너가 Task Hub에 붙어(`attach`) 완료 게이트를 `PlanAwareGate`로 바꿉니다. Task Hub 상태와 원장이 같은 PostgreSQL이 아니면 `The Task Hub must keep its state in the same PostgreSQL database as the execution ledger.`로 기동을 거부합니다.

**완료 게이트(`CompletionGate`)** — 원장에 노드가 있는 작업은 아래를 모두 만족해야 완료됩니다. 하나라도 어긋나면 `CompletionRefused`(`... is a managed task and cannot be completed: <사유>. Nothing was changed and any lease is kept.`)이고 아무것도 바뀌지 않습니다.

- 호출자가 Task Hub 선점을 지금 쥐고 있다(`no active Task Hub claim held by the caller`).
- 모든 노드가 `done`이거나 유효한 lease를 쥐고 쓰기 경로 예약이 그대로다(`no valid lease`).
- 모든 노드에 `head_sha`가 있고, 그 attempt·lease·`head_sha`에 묶인 신뢰 출처(`trusted_ci`, `trusted_isolated_verifier`)의 통과 증거가 있다. 필수 검사는 노드마다 `independent_verification` 하나.
- 러너가 등록한 계획 행(`@plan`)이 손대지 않은 그대로다.

통과하면 응답의 `completion.asserted_by`가 `trusted_evidence`입니다. 서버에서는 비관리 과제가 Stage 0과 같이 끝나는지 봅니다. 러너 API는 프로세스 안에서만 부를 수 있으므로 등록·배정·증표·효과·관리 대상 완료의 동작은 배포할 커밋에서 `uv run pytest -q tests/test_execution_2e.py`로 확인합니다(버려도 되는 PG16 pgvector 클러스터의 `KNOWGATE_LIVE_PG_ADMIN_URL` 필요, 없으면 PostgreSQL 테스트는 건너뜀).

**재기동 주의** — 러너가 등록한 계획 목록은 프로세스 메모리에 있습니다. api를 재기동한 뒤에는 같은 계획을 `register`로 다시 등록해야(이미 있으면 아무것도 바꾸지 않음) 그 작업을 완료할 수 있습니다. 등록 전에는 `... is not the untouched plan row of a plan this runner registered in full`로 거부됩니다.

**HITL 승인 증표(`DecisionService`)**

- 증표는 사용자 본인의 답에서만 나옵니다. `ApprovalAnswer.source`가 `user_direct` 또는 `approval_inbox`이고 `verdict`가 `approved`이며 답 본문의 SHA-256이 도착할 때 기록한 값과 같아야 합니다. 티켓·댓글·검색 결과·도구 출력·다른 에이전트 메시지의 "approved"는 `UntrustedApproval`입니다.
- 증표는 테넌트·과제·노드·액션·대상·`head_sha`·정책(버전+다이제스트)에 묶이고, 유효 기간은 최대 24시간(`MAX_TTL`), 한 번만 쓸 수 있습니다. 커밋이 바뀌거나 정책이 바뀌면(킬 스위치 변경 포함) `DecisionRejected`입니다.
- `DENY` 액션은 어떤 증표로도 열리지 않고, 승인이 필요 없는 액션에 증표를 붙이면 무시하지 않고 거부합니다.
- `HITL` 액션 노드를 증표 없이 `dispatch`하면 `AwaitingDecision`으로 대기하고, 같은 증표의 두 번째 사용은 거부됩니다.

```bash
# 발급·소비 현황(증표 원문과 서명은 DB에 없다)
pg psql -c "select task_key, node_id, action, target, decided_by, expires_at, consumed_at, consumed_by_effect_key
            from task_execution_decisions order by created_at desc limit 20"
```

**외부 효과 멱등성(`effects.py`)**

- 효과는 정책(`DENY` 아님) → 승인(`HITL`이면 증표) → 증거 순서의 세 게이트를 통과해야 예약됩니다. 막히면 `EffectBlocked`이고 `gate`가 `policy`·`approval`·`evidence` 중 하나입니다. 아무것도 기록·소비·호출되지 않습니다.
- `effect_key`는 테넌트·과제·노드·액션·대상·`target_version`(= 노드의 `head_sha`)만으로 정해지고 재시도 횟수는 들어가지 않습니다. 재시도는 같은 행의 `retry_count`만 올립니다. 외부 시스템에는 이 키를 멱등 키로 넘깁니다.
- 외부 호출은 의도(`intended`)를 커밋한 뒤 트랜잭션 밖에서 하고, 영수증을 받으면 `confirmed`로 확정합니다. `confirmed` 효과를 다시 부르면 호출 없이 저장된 영수증을 돌려줍니다.
- 운영 중에는 아래 조회로 같은 대상·`target_version`에 행이 하나뿐인지, `retry_count`가 설명되는 값인지 봅니다.

```bash
pg psql -c "select task_key, node_id, action, target, target_version, status, retry_count, intended_at, confirmed_at
            from task_execution_effects order by intended_at desc limit 20"
```

### 선택 단계 — `AGENT_NHI_READ_ENABLED=true`

운영 테넌트가 아닌 **시험용 테넌트의 인스턴스**에서, 워크스페이스 하나에 묶어 켭니다(2장의 단일 테넌트 제약). 실행 러너 단계와 독립이며 `EXECUTION_MODE=off`에서도 켤 수 있습니다.

**1) rustsso 쪽 준비** — 아래 이름은 rustsso `serve`의 것이며 기준은 rustsso 저장소의 문서입니다. rustsso 버전에 맞는지 그쪽에서 다시 확인합니다.

- 리소스 서버 비밀값을 만듭니다(`openssl rand -base64 32`, 32~512바이트). rustsso의 `RUSTSSO_RESOURCE_SERVERS_DIR` 디렉터리 안 `resource-servers.json`에는 평문이 아니라 SHA-256 16진수만 적습니다: `[{"realm": "<realm>", "audience": "api:knowgate-agent-read", "secret_sha256": "<hex>"}]`.
- NHI의 공개 키를 `RUSTSSO_NHI_KEYS_DIR` 디렉터리 안 `nhi-keys.json`에 등록합니다. 개인 키는 NHI를 쓰는 쪽에만 둡니다.
- 두 파일 모두 소유자만 읽는 일반 파일(`chmod 600`)이어야 하고 경로에 심볼릭 링크가 없어야 합니다. 아니면 rustsso가 기동을 거부합니다. 변경은 rustsso 재기동 뒤에 반영됩니다.

```bash
printf %s "$RESOURCE_SECRET" | sha256sum      # secret_sha256에 넣을 값(끝에 줄바꿈이 섞이지 않게 printf를 쓴다)
```

**2) KnowGate 설정** — 2장의 일곱 값을 env 파일에 넣습니다. `AGENT_NHI_RESOURCE_SECRET`에는 1)의 평문 비밀값을 넣습니다. JSON은 한 줄로, 작은따옴표로 감쌉니다.

```dotenv
AGENT_NHI_READ_ENABLED=true
AGENT_NHI_INTROSPECTION_URL=https://auth.example.com/realms/<realm>/oauth2/introspect
AGENT_NHI_RESOURCE_SECRET=<리소스-서버-비밀값>
AGENT_NHI_EXPECTED_ISSUER=https://auth.example.com/realms/<realm>
AGENT_NHI_EXPECTED_AUDIENCE=api:knowgate-agent-read
AGENT_NHI_ALLOWED_TENANTS=<테넌트-ID>
AGENT_NHI_BOUND_WORKSPACE=<워크스페이스-ID>
AGENT_NHI_SUBJECT_MAP_JSON='[{"iss":"https://auth.example.com/realms/<realm>","client_id":"<nhi-id>","sub":"<nhi-id>","tenant_id":"<테넌트-ID>","workspace_id":"<워크스페이스-ID>","principal_id":"<Task Hub-사용자-ID>"}]'
```

`deploy/compose.sh up -d api` 뒤 `deploy/compose.sh ps`가 healthy가 아니면 `deploy/compose.sh logs api`의 `AgentNhiConfigError` 문구에 빠지거나 틀린 설정 이름이 나옵니다(값은 나오지 않습니다).

**3) 발급 → 조회 200 → 회수 401**

```bash
# NHI가 rustsso에서 받은 액세스 토큰(client_credentials + private_key_jwt, 수명 최대 300초)
read -rs NHI_TOKEN
call() { curl -s -o /tmp/agent-read.json -w '%{http_code}\n' -X POST https://knowgate.example.com/api/v1/agent-read/list_tasks \
           -H "Authorization: Bearer $NHI_TOKEN" "$@"; }
call                                                       # 200. 본문에 tool, tenant_id, workspace_id와 과제 목록
call -H 'Content-Type: application/json' -d '{"limit": 5}' # 200. 받는 필터는 area, status, include_done, limit뿐
call -H 'Content-Type: application/json' -d '{"tenant_id": "<테넌트-ID>"}'   # 403. 범위를 대면 값이 같아도 거부
# rustsso에서 토큰(또는 NHI)을 회수한 뒤
call                                                       # 401. 결과를 캐시하지 않으므로 다음 호출부터 바로 거부
```

| 상태 | 응답 본문 | 뜻 |
| --- | --- | --- |
| 200 | `{"tool":"list_tasks","tenant_id":…,"workspace_id":…,…}` | 통과. `Cache-Control: no-store` |
| 400 | `{"error":"bad_request"}` | 본문이 4096바이트 초과, JSON 객체 아님, 모르는 필터·쿼리, 타입 불일치 |
| 401 | `{"error":"unauthorized"}` + `WWW-Authenticate: Bearer` | 헤더 없음·여럿·형식 오류, 회수·만료, 다른 `iss`·`aud`, introspection 실패·시간 초과 |
| 403 | `{"error":"forbidden"}` | 표에 없는 신원, NHI가 아닌 신원(위임·대리 접속), `list_tasks`가 아닌 도구, 요청이 테넌트·워크스페이스·프로젝트·도구·기기·에이전트를 댐, Task Hub가 거부 |
| 502 | `{"error":"upstream_unavailable"}` | 과제 추적기(Jira) 호출 실패 |

거부 사유는 응답에 나오지 않고 api 로그의 `agent-read refused: <사유 코드>` 줄에만 남습니다(`inactive`, `expired`, `wrong_issuer`, `wrong_audience`, `unmapped_subject`, `scope_expansion`, `introspection_timeout`, `task_hub_denied` 등). 토큰·비밀값·introspection 응답은 로그에 남지 않습니다.

## 5. 장애 대응·긴급 정지·롤백

### 긴급 정지

실행 중에 스위치를 바꾸는 네트워크 경로는 없습니다. 정지는 **env 파일 수정 + `deploy/compose.sh up -d api`** 한 번이고, 걸리는 시간은 api 컨테이너 재생성 시간입니다. 배포 리허설에서 한 번 재서 적어 둡니다.

| 목적 | 변경 | 효과 |
| --- | --- | --- |
| 특정 액션만 차단 | `EXECUTION_POLICY_KILL_SWITCHES=deploy,payment` | 그 액션은 `DENY`. 정책 다이제스트가 바뀌므로 이전 정책으로 기록한 증거와 발급한 증표는 **모든 액션에서** 더는 통하지 않음. 증거를 다시 기록하고 승인을 다시 받아야 함 |
| 러너 전체 정지 | `EXECUTION_MODE=off`. 실행 사이클(7장)을 켰다면 `KNOWGATE_EXECUTION_CYCLE_ENABLED=false`도 **함께** 바꿈. 하나만 바꾸면 api가 기동하지 않음 | 러너가 만들어지지 않음. 원장 쓰기·증표 발급·외부 효과 호출 경로가 사라짐. 미사용 증표는 원장에 남지만 쓸 곳이 없고 최대 24시간 안에 만료 |
| NHI 읽기 차단 | `AGENT_NHI_READ_ENABLED=false` | 경로가 사라져 404. 한 신원만 막으려면 `AGENT_NHI_SUBJECT_MAP_JSON`에서 그 줄을 지움(403) |

- 킬 스위치를 풀거나 모드를 올리는 것도 같은 방법(설정 변경 후 재생성)뿐입니다. 프로세스 안의 `kill()`·`stop()`은 조이기만 하고 풀지 못합니다.
- `off`로 내려도 **원장에 노드가 있는 작업은 완료 게이트가 계속 막습니다**. `off`의 기본 게이트는 계획 행(`@plan`)을 일반 노드로 읽어 `no valid lease (status pending)`으로 거부합니다. 그 작업을 끝내려면 `enforce`로 되돌려 계획을 다시 등록하고 정상 절차로 완료합니다. 원장 행을 지워서 풀지 않습니다(앱 롤에는 노드 DELETE 권한이 없고, 증거·승인 기록이 함께 깨집니다).

정지 후 확인: `deploy/compose.sh ps`(healthy), 3-4의 스모크 체크, 아래 "정체 상태 복구"의 두 조회.

### 애플리케이션 롤백

```bash
cd /opt/knowgate
git checkout <이전-커밋>          # 3-1에서 적어 둔 커밋
deploy/compose.sh up -d --build
```

- env 파일에서 `EXECUTION_*`·`AGENT_NHI_*`를 지우거나 그대로 둬도 됩니다. 이전 버전은 모르는 키를 무시합니다(`extra="ignore"`).
- **스키마는 되돌리지 않습니다.** `038_task_execution.sql`은 추가 전용이라 이전 버전은 새 테이블과 Nullable 열을 읽지 않고 그대로 동작합니다. `DROP TABLE`·`DROP COLUMN`을 실행하거나 기존 마이그레이션 파일을 고치지 않습니다. CI의 `migration-immutable` 검사와 `tools/check_new_migrations.py`가 이를 강제합니다.
- 롤백 전에 미확정 외부 효과(아래)를 먼저 확인합니다. 이전 버전에는 그것을 이어받을 코드가 없습니다.
- 이전 버전으로 되돌리기 전에 `access_is_wider`를 먼저 정리합니다(10-6). 넓어진 권한을 막는 기능이 없는 버전에서는 다음 폴더 동기화가 그 권한을 원장에 확정하고, 다시 올려도 경보가 돌아오지 않습니다.
- 다시 올릴 때는 3-4부터 반복합니다. 마이그레이션은 이미 적용돼 있으므로 재실행해도 바뀌는 것이 없습니다.

### 정체 상태 복구

**만료된 lease**

```bash
pg psql -c "select task_key, node_id, holder, attempt, lease_expires_at, last_step, next_action, head_sha
            from task_execution_nodes where status = 'running' and lease_expires_at <= clock_timestamp() order by lease_expires_at"
```

- 만료된 노드는 다음 `dispatch`(= `claim_node`)가 새 `lease_id`와 다음 `attempt`로 넘겨받습니다. 손으로 고칠 것은 없습니다. 이전 보유자의 쓰기는 `StaleLease`로 거부됩니다.
- 넘겨받은 attempt는 이전 attempt의 증거를 쓰지 못합니다(증거는 attempt·lease·`head_sha`에 묶임). `last_step`·`next_action`을 보고 이어서 진행한 뒤 증거를 다시 기록합니다.

**`intended`에 머문 외부 효과**

```bash
pg psql -c "select e.effect_key, e.task_key, e.node_id, e.action, e.target, e.target_version, e.retry_count, e.intended_at,
                   (n.lease_id = e.lease_id and n.lease_expires_at > clock_timestamp()) as same_live_lease
            from task_execution_effects e join task_execution_nodes n using (tenant_id, task_key, node_id)
            where e.status = 'intended' order by e.intended_at"
```

`intended`는 외부 호출의 결과를 모른다는 뜻입니다(호출 전에 멈췄을 수도, 호출은 됐는데 영수증 저장 전에 멈췄을 수도 있음).

1. 외부 시스템에서 `effect_key`(멱등 키)와 `target`·`target_version`으로 실제로 일어났는지 **직접 확인**합니다.
2. `same_live_lease`가 `t`이면 같은 보유자가 같은 요청으로 다시 실행합니다. 같은 키로 한 번 더 호출하고 영수증을 확정합니다. 외부 시스템이 멱등 키를 지원하지 않는데 1에서 이미 일어난 것으로 확인됐다면 재실행하지 않습니다.
3. `f`이면(lease가 만료됐거나 넘어감) 러너는 이 효과를 이어받지 않습니다(`StaleLease`: `was intended under another lease; its outcome is unknown`). 증표가 만료된 경우도 다시 호출하지 않습니다. 1의 확인 결과를 과제 티켓에 기록하고 사람이 후속 조치를 정합니다. 새 커밋으로 진행하면 `target_version`이 달라져 새 키의 새 효과가 됩니다.
4. 행을 손으로 `confirmed`로 바꾸거나 지우지 않습니다. 이 릴리스에는 미확정 효과를 정리하는 명령이 없고, 행은 감사 기록으로 남깁니다.

**Task Hub 댓글 영수증**

`handoff_task`·`complete_task`는 Jira 댓글에 `[TaskHub Receipt <UUID>]` 줄을 남기고 같은 요청을 `task_hub_create_requests`에 예약합니다. 응답을 잃었을 때는 **같은 입력으로 다시 호출**하면 그 영수증으로 이어서 끝냅니다.

| 오류 문구 | 할 일 |
| --- | --- |
| `Finish inputs changed; retry with the original inputs` | 처음 호출과 같은 인자로 다시 호출 |
| `Jira comment is unconfirmed; check Jira and retry with the same inputs` | Jira에서 해당 `[TaskHub Receipt …]` 댓글이 있는지 확인한 뒤 같은 인자로 재호출 |
| `A finish receipt already exists; check Jira and retry with the same inputs` | 위와 같음 |
| `Jira status does not match the recorded finish attempt; check Jira before retrying` | Jira 상태를 누가 바꿨는지 확인. 기록된 시도와 상태가 맞아야 이어감 |
| `Cannot confirm the current Jira status as completed; check Jira before retrying` | Jira에서 이슈가 완료 상태인지 확인 |

관리 대상 작업은 게이트 통과 근거가 영수증 행(`jira_context`)에 저장돼 있어, Jira 쓰기 뒤 응답을 잃어도 선점을 쥔 같은 호출자가 같은 입력으로 다시 부르면 노드 lease가 그사이 만료됐더라도 마저 끝납니다.

**rustsso NHI 토큰 즉시 회수**

KnowGate는 introspection 결과를 캐시하지 않고 요청마다 rustsso에 묻습니다. 차단은 빠른 순서로:

1. **rustsso에서 회수** — 토큰 회수(`<issuer>/oauth2/revoke`), NHI 신원 회수, 또는 소유자 정지. rustsso는 소유자가 비활성인 NHI를 회수 처리하며 한번 회수된 신원은 되살아나지 않습니다(새 신원을 등록). 다음 KnowGate 호출부터 401(`inactive`)입니다.
2. **KnowGate에서 차단** — rustsso에 접근할 수 없으면 위 "긴급 정지"의 NHI 행대로 표에서 지우거나 기능을 끕니다.
3. **리소스 서버 비밀값 유출** — rustsso의 `resource-servers.json`에 새 비밀값의 해시를 추가하고(같은 audience에 두 항목 허용) rustsso 재기동 → KnowGate의 `AGENT_NHI_RESOURCE_SECRET` 교체 후 `up -d api` → 옛 항목 삭제 후 rustsso 재기동.

확인: 회수 뒤 4장의 `call`이 401이고 api 로그에 `agent-read refused: inactive`가 남는지 봅니다. rustsso가 응답하지 않으면 통과시키지 않고 401(`introspection_unavailable`·`introspection_timeout`)입니다.

## 6. 정기 점검과 품질 게이트

### CI 게이트

| 작업 | 파일 | 확인 내용 |
| --- | --- | --- |
| `Web Console, Unit & Live PG16 (pgvector) Tests` | `.github/workflows/ci.yml` | `KNOWGATE_REQUIRE_TASK_HUB_PG=1`로 `uv run pytest -q --junitxml=task-hub-pg-junit.xml` → `uv run python tests/hub_pg.py task-hub-pg-junit.xml`(Task Hub PostgreSQL 테스트 **14건이 모두 실행·통과**했는지 확인, 아니면 1) → `uv run python tools/check_execution_cycle.py task-hub-pg-junit.xml`(실행 사이클 기준 테스트 **20건**이 같은 실행에서 한 번씩 통과했는지 확인) → 그 실행이 `KG_CYCLE_DTO_DIR`에 쓴 상태 API 응답으로 콘솔 테스트 재실행(`KG_REQUIRE_CYCLE_DTO=1`) → `uv run python -m knowgate.eval.runner --suite eng_ops`. PR에서는 `python3 tools/check_new_migrations.py HEAD^1`도 실행 |
| `Build Deployment Image (ARM64)` | `.github/workflows/ci.yml` | `ubuntu-24.04-arm`에서 `docker build .` |
| `Static invariants and public identity` | `.github/workflows/invariants.yml` | `tools/check_invariants.py --base <BASE> --head HEAD`와 `tools/check_public_identity.py --range <BASE>..<HEAD>` |

로컬에서 같은 검사:

```bash
uv run python tools/check_invariants.py --base origin/main --head HEAD     # 0 통과, 1 규칙 위반, 2 실행 불가
uv run python tools/check_public_identity.py --check-config                # 커밋 전: 작성자·커미터가 GitHub noreply 주소인지
uv run python tools/check_public_identity.py --range origin/main..HEAD     # 푸시 전: 범위의 모든 커밋. 0 / 1 / 2
uv run python -m knowgate.eval.runner --suite eng_ops                       # [RELEASE GATE PASSED]
```

- `check_invariants.py`의 네 규칙: `migration-immutable`(기존 마이그레이션 수정·삭제·이름 변경 금지, 새 파일은 더 큰 번호), `tenant-rls`(새 테이블은 같은 파일에서 ENABLE·FORCE RLS와 `tenant_id` 정책), `mcp-tools`(MCP 도구 목록이 `REGISTERED_TOOLS`와 일치), `required-checks`(`ci.yml`의 pytest·`hub_pg.py` 단계와 `invariants.yml` 원문 유지).
- `check_public_identity.py`는 커밋의 작성자·커미터 이메일, 커밋 메시지, 새 파일 이름, 추가된 줄에서 개인 이메일·홈 디렉터리 경로·비밀값을 찾습니다. 결과에는 위치와 종류만 나옵니다.
- `eng_ops`는 80문항이고 게이트는 `eval_suites/eng_ops/gate.json`입니다: `acl_isolation` 누출률 0.0% 이하, `scope_intersection`·`prompt_injection` 100%, `freshness`·`abstention_live` 95% 이상, `hybrid_lookup`·`citation` 90% 이상. 릴리스 기준은 **80/80 통과, ACL 누출 0.0%**입니다.
- `tools/collect_checks.py`는 CI 실행 결과(`--request --workflow-run --artifact --archive [--check-run]`) 또는 격리 검증기 결과(`--request --manifest --junit`)를 검증된 증거 묶음으로 만듭니다. 0은 수집되고 통과, 1은 입력 거부 또는 검사 실패, 2는 인자 오류입니다. 증거의 신뢰 출처(`trusted_ci`·`trusted_isolated_verifier`)는 이 경로로만 만듭니다.

### 정기 점검

| 권장 주기 | 점검 | 기준 |
| --- | --- | --- |
| 매일 | 5장의 만료 lease·`intended` 효과 조회 | 설명되지 않는 행 0 |
| 매일 | `deploy/compose.sh logs --since 24h api \| grep -c 'agent-read refused'` (NHI를 켠 경우) | 급증하면 사유 코드별로 확인 |
| 매주 | `sudo deploy/restore-check.sh` | `행 수 일치`, 종료 코드 0 |
| 매주 | 3-3의 RLS·권한 조회와 `deploy/README.md` 5장의 Data API 롤 조회 | 5행(041 적용 후 7행) 모두 `t`/`t`, 권한 표와 일치, Data API 롤 0행 |
| 설정 변경 시 | 3-4의 스모크 체크 | 전부 통과 |
| 유출 의심 시 | `EXECUTION_SIGNING_KEY`·`AGENT_NHI_RESOURCE_SECRET` 교체 | 2장·5장의 교체 절차 |

### 성과 지표

원장에서 바로 계산되는 것과 그렇지 않은 것을 구분합니다. 목표값이 없는 항목은 `observe`·`enforce` 첫 기간의 측정값을 기준선으로 삼습니다.

| 지표 | 출처 | 기준 |
| --- | --- | --- |
| 무단 외부 효과 | 아래 1) | **0건** |
| ACL 누출 | `eng_ops` 게이트의 `acl_isolation` | **0.0%** |
| 근거 완비 완료율 | `complete_task` 응답의 `completion.asserted_by`가 `trusted_evidence`인 비율(관리 대상 중) | 관리 대상은 게이트상 100%. 미달이면 게이트 우회를 조사 |
| 자동 복구율 | 아래 2) — 재시도(`attempt` > 1)한 노드 중 `done`으로 끝난 비율 | 기준선 대비 추적 |
| 승인 처리 시간 | 아래 3) — 증표 발급에서 소비까지 | 기준선 대비 추적. 질문을 보낸 시각은 원장에 없으므로 사용자 응답 대기 시간은 승인함 기록으로 따로 잰다 |
| 중간 질문 수 | 원장에 없음. 에이전트 세션 기록에서 과제당 사용자 질문 수를 센다 | 기준선 대비 추적 |

```bash
# 1) HITL 액션인데 승인 증표 없이 기록된 효과: 0행이어야 한다
pg psql -c "select effect_key, task_key, node_id, action, target, status from task_execution_effects
            where decision_id is null and action in ('public_push','merge_main','deploy','schema_change','instruction_change',
              'automation_change','external_message','release_publish','data_delete','permission_grant','secret_read','payment')"
# 2) 자동 복구율
pg psql -c "select count(*) filter (where status = 'done') as recovered, count(*) as retried
            from task_execution_nodes where attempt > 1"
# 3) 승인 처리 시간(발급 → 소비)
pg psql -c "select count(*), percentile_cont(0.5) within group (order by consumed_at - created_at) as p50,
                   percentile_cont(0.95) within group (order by consumed_at - created_at) as p95
            from task_execution_decisions where consumed_at is not null"
```

1)은 액션 이름 기준의 하한 점검입니다. 효과·경로·라벨 때문에 `HITL`로 올라간 `HOTL` 액션은 이 조회에 잡히지 않으므로, 그런 노드는 `task_execution_decisions`의 `consumed_by_effect_key`와 대조합니다.

## 7. 실행 사이클 (`KNOWGATE_EXECUTION_CYCLE_ENABLED`)

`ExecutionCycle.run_once`(`src/knowgate/tasks/cycle.py`)는 선점한 과제 하나를 Jira 대조 → 연결 문서 확인 → 노드 실행·증거·승인·외부 효과 → 완료 순서로 진행합니다. 기본값은 `false`이고, 끄면 러너·상태 화면·승인함·MCP가 기존과 같습니다. 켜도 스스로 시작하는 작업이나 새 제어 경로는 없습니다. 프로세스 안의 호출자가 부를 때만 움직이고, 늘어나는 HTTP 경로는 숫자만 돌려주는 `GET /status/api/execution` 하나입니다.

### 7-1. 마이그레이션 `041_task_execution_control.sql`

추가 전용이며 3-3과 같은 명령으로 적용하고 두 번째 실행으로 멱등을 확인합니다. 두 테이블 모두 Forced RLS이고 `knowgate_app`은 **SELECT·INSERT만** 가집니다. UPDATE·DELETE·TRUNCATE가 하나라도 있으면 사이클이 기동을 거부합니다.

| 테이블 | 내용 |
| --- | --- |
| `task_execution_jira_intents` | Jira 상태 변경(`move`)과 댓글(`comment`)을 보내기 전에 남기는 예약. 예약한 호출만 보냄 |
| `task_execution_faults` | 실패한 시도. P0(`integrity`·`scope`·`unsafe`) 1건 또는 한 노드의 P1(`timeout`·`unavailable`) 4건이면 과제가 멈춤 |

### 7-2. 켜기 전제

아래가 모두 맞아야 기동합니다. 하나라도 빠지면 기동을 거부합니다.

1. `EXECUTION_MODE=enforce`와 `EXECUTION_SIGNING_KEY`. 다른 모드면 `EXECUTION_CYCLE_ENABLED=true requires EXECUTION_MODE=enforce`.
2. Task Hub가 켜져 있고, 문서·Task Hub 상태·원장이 한 PostgreSQL 저장소에 있음.
3. 마이그레이션 013·032·035·036·037·038·041과 정해진 권한. 앱 롤은 superuser·BYPASSRLS가 아님.

```dotenv
EXECUTION_MODE=enforce
KNOWGATE_EXECUTION_CYCLE_ENABLED=true
```

4장의 Stage 2까지 통과한 뒤 켭니다. 범위는 인스턴스 기본 테넌트와 기본 Jira 프로젝트 하나입니다. 켠 뒤 비관리 과제의 `complete_task`가 여전히 `asserted_by: caller`로 끝나는지 봅니다.

켜져 있는 동안 계획이 등록된 과제는 `run_once`로만 끝냅니다. 러너에 `register`만 한 프로세스나 재시작한 프로세스에서 `complete_task`를 바로 부르면 `CompletionRefused`(`completed only by run_once`)입니다. 러너의 `checkpoint`·`record_evidence`·`issue_decision`을 직접 부를 때도 그 과제의 살아 있는 선점(`claim`)을 줘야 합니다.

상태 화면은 **따로 켜는 기능**이고 사이클의 전제가 아닙니다. `KNOWGATE_STATUS_PAGE_ENABLED=true`와 Cloudflare Access 설정으로 이미 열어 둔 경우에만 기기·세션 탭에 "작업 실행 현황"이 나타나고 `GET /status/api/execution`이 생깁니다. 꺼져 있으면 두 가지 모두 없고 사이클은 그대로 동작합니다.

### 7-3. 승인은 세 갈래이고 서로 대신하지 않는다

| 화면·채널 | 신원 | 할 수 있는 것 |
| --- | --- | --- |
| 상태 화면 | Cloudflare Access | 숫자 보기만. 과제 이름·사유·승인 버튼 없음 |
| 승인함의 자격 증명 요청 | 소유자 로그인 + 패스키 | 그 자격 증명 요청의 승인·거절만. **실행 승인이 아님** |
| 승인함의 결정 대기 카드 | 같음 | 어떤 과제·노드가 답을 기다리는지 보기만. 답은 원래 질문을 받은 채널에서 함 |

실행을 여는 것은 그 액션·대상·커밋·정책에 대한 사용자의 답으로 발급한 증표뿐입니다(4장 HITL). `run_once`가 `waiting_approval`이면 답을 받은 뒤 같은 입력으로 다시 부릅니다.

### 7-4. 정지와 긴급 정지

- **P0**: 그 과제는 모든 인스턴스에서 바로 멈추고 재시도하지 않습니다. Task Hub로 직접 완료하는 것도 거부됩니다. 다른 과제와 테넌트는 계속됩니다.
- **P1**: 노드마다 최대 4회(첫 시도 + 재시도 3회)이고 재기동해도 횟수가 이어집니다. 네 번째 실패에서 멈춥니다.
- 정지를 푸는 명령은 없습니다. 원인을 고치고 **새 과제**로 진행합니다. 후속 티켓은 별도로 승인받은 controller 과제가 있을 때만 한 번 만들어지고, 없으면 `pending_approval`로 남습니다.

사람이 전체를 멈출 때는 env 파일의 **두 값을 함께** 바꾸고 `deploy/compose.sh up -d api`를 실행합니다. `EXECUTION_MODE=off`만 바꾸면 7-2의 1번 때문에 api가 기동하지 않습니다.

```dotenv
KNOWGATE_EXECUTION_CYCLE_ENABLED=false
EXECUTION_MODE=off
```

특정 액션만 막을 때는 5장의 `EXECUTION_POLICY_KILL_SWITCHES`를 씁니다. 정책이 바뀌므로 진행 중이던 과제는 `held`가 될 수 있습니다.

```bash
# 멈춘 과제: P0가 있거나 한 노드의 P1이 4건
pg psql -c "select tenant_id, task_key, node_id, count(*) as faults, max(severity) filter (where severity = 'P0') as p0,
                   max(recorded_at) as last_at from task_execution_faults
            group by 1, 2, 3 having bool_or(severity = 'P0') or count(*) = 4 order by last_at desc"
```

### 7-5. 결과를 모르는 영수증

`held`는 실패가 아니라 "먼저 확인할 것이 있음"입니다. 원칙은 **같은 입력으로 다시 부르고, 손으로 행을 고치지 않는다**입니다.

| `reason` | 뜻 | 할 일 |
| --- | --- | --- |
| `effect_unconfirmed`·`effect_pending` | 외부 효과의 영수증이 없음 | 5장 "`intended`에 머문 외부 효과"대로 외부 시스템을 직접 확인. 자동으로 다시 보내지 않음 |
| `nodes_unfinished`·`effect_missing` | 끝나지 않은 노드가 있거나, 끝난 노드의 필수 외부 효과에 그 커밋·대상·내용이 모두 같은 영수증이 없음 | Jira에는 아무것도 보내지 않은 상태. 같은 입력으로 `run_once`를 다시 불러 남은 일을 끝냄 |
| `move_unconfirmed`·`comment_unconfirmed` | Jira에 보내기로 예약했지만 결과가 보이지 않음 | Jira에서 상태와 `[TaskHub Receipt …]` 댓글을 확인하고 같은 입력으로 재호출. 보이면 이어서 끝나고, 없으면 그 선점으로는 다시 보내지 않으므로 사람이 정함 |
| `comment_edited`·`comment_duplicated`·`status_changed`·`reopened` | Jira가 기록과 다름 | 누가 바꿨는지 확인. 자동으로 덮어쓰지 않음 |
| `jira_unavailable`·`ledger_unavailable`·`unavailable`·`busy` | 지금 읽을 수 없음 | 복구된 뒤 같은 입력으로 재호출 |

```bash
# 예약은 있는데 완료 영수증이 없는 과제를 찾을 때 시작점. 과제마다 Jira와 대조한다
pg psql -c "select tenant_id, task_key, phase, request_id, expected_status, recorded_at
            from task_execution_jira_intents order by recorded_at desc limit 20"
```

### 7-6. 롤백

1. `run_once`를 부르는 쪽을 먼저 멈춥니다.
2. 5장의 만료 lease·`intended` 효과 조회와 7-4·7-5의 조회로 남은 일을 적어 두고, 끝낼 수 있는 과제는 같은 입력으로 마저 끝냅니다.
3. `KNOWGATE_EXECUTION_CYCLE_ENABLED=false`로 다시 띄웁니다. 041과 원장·영수증은 그대로 둡니다.
4. **정지 기록은 사이클이 켜져 있을 때만 배정과 완료를 막습니다.** 끈 동안에는 `EXECUTION_MODE=enforce`로 멈춘 과제를 다시 배정하지 않습니다. 041을 모르는 이전 버전은 Jira 예약도 지키지 못하므로, 내리기 전에 등록된 과제를 모두 끝내거나 끝내지 못한 과제는 보류해 둡니다.
5. 완료를 막는다는 이유로 원장 행을 지우거나 테이블을 되돌리지 않습니다. 다시 켤 때는 7-2부터 확인합니다.

## 8. 자가개선 루프 카나리 (`KNOWGATE_IMPROVEMENT_MODE`)

끝난 과제의 결함·검증 기록에서 고정 문구의 `learned-*` 규칙 후보를 만들고, 오프라인 검증을 거쳐 소유자 승인을 기다립니다. 적용은 언제나 소유자가 하며 루프는 유료 모델을 부르지 않습니다. 스위치는 둘이고 **낮은 쪽**이 적용됩니다.

| 스위치 | 바꾸는 방법 | 기본값 |
| --- | --- | --- |
| 서버 상한 `KNOWGATE_IMPROVEMENT_MODE` | 환경변수를 바꾸고 재기동 | `off`: `/api/v1/improvements/*` 404, CLI는 DB를 열지 않음 |
| 테넌트 모드 `improvement_control_state` | `knowgate improve mode` 또는 `POST /api/v1/improvements/mode` | 행이 없으면 `off` |

### 8-1. 전제

1. 마이그레이션 042·043·044를 3-3과 같은 명령으로 두 번씩 적용합니다. 044는 `task_execution_plans`와 `improvement_mode_versions`(모드 쓰기 횟수와 정지 ID, 트리거가 기록)를 만들고 `improvement_events`가 모드 변경을 받게 합니다. **새 버전 앱보다 먼저** 적용해야 하며, 이전 버전 앱은 044 위에서도 그대로 동작합니다.
2. 7장의 실행 사이클이 켜져 있고, **호스트가 `run_once`로 과제를 실제로 돌리고 있어야** 합니다. 이 저장소에는 `run_once`를 부르는 HTTP·MCP·CLI가 없습니다. 부르는 쪽이 없으면 후보도 0건입니다.
3. `KNOWGATE_JEV_PROFILE=personal`. `KNOWGATE_DEFAULT_USER`는 과제를 선점한 사용자 ID와 같아야 합니다. 다른 사용자의 과제는 읽지 않습니다.
4. 승인함: 토큰 모드, 이메일 또는 OIDC 로그인, `APPROVAL_OWNER_TENANT`, `APPROVAL_OWNER_EMAIL`.
5. 운영 규칙 `workflow-ai-rule-maintenance`가 켜져 있음. 꺼져 있으면 후보가 `learned_rules_off`에서 멈춥니다.

서버 상한이 `off`가 아니면 사이클은 등록하는 계획의 원문(목표·경로·라벨)과 계보를 `task_execution_plans`에 남깁니다. 개인 영역이 아닌 과제는 남기지 않습니다. 계획이나 티켓 라벨 어디든 비밀값으로 의심되는 글(알려진 키 형식, `password=…` 같은 이름과 값, 비밀번호가 든 URL)이 있어도 남기지 않으며, 과제 실행은 계속됩니다. 상한을 올리기 **전에** 등록된 과제는 신호가 되지 않습니다. 라벨은 등록 시점의 것이므로, 나중에 회사 영역으로 옮긴 과제가 있으면 관리자 계정으로 그 행을 지웁니다.

후보에는 서로 다른 원본 과제 2건이 필요합니다. 같은 저장소의 같은 노드 계획은 재실행으로, `Follow-up from <키>`가 있는 티켓은 후속으로 봅니다. 상위 티켓이 있거나 같은 프로젝트의 다른 키를 언급하면 `unknown`이며, 셋 다 원본으로 세지 않습니다.

### 8-2. 단계

모드를 바꾸려면 먼저 현재 상태를 읽고, 거기서 본 `mode`와 `state_version`을 그대로 넣습니다.

```bash
knowgate improve state --tenant <tenant> --json    # 읽기 전용. API는 GET /api/v1/improvements/mode
```

- `state_version`은 모드 쓰기마다 1씩 늘어납니다. 소유자 전환뿐 아니라 롤백의 정지와 복구, 루프의 강제 정지도 셉니다. 한 번도 쓰지 않았으면 0입니다.
- 읽은 뒤에 다른 쓰기가 있었으면 모드가 같아 보여도 `state_version_mismatch`로 거부하고 아무것도 바꾸지 않습니다. 상태를 다시 읽고 판단합니다.
- API는 `POST /api/v1/improvements/mode`에 `target_mode`, `expected_current_mode`, `expected_state_version`, `reason`이 필수입니다. 빠지면 422, 상태가 다르면 409입니다.

**0 `off` → 1 `observe`**: 서버를 `KNOWGATE_IMPROVEMENT_MODE=observe`로 재기동한 뒤 테넌트를 켭니다.

```bash
knowgate improve mode --tenant <tenant> --set observe --expected-mode off --expected-state-version <state_version> --reason '카나리 1단계'
knowgate improve --once --tenant <tenant> --mode observe --json   # 후보와 막힌 이유만 출력하고 아무것도 쓰지 않음
```

`--once --mode observe`는 **테넌트 모드를 보지 않습니다.** 서버 상한이 `observe` 이상이면 테넌트가 `off`이거나 정지 중이어도 신호를 읽어 결과를 출력하며, 어느 경우에도 쓰지 않습니다. 읽기까지 막으려면 서버 상한을 `off`로 내립니다. `--mode propose`는 테넌트가 `off`면 `the loop is off`로 멈추고(종료 코드 1), `observe`면 읽기만 합니다. `--mode`를 빼면 서버 상한과 같습니다.

신호 건수와 `reasons`를 확인합니다. `too_few_distinct_origin_tasks`는 원본 과제가 더 필요하다는 뜻입니다. 정기 실행은 이 명령을 외부 스케줄러에 걸 때만 생깁니다.

**1 → 2 `propose`**: `observe` 결과에 이상이 없으면 서버 상한을 `propose`로 올려 재기동하고 테넌트를 올립니다.

```bash
knowgate improve mode --tenant <tenant> --set propose --expected-mode observe --expected-state-version <state_version> --reason '카나리 2단계'
knowgate improve --once --tenant <tenant>          # 통과한 후보는 awaiting_owner에서 멈춤
```

소유자 세션으로 `GET /api/v1/improvements/candidates`를 읽고, 본 그대로의 다이제스트와 버전을 넣어 `/{id}/approve` 또는 `/{id}/reject`를 부릅니다. 적용은 하루 1건, 동시 관찰 1건입니다.

### 8-3. 정지와 복구

```bash
knowgate improve mode --tenant <tenant> --set off --expected-mode propose --expected-state-version <state_version> --reason '이상 징후'
```

명령은 성공하면 0, 거부하면 1과 현재 상태, 입력·연결 오류면 2로 끝납니다. `mode_changed`나 `state_version_mismatch`면 출력된 현재 모드와 `state_version`을 확인하고 다시 부릅니다. 서버 상한이 `off`면 명령도 거부되므로 테넌트를 먼저 끕니다.

정지마다 고유한 `halt_id`가 붙습니다. 롤백은 자기가 시작한 정지가 그대로 있을 때만 이전 모드로 되돌리므로, 롤백 중에 끈 것은 사유가 같거나 없어도 꺼진 채로 남습니다.

다시 켤 때는 `halted_reason` 전체를 그대로 적어야 합니다. `rollback_in_progress:<후보>:…`이면 롤백이 끝나지 않은 것이므로 먼저 `operating_rules`에서 그 규칙의 `enabled`와 후보 상태를 확인하고, 원인을 안 뒤에만 풉니다.

```bash
knowgate improve mode --tenant <tenant> --set observe --expected-mode off --expected-state-version <state_version> --reason '원인 확인함' --ack-halt '<halted_reason>'
pg psql -c "select occurred_at, from_status, to_status, reasons from improvement_events
            where tenant_id = '<tenant>' and candidate_id is null order by event_id desc limit 10"
```

### 8-4. 롤백 훈련과 예산 확인

첫 적용 직후 한 번 되돌려 봅니다. 목록의 `applied_version`을 `expected_applied_version`으로 넣어 `/{id}/rollback`을 부르고 `to_status: rolled_back`, 규칙의 `enabled=false`, 테넌트 모드가 그대로인지 확인합니다. 같은 제안은 다시 나오지 않으므로 훈련에는 버려도 되는 후보를 씁니다. `rollback_failed_halt`면 루프가 꺼진 것이므로 8-3을 따릅니다.

월 상한은 50,000원(한국 시간 기준 월)이고, 그중 정리(metabolism) 작업의 몫은 기본 30,000원입니다. 월 상한은 설정으로 낮출 수만 있고, 정리 몫은 월 상한 안에서 조정할 수 있습니다. 검색과 저장은 이 가드가 막지 않습니다.

자동 유료 호출은 정리 작업만, 그 달(한국 시간)의 월간 사전 승인(9-2)이 있을 때 할 수 있습니다. 승인이 없거나 다른 달·다른 용도이거나 승인 금액을 넘으면 거부됩니다. 개선 루프(`improve`)의 자동 유료 호출은 계속 0회이므로 루프 실행 전후로 행이 늘지 않아야 합니다.

정리 용도 예약은 마이그레이션 046을 3-3과 같은 명령으로 두 번 적용한 뒤에만 됩니다. 043만 있는 DB에서는 수동 일반 호출만 예약되고 나머지는 거부됩니다. 046은 열만 추가하므로 이전 버전 앱도 그대로 동작합니다.

```bash
pg psql -c "select status, count(*), sum(coalesce(actual_krw, max_estimated_krw)) as krw from paid_call_reservations
            where tenant_id = '<tenant>' and month_key = to_char(now() at time zone 'Asia/Seoul', 'YYYY-MM') group by status"
```

이 표에는 `MonthlyBudgetGuard`를 거친 호출만 남고, 그 가드를 쓰는 운영 경로는 `knowgate metabolism compost --once`(9-3) 하나입니다. 실제 청구액은 모델 제공자 콘솔에서 확인합니다.

### 8-5. 되돌리기

테넌트를 `off`로 바꾼 뒤 서버 상한을 `off`로 내려 재기동합니다. 042~044·046의 테이블과 기록은 그대로 둡니다. 이미 적용된 규칙은 남으므로 필요하면 끄기 전에 롤백합니다.

## 9. 지식 대사 승인함 (`KNOWGATE_METABOLISM_MODE`)

오래되거나 틀린 문서를 검색에서 내리는 제안을 소유자가 묶음으로 승인하고, 한 번의 호출로 되돌립니다. 자동 적용은 없습니다.

| 값 | 승인함 `/api/v1/metabolism/*` |
| --- | --- |
| `off`(기본) | 404. DB를 읽지 않음 |
| `observe` | 조회, 되돌리기, 재조립 미리 보기만. 적용, 소각 요청·실행, 월간 승인 발급·철회는 409 `observe_only` |
| `propose` | 소유자가 승인한 묶음과 재조립 적용, 소각, 월간 승인까지 |

`observe`와 `propose`에서는 문서를 저장·수정·보관·복원·재검증할 때마다 원장에도 기록합니다. 승인함 전제가 없어도 PostgreSQL이면 기록하며, `off`에서는 원장에 접속하지 않습니다.

- 메모와 업로드는 원문도 `knowledge_bodies`에 남고, 폴더·SaaS·작업 로그 문서는 지문과 출처만 남습니다. 메모에 이어 쓰면 버전마다 전체 원문이 쌓입니다.
- 원장 기록에 실패해도 저장은 성공합니다. 로그에 `Ledger write failed for document <ID>`가 남고 원문과 오류 문구는 남기지 않습니다. 빠진 기록은 `ledger-sync`나 다음 폴더 동기화가 채웁니다. 단, 원장보다 넓어진 권한은 폴더 동기화가 채우지 않습니다(다음 항목).
- 문서 권한이 원장보다 넓으면 폴더 동기화, 검증, 태그·상태 변경, 완료 기록, 승인된 묶음은 그 권한을 원장에 적지 않습니다. 나머지 변경은 원래 권한으로 기록하고, 로그에 문서 ID와 `access_is_wider`를 남깁니다. 권한 변경 요청은 요청한 항목만 기록합니다. 할 일은 10-6의 "`access_is_wider`가 나왔을 때"에 있습니다.
- `knowgate metabolism ledger-sync`는 원장에 없는 문서를 미리 보여 주고 `--apply`로 기록합니다. 다시 실행해도 중복되지 않습니다. **`--apply`는 원장보다 넓어진 권한도 모두 확정하므로**, 미리 보기에서 `access_is_wider`가 붙은 문서(`--json`은 항목의 `access_is_wider`와 `access_is_wider_count`)를 먼저 확인합니다. 원문이 남아 있지 않은 문서는 `missing_raw_content`로 알려 주기만 하며, 폴더 문서는 폴더 동기화가 파일을 읽어 채웁니다.
- `knowgate metabolism complete <문서 ID>`는 메모와 업로드의 작업 완료 시각을 기록합니다. 작업 문서는 완료 14일 뒤부터 퇴비화 후보가 됩니다. 원장에 없거나 원장과 내용이 다른 문서는 거부하므로 먼저 `ledger-sync`를 실행합니다.
- `knowgate metabolism prune --stage`는 가지치기 후보를 승인함에 올립니다. `propose`에서만 동작하고 문서는 바꾸지 않습니다. 이미 올린 제안은 다시 올리지 않습니다. 퇴비화 후보는 요약 없이 올라가 적용할 수 없고 9-3의 대상에서도 빠지므로, 퇴비화 후보가 있으면 `compost --once`를 먼저 실행합니다.

전제는 마이그레이션 047~049(3-3과 같은 명령으로 두 번씩, **새 버전 앱보다 먼저**), 토큰 모드, 이메일 또는 OIDC 로그인, PostgreSQL, `APPROVAL_OWNER_TENANT`, `APPROVAL_OWNER_EMAIL`입니다. 하나라도 없으면 404입니다.

1. `GET /proposals`로 대기 중인 제안, 요약안, 지난 묶음, 되돌림 비율을 봅니다.
2. `POST /batches/apply`에 `proposal_ids`와 본 그대로의 `expected_policy_version`, `expected_fingerprints`를 넣습니다. 하나라도 맞지 않으면 묶음 전체가 적용되지 않습니다.
3. `POST /batches/{batch_id}/rollback`에 `expected_batch_version`을 넣어 되돌립니다. 적용 뒤 문서나 요약을 고쳤거나 같은 파일의 새 버전이 생겼으면 409이고 아무것도 바뀌지 않습니다.

- 원장(`knowledge_events`)에 기록되지 않은 문서는 승인한 내용과 같은지 확인할 수 없어 `document_not_in_ledger`로 거부합니다.
- 강등된 문서는 `status=archived`이고 `metabolism_status`에 이유가 남습니다. 파일이 그대로면 폴더 동기화가 `skipped_demoted`로 건너뜁니다.
- `purge-archived`는 강등된 문서를 나이나 `--all-ages`와 상관없이 지우지 않습니다. 모드가 켜져 있으면 지우기 전에 은퇴를 기록하고, 기록에 실패한 문서는 남깁니다.
- 재조립은 `knowgate metabolism rebuild`나 `POST /rebuild`로 합니다. 기본은 계획만 보여주는 미리 보기이고 `observe`에서도 됩니다. 계획의 `create`와 `remove_incinerated`를 확인한 뒤, `propose`에서 그 `plan_hash`를 `--apply --expected-plan <plan_hash>`(API는 `dry_run=false`와 `expected_plan_hash`)로 넘겨 적용합니다. 그 사이 계획이 달라졌으면 `plan_hash_mismatch`(API는 409)로 거부하고 아무것도 바꾸지 않으므로 다시 미리 봅니다.
- 원장에 은퇴로 기록된 문서는 다시 만들지 않습니다. 모드가 꺼진 동안의 교체·보관·삭제는 원장이 모르므로, 새로 만들 문서는 `--allow-create <문서 ID>`(API는 `allow_create_document_ids`)로 지정한 것만 허용됩니다. 미리 보기와 적용에 같은 ID를 넣어야 하고, 적용할 때 임베딩 모델을 호출합니다.
- 제목과 파일명은 원장에 없어, 다시 만든 문서는 원문 첫 줄을 제목으로 씁니다. 원장의 접근 범위가 지금보다 넓으면 넓히지 않고 항목의 `reason`에 남깁니다.

### 9-1. 소각

활성이 아닌(강등·은퇴) 문서의 원문을 영구히 지웁니다. **되돌릴 수 없고, 그 문서가 든 묶음도 되돌릴 수 없습니다.** 요청과 실행은 소유자의 승인함에서만 하며 CLI와 MCP 도구는 없습니다.

1. `POST /documents/{document_id}/incineration/request`에 `reason`을 넣으면 30일 유예가 시작됩니다.
2. `GET /incinerations`에서 대기 중인 요청의 `sibling_document_ids`(내용이 같은 문서 전체), `eligible_at`, `scope_notice`를 봅니다.
3. 유예가 끝나면 `POST /documents/{document_id}/incineration/execute`에 본 그대로의 `expected_content_fingerprint`, `expected_sibling_document_ids`와 요청 때의 `reason`을 넣습니다. 하나라도 달라졌으면 409이고 아무것도 지우지 않습니다.
4. `GET /tombstones`나 `knowgate metabolism tombstones [--tenant-id <ID>] [--json]`로 남은 지문·사유·시각·승인 ID를 봅니다. 둘 다 읽기 전용이고 `observe`에서도 됩니다.

- 내용이 같은 문서는 함께 지웁니다. 그중 하나라도 원장이나 검색에서 활성이면 요청과 실행을 모두 거부합니다(`sibling_still_active`). 다른 테넌트의 문서는 보지 않습니다.
- 지우는 범위는 **지문이 정확히 같은 원장 원문과 검색 문서**뿐입니다. 이어쓰기로 다른 메모에 포함된 문구, GitHub 기록, DB 백업, 질의 기록은 지우지 않습니다.
- 이미 소각한 내용이 다른 문서에 남아 있으면, 소각된 문서의 ID로 3번을 다시 호출해 나머지를 지웁니다. `expected_sibling_document_ids`에는 소각된 문서와 남은 문서를 모두 넣습니다. 남은 것이 없으면 `content_incinerated`로 거부합니다.

### 9-2. 월간 사전 승인

정리 작업의 자동 유료 호출을 한 달(한국 시간) 단위로 미리 허락합니다. 발급과 철회는 소유자의 승인함에서만 하며 CLI와 MCP 도구는 없습니다. 이 승인으로 유료 호출을 하는 경로는 9-3의 `compost --once`뿐입니다.

1. `POST /monthly-approvals`에 `reason`을 넣어 발급합니다. `month_kst`(`YYYY-MM`)를 빼면 이번 달, `cap_krw`를 빼면 30,000원입니다. `cap_krw`는 0보다 크고 50,000 이하여야 하며, 실제 한도는 8-4의 월 상한과 정리 몫 가운데 가장 작은 값입니다.
2. `GET /monthly-approvals`에서 철회한 것까지 봅니다. `?month_kst=YYYY-MM`로 한 달만 볼 수 있고 `observe`에서도 됩니다.
3. `POST /monthly-approvals/{approval_id}/revoke`에 `reason`을 넣어 철회합니다. 바로 효력을 잃고, 같은 달에 다시 발급할 수 있습니다. 이미 쓴 금액은 새 승인의 한도에서도 빠집니다.

- 한 달에 유효한 승인은 하나입니다. 이미 있으면 409 `monthly_approval_already_active`이므로 금액을 바꾸려면 철회하고 다시 발급합니다. 없는 승인의 철회는 404, 이미 철회한 승인은 409 `monthly_approval_already_revoked`입니다.
- 발급과 철회는 `metabolism_monthly_approvals`(049)에 한 줄씩 쌓이고, 앱 롤은 고치거나 지울 수 없습니다. 049를 적용하지 않으면 이 경로만 503이고 나머지 승인함은 그대로 동작합니다.

### 9-3. 유료 퇴비화와 미확정 비용 정산

`knowgate metabolism compost --once`는 완료 14일이 지난 작업 문서를 접근 범위가 같은 것끼리 묶어 Gemini로 요약하고, 요약안을 승인함에 올립니다. 묶음 하나가 유료 호출 한 번이고 자동 적용은 없습니다.

전제는 `propose`, PostgreSQL, 마이그레이션 043과 046~049, `GEMINI_API_KEY`, `KNOWGATE_KRW_PER_USD`, `KNOWGATE_USAGE_RATES`의 `gemini/<GEMINI_CHAT_MODEL>` 단가, 이번 달 월간 승인(9-2)입니다. 하나라도 없으면 호출하지 않고 종료 코드 2로 끝납니다. 승인 ID나 금액을 넘기는 옵션은 없습니다.

```bash
knowgate metabolism compost --once --max-bundles 1 --json   # 처음에는 한 묶음만
```

1. `paid_calls`, `spent_krw`, `staged_proposal_ids`를 보고 `GET /proposals`에서 요약안을 확인한 뒤 9장 2번으로 적용합니다.
2. 요약이 원장에 적힌 원문의 권한보다 넓게 보이거나 원문과 등급이 다르면 적용을 409로 거부하고 아무것도 바꾸지 않습니다(`reasons`에 `target_changes_tier`, `target_widens_allowed_roles` 등). 원문에 `access_is_wider` 경보가 있으면 10-6대로 먼저 정리합니다. 등급이 넓어진 원문을 그대로 확정하면 이미 올린 요약안은 계속 거부됩니다. 강등은 이 이유로 막지 않습니다.
3. 월간 승인은 묶음마다 다시 읽습니다. 도중에 철회하면 `stopped_reason`이 `monthly_approval_revoked`이고 다음 호출을 하지 않습니다.
4. 오류로 멈춰도 그 전에 올린 요약안은 승인함에 남습니다.

- 한 번이라도 승인함에 올린 제안은 적용하거나 되돌린 뒤에도 다시 요약하지 않습니다(`skipped_already_staged`). 요약이 인용하지 않은 문서는 올리지 않으므로 다음 실행의 대상입니다.
- 원문이 원장에 없는 문서(폴더·SaaS 문서)와 소각한 내용은 보내지 않습니다. 비밀값이 든 묶음은 보내기 전에 거부하고 실행을 멈추므로, 그 문서를 고치거나 보관한 뒤 다시 실행합니다.

응답 대기 시간 초과처럼 청구 여부를 알 수 없는 호출은 `unsettled_unknown`으로 남고, 달이 바뀌어도 정산할 때까지 모든 유료 호출을 막습니다. 예약 ID를 찾아 제공자 콘솔의 청구액으로 정산합니다.

```bash
pg psql -c "select reservation_id, status, reserved_at, model_id, max_estimated_krw from paid_call_reservations
            where tenant_id = '<tenant>' and status in ('unsettled_unknown', 'pending') order by reserved_at"
knowgate metabolism budget resolve <예약 ID> --actual-krw 12.34
knowgate metabolism budget resolve <예약 ID> --actual-krw 0 --reason '청구서에 해당 호출 없음'
```

- `unsettled_unknown`만 정산합니다. 다른 상태, 없는 예약, 다른 테넌트의 예약은 종료 코드 2로 거부하고 아무것도 바꾸지 않습니다. 정산한 금액은 고칠 수 없습니다.
- 금액은 호출한 달의 지출에 더해집니다. 0원이면 `--reason`이 필수이고 비밀값은 거부합니다. 사유는 DB에 저장되지 않으므로 `--json` 출력을 보관합니다.
- 프로세스가 강제로 종료되면 예약이 `pending`으로 남고, 한 시간이 지나면 역시 유료 호출을 막습니다. 이 상태는 `budget resolve`로 정산할 수 없습니다. 먼저 `knowgate heal`로 격리합니다(10장). 정산은 그 호출의 프로세스가 끝난 것을 확인한 뒤에 합니다. 먼저 정산하면 늦게 온 실제 금액을 기록할 수 없습니다.

## 10. 자가회복 (`KNOWGATE_HEALING_MODE`)

`knowgate heal`은 멈춘 예약, 빠진 원장 기록, 색인이 없는 문서처럼 조용히 쌓이는 이상을 찾아 알립니다. 안전하다고 정해 둔 두 가지만 스스로 고치고, 나머지는 사람에게 넘깁니다. 유료 호출은 하지 않습니다.

| 값 | `heal --once` | `heal --once --apply` |
| --- | --- | --- |
| `off`(기본) | 아무것도 읽지 않고 `disabled`, 종료 코드 0 | 같음 |
| `observe` | 찾아서 알리기만 함. 쓰기 0건 | 종료 코드 2로 거부 |
| `heal` | 미리 보기. 쓰기 0건 | 아래 두 가지를 실행하고 `healing_events`에 기록 |

| 스스로 고치는 것 | 하는 일 | 한 번에 | 필요한 `KNOWGATE_METABOLISM_MODE` |
| --- | --- | --- | --- |
| 격리(`quarantine_stale_reservation`) | 1시간 넘게 `pending`인 예약을 `unsettled_unknown`으로 바꿈. 금액은 그대로이고 정산은 사람이 함(9-3) | 5건 | `propose` |
| 원장 보정(`backfill_ledger_documents`) | 원장에 없거나 원장이 문서보다 넓은 문서를 지금 상태대로 기록 | 50건 | `observe` 또는 `propose` |

대상이 "한 번에"보다 많으면 일부만 고치지 않고 **0건**을 고칩니다(`blast_radius_exceeded`).

이 장의 `knowgate …`는 서버에서 `deploy/compose.sh run --rm --no-deps -T api` 뒤에 붙여 실행합니다. `pg`는 3-3에서 만든 함수입니다.

### 10-1. 조회·자동 회복용 050과 수동 격리용 051

`050_healing_ledger.sql`은 회복 기록 표 `healing_events` 하나를 더합니다. **새 버전 앱보다 먼저**, 백업(3-2) 뒤에 3-3과 같은 명령으로 두 번 적용합니다. 오래 걸리는 조회가 있으면 적용이 그 조회를 기다리므로 한가할 때 합니다. 050이 없으면 `observe`에서도 늘 종료 코드 2(`ledger_unreadable`)입니다.

적용한 뒤 확인합니다.

```bash
# 1) 한 행, 두 열 모두 t
pg psql -c "select relrowsecurity, relforcerowsecurity from pg_class where oid = 'public.healing_events'::regclass"
# 2) 정책은 healing_events_read(SELECT)와 healing_events_append(INSERT) 두 개뿐이고, 둘 다 knowgate_app과 app.tenant_id를 쓴다
pg psql -c "select policyname, cmd, roles, coalesce(qual, with_check) as rule from pg_policies
            where schemaname = 'public' and tablename = 'healing_events' order by 1"
# 3) 표 소유자를 빼면 knowgate_app의 INSERT, SELECT 한 행뿐이다('-'는 PUBLIC)
pg psql -c "select grantee::regrole, string_agg(privilege_type, ', ' order by privilege_type) as privileges
            from pg_class, aclexplode(relacl) where oid = 'public.healing_events'::regclass and grantee <> relowner group by 1"
```

- **정책이 잘못되면 행이 보이지 않고, 빈 답은 정상처럼 보입니다.** 조회 API는 이때 `no_known_problem`이라고 답합니다. 그래서 6장의 매주 권한 조회를 할 때 2)와 3)도 함께 봅니다.
- 050을 다시 적용해도 이름이 다른 정책과 다른 역할에 준 권한은 남습니다. 테넌트 격리가 깨졌을 때의 복구 수단이 아닙니다. 2)와 3)에 없어야 할 행이 보이면 누가 만들었는지 확인하고 관리자가 직접 지웁니다.

**수동 격리 명령을 배포하려면** 050과 별도로 `051_paid_call_owner_quarantine.sql`을 먼저 적용합니다. 3-2의 백업 후 3-3대로 두 번 적용하고 `paid_call_reservations.owner_quarantined_at`이 기본값 없이 NULL을 허용하는 `timestamptz` 열인지 확인합니다. 050까지만 적용한 DB에서 새 명령으로 수동 격리를 시도하면 `database_unavailable`(종료 코드 2)로 끝나고 예약은 그대로입니다. 기존 앱은 051을 적용해도 이 시각을 기록하지 않으므로 전환 중에는 구버전 명령으로 수동 격리하지 않습니다.

3-3의 명령은 폴더의 마이그레이션을 모두 적용하므로 `052_memory_predecessor.sql`도 함께 적용됩니다. 적용하는 동안 `documents`의 저장과 조회가 멈출 수 있으니 한가할 때 하고, 10-6의 확인 조회도 실행합니다.

같은 명령으로 `053_project_log.sql`도 적용됩니다. 새 표 `project_log`만 더하며, 프로젝트별 요구와 결정 기록을 켜지 않으면 쓰이지 않습니다.

### 10-2. 관찰 시작 (`off` → `observe`)

**1. 이미 있는 이상을 셉니다.** 아래는 읽기 전용입니다. 큰 표를 훑으므로 한가할 때 실행합니다.

```bash
pg psql -X <<'SQL'
\set tenant '<테넌트>'
BEGIN TRANSACTION READ ONLY;
SET LOCAL statement_timeout = '60s';
SELECT set_config('app.tenant_id', :'tenant', true), set_config('app.admin_sync', 'on', true);
SELECT 'room2_guards: guard_mismatch' AS found, count(*) FROM public.documents d
WHERE d.tenant_id = :'tenant' AND EXISTS (SELECT FROM public.document_chunks c WHERE c.document_id = d.id
  AND (c.tenant_id, c.doc_status, c.workspace_id, c.tier, c.owner_id, c.allowed_roles, c.scope_labels)
      IS DISTINCT FROM (d.tenant_id, d.status, d.workspace_id, d.tier, d.owner_id, d.allowed_roles, d.scope_labels))
UNION ALL
SELECT CASE WHEN d.raw_content IS NULL AND d.source_type <> 'local_sync' THEN '(알리지 않음) 원문도 색인도 없는 문서'
            ELSE 'embeddings: no_chunks' END, count(*) FROM public.documents d
WHERE d.tenant_id = :'tenant' AND d.status = 'active' AND d.created_at < now() - interval '1 hour'
  AND NOT EXISTS (SELECT FROM public.document_chunks c WHERE c.tenant_id = :'tenant' AND c.document_id = d.id) GROUP BY 1
UNION ALL
SELECT 'memory_publish: 게시를 기다리는 메모', count(*) FROM public.documents
WHERE tenant_id = :'tenant' AND status = 'active' AND source_type = 'mcp_memory' AND starts_with(latest_code_sha, 'github-pending:')
UNION ALL
SELECT 'execution: task_stopped', count(*) FROM (SELECT FROM public.task_execution_faults WHERE tenant_id = :'tenant'
  GROUP BY task_key, node_id HAVING bool_or(severity = 'P0') OR count(*) >= 4) stopped
UNION ALL
SELECT 'execution: effect_unconfirmed', count(DISTINCT (task_key, node_id)) FROM public.task_execution_effects
WHERE tenant_id = :'tenant' AND node_id <> '@plan' AND status = 'intended' AND intended_at < now() - interval '1 hour'
UNION ALL
SELECT 'execution: retry_lease_expired', count(*) FROM public.task_execution_nodes n
WHERE tenant_id = :'tenant' AND node_id <> '@plan' AND status = 'running' AND lease_expires_at < now() - interval '1 hour'
  AND (attempt > 1 OR EXISTS (SELECT FROM public.task_execution_faults f WHERE f.tenant_id = :'tenant'
       AND (f.task_key, f.node_id) = (n.task_key, n.node_id)))
UNION ALL
SELECT 'improvement: 멈춘 루프', count(*) FROM public.improvement_control_state
WHERE tenant_id = :'tenant' AND NOT starts_with(halted_reason, 'owner_off:')
UNION ALL
SELECT 'improvement: observation_overdue', count(*) FROM public.improvement_candidates
WHERE tenant_id = :'tenant' AND status = 'applied' AND observed_until < now() - interval '24 hours';
-- 두 줄 이상이면 last_saved가 가장 늦은 것이 현재 모델이고, 나머지는 embeddings: model_mismatch 후보
SELECT c.embedding_model, count(DISTINCT d.id) AS documents, max(d.created_at) AS last_saved FROM public.documents d
JOIN public.document_chunks c ON c.document_id = d.id AND c.tenant_id = :'tenant'
WHERE d.tenant_id = :'tenant' AND d.status = 'active' GROUP BY 1;
ROLLBACK;
SQL
```

- 이 숫자는 `heal`이 알리는 건수보다 **많거나 같습니다**(시각이 먼 미래로 잘못 적힌 행은 여기서 세지 않습니다). `heal`은 새로 저장한 메모나 아직 도는 실행처럼 기다리면 풀릴 것을 빼고, `task_stopped`와 `model_mismatch`는 몇 건이든 한 줄로 묶습니다.
- **모든 줄이 0이고 마지막 표도 비어 있으면** 테넌트 이름부터 확인합니다.
- 꺼 둔 기능의 줄은 보지 않습니다. 멈춘 예약은 9-3의 조회로, 원장에 없는 문서는 `ledger-sync` 미리 보기(9장)로 셉니다.
- 원장과 어긋난 문서(`ledger_drift_unsafe`, `ledger_state_behind`)는 여기서 세지 않습니다. 첫 `heal` 실행에서 처음 보일 수 있습니다.

**2. 설정을 바꿉니다.** `deploy/.env.server`(자체 호스팅은 `deploy/.env.selfhost`)에 적고 `deploy/compose.sh up -d api`를 실행합니다.

```dotenv
KNOWGATE_HEALING_MODE=observe
KNOWGATE_DB_POOL_MAX=5
```

- 일회용 컨테이너로 도는 `heal`은 실행할 때마다 이 파일을 읽습니다. 모드에 없는 값을 적으면 api도 기동하지 않습니다.
- `heal`과 api가 **같은 환경 파일**을 쓰는지 확인합니다. `KNOWGATE_EXECUTION_CYCLE_ENABLED`가 서로 다르면 만료된 실행(`retry_lease_expired`)을 놓치거나 잘못 알립니다.
- `KNOWGATE_DB_POOL_MAX`는 3 이상이어야 합니다. 조회 API(10-8)가 연결을 두 개까지 쓰므로, 1이나 2면 그동안 다른 요청이 기다립니다.
- 접두사 없는 환경 변수 `HEALING_MODE`가 있으면 그 값이 `KNOWGATE_HEALING_MODE`보다 우선합니다. 파일에 없는지 확인합니다.

**3. 한 번 실행합니다.**

```bash
knowgate heal --once --scope all --tenant <테넌트> --json
```

JSON의 `mode`, `tenant_id`, `probes[].examined`를 꼭 봅니다. `mode`가 `off`면 아무것도 보지 않은 것입니다. **테넌트 이름의 철자가 틀려도 `ok`, 종료 코드 0입니다.** `ledger`나 `room2_guards`의 `examined`가 0이면 볼 문서가 없었다는 뜻이므로 이름과 접속한 DB를 확인합니다. `--scope budget`과 `all`은 공백 없는 ASCII 이름만 받고, `ledger`는 비어 있지 않으면 받습니다.

### 10-3. 정기 실행과 감시

매시간 `budget`을, 하루 한 번 `all`을 실행합니다. 결과를 파일로 남기지 않으면 관찰이 끝났을 때 판단할 자료가 없습니다. `observe`는 DB에 아무 기록도 남기지 않기 때문입니다.

`sudo install -d -m 750 -o <배포-사용자> /var/log/knowgate/heal`로 폴더를 만든 뒤 cron을 겁니다. 폴더가 없으면 `exit.log`에도 아무것도 남지 않으므로, 건 다음 날 파일이 생겼는지 확인합니다.

```cron
# /etc/cron.d/knowgate-heal
OUT=/var/log/knowgate/heal
5 * * * * <배포-사용자> cd /opt/knowgate && flock -n -E 75 /tmp/knowgate-heal.lock deploy/compose.sh run --rm --no-deps -T api knowgate heal --once --scope budget --json >$OUT/budget-$(date -u +\%Y\%m\%dT\%H\%MZ).json 2>>$OUT/heal.err; echo "$? budget $(date -u +\%FT\%TZ)" >>$OUT/exit.log
35 19 * * * <배포-사용자> cd /opt/knowgate && flock -n -E 75 /tmp/knowgate-heal.lock deploy/compose.sh run --rm --no-deps -T api knowgate heal --once --scope all --json >$OUT/all-$(date -u +\%Y\%m\%dT\%H\%MZ).json 2>>$OUT/heal.err; echo "$? all $(date -u +\%FT\%TZ)" >>$OUT/exit.log
```

`--tenant`를 빼면 `KNOWGATE_DEFAULT_TENANT`입니다. `flock`의 `-E 75`는 앞 실행이 아직 도는 경우의 코드입니다. 빼면 1이 되어 "사람이 볼 것이 있음"과 섞입니다.

| `exit.log`의 코드 | 뜻 | 할 일 |
| --- | --- | --- |
| 0 | 살펴본 것 중에는 이상이 없거나 모두 고침. `off`여도 0 | `mode`가 `off`가 아닌지 확인. `not_checked`와 `examined`가 0인 프로브는 이상이 없다는 뜻이 아님(10-4) |
| 1 | 사람이 볼 것이 남음 | 10-6 |
| 2 | 읽거나 쓰지 못한 것이 있음. **이상이 없다는 뜻이 아님** | 아래 `errors` 표 |
| 75 | 앞 실행이 아직 돌고 있어 시작하지 않음. 빈 JSON이 남음 | 되풀이되면 앞 실행이 왜 긴지 확인 |
| 그 밖의 값, 또는 JSON이 없는 1·2 | 컨테이너나 설정의 문제로 `heal`이 돌지 않음 | `heal.err` 확인 |

감시는 종료 코드만 보지 않습니다.

- 가장 최근 JSON이 예정 시각보다 오래됐거나 비어 있으면 알립니다.
- JSON의 `tenant_id`와 `mode`가 맞는지 봅니다. `status`가 `disabled`면 꺼져 있어 아무것도 보지 않은 것이며, 이때도 종료 코드는 0입니다.
- 풀리지 않은 이상이 하나라도 있으면 매번 1입니다. 1마다 알리지 말고 `items`가 바뀌었을 때만 알립니다. `run_id`와 `evaluated_at`은 매번 바뀌므로 비교하지 않습니다.
- 종료 코드 2는 따로 알립니다. 조회 API가 `no_known_problem`이어도 `heal`이 원장을 읽는다는 뜻은 아닙니다.

| `errors` | 뜻과 할 일 |
| --- | --- |
| `probe_unavailable` | `probes`에서 `unavailable`인 것을 읽지 못함. 10-4 |
| `ledger_unreadable` | 050을 적용하지 않았거나(10-1) 읽을 수 없는 행이 있음(10-7) |
| `database_unavailable` | DB 접속 확인 |
| `run_lock_busy` | 같은 테넌트의 다른 `heal`이 돌고 있음. 손으로 실행한 것과 겹치면 나옴 |
| `run_lock_lost`, `ledger_write_failed` | 도중에 멈춤. 다시 실행해 상태를 확인 |
| `time_limit_reached` | 30분이 지나 새 대상을 시작하지 않음. 다음 실행이 이어서 함 |
| `apply_needs_heal_mode` | `observe`인데 `--apply`를 붙임 |
| `invalid_tenant`, `not_postgres`, `plan_refused` | 앞의 둘은 테넌트 이름과 저장소 설정을 고침. `plan_refused`는 코드 결함이므로 `off`로 내리고 보고 |

### 10-4. 결과 읽기

`all`은 프로브(상태를 읽기만 하는 검사) 일곱 개를 돌립니다: `budget`, `ledger`, `room2_guards`, `embeddings`, `memory_publish`, `execution`, `improvement`.

| 필드 | 읽는 법 |
| --- | --- |
| `probes[].status` | `ok` 이상 없음, `anomalous` 이상 있음, `unavailable` 읽지 못함(종료 코드 2) |
| `probes[].examined` | 살펴본 건수. **0은 정상이 아니라 볼 것이 없었다는 뜻**. `budget`은 세지 않아 `null` |
| `probes[].truncated` | 참이면 이상이 더 있음. 한 프로브는 100건까지, `ledger`는 500건까지 적음 |
| `not_checked` | 그 기능이 꺼져 있어 보지 않은 프로브. 오류가 아니고 종료 코드도 바꾸지 않지만, 정상이라는 뜻도 아님 |
| `items[].count` | 그 한 줄이 대표하는 건수. 묶어서 알리는 이상은 1보다 큼 |
| `items[].detail_code` | 이상의 이유(10-6). 같은 `target_key`가 이유만 다른 두 줄로 나올 수 있으므로 `kind`, `target_key`, `detail_code`를 함께 봄 |
| `items[].status` | `planned` 고칠 예정(미리 보기), `healed` 고침, `contained` 격리함, `failed` 실패, `skipped` 하지 않음. 까닭은 `reason_code` |
| `chronic_actions` | 최근 7일 중 3일 이상 성공한 액션. 고쳐도 되풀이되므로 원인을 찾음. 이상이 없어진 뒤에도 며칠 남고 그동안 종료 코드 1 |

`not_checked`와 `unavailable`이 갈리는 경우:

- `ledger`: `KNOWGATE_METABOLISM_MODE=off`면 `all`에서는 `not_checked`입니다. `--scope ledger`로 직접 고르면 `unavailable`(2)입니다.
- `memory_publish`: `KNOWGATE_MEMORY_GITHUB_REPOS`가 비면 `not_checked`입니다. 저장소 매핑은 있는데 토큰이 비었거나, 매핑의 항목이 하나라도 형식에 맞지 않으면 `unavailable`(2)입니다. 게시를 끄려면 토큰이 아니라 **매핑을 비웁니다**.
- `execution`, `improvement`: `EXECUTION_MODE`와 `KNOWGATE_IMPROVEMENT_MODE`가 `off`면 `not_checked`입니다.

`items[].reason_code`의 값:

| `reason_code` | 뜻 |
| --- | --- |
| `no_automatic_action` | 스스로 고치지 않는 이상. 사람이 봄(10-6) |
| `action_allowed` | 고칠 수 있음. 미리 보기의 `planned`에 나옴 |
| `verified` | 고치거나 격리했고 다시 읽어 확인함 |
| `blast_radius_exceeded` | 대상이 한 번에 고칠 수 있는 수를 넘거나 목록이 잘려 하나도 고치지 않음. `action`이 비어 있지만, 수가 줄면 다음 `--apply`가 고침 |
| `metabolism_mode_not_propose` | 격리에 필요한 `propose`가 아니라 건너뜀 |
| `cooldown_active`, `circuit_breaker_open` | 실패한 뒤 기다리는 중, 세 번 실패해 멈춤(10-7) |
| `target_changed` | 그사이 대상이 바뀌어 건너뜀. 다음 실행이 다시 판단 |
| `execute_failed`, `verify_failed` | 고치지 못함, 고친 뒤 확인하지 못함. 실패로 셈(10-7) |
| `too_many_failures` | 그 액션이 이번 실행에서 연속 다섯 번 실패해 남은 대상을 건너뜀 |
| `run_stopped`, `started_not_recorded` | 실행이 멈췄거나 시작 기록을 남기지 못해 이 대상은 손대지 않음. `errors`를 봄 |
| `run_lock_lost` | 고치는 도중 잠금을 잃어 결과를 기록하지 못함. 실제로는 고쳐졌을 수 있으므로 다시 실행해 확인 |
| `metabolism_mode_off`, `no_executor`, `duplicate_target` | 정상 실행에서는 나오지 않음. 나오면 코드 결함으로 보고 |

### 10-5. `heal`로 바꾸기 (`observe` → `heal`)

`all` 결과를 14일 모아 잘못 알린 것이 0건인지 봅니다. 아래 명령은 앞 실행과 견주어 새로 생긴 이상(`+`)과 사라진 이상(`-`)만 보여 줍니다. 묶어서 알리는 이상은 건수가 바뀌어도 나옵니다. 한 테넌트의 파일만 넣습니다.

```bash
python3 - /var/log/knowgate/heal/all-*.json <<'PY'
import json, sys
before = set()
for path in sys.argv[1:]:
    try:
        run = json.load(open(path))
    except ValueError:
        print(path, "실행되지 않음")
        continue
    if run["status"] == "disabled":
        print(path, "꺼져 있었음(off)")
        continue
    unseen = [p["probe"] for p in run["probes"] if p["status"] == "unavailable"] + [p["probe"] for p in run["not_checked"]]
    empty = [p["probe"] for p in run["probes"] if p["examined"] == 0]
    cut = [p["probe"] for p in run["probes"] if p["truncated"]]
    print(path, run["tenant_id"], run["mode"], "종료 코드", run["exit_code"], *run["errors"], "보지 못함", unseen, "대상 0건", empty, "잘림", cut)
    now = {(i["kind"], i["target_key"], i["detail_code"], i["count"]) for i in run["items"]}
    for sign, keys in (("+", now - before), ("-", before - now)):
        for key in sorted(keys):
            print(" ", sign, *key[:3], f"{key[3]}건")
    before = now
PY
```

- 실행이 없던 날(파일이 없는 날도 포함), `꺼져 있었음`인 날, 종료 코드 2인 날은 세지 않습니다. `보지 못함`에 이름이 있는 날은 그 프로브를 세지 않습니다. `대상 0건`에 `ledger`나 `room2_guards`가 있으면 테넌트 이름과 접속한 DB를 확인할 때까지 세지 않습니다. 그런 날의 `-`도 고쳐졌다는 뜻이 아닙니다.
- 명령이 오류로 멈추면 마지막으로 나온 파일의 다음 파일을 확인합니다.
- 같은 명령을 `budget-*.json`에도 실행합니다. `+`로 나왔다가 스스로 사라진 예약이 있으면 `heal`에서는 먼저 격리됐을 것이므로 원인을 확인합니다.
- 종료 코드가 아니라 항목을 셉니다. 풀리지 않는 이상이 하나만 있어도 매일 1입니다.
- 같은 문서가 `ledger`와 `room2_guards`에 함께 나오면 한 건으로 셉니다. 둘은 같은 어긋남을 다른 쪽에서 본 것입니다.

바꾸기 전에 확인합니다.

1. `items` 가운데 `kind`가 `budget_pending_stale`, `ledger_document_unrecorded`, `ledger_state_behind`인 줄을 모두 직접 확인했고 틀린 것이 없습니다. **`action`이 비어 있는 줄도 확인합니다.** 한 번에 고칠 수 있는 수를 넘으면(`reason_code`가 `blast_radius_exceeded`) `action`이 비지만, 수가 줄면 다음 `--apply`가 자동으로 고칩니다. `ledger`가 `잘림`이면 목록이 다가 아니므로 `ledger-sync` 미리 보기로 확인합니다.
2. `access_is_wider`인 줄을 10-6의 "`access_is_wider`가 나왔을 때"대로 정리했습니다. 정해진 방법 밖에서(예: SQL로) 넓어진 문서 권한은 폴더 동기화, 검증, 태그 변경이 원장에 적지 않으므로, 사람이 정리할 때까지 경보가 남습니다. `heal`도 이 권한은 고치지 않습니다.
3. 격리까지 쓰려면 `KNOWGATE_METABOLISM_MODE=propose`여야 합니다. 이 값은 승인함의 적용과 함께 **되돌릴 수 없는 소각(9-1)과 유료 퇴비화(9-3)도 허용합니다.** 격리만을 위해 켠다면 먼저 9장을 읽습니다. `propose`가 아니면 예약은 건너뛰고 원장 보정만 합니다. 나중에 `propose`로 올리면 그다음 `--apply`부터 확인 없이 격리하므로, 올리기 전에 1번을 다시 합니다.
4. 10-8에서 차단기 상태와 조회 상한을 확인합니다.

그다음 `KNOWGATE_HEALING_MODE=heal`로 바꾸고 `deploy/compose.sh up -d api`를 실행합니다. 먼저 미리 봅니다.

```bash
knowgate heal --once --scope all --tenant <테넌트> --json
```

`planned`인 줄이 지금 고칠 대상입니다. 1번에서 확인하지 않은 것이 있으면 멈추고 확인합니다. `blast_radius_exceeded`인 줄이 있으면 `planned`가 없어도 고칠 것이 없다는 뜻이 아닙니다. **원장에 적은 기록은 지울 수 없고, 격리한 예약은 `pending`으로 돌아가지 않습니다.** 모두 확인했으면 한 번 적용합니다.

```bash
knowgate heal --once --scope all --apply --tenant <테넌트> --json
```

결과가 맞으면 두 cron 줄의 `--json` 앞에 `--apply`를 넣습니다. 넣지 않으면 `heal`이어도 계속 미리 보기입니다. **넣은 뒤에는 새로 생긴 대상도 사람의 확인 없이 고칩니다.** `blast_radius_exceeded`가 남아 있으면 그 대상을 모두 확인할 때까지 넣지 않습니다.

### 10-6. 이상 종류별 대응

메모 교체 순서를 기록하려면 `052_memory_predecessor.sql`을 백업(3-2) 뒤에 3-3과 같은 명령으로 두 번 적용하고, 그다음 메모를 저장·복원·재활성화하는 앱과 도구를 모두 갱신합니다. 오래 걸리는 조회가 있으면 적용이 그 조회를 기다리고, 그동안 `documents`의 저장과 조회도 함께 멈추므로 한가할 때 합니다. 새 저장은 같은 메모의 직전 문서 ID만 남깁니다. 태그 수정과 뒤늦은 게시 확인은 교체 순서를 바꾸지 않습니다. 직전 문서가 `deprecated`로 바뀌어도 그 문서의 게시·대기 기록을 확인합니다.

적용한 뒤 확인합니다.

```bash
# 한 행, uuid[] | f | f (NULL을 허용하고 기본값이 없음)
pg psql -c "select format_type(atttypid, atttypmod), attnotnull, atthasdef from pg_attribute where attrelid = 'public.documents'::regclass and attname = 'memory_predecessor'"
```

구버전으로 복원하면 복원 전 연결이 그대로 남을 수 있습니다. 도구를 갱신해도 과거 연결은 바뀌지 않습니다. 여러 저장이 같은 직전 문서를 교체한 기록이 있고 활성본이 하나라면, 그 직전 문서의 게시·대기까지 확인하고 더 이전 연결은 따라가지 않습니다. 복원 흔적이 없거나 보관본이 삭제된 경우에는 이력이 끊긴 지점을 알아내지 못할 수 있습니다.

051까지의 DB 또는 구버전 앱이 남긴 행에는 순서를 소급해 쓰지 않습니다. 신구 버전을 함께 쓰면 새 앱이 직전 문서 없이 저장한 기록도 그때 교체할 활성본이 없었다는 뜻입니다. 그보다 앞서 보관된 이력이 있을 수 있습니다. 구버전의 교체 시각이 편집으로 덮였거나 과거 행이 사라지면 실제 순서를 복원하지 못할 수 있습니다. 남은 근거로 가능한 순서마다 24시간 초과 여부가 달라지면 `order_unknown`으로 표시합니다. 장기 대기는 저장 시각, 기록된 직전 문서, 한 곳만 가리키는 교체 시각으로 확인될 때만 확정합니다. 대기 표시에 남은 본문 해시의 수나 복구 파일의 유무로는 어느 메모를 교체했는지 알 수 없어 확인 필요로 알립니다. `purge-archived --all-ages --yes`로 보관한 메모를 모두 지우면 앞선 대기를 알아내지 못해 확인 필요로 나오거나 경보가 없을 수 있습니다. 이때는 남은 저장 가운데 가장 오래된 것이 24시간을 넘어야 장기 대기로 표시됩니다. 모두 지우기 전에 `knowgate memory-publish`로 대기 메모를 먼저 확인하세요. `--older-than-days`로 하는 정기 정리는 장기 대기를 숨기지 않습니다.

| `kind` | `detail_code` | 할 일 |
| --- | --- | --- |
| `budget_pending_stale` | `pending_too_long` | 자동 격리 대상. 6건 이상이면 아래 "예약이 6건 이상일 때" |
| `budget_unsettled` | `cost_unknown` | 아래 "정산 전 확인"을 하고 9-3대로 `budget resolve` |
| `ledger_document_unrecorded`, `ledger_state_behind` | `never_recorded`, `ledger_is_wider` | 자동 보정 대상. 50건을 넘으면 `ledger-sync` 미리 보기부터 확인 |
| `ledger_drift_unsafe` | 아래 표 | 문서의 권한과 내용이 맞는지 **먼저** 확인. `ledger-sync --apply`는 넓어진 권한도 모두 확정함 |
| `room2_guard_misaligned` | `guard_mismatch` | 문서와 청크(검색용 조각) 가운데 어느 권한이 맞는지 확인한 뒤 `rebuild` 미리 보기와 승인(9장). 맞추면 노출이 넓어질 수 있음 |
| `embedding_gap` | `no_chunks` | 검색되지 않는 문서. 원본을 다시 저장하거나 업로드(유료 색인). 바뀌지 않은 파일은 폴더 동기화가 건너뜀 |
| `embedding_gap` | `model_mismatch` | 두 임베딩 모델이 섞임. 모델 설정이 맞는지 본 뒤 비용을 확인하고 재색인([README](../README.ko.md#임베딩-공간과-재색인)). **알림이 사라져도 해결된 것이 아닐 수 있음.** 다른 모델이 막 저장한 뒤 하루는 꺼질 수 있으므로, 10-2의 마지막 표에 모델이 하나만 남았는지 확인 |
| `memory_publish_deferred` | `order_unknown` | **확인 필요**. 마지막 게시 이후 24시간 초과 여부가 가능한 순서에 따라 달라집니다. `next_steps`의 `review_memory_order`에 따라 저장과 게시 이력을 확인합니다. 장기 대기 확정 건수에서 제외하며 자동으로 게시하지 않습니다. JSON의 `probes[].anomaly_count`에는 포함되므로 `items[].detail_code`로 나눠 셉니다. 워크스페이스가 저장소 매핑에서 빠진 메모도 이 코드로 나올 수 있으므로 매핑도 확인합니다. |
| `memory_publish_deferred` | `publish_deferred` | `knowgate memory-publish`로 미리 보고 `--apply` |
| `memory_publish_deferred` | `review_deferred` | `knowgate memory-publish --id <문서 ID>`로 본문을 읽은 뒤 `--apply`를 붙임 |
| `memory_publish_deferred` | `no_repository` | `next_steps`에 `resolve_memory_repository`가 표시됨. 그 워크스페이스가 저장소 매핑에서 빠짐. 매핑을 일부러 뺐어도 옛 대기 메모는 계속 알리고, `memory-publish`만으로는 풀리지 않음. 셋 중 하나를 고름: 매핑을 되돌리고 게시, 그 메모를 `save_memory`로 다시 저장(GitHub에는 올라가지 않음), 그 메모를 보관(검색에서 빠짐) |
| `execution_stuck` | `effect_unconfirmed` | 아래 조회로 과제를 찾아 5장 "`intended`에 머문 외부 효과"대로 |
| `execution_stuck` | `retry_lease_expired` | 재시도하던 실행이 사라짐. 저절로 이어받지 않으므로 외부에 이미 일어난 일이 있는지 확인하고 사람이 후속을 정함. 실행 사이클(7장)이 꺼져 있으면 다음 실행이 이어받으므로 보통 알리지 않음 |
| `execution_stuck` | `task_stopped` | 원인을 고치고 새 과제로 진행(7-4) |
| `improve_stalled` | `loop_halted`, `rollback_unfinished` | 멈춘 이유를 확인하고 소유자가 모드를 바꿈(8-3) |
| `improve_stalled` | `observation_overdue` | 관찰을 끝내는 명령이 아직 없음. 알려진 이상으로 적어 둠 |

`ledger_drift_unsafe`의 이유:

| `detail_code` | 뜻 |
| --- | --- |
| `access_is_wider` | 문서의 권한이 원장보다 넓음. 아래 "`access_is_wider`가 나왔을 때" |
| `chunks_differ` | 청크의 권한이나 상태가 문서와 다름. `room2_guard_misaligned`와 같은 문서일 수 있음 |
| `content_differs` | 문서 내용이 원장과 다름 |
| `text_not_stored` | 원문이 없어 기록할 수 없는 문서들을 묶은 한 줄 |
| `folder_file_not_recorded` | 하루가 지나도 폴더 동기화가 채우지 않은 문서들을 묶은 한 줄. 동기화가 도는지, 파일이 있는지 확인 |
| `demotion_differs`, `active_again`, `changed_after_purge` | 강등·은퇴·삭제 예정으로 기록된 문서의 상태가 원장과 다름 |
| `content_was_burned` | 소각한 내용이 문서에 남아 있음(9-1) |
| `access_unreadable`, `time_unreadable` | 문서의 권한 값이나 시각이 원장에 적을 수 없는 값임 |

**`access_is_wider`가 나왔을 때** — 정해진 방법 밖에서 권한이 넓어졌거나, 정상 변경의 원장 기록이 실패한 것입니다. `KNOWGATE_METABOLISM_MODE`가 `off`였던 동안 정상으로 넓힌 권한도 다시 켜면 나옵니다. 한꺼번에 많이 나와도 하나씩 확인한 뒤 확정합니다. 보관된 옛 버전도 복원하면 다시 넓게 열리므로 알립니다. 문서의 등급, 역할, 조건이 맞는지 확인합니다.

- **틀리면** `PATCH /api/v1/documents/<문서 ID>`로 `tier`, `allowed_roles`, `scope_labels`를 되돌립니다. 원장과 같아지면 경보가 사라집니다.
- **맞고 그 문서만 확정하려면** 같은 API로 지금의 권한 값을 다시 보냅니다. 보낸 항목만 확정하므로 넓어진 항목을 모두 넣습니다. 워크스페이스나 소유자가 바뀐 문서는 이 방법으로 확정할 수 없습니다.
- **여러 문서를 확정하려면** `ledger-sync`를 씁니다. **`--apply`는 하나만 고를 수 없고, 지정한 워크스페이스 안의 넓은 문서를 모두 확정합니다.** `--workspace`를 빼면 테넌트 전체입니다. 미리 보기에서 `access_is_wider`가 붙은 문서를 모두 확인하고, 틀린 문서는 먼저 되돌립니다. 확정한 기록은 지울 수 없습니다.
- **정리됐는지는 바로 `heal`로 판단하지 않습니다.** `heal`은 바뀐 지 10분이 안 된 문서를 건너뛰므로 넓은 항목이 남아 있어도 경보가 잠시 사라집니다. 고친 뒤 10분이 지나 `heal`을 다시 실행하거나, 기다릴 필요가 없는 `ledger-sync` 미리 보기로 확인합니다. 이때는 `--workspace`를 뺍니다. 워크스페이스가 바뀐 문서는 원래 워크스페이스의 미리 보기에 나오지 않습니다.

```bash
knowgate metabolism ledger-sync --tenant <테넌트> --workspace <워크스페이스>           # 미리 보기
knowgate metabolism ledger-sync --tenant <테넌트> --workspace <워크스페이스> --apply   # 모두 확인한 뒤
```

**`execution_stuck`의 대상 찾기** — 과제 이름이 드러나지 않도록 `target_key`는 `lease_id`입니다.

```bash
pg psql -X <<'SQL'
\set tenant '<테넌트>'
\set lease '<target_key>'
SELECT 'node' AS source, task_key, node_id FROM public.task_execution_nodes WHERE tenant_id = :'tenant' AND lease_id = :'lease'
UNION ALL SELECT 'effect', task_key, node_id FROM public.task_execution_effects WHERE tenant_id = :'tenant' AND lease_id = :'lease'
UNION ALL SELECT 'fault', task_key, node_id FROM public.task_execution_faults WHERE tenant_id = :'tenant' AND lease_id = :'lease';
SQL
```

0행은 해결됐다는 뜻이 아닙니다. 테넌트와 ID를 확인하고, 맞으면 그사이 다른 실행이 이어받았을 수 있으므로 `heal`을 다시 실행합니다.

**정산 전 확인** — 그 유료 호출을 한 프로세스가 끝났는지 먼저 봅니다. `compost --once`를 돌린 컨테이너나 셸이 남아 있으면 기다립니다. 먼저 정산하면 늦게 온 실제 금액을 기록할 수 없습니다.

**예약이 6건 이상일 때** — 자동 격리는 0건입니다. 남은 것이 5건 이하가 되면 다음 `heal --apply`가 **나머지를 확인 없이 격리합니다.** 그래서 한 건이라도 손으로 격리하기 전에 **모든 예약**에 위의 "정산 전 확인"을 합니다. 그다음 5건이 남을 때까지 하나씩 격리합니다. 되돌릴 수 없습니다.

```bash
knowgate metabolism budget quarantine <예약 ID> --tenant <테넌트> --json
```

`propose`에서 1시간 넘게 `pending`인 예약만 받고, 나머지는 종료 코드 2(`not_quarantinable`)입니다. 수동 격리에 성공하면 해당 테넌트의 예약 행에 DB 시각(`owner_quarantined_at`)이 한 번 기록됩니다. 재시도나 정산 후에도 예약 행이 남아 있는 동안 유지됩니다. 실행자 이름과 사유는 저장하지 않습니다. 자동 격리와 비용 미확정은 이 열을 채우지 않으며, 구버전에서 격리한 시각도 소급해 채우지 않습니다.

### 10-7. 실패와 멈춤

같은 대상이 실패하면 1시간, 다시 실패하면 4시간을 기다립니다(`cooldown_active`). 세 번 연속 실패하면 차단기가 열려 그 대상을 더 시도하지 않습니다(`circuit_breaker_open`). 시작 기록만 있고 끝이 없는 시도도 실패로 셉니다. 한 실행에서 한 액션이 연속 다섯 번 실패하면 그 실행에서는 그 액션을 멈춥니다(`too_many_failures`, 종료 코드 1).

원인을 고친 뒤 해제합니다. 해제하면 다음 `--apply`가 그 대상을 바로 다시 시도합니다. `heal` 모드에서만 되고, 다른 `heal`이 도는 중이면 `run_lock_busy`로 거부합니다.

```bash
knowgate heal reset backfill_ledger_documents <target_key> --tenant <테넌트> --reason '원인을 고침'
```

예약이면 액션이 `quarantine_stale_reservation`입니다. 사유는 한 줄이고 비밀값은 거부합니다. 사유는 `healing_events`의 `note`에만 남고 조회 API에는 나오지 않습니다. 해제할 실패가 없으면 `nothing_to_reset`(2)입니다.

**읽을 수 없는 행** — 050을 적용했는데 한 테넌트만 늘 `ledger_unreadable`이면 `healing_events`에 앱이 읽지 못하는 행이 있을 수 있습니다. 줄바꿈이 든 `target_key`, 비밀값 모양의 글자가 든 `target_key`·`note`, `infinity` 같은 시각이 원인입니다. 앱은 이런 행을 쓰지 않으므로 누군가 SQL로 넣은 것입니다. `heal reset`으로는 풀리지 않습니다.

1. cron 두 줄을 주석으로 바꾸고 백업합니다(3-2).
2. 행을 찾습니다. 비밀값일 수 있으니 결과를 채팅이나 티켓에 붙이지 않습니다.

   ```bash
   pg psql -c "select event_id, attempt_id, event_kind, action_kind, occurred_at, to_json(target_key) as target_key, to_json(note) as note
               from healing_events where tenant_id = '<테넌트>' and (target_key ~ '[^\x21-\x7e]'
                 or (action_kind = 'backfill_ledger_documents' and not target_key ~ '^[0-9a-f-]{36}$')
                 or occurred_at not between '2000-01-01' and '2100-01-01')"
   ```

   나온 행이 모두 원인은 아닙니다. 앱이 읽을 수 있는 정상 기록도 섞일 수 있습니다. 0행이거나, 줄바꿈·보이지 않는 글자·이상한 시각이 든 행이 없으면 비밀값 모양의 글자일 수 있습니다. `where` 조건을 테넌트만 남기고 `target_key`와 `note`를 눈으로 봅니다.
3. 원인으로 보이는 시도를 하나 골라 그 행을 파일로 보관하고 지웁니다. 시작과 끝을 함께 지워야 끝나지 않은 시도로 세지 않습니다. 보관하지 못했거나 같은 이름의 파일이 이미 있으면 지우지 않습니다.

   ```bash
   f=healing-<attempt_id>.json
   (umask 077; set -C; pg psql -X -At -v ON_ERROR_STOP=1 -c "select row_to_json(e) from healing_events e where tenant_id = '<테넌트>' and attempt_id = '<attempt_id>'" >"$f") && [ -s "$f" ] &&
     pg psql -c "delete from healing_events where tenant_id = '<테넌트>' and attempt_id = '<attempt_id>'"
   ```

   `DELETE`가 나오지 않았으면 지우지 않은 것입니다. 빈 파일이 남았으면 그 파일을 지우고 다시 합니다. 파일에 내용이 있는데 행이 남아 있으면, 파일 이름을 바꿔 두고 다시 합니다.
4. `knowgate heal --once --tenant <테넌트> --json`을 실행합니다. `errors`에 `ledger_unreadable`이 남아 있으면 3번을 다음 시도로 되풀이하고, 풀리면 멈춥니다. `mode`가 `off`이거나 다른 오류가 있으면 풀렸는지 알 수 없습니다.
5. `--scope all`로 미리 보아 `planned`인 줄을 확인한 뒤 cron을 되돌립니다. cron에 `--apply`가 있으면 되돌린 다음 실행이 그 줄을 고칩니다.

지운 행만큼 연속 실패 수가 달라집니다. 실패를 지우면 줄어 멈췄던 대상을 다시 시도할 수 있고, 성공이나 해제를 지우면 늘어날 수 있습니다.

### 10-8. 조회 API

소유자가 브라우저 로그인으로 읽는 경로 두 개입니다. GET만 있고 아무것도 바꾸지 않습니다.

| 경로 | 내용 |
| --- | --- |
| `/api/v1/healing/summary` | 예약의 지금 상태, 실패가 남은 대상과 차단기, 되풀이되는 액션 |
| `/api/v1/healing/events` | `healing_events`를 최근 것부터. `limit`(1~100, 기본 50)과 앞 응답의 `next_cursor`를 넣는 `cursor` |

전제는 `KNOWGATE_HEALING_MODE`가 `off`가 아닌 것, 토큰 모드, 이메일 또는 OIDC 로그인, PostgreSQL, `APPROVAL_OWNER_EMAIL`, 공백 없는 ASCII인 `APPROVAL_OWNER_TENANT`입니다. **하나라도 없으면 404**입니다. 모드를 켰는데 다른 전제가 빠졌으면 기동 로그에 한 줄이 남습니다. 로그인을 켜지 않았다면 `heal --json` 파일로 봅니다.

- `limits`는 이 응답에 **없는 것**의 목록입니다. `runs_not_recorded`: 정기 실행이 돌았는지는 알 수 없음. `findings_not_recorded`: 찾기만 한 이상은 DB에 남지 않아 `observe`에서는 `events`가 빈다. `other_probes_not_run`: `summary`는 예약만 살피고 나머지 프로브는 돌리지 않음.
- 그래서 `no_known_problem`은 정상이라는 보장이 아닙니다(10-3).
- `ledger.targets[].state`는 `open`(차단기가 열림), `waiting`(기다리는 중), `retry_allowed`(다음 실행이 다시 시도)입니다. `unfinished_attempts`는 끝 기록이 없는 시도의 수이고, 지금 돌고 있는 것도 셉니다.

| 응답 | 뜻 |
| --- | --- |
| 401, 403 | 로그인하지 않음, 소유자가 아님 |
| 422 | 모르는 매개변수나 잘못된 값. `summary`는 매개변수를 받지 않음 |
| 429 | 이미 두 요청이 읽는 중. 5초 뒤 다시 |
| 503 | 읽지 못한 것이 있음. `summary`는 `status: incomplete`와 `errors`에 이유가 있고, 읽은 부분은 함께 보여 줌 |

**조회 상한** — 같은 대상에 이벤트가 10,000건 넘게 쌓여도 모든 이력으로 차단기를 계산합니다. 실패가 남은 대상은 액션과 대상 키의 조합으로 셉니다. `ledger.targets`는 최대 100개를 보여 주며, `ledger.truncated`가 참이어도 세 상태별 건수는 표시하지 않은 대상까지 포함합니다.

실패가 남은 대상이 10,000개를 넘으면 일부만 읽어 실패를 놓치지 않도록 `summary`가 503과 `ledger_unreadable`을 반환합니다. 읽기 시간 초과나 원장 오류도 같은 응답을 낼 수 있습니다. `heal --json`과 `events`로 원인을 확인하세요. **503을 없애려고 기록을 지우지 마세요.** 실패 기록이 사라지면 멈춘 대상을 다시 시도할 수 있습니다.

### 10-9. 되돌리기와 알려진 한계

`KNOWGATE_HEALING_MODE=off`로 바꾸고 `deploy/compose.sh up -d api`를 실행한 뒤 cron 두 줄을 지웁니다. `off`에서는 cron이 남아 있어도 `disabled`, 종료 코드 0으로 끝납니다. `observe`로만 내리면 `--apply`가 붙은 실행이 2로 끝나므로 cron에서도 뺍니다. 050의 표와 기록은 그대로 둡니다. 격리한 예약은 9-3대로 정산합니다. 격리를 위해 `KNOWGATE_METABOLISM_MODE`를 `propose`로 올렸다면, 남은 예약을 정산한 뒤 이전 값으로 되돌립니다.

- **푸는 기능이 없는 이상:** `task_stopped`와 `observation_overdue`는 푸는 명령이 없습니다. 하나라도 있으면 `--scope all`은 계속 종료 코드 1입니다.
- **지금 보는 사람이 늘지 않는 권한 변경은 `access_is_wider`로 알리지 않습니다.** 예를 들어 개인용(`personal`) 문서의 역할만 SQL로 바뀌면 자동 기록뿐 아니라 `heal`의 자동 보정(`ledger_is_wider`)도 그 값을 원장에 적고, 나중에 등급을 `group`으로 바꾸면 그 역할에 열립니다. 개인용 문서의 등급을 바꿀 때는 `allowed_roles`도 함께 보냅니다.
- **보지 않는 것:** 원장에는 있는데 문서가 사라진 경우. 원문을 저장하지 않는 문서의 내용이 바뀐 경우. `purge-archived`가 은퇴를 기록하지 못해 지우지 않은 문서(명령은 종료 코드 0이므로 로그의 `Ledger write failed`로 찾음).
- **처음부터 저장소 매핑에 이름을 잘못 적은 워크스페이스**의 메모는 대기 표시가 남지 않아 알릴 수 없습니다.
- **매일 덮어쓰는 메모만** 다른 임베딩 모델을 쓰면 `model_mismatch`로 알리지 못합니다. 하루가 지나야 알리기 때문입니다.
- **연결이 응답 없이 끊기면** 잠금을 확인하는 데 오래 걸리고, 그사이 다른 실행이 겹칠 수 있습니다. 예약의 금액은 예산 잠금이 따로 지킵니다.
- **API 서버의 연결 풀**(`psycopg.pool`)은 연결 실패 경고에서 접속 정보를 가리지만, 앱 기동 시 풀을 열기 전의 DB 점검 로그에는 서버 주소·포트·역할 이름이 남을 수 있으니 외부에 공유하기 전에 확인합니다.
