#!/usr/bin/env bash
# KnowGate DB 마이그레이션 적용 (Supabase 등 원격 PostgreSQL, 관리자 접속)
#
# 1) db/migrations/*.sql을 이름 순서대로 파일마다 한 트랜잭션(--single-transaction)·ON_ERROR_STOP으로 적용한다.
#    적용 전에 모든 파일을 검사해(deploy/lib/check-migration.awk) 트랜잭션 제어문(BEGIN·COMMIT 등)이나
#    트랜잭션 안에서 실행할 수 없는 문장(CONCURRENTLY·VACUUM 등)이 있으면 아무것도 적용하지 않고 실패한다.
# 2) 관리자 접속으로 knowgate_app이 superuser·BYPASSRLS가 아니고 그런 롤의 멤버도 아닌지 검사한다
#    (멤버면 SET ROLE로 RLS를 우회할 수 있다). 하나라도 해당하면 실패로 끝난다.
# 3) knowgate_app 롤 비밀번호를 KNOWGATE_APP_DB_PASSWORD로 설정한다.
#    - 001_init.sql은 앱 롤을 비밀번호 없이 만든다(공개 저장소에 비밀번호를 두지 않기 위해).
#    - 평문 비밀번호가 프로세스 인자·이 스크립트 출력·서버 문장 로그(log_statement=ddl 등)에 남지 않도록
#      로컬에서 SCRAM-SHA-256 검증값을 만들어 psql \getenv로 읽어 ALTER ROLE에 넘긴다
#      (psql의 \password와 같은 방식. 서버는 이미 해시된 값을 그대로 저장한다).
# 4) 앱 롤로 실제 로그인해 본다. 풀러 반영 지연을 고려해 몇 번 다시 시도하고, 끝내 실패하면 0이 아닌 값으로 끝난다.
#
# 로컬에 psql이 없어도 되도록 도커 이미지(postgres:*-alpine)의 psql을 쓴다.
set -euo pipefail

# shellcheck source=deploy/lib/pg-docker.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/pg-docker.sh"

usage() {
    cat <<'EOF'
사용법: deploy/apply-migrations.sh [--env-file 파일] [--skip-app-password | --check-only] [-h|--help]

db/migrations/*.sql을 관리자 접속으로 순서대로 적용하고(파일마다 한 트랜잭션, ON_ERROR_STOP),
knowgate_app의 권한(superuser·BYPASSRLS·그런 롤의 멤버 여부)을 검사한 뒤,
knowgate_app 롤 비밀번호를 설정하고 앱 롤 로그인을 확인한다.

필수 환경변수
  KNOWGATE_ADMIN_DATABASE_URL  관리자 접속 URL. Supabase는 session 풀러(5432)와 postgres.<project-ref> 사용자
                               예) postgresql://postgres.<ref>:<비밀번호>@aws-<N>-ap-northeast-2.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/certs/supabase-ca.crt
                               (sslrootcert=/certs/... 는 deploy/certs/... 파일을 가리킨다)
  KNOWGATE_APP_DB_PASSWORD     knowgate_app에 설정할 비밀번호(16자 이상, 공백 없는 ASCII).
                               deploy/.env.server의 KNOWGATE_DATABASE_URL 비밀번호와 같아야 한다.
                               비어 있고 터미널에서 실행하면 직접 입력받는다(권장).

선택 환경변수
  KNOWGATE_APP_DB_USER           앱 롤 로그인 확인에 쓸 사용자명
                                 (기본: 관리자 사용자명이 <롤>.<ref> 형식이면 knowgate_app.<ref>, 아니면 knowgate_app)
  KNOWGATE_APP_LOGIN_ATTEMPTS    앱 롤 로그인 시도 횟수 (기본: 4, --check-only는 1)
  KNOWGATE_APP_LOGIN_RETRY_DELAY 첫 재시도 대기 초, 매번 두 배 (기본: 5 → 5·10·20초)
  KNOWGATE_PG_CLIENT_IMAGE       psql 도커 이미지 (기본: postgres:17-alpine)
  KNOWGATE_PG_DOCKER_NETWORK     psql 컨테이너를 붙일 도커 네트워크 (기본: 도커 기본 bridge)

옵션
  --env-file 파일       KEY=VALUE 파일에서 위 변수를 읽는다(셸로 실행하지 않음, 파일 값이 이미 설정된 환경변수보다 우선)
  --skip-app-password   비밀번호 설정·로그인 확인을 건너뛴다(마이그레이션과 권한 검사만 다시 할 때)
  --check-only          아무것도 바꾸지 않고 권한 검사와 앱 롤 로그인 확인만 한다(로그인 확인이 실패했을 때 다시 확인).
                        입력한 비밀번호가 틀렸을 때 인증 실패를 반복하지 않도록 기본 1번만 시도한다

예) sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env   # 앱 비밀번호는 프롬프트로 입력
EOF
}

mode=all            # all | skip_password | check_only
while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-file)
            [[ $# -ge 2 ]] || kg_die "--env-file 뒤에 파일 경로가 필요합니다"
            kg_load_env_file "$2"
            shift 2
            ;;
        --skip-app-password)
            [[ "$mode" == all || "$mode" == skip_password ]] || kg_die "--skip-app-password와 --check-only는 함께 쓸 수 없습니다"
            mode=skip_password; shift ;;
        --check-only)
            [[ "$mode" == all || "$mode" == check_only ]] || kg_die "--skip-app-password와 --check-only는 함께 쓸 수 없습니다"
            mode=check_only; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; kg_die "알 수 없는 인자: $1" ;;
    esac
done

[[ -n "${KNOWGATE_ADMIN_DATABASE_URL:-}" ]] || { usage >&2; kg_die "KNOWGATE_ADMIN_DATABASE_URL이 비어 있습니다"; }
kg_require_cmd docker

image="${KNOWGATE_PG_CLIENT_IMAGE:-$KG_PG_CLIENT_IMAGE_DEFAULT}"
kg_parse_pg_url "$KNOWGATE_ADMIN_DATABASE_URL"
admin_user="${PGUSER:-}"
kg_log "대상: $(kg_describe_pg_target) / psql 이미지: $image / 모드: $mode"

# 비밀번호가 환경에 없고 터미널에서 실행하면 직접 입력받는다(sudo 명령줄·셸 기록에 남기지 않기 위해)
if [[ "$mode" != skip_password && -z "${KNOWGATE_APP_DB_PASSWORD:-}" && -t 0 ]]; then
    read -rsp 'knowgate_app 비밀번호(.env.server의 KNOWGATE_DATABASE_URL과 같은 값): ' KNOWGATE_APP_DB_PASSWORD
    echo >&2
    if [[ "$mode" == all ]]; then
        read -rsp '한 번 더 입력: ' pw_confirm
        echo >&2
        [[ "$KNOWGATE_APP_DB_PASSWORD" == "$pw_confirm" ]] || kg_die "두 입력이 다릅니다"
        unset pw_confirm
    fi
    export KNOWGATE_APP_DB_PASSWORD
fi

if [[ "$mode" != skip_password ]]; then
    pw="${KNOWGATE_APP_DB_PASSWORD:-}"
    [[ -n "$pw" ]] || { usage >&2; kg_die "KNOWGATE_APP_DB_PASSWORD가 비어 있습니다(마이그레이션만 적용하려면 --skip-app-password)"; }
    [[ ${#pw} -ge 16 ]] || kg_die "KNOWGATE_APP_DB_PASSWORD는 16자 이상이어야 합니다 (예: openssl rand -hex 24)"
    (LC_ALL=C && [[ "$pw" =~ ^[[:graph:]]+$ ]]) || kg_die "KNOWGATE_APP_DB_PASSWORD는 공백 없는 출력 가능한 ASCII 문자만 허용합니다"
    unset pw
    [[ "$mode" == check_only ]] || kg_require_cmd python3 "SCRAM 검증값 생성"
fi

# 앱 롤 로그인 사용자명: 지정값 → 관리자 사용자명이 <롤>.<ref>(Supabase 풀러 형식)면 knowgate_app.<ref> → knowgate_app
if [[ -n "${KNOWGATE_APP_DB_USER:-}" ]]; then
    app_user="$KNOWGATE_APP_DB_USER"
elif [[ "$admin_user" == ?*.?* ]]; then
    app_user="knowgate_app.${admin_user#*.}"
else
    app_user="knowgate_app"
fi
# 기본 시도 횟수: 방금 비밀번호를 설정했으면 실패 원인은 대개 풀러 반영 지연이므로 4번(5·10·20초 간격).
# --check-only는 사람이 입력한 비밀번호가 틀렸을 가능성이 있으므로 1번만 시도한다
# (같은 서버 IP에서 인증 실패가 반복되면 풀러가 그 IP를 잠시 막을 수 있어 운영 앱 접속까지 영향을 줄 수 있다).
if [[ "$mode" == check_only ]]; then
    login_attempts="${KNOWGATE_APP_LOGIN_ATTEMPTS:-1}"
else
    login_attempts="${KNOWGATE_APP_LOGIN_ATTEMPTS:-4}"
fi
login_delay="${KNOWGATE_APP_LOGIN_RETRY_DELAY:-5}"
[[ "$login_attempts" =~ ^[1-9][0-9]*$ ]] || kg_die "KNOWGATE_APP_LOGIN_ATTEMPTS는 1 이상의 정수여야 합니다"
[[ "$login_delay" =~ ^[0-9]+$ ]] || kg_die "KNOWGATE_APP_LOGIN_RETRY_DELAY는 0 이상의 정수여야 합니다"

# 관리자 접속으로 knowgate_app의 권한을 검사한다. 관리자 사용자명 형식·앱 로그인 성공 여부와 무관하게 항상 실행한다.
# - priv: knowgate_app이 직접·간접으로 속한 superuser·BYPASSRLS 롤
# - direct: 그 경로의 출발점인 직접 멤버십(pg_auth_members.member = knowgate_app). 끊어야 할 것은 이쪽이다.
check_app_role_privileges() {
    local out sup byp priv direct
    out="$(kg_pg_docker "$image" psql -X -At -v ON_ERROR_STOP=1 -F '|' -c "
SELECT r.rolsuper, r.rolbypassrls,
       COALESCE((SELECT string_agg(p.rolname, ',' ORDER BY p.rolname)
                 FROM pg_roles p
                 WHERE (p.rolsuper OR p.rolbypassrls)
                   AND p.oid <> r.oid
                   AND pg_has_role(r.oid, p.oid, 'MEMBER')), ''),
       COALESCE((SELECT string_agg(DISTINCT g.rolname, ',' ORDER BY g.rolname)
                 FROM pg_auth_members m
                 JOIN pg_roles g ON g.oid = m.roleid
                 WHERE m.member = r.oid
                   AND EXISTS (SELECT 1 FROM pg_roles p
                               WHERE (p.rolsuper OR p.rolbypassrls)
                                 AND pg_has_role(g.oid, p.oid, 'MEMBER'))), '')
FROM pg_roles r
WHERE r.rolname = 'knowgate_app'" </dev/null)" || kg_die "knowgate_app 권한 조회 실패"
    [[ -n "$out" ]] || kg_die "knowgate_app 롤이 없습니다(001 마이그레이션 확인)"
    [[ "$out" =~ ^([tf])\|([tf])\|([^|]*)\|(.*)$ ]] || kg_die "권한 조회 결과를 해석할 수 없습니다: '$out'"
    sup="${BASH_REMATCH[1]}" byp="${BASH_REMATCH[2]}" priv="${BASH_REMATCH[3]}" direct="${BASH_REMATCH[4]}"
    [[ "$sup" == f ]] || kg_die "knowgate_app이 superuser입니다(RLS 우회 위험). ALTER ROLE knowgate_app NOSUPERUSER 뒤 다시 실행하세요"
    [[ "$byp" == f ]] || kg_die "knowgate_app이 BYPASSRLS입니다(RLS 우회 위험). ALTER ROLE knowgate_app NOBYPASSRLS 뒤 다시 실행하세요"
    [[ -z "$priv" ]] || kg_die "knowgate_app이 superuser·BYPASSRLS 롤(${priv})의 멤버입니다(SET ROLE로 RLS 우회 가능). 직접 받은 멤버십 ${direct:-?} 을(를) 끊어야 합니다: REVOKE <그 롤> FROM knowgate_app 뒤 다시 실행하세요"
    kg_log "앱 롤 권한 확인 완료: superuser·BYPASSRLS 아님, 그런 롤의 멤버도 아님"
}

# 앱 롤로 실제 로그인해 본다(풀러 반영 지연을 고려해 다시 시도). 끝내 실패하면 0이 아닌 값으로 끝난다.
check_app_login() {
    local i delay="$login_delay" check="" rc=1
    kg_log "앱 롤 로그인 확인: user=$app_user"
    for ((i = 1; i <= login_attempts; i++)); do
        set +e
        # shellcheck disable=SC2030,SC2031  # 앱 롤 접속 정보는 이 서브셸에서만 쓴다
        check="$(
            export PGUSER="$app_user" PGPASSWORD="$KNOWGATE_APP_DB_PASSWORD"
            KG_PG_ENV_NAMES+=(PGUSER PGPASSWORD)
            kg_pg_docker "$image" psql -X -At -v ON_ERROR_STOP=1 -F ' ' \
                -c "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user" </dev/null
        )"
        rc=$?
        set -e
        [[ $rc -eq 0 ]] && break
        if ((i < login_attempts)); then
            kg_log "앱 롤 로그인 실패(${i}/${login_attempts}). 풀러 반영을 기다려 ${delay}초 뒤 다시 시도합니다"
            sleep "$delay"
            delay=$((delay * 2))
        fi
    done
    if [[ $rc -ne 0 ]]; then
        local done_note=""
        [[ "$mode" == all ]] && done_note="마이그레이션·권한 검사·비밀번호 설정은 끝났습니다. "
        kg_die "앱 롤(user=$app_user)로 로그인하지 못했습니다(${login_attempts}번 시도). ${done_note}비밀번호가 .env.server의 값과 같은지 확인하고, 풀러 반영 지연이면 잠시 뒤 --check-only로 다시 확인하세요. 풀러 사용자명이 다르면 KNOWGATE_APP_DB_USER로 지정하세요"
    fi
    if [[ ! "$check" =~ ^[^\ ]+\ [tf]\ [tf]$ ]]; then
        kg_die "앱 롤 확인 결과를 해석할 수 없습니다: '$check'"
    elif [[ "${check%% *}" != knowgate_app ]]; then
        kg_die "로그인한 롤이 knowgate_app이 아닙니다: ${check%% *} (KNOWGATE_APP_DB_USER 확인)"
    elif [[ "$check" != "knowgate_app f f" ]]; then
        kg_die "앱 롤이 superuser 또는 BYPASSRLS입니다(RLS 우회 위험): $check"
    fi
    kg_log "앱 롤 로그인 확인 완료"
}

if [[ "$mode" == check_only ]]; then
    check_app_role_privileges
    check_app_login
    kg_log "완료(--check-only: 바꾼 것 없음)"
    exit 0
fi

shopt -s nullglob
migrations=("$KG_REPO_ROOT"/db/migrations/*.sql)
shopt -u nullglob
[[ ${#migrations[@]} -gt 0 ]] || kg_die "db/migrations/*.sql 파일이 없습니다"

# 적용 전 검사: 파일 하나라도 한 트랜잭션으로 감쌀 수 없는 문장이 있으면 아무것도 적용하지 않는다.
# (파일 안의 COMMIT은 그 앞부분을 커밋해 버려 "실패하면 그 파일의 변경은 되돌린다"는 전제가 깨진다)
kg_require_cmd awk "마이그레이션 파일 검사"
lint_failed=0
for f in "${migrations[@]}"; do
    if ! lint_out="$(LC_ALL=C awk -f "$KG_DEPLOY_DIR/lib/check-migration.awk" "$f" 2>&1)"; then
        echo "ERROR: $(basename "$f"): 파일마다 한 트랜잭션으로 적용할 수 없는 문장이 있습니다" >&2
        printf '%s\n' "$lint_out" >&2
        lint_failed=1
    fi
done
[[ $lint_failed -eq 0 ]] || kg_die "마이그레이션을 하나도 적용하지 않았습니다. 위 문장을 파일에서 빼세요(BEGIN·COMMIT은 필요 없음, CONCURRENTLY·VACUUM 등은 별도 수동 절차로)"

for f in "${migrations[@]}"; do
    name="$(basename "$f")"
    kg_log "마이그레이션 적용: $name"
    # 파일마다 한 트랜잭션: 중간에 실패하면 그 파일의 변경은 모두 되돌린다(앞선 파일은 이미 커밋됨).
    # 위 검사로 파일 안에 트랜잭션 제어문이 없음을 확인했다(DO 블록·함수 본문의 BEGIN…END는 괜찮다).
    kg_pg_docker "$image" psql -X -q -v ON_ERROR_STOP=1 --single-transaction -f "/migrations/$name" </dev/null ||
        kg_die "$name 적용 실패 — 한 트랜잭션으로 적용했으므로 이 파일의 변경은 반영되지 않았습니다(앞선 파일은 이미 적용됨). 위 오류를 확인하세요"
done
kg_log "마이그레이션 ${#migrations[@]}개 적용 완료"

check_app_role_privileges

if [[ "$mode" == skip_password ]]; then
    kg_log "--skip-app-password: knowgate_app 비밀번호 설정과 로그인 확인을 건너뜁니다"
    exit 0
fi

# SCRAM-SHA-256 검증값 생성 (PostgreSQL 기본 반복 4096, 출력 가능한 ASCII라 SASLprep 정규화가 필요 없다)
# shellcheck disable=SC2016  # 파이썬 코드라 셸 확장을 하지 않는 것이 의도다
KNOWGATE_APP_DB_PASSWORD_VERIFIER="$(
    python3 -I -c '
import base64, hashlib, hmac, os
pw = os.environ["KNOWGATE_APP_DB_PASSWORD"].encode("ascii")
salt, it = os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac("sha256", pw, salt, it)
stored = hashlib.sha256(hmac.new(salted, b"Client Key", hashlib.sha256).digest()).digest()
server = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
b64 = lambda b: base64.b64encode(b).decode()
print(f"SCRAM-SHA-256${it}:{b64(salt)}${b64(stored)}:{b64(server)}")
'
)"
export KNOWGATE_APP_DB_PASSWORD_VERIFIER

kg_log "knowgate_app 비밀번호 설정(SCRAM 검증값)"
# 검증값 이름은 이 호출에만 넘기도록 서브셸에서 목록에 더한다
# shellcheck disable=SC2030,SC2031
(
    KG_PG_ENV_NAMES+=(KNOWGATE_APP_DB_PASSWORD_VERIFIER)
    kg_pg_docker "$image" psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
\getenv kg_app_verifier KNOWGATE_APP_DB_PASSWORD_VERIFIER
ALTER ROLE knowgate_app WITH LOGIN PASSWORD :'kg_app_verifier';
SQL
) || kg_die "knowgate_app 비밀번호 설정 실패(001 마이그레이션이 롤을 만들었는지 확인)"
unset KNOWGATE_APP_DB_PASSWORD_VERIFIER

check_app_login

kg_log "완료"
