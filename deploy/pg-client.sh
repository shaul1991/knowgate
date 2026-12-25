#!/usr/bin/env bash
# 관리자 접속으로 PostgreSQL 클라이언트(psql·pg_dump·pg_restore)를 도커 이미지에서 실행한다.
# 접속 URL은 libpq 환경변수로 풀어 넘기므로 비밀번호가 명령줄 인자에 남지 않는다.
#   예) deploy/pg-client.sh --env-file /etc/knowgate/admin.env psql
#       deploy/pg-client.sh --env-file /etc/knowgate/admin.env psql -c "select pg_size_pretty(pg_database_size(current_database()))"
#       deploy/pg-client.sh --env-file /etc/knowgate/restore.env pg_restore --data-only --no-owner --exit-on-error -d <URL의-DB이름> -t documents < 백업.dump
set -euo pipefail

# shellcheck source=deploy/lib/pg-docker.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/pg-docker.sh"

usage() {
    cat <<'USAGE'
사용법: deploy/pg-client.sh [--env-file 파일] <psql|pg_dump|pg_restore> [인자...]

필수 환경변수: KNOWGATE_ADMIN_DATABASE_URL (접속 대상)
선택 환경변수: KNOWGATE_PG_CLIENT_IMAGE, KNOWGATE_PG_DOCKER_NETWORK
- 이미지 기본값: psql은 postgres:17-alpine, pg_dump·pg_restore는 접속 대상 서버의 메이저 버전에 맞춘
  postgres:<N>-alpine (새 버전 pg_restore가 옛 서버에 없는 설정을 보내 실패하는 것을 막는다).
  같은 메이저 버전끼리 백업·복원하는 것이 가장 안전하다.
- 표준입력은 컨테이너로 전달된다(pg_restore < 파일). 터미널에서 인자 없이 psql을 열면 TTY를 붙인다.
- pg_restore로 DB에 복원할 때는 -d <DB이름>을 반드시 주고, 그 값은 접속 URL의 DB 이름과 같아야 한다
  (다르거나 없으면 접속하기 전에 거부한다). SQL로 보려면 -f -, 목차는 -l 을 준다(이때는 -d를 주지 않는다).
- 백업 전체는 public 스키마에 표가 없는 DB에만 복원한다. 표가 있으면 아무것도 바꾸지 않고 멈춘다.
  일부만 고르는 옵션(--data-only, -t, -L 등)이나 --clean을 주면 이 검사를 하지 않는다.
- --env-file 값은 이미 설정된 환경변수보다 우선한다.
- 컨테이너 안에서 db/migrations는 /migrations, deploy/certs는 /certs로 보인다.
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-file)
            [[ $# -ge 2 ]] || kg_die "--env-file 뒤에 파일 경로가 필요합니다"
            kg_load_env_file "$2"
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) break ;;
    esac
done

[[ $# -ge 1 ]] || { usage >&2; exit 2; }
tool="$1"
shift
case "$tool" in
    psql | pg_dump | pg_restore) ;;
    *) usage >&2; kg_die "지원하지 않는 도구: $tool" ;;
esac
[[ -n "${KNOWGATE_ADMIN_DATABASE_URL:-}" ]] || kg_die "KNOWGATE_ADMIN_DATABASE_URL이 비어 있습니다"
kg_require_cmd docker

kg_parse_pg_url "$KNOWGATE_ADMIN_DATABASE_URL"
echo "대상: $(kg_describe_pg_target)" >&2

# pg_restore 복원 대상 검사(DB에 접속하기 전에 한다)
# - DB에 쓰는 복원은 -d <DB이름>을 반드시 밝히고, 그 값이 접속 URL의 DB 이름과 같아야 한다.
#   -d를 빠뜨린 명령(미리보기 실수 등)이 URL의 DB를 바로 바꾸거나, 옛 문서처럼 -d postgres를 써서
#   --env-file의 URL과 다른 DB에 복원하는 일을 막는다. 목차(-l)·SQL 출력(-f)은 DB에 쓰지 않으므로 그대로 둔다.
# - 짧은 옵션 묶음(-1d 이름, -dpostgres)과 --dbname의 줄임(--db=…)도 pg_restore(getopt)와 같은 규칙으로 읽는다.
#   알아보지 못한 형식은 -d가 없는 것으로 보고 거부한다(Fail-Closed).
restore_all=0
if [[ "$tool" == "pg_restore" ]]; then
    restore_dbs=()
    restore_partial=0
    restore_no_db=0
    restore_info=0
    restore_args=("$@")
    i=0
    while ((i < ${#restore_args[@]})); do
        a="${restore_args[i]}"
        case "$a" in
            --) break ;;
            -\? | --help | -V | --version) restore_info=1 ;;
            --file | --file=* | --list) restore_no_db=1 ;;
            # 이미 있는 표를 대상으로 쓰는 옵션(줄임 포함)
            --da* | --cl* | --ta* | --tri* | --ind* | --fu* | --use-l*) restore_partial=1 ;;
            # pre-data에는 표를 만드는 문장이 들어 있다
            --sec*) [[ "$a ${restore_args[i + 1]:-}" == *pre-data* ]] || restore_partial=1 ;;
            --*)
                if [[ "$a" =~ ^--db(n(a(m(e)?)?)?)?(=(.*))?$ ]]; then
                    if [[ -n "${BASH_REMATCH[5]}" ]]; then
                        restore_dbs+=("${BASH_REMATCH[6]}")
                    else
                        i=$((i + 1))
                        restore_dbs+=("${restore_args[i]:-}")
                    fi
                fi
                ;;
            -?*)
                # 값을 받는 짧은 옵션(pg_restore의 d:f:F:h:I:j:L:n:N:p:P:S:t:T:U:) 뒤의 나머지 글자는 그 값이다
                j=1
                while ((j < ${#a})); do
                    c="${a:j:1}"
                    [[ "$c" == [actITPL] ]] && restore_partial=1
                    case "$c" in
                        [dfFhIjLnNpPStTU])
                            v="${a:j+1}"
                            if [[ -z "$v" ]]; then
                                i=$((i + 1))
                                v="${restore_args[i]:-}"
                            fi
                            [[ "$c" == d ]] && restore_dbs+=("$v")
                            [[ "$c" == f ]] && restore_no_db=1
                            break
                            ;;
                        l) restore_no_db=1 ;;
                    esac
                    j=$((j + 1))
                done
                ;;
        esac
        i=$((i + 1))
    done
    if ((restore_info)); then
        :
    elif ((restore_no_db)); then
        ((${#restore_dbs[@]} == 0)) || kg_die "pg_restore의 -d와 -f/-l은 함께 쓸 수 없습니다"
    else
        [[ -n "${PGDATABASE:-}" ]] ||
            kg_die "접속 URL에 DB 이름(…/<DB이름>)이 없어 pg_restore 복원 대상을 확인할 수 없습니다. URL에 DB 이름을 넣으세요"
        ((${#restore_dbs[@]} > 0)) ||
            kg_die "pg_restore에 복원 대상 -d <DB이름>을 주세요(접속 URL의 DB 이름: $PGDATABASE). SQL로 보려면 -f -, 목차는 -l"
        for v in "${restore_dbs[@]}"; do
            # 값은 출력하지 않는다(접속 문자열이면 비밀번호가 들어 있을 수 있다)
            [[ "$v" == "$PGDATABASE" ]] ||
                kg_die "pg_restore -d 값이 접속 URL의 DB 이름($PGDATABASE)과 다릅니다. --env-file로 준 URL의 DB에만 복원합니다"
        done
        echo "pg_restore 복원 대상 DB: $PGDATABASE (-d와 접속 URL 일치)" >&2
        ((restore_partial)) || restore_all=1
    fi
fi

# 클라이언트 이미지: 지정값 → (pg_dump·pg_restore) 서버 메이저 버전 → psql 기본값
if [[ -n "${KNOWGATE_PG_CLIENT_IMAGE:-}" ]]; then
    image="$KNOWGATE_PG_CLIENT_IMAGE"
elif [[ "$tool" == "pg_dump" || "$tool" == "pg_restore" ]]; then
    image="$(kg_server_major_image)" || exit 1
else
    image="$KG_PG_CLIENT_IMAGE_DEFAULT"
fi
echo "이미지: $image" >&2

# 백업 전체를 표가 있는 DB에 복원하면 중간에 "already exists"로 실패한다. 시작하기 전에 멈추고 할 일을 알린다.
# 확장 기능이 만든 표는 백업에 들어가지 않으므로 세지 않는다.
if ((restore_all)); then
    tables="$(kg_pg_docker "$image" psql -X -At -v ON_ERROR_STOP=1 -c "
SELECT count(*) FROM pg_class c
WHERE c.relnamespace = to_regnamespace('public') AND c.relkind IN ('r', 'p')
  AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')" </dev/null)" ||
        kg_die "대상 DB에 표가 있는지 확인하지 못해 복원을 시작하지 않았습니다"
    [[ "$tables" =~ ^[0-9]+$ ]] || kg_die "대상 DB의 표 수를 해석할 수 없어 복원을 시작하지 않았습니다"
    if ((tables > 0)); then
        cat >&2 <<EOF
ERROR: 복원을 시작하지 않았습니다. 대상 DB에 이미 표가 ${tables}개 있습니다. 백업 전체는 빈 DB에만 복원합니다.
바꾸거나 지운 것은 없습니다. 다음 중 맞는 것을 하세요.
- 위에 나온 대상이 복원하려던 DB가 아니면 접속 URL을 고칩니다.
- 쓰던 DB라면 그대로 두고 새 빈 DB를 만들어 복원합니다.
- 자체 호스팅에서 전체를 먼저 띄워 표가 생긴 것이면 deploy/README.md '자체 호스팅 복구' 4)의
  '표가 이미 있을 때'를 따릅니다. 새로 쌓인 자료가 없는지 먼저 확인합니다.
EOF
        exit 1
    fi
fi

if [[ "$tool" == "psql" && -t 0 && -t 1 ]]; then
    export KG_DOCKER_TTY=1
fi
kg_pg_docker "$image" "$tool" "$@"
