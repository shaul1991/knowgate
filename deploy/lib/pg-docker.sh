# shellcheck shell=bash
# deploy/*.sh 공용 함수: 로컬에 psql·pg_dump가 없어도 되도록 도커 이미지의 클라이언트를 쓴다.
#
# 비밀값 취급 원칙
# - 접속 URL을 그대로 psql 인자로 넘기면 비밀번호가 프로세스 목록(ps)에 보인다.
#   그래서 URL을 libpq 환경변수(PGHOST, PGPASSWORD 등)로 풀고, docker run에는 `-e 이름`만 넘긴다
#   (값은 docker CLI가 자기 환경에서 읽으므로 명령줄 인자에 남지 않는다).
# - 이 파일의 함수는 비밀번호를 출력하지 않는다.

# psql 기본 이미지. psql은 서버와 메이저 버전이 달라도 동작하고, \getenv는 psql 15 이상에 있다.
# pg_dump·pg_restore는 kg_server_major_image로 서버 메이저 버전에 맞춘 이미지를 고른다.
# shellcheck disable=SC2034  # source 하는 스크립트에서 쓴다
KG_PG_CLIENT_IMAGE_DEFAULT="postgres:17-alpine"

# 이 파일 기준 경로
KG_DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KG_REPO_ROOT="$(cd "$KG_DEPLOY_DIR/.." && pwd)"

# docker run에 넘길 libpq 환경변수 이름 목록(값이 아니라 이름)
KG_PG_ENV_NAMES=()

kg_die() {
    echo "ERROR: $*" >&2
    exit 1
}

kg_log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S%z')] $*"
}

# KEY=VALUE 파일을 셸로 실행하지 않고 읽는다(docker compose env 파일과 같은 형식).
# - 빈 줄·# 주석 무시, 값 양끝의 같은 따옴표('…' 또는 "…") 하나만 벗긴다. 변수 확장은 하지 않는다.
# - 명시한 --env-file 값이 이미 설정된 환경변수보다 우선한다. 셸에 운영 DB URL이 export된 채
#   --env-file restore.env로 복원 리허설을 해도 대상이 운영 DB로 바뀌지 않게 하기 위해서다.
#   다른 값을 덮어쓰면 변수 이름만 경고한다(값은 출력하지 않는다).
# - KNOWGATE_로 시작하는 키만 읽고 나머지는 무시한다. 파일 값이 우선하게 되면서 PATH·IFS 같은
#   셸 변수나 읽기 전용 변수가 덮여 스크립트 동작이 바뀌는 일을 막기 위해서다.
kg_load_env_file() {
    local file="$1" line key val
    [[ -f "$file" ]] || kg_die "env 파일이 없습니다: $file"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
        key="${BASH_REMATCH[2]}"
        val="${BASH_REMATCH[3]}"
        [[ "$key" == KNOWGATE_* ]] || continue
        if [[ "$val" =~ ^\'(.*)\'$ ]] || [[ "$val" =~ ^\"(.*)\"$ ]]; then
            val="${BASH_REMATCH[1]}"
        fi
        if [[ -n "${!key+x}" && "${!key}" != "$val" ]]; then
            echo "WARN: 이미 설정된 환경변수 $key 를 $file 의 값으로 덮어씁니다" >&2
        fi
        export "$key=$val"
    done <"$file"
}

# URL 퍼센트 인코딩 해제(%40 → @). 백슬래시는 그대로 보존한다.
kg_pct_decode() {
    local s="${1//\\/\\\\}"
    printf '%b' "${s//%/\\x}"
}

# postgresql://user:password@host:port/dbname?sslmode=...&sslrootcert=... 를
# libpq 환경변수로 export 하고 KG_PG_ENV_NAMES를 채운다. (IPv6 주소 리터럴과 다중 호스트는 지원하지 않는다)
kg_parse_pg_url() {
    local url="$1" scheme rest query="" path="" userinfo="" hostport user="" pass="" host port=""
    local -a pairs
    local pair k v

    scheme="${url%%://*}"
    [[ "$scheme" == "postgresql" || "$scheme" == "postgres" ]] ||
        kg_die "접속 URL은 postgresql:// 형식이어야 합니다"
    rest="${url#*://}"

    if [[ "$rest" == *\?* ]]; then
        query="${rest#*\?}"
        rest="${rest%%\?*}"
    fi
    if [[ "$rest" == */* ]]; then
        path="${rest#*/}"
        rest="${rest%%/*}"
    fi
    if [[ "$rest" == *@* ]]; then
        userinfo="${rest%@*}"
        hostport="${rest##*@}"
    else
        hostport="$rest"
    fi
    if [[ -n "$userinfo" ]]; then
        user="${userinfo%%:*}"
        [[ "$userinfo" == *:* ]] && pass="${userinfo#*:}"
    fi
    [[ "$hostport" != \[* && "$hostport" != *,* ]] || kg_die "IPv6 리터럴·다중 호스트 URL은 지원하지 않습니다"
    host="${hostport%%:*}"
    [[ "$hostport" == *:* ]] && port="${hostport##*:}"
    [[ -n "$host" ]] || kg_die "접속 URL에 호스트가 없습니다"

    KG_PG_ENV_NAMES=()
    unset PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE PGSSLMODE PGSSLROOTCERT PGCONNECT_TIMEOUT PGAPPNAME
    export PGHOST
    PGHOST="$(kg_pct_decode "$host")"
    KG_PG_ENV_NAMES+=(PGHOST)
    if [[ -n "$port" ]]; then
        [[ "$port" =~ ^[0-9]+$ ]] || kg_die "포트가 숫자가 아닙니다"
        export PGPORT="$port"
        KG_PG_ENV_NAMES+=(PGPORT)
    fi
    if [[ -n "$user" ]]; then
        export PGUSER
        PGUSER="$(kg_pct_decode "$user")"
        KG_PG_ENV_NAMES+=(PGUSER)
    fi
    if [[ -n "$pass" ]]; then
        export PGPASSWORD
        PGPASSWORD="$(kg_pct_decode "$pass")"
        KG_PG_ENV_NAMES+=(PGPASSWORD)
    fi
    if [[ -n "$path" ]]; then
        export PGDATABASE
        PGDATABASE="$(kg_pct_decode "$path")"
        KG_PG_ENV_NAMES+=(PGDATABASE)
    fi

    if [[ -n "$query" ]]; then
        IFS='&' read -r -a pairs <<<"$query"
        for pair in "${pairs[@]}"; do
            [[ -n "$pair" ]] || continue
            k="${pair%%=*}"
            v="$(kg_pct_decode "${pair#*=}")"
            case "$k" in
                sslmode) export PGSSLMODE="$v"; KG_PG_ENV_NAMES+=(PGSSLMODE) ;;
                sslrootcert) export PGSSLROOTCERT="$v"; KG_PG_ENV_NAMES+=(PGSSLROOTCERT) ;;
                connect_timeout) export PGCONNECT_TIMEOUT="$v"; KG_PG_ENV_NAMES+=(PGCONNECT_TIMEOUT) ;;
                application_name) export PGAPPNAME="$v"; KG_PG_ENV_NAMES+=(PGAPPNAME) ;;
                # 보안 관련 파라미터를 조용히 버리지 않도록 모르는 키는 거부한다(Fail-Closed)
                *) kg_die "지원하지 않는 접속 URL 파라미터: $k (sslmode, sslrootcert, connect_timeout, application_name만 지원)" ;;
            esac
        done
    fi

    if [[ -n "${PGSSLROOTCERT:-}" && "$PGSSLROOTCERT" == /certs/* ]]; then
        [[ -f "$KG_DEPLOY_DIR/certs/${PGSSLROOTCERT#/certs/}" ]] ||
            kg_die "sslrootcert=$PGSSLROOTCERT 에 해당하는 deploy/certs/${PGSSLROOTCERT#/certs/} 파일이 없습니다"
    fi
}

# 비밀번호를 뺀 접속 요약(로그용)
kg_describe_pg_target() {
    echo "host=${PGHOST:-?} port=${PGPORT:-5432} user=${PGUSER:-?} db=${PGDATABASE:-?} sslmode=${PGSSLMODE:-prefer(기본)}"
}

# 사용: kg_pg_docker <이미지> <명령> [인자...]
# - 표준입력을 컨테이너로 넘긴다(-i, TTY 없음 → 바이너리 출력도 안전).
# - db/migrations를 /migrations, deploy/certs를 /certs에 읽기 전용으로 마운트한다.
# - KNOWGATE_PG_DOCKER_NETWORK가 있으면 그 네트워크에 붙인다(로컬 시험용, 예: 임시 컨테이너 전용 네트워크).
kg_pg_docker() {
    local image="$1"
    shift
    local -a args=(run --rm -i -e PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-15}")
    local name
    # 대화형 psql용: KG_DOCKER_TTY=1이면 TTY를 붙인다(바이너리 입출력에는 쓰지 않는다)
    if [[ "${KG_DOCKER_TTY:-0}" == "1" ]]; then
        args+=(-t)
    fi
    if [[ -n "${KNOWGATE_PG_DOCKER_NETWORK:-}" ]]; then
        args+=(--network "$KNOWGATE_PG_DOCKER_NETWORK")
    fi
    args+=(-v "$KG_REPO_ROOT/db/migrations:/migrations:ro")
    if [[ -d "$KG_DEPLOY_DIR/certs" ]]; then
        args+=(-v "$KG_DEPLOY_DIR/certs:/certs:ro")
    fi
    for name in "${KG_PG_ENV_NAMES[@]}"; do
        [[ "$name" == "PGCONNECT_TIMEOUT" ]] && continue
        args+=(-e "$name")
    done
    docker "${args[@]}" "$image" "$@"
}

# 접속 대상 서버의 메이저 버전에 맞춘 클라이언트 이미지 이름(postgres:<메이저>-alpine)을 출력한다.
# - pg_dump는 서버와 같거나 새로운 메이저 버전이어야 한다.
# - pg_restore는 대상 서버보다 새 버전이면 대상에 없는 설정을 보내 실패할 수 있다
#   (예: pg_restore 17은 PG 16 대상에도 SET transaction_timeout을 보낸다). 그래서 대상과 같은 메이저를 쓴다.
# 사용: image="$(kg_server_major_image)" || exit 1   (kg_parse_pg_url 다음에 부른다)
kg_server_major_image() {
    local version_num
    version_num="$(kg_pg_docker "$KG_PG_CLIENT_IMAGE_DEFAULT" psql -X -At -v ON_ERROR_STOP=1 -c 'SHOW server_version_num' </dev/null)" ||
        kg_die "서버 버전 조회 실패(접속 정보·네트워크·Supabase 일시 정지 여부 확인)"
    [[ "$version_num" =~ ^[0-9]+$ ]] || kg_die "서버 버전을 해석할 수 없습니다: $version_num"
    echo "postgres:$((version_num / 10000))-alpine"
}

kg_require_cmd() {
    command -v "$1" >/dev/null 2>&1 || kg_die "$1 명령이 필요합니다${2:+ ($2)}"
}
