#!/usr/bin/env bash
# 백업 파일을 일회용 DB에 통째로 복원해 실제로 되살릴 수 있는지 확인한다.
#
# - 복원 대상은 이 스크립트가 새로 만드는 PostgreSQL 컨테이너뿐이다. DB 주소를 받지 않으며, 인자나 환경변수로
#   DB 주소가 들어오면 운영 DB를 대상으로 착각한 실행일 수 있으므로 아무것도 하지 않고 멈춘다.
# - 복원본에는 백업과 같은 개인·회사 자료가 들어 있다. 컨테이너는 네트워크 없이 띄우고(--hold는 127.0.0.1에만 연다),
#   성공·실패·중단 어느 때나 컨테이너와 볼륨을 지운다. kill -9나 서버 재시작으로 남으면
#   docker ps -a --filter name=knowgate-restore-check 로 찾아 docker rm -f -v 로 지운다.
# - pg_dump에는 롤이 들어 있지 않고, --schema=public 백업에는 확장 기능도 없어서 먼저 만든다.
set -euo pipefail

# shellcheck source=deploy/lib/pg-docker.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/pg-docker.sh"

usage() {
    cat <<'USAGE'
사용법: deploy/restore-check.sh [--without-counts] [--hold] [백업.dump]

백업을 일회용 DB에 복원하고, 백업할 때 적어 둔 표별 행 수(같은 이름의 .counts 파일)와 비교하고,
앱 계정(knowgate_app)으로 표를 읽어 본 뒤 일회용 DB를 지운다. 하나라도 어긋나면 0이 아닌 값으로 끝난다.
파일을 주지 않으면 KNOWGATE_BACKUP_DIR(기본: /var/backups/knowgate)의 가장 최근 .dump를 쓴다.

옵션
  --without-counts  .counts 파일이 없는 백업을 확인한다. 행 수는 비교하지 못하고 출력만 한다
  --hold            확인이 끝나면 DB를 127.0.0.1에 열어 접속 URL을 출력하고, Enter를 누르면 지운다(KnowGate 검색 확인용)

선택 환경변수
  KNOWGATE_RESTORE_IMAGE  복원에 쓸 pgvector 이미지 (기본: 백업한 서버의 메이저 버전에 맞춘 pgvector/pgvector:pg<N>)
USAGE
}

no_target="복원 대상은 스크립트가 만드는 일회용 DB뿐이라 DB 주소를 받지 않습니다"
dump="" without_counts=0 hold=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --without-counts) without_counts=1 ;;
        --hold) hold=1 ;;
        -h | --help) usage; exit 0 ;;
        --env-file* | *://*) kg_die "$no_target" ;;
        -*) usage >&2; kg_die "알 수 없는 인자: $1" ;;
        *) [[ -z "$dump" ]] || kg_die "백업 파일은 하나만 줍니다"; dump="$1" ;;
    esac
    shift
done
for var in KNOWGATE_ADMIN_DATABASE_URL KNOWGATE_DATABASE_URL; do
    [[ -z "${!var:-}" ]] || kg_die "$no_target. 환경변수 $var 를 지우고 다시 실행하세요"
done
kg_require_cmd docker

if [[ -z "$dump" ]]; then
    for f in "${KNOWGATE_BACKUP_DIR:-/var/backups/knowgate}"/*.dump; do
        [[ -f "$f" && (-z "$dump" || "$f" -nt "$dump") ]] && dump="$f"
    done
    [[ -n "$dump" ]] || kg_die "${KNOWGATE_BACKUP_DIR:-/var/backups/knowgate} 에 .dump 파일이 없습니다"
fi
[[ -f "$dump" && -r "$dump" ]] || kg_die "백업 파일을 읽을 수 없습니다: $dump"
counts="${dump%.dump}.counts"
if ((without_counts)); then
    echo "WARN: 행 수를 비교하지 않습니다. 백업에서 빠진 표나 행이 있어도 알 수 없습니다" >&2
else
    [[ -s "$counts" ]] || kg_die "백업할 때 적은 행 수 파일이 없습니다: $counts (비교 없이 복원만 하려면 --without-counts)"
fi

image="${KNOWGATE_RESTORE_IMAGE:-}"
if [[ -z "$image" ]]; then
    toc="$(docker run --rm -i --network none "$KG_PG_CLIENT_IMAGE_DEFAULT" pg_restore --list <"$dump")" ||
        kg_die "백업 파일의 목차를 읽지 못했습니다: $dump"
    [[ "$toc" =~ Dumped\ from\ database\ version:\ ([0-9]+) ]] ||
        kg_die "백업한 서버의 버전을 알 수 없습니다. KNOWGATE_RESTORE_IMAGE를 지정하세요"
    image="pgvector/pgvector:pg${BASH_REMATCH[1]}"
fi

name="knowgate-restore-check-$(date -u +%Y%m%dT%H%M%SZ)-$$"
db=knowgate_restore
work="$(mktemp -d)"
cleanup() {
    local rc=$? left
    trap '' INT TERM HUP
    rm -rf "$work"
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    if ! left="$(docker ps -aq --filter "name=^/${name}\$")" || [[ -n "$left" ]]; then
        echo "ERROR: 일회용 DB를 지우지 못했습니다. 백업 자료가 들어 있으니 직접 지우세요: docker rm -f -v $name" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

random_password() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
in_db() { docker exec -i "$name" "$@"; }
sql() { in_db psql -X -q -At -v ON_ERROR_STOP=1 -U postgres -d "$db" "$@"; }

kg_log "복원 점검 시작: $dump / 이미지: $image"
network=(--network none)
((hold)) && network=(-p 127.0.0.1::5432)
POSTGRES_PASSWORD="$(random_password)"
export POSTGRES_PASSWORD
docker run -d --name "$name" "${network[@]}" --shm-size 256m \
    -e POSTGRES_PASSWORD -e POSTGRES_DB="$db" "$image" >/dev/null || kg_die "일회용 DB를 띄우지 못했습니다"
# 이미지가 초기화하는 동안 뜨는 임시 서버는 소켓만 열므로 TCP로 확인한다
for ((i = 0; ; i++)); do
    in_db pg_isready -q -h 127.0.0.1 -U postgres -d "$db" </dev/null && break
    ((i < 60)) || kg_die "일회용 DB가 60초 안에 준비되지 않았습니다"
    sleep 1
done

in_db sh -c 'cat >/tmp/backup.dump' <"$dump"
in_db pg_restore --schema-only -f - /tmp/backup.dump </dev/null >"$work/schema.sql" || kg_die "백업 파일을 읽지 못했습니다"

# Supabase는 확장 기능을 extensions 스키마에 둔다. 백업이 가리키는 스키마에 만들어야 형식을 찾는다.
extension_schema() { if grep -q "extensions\.$1" "$work/schema.sql"; then echo extensions; else echo public; fi; }
sql <<SQL
CREATE SCHEMA extensions;
CREATE EXTENSION vector SCHEMA $(extension_schema vector);
CREATE EXTENSION pg_trgm SCHEMA $(extension_schema gin_trgm_ops);
CREATE EXTENSION pgcrypto SCHEMA $(extension_schema vector);
CREATE ROLE knowgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE knowgate_app SET search_path = public, extensions;
GRANT USAGE ON SCHEMA extensions TO knowgate_app;
SQL
# 권한과 RLS 정책도 백업 그대로 복원하도록, 그 문장에 나오는 다른 롤(Supabase의 anon 등)을 로그인할 수 없게 만든다
role_name='("[^"]+"|[^" ;]+)'
{
    sed -nE "s/^(GRANT|REVOKE|ALTER DEFAULT PRIVILEGES) .* (TO|FROM) $role_name( WITH GRANT OPTION)?;\$/\\3/p" "$work/schema.sql"
    sed -nE "s/^ALTER DEFAULT PRIVILEGES FOR ROLE $role_name .*/\\1/p" "$work/schema.sql"
    sed -nE 's/^CREATE POLICY .* TO ([^()]+)( (USING|WITH CHECK) \(.*|;)$/\1/p' "$work/schema.sql" | sed 's/, */,/g' | tr ',' '\n'
    sed -nE "s/^SET SESSION AUTHORIZATION $role_name;\$/\\1/p" "$work/schema.sql"
} | tr -d '"' | sort -u >"$work/roles"
while IFS= read -r role; do
    [[ "$role" != PUBLIC && "$role" != DEFAULT ]] || continue
    sql -v role="$role" <<'SQL'
SELECT format('CREATE ROLE %I NOLOGIN', :'role') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'role') \gexec
SQL
done <"$work/roles"

# 이미 있는 스키마를 다시 만드는 항목만 뺀다(그 스키마의 권한 항목은 남긴다)
in_db pg_restore --list /tmp/backup.dump </dev/null | grep -vE '^[0-9]+; [0-9]+ [0-9]+ SCHEMA - (public|extensions) ' |
    in_db sh -c 'cat >/tmp/restore.list'
in_db pg_restore --no-owner --exit-on-error -U postgres -d "$db" -L /tmp/restore.list /tmp/backup.dump </dev/null ||
    kg_die "복원 실패"
kg_log "복원 완료 (${SECONDS}초)"

sql --single-transaction -f - <"$KG_DEPLOY_DIR/lib/table-counts.sql" >"$work/counts"
[[ -s "$work/counts" ]] || kg_die "복원한 DB에 표가 없습니다"
if ((without_counts)); then
    cat "$work/counts"
elif ! diff "$counts" "$work/counts" >"$work/diff"; then
    echo "표 이름|행 수|앱 계정 읽기 권한 (<: 백업할 때, >: 복원한 DB)" >&2
    grep '^[<>]' "$work/diff" >&2
    kg_die "복원한 DB가 백업할 때와 다릅니다"
fi

readable="$(grep -c '|t$' "$work/counts" || true)"
[[ "$readable" -gt 0 ]] || kg_die "앱 계정이 읽을 수 있는 표가 없습니다"
# 권한 기록만 보지 않고 실제로 읽어 스키마 권한과 RLS 정책의 오류도 드러나게 한다
sql >/dev/null <<'SQL' || kg_die "앱 계정으로 표를 읽지 못했습니다"
SET ROLE knowgate_app;
SELECT format('SELECT 1 FROM %I.%I LIMIT 1', n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r' AND has_table_privilege(c.oid, 'SELECT')
\gexec
SQL
total="$(wc -l <"$work/counts" | tr -d ' ')"
if ((without_counts)); then summary="행 수 비교 안 함"; else summary="행 수 일치"; fi
kg_log "확인 완료 (${SECONDS}초): 표 ${total}개, $summary, 앱 계정이 읽은 표 ${readable}개"
unread="$(sed -n 's/|[0-9]*|f$//p' "$work/counts" | tr '\n' ' ')"
[[ -z "$unread" ]] || kg_log "앱 계정에 읽기 권한이 없는 표: $unread"

if ((hold)); then
    app_password="$(random_password)"
    sql <<<"ALTER ROLE knowgate_app PASSWORD '$app_password'"
    address="$(docker port "$name" 5432/tcp | head -n 1)"
    echo "KNOWGATE_DATABASE_URL=postgresql://knowgate_app:$app_password@$address/$db"
    echo "Enter를 누르면 일회용 DB를 지웁니다" >&2
    read -r _ || true
fi
