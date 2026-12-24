#!/usr/bin/env bash
# KnowGate DB 일일 백업 (pg_dump -Fc, public 스키마)
#
# - Supabase 무료 플랜은 자동 백업·PITR이 없으므로 이 스크립트를 매일 cron으로 돌린다.
# - 매일 실행하면 DB에 실제 접속·조회가 생기므로 무료 플랜의 "1주 비활성 시 일시 정지"도 함께 막는다
#   (팀 사용이 뜸한 휴가 기간 대비). 정지 판정 기준은 Supabase가 정하므로 정지 경고 메일도 확인한다.
# - 로컬에 pg_dump가 없어도 되도록 도커 이미지를 쓴다. pg_dump는 서버와 같거나 새로운 메이저 버전이어야 하므로
#   KNOWGATE_PG_CLIENT_IMAGE를 지정하지 않으면 서버 메이저 버전을 조회해 postgres:<메이저>-alpine을 쓴다.
# - 백업과 같은 스냅샷에서 센 표별 행 수를 knowgate-<시각>.counts로 함께 저장한다. deploy/restore-check.sh가
#   백업을 일회용 DB에 복원해 이 값과 비교한다.
# - 백업 파일에는 회사 문서 본문이 들어 있다. 디렉터리·파일 권한은 소유자 전용(umask 077)으로 만든다.
#
# - KNOWGATE_BACKUP_GCS_BUCKET을 지정했는데 gcloud를 찾지 못하거나 업로드가 실패하면 0이 아닌 값으로 끝난다
#   (로컬 백업 파일은 남는다). 서버 밖 백업이 조용히 빠지지 않게 하기 위해서다.
#   cron의 기본 PATH(/usr/bin:/bin)에는 snap으로 설치된 gcloud(/snap/bin)가 없으므로 아래처럼 PATH를 적고,
#   스크립트도 /snap/bin 등 흔한 설치 경로를 함께 찾는다(KNOWGATE_GCLOUD로 직접 지정 가능).
#
# cron 예시 (/etc/cron.d/knowgate-backup, 서버 시간대 기준 — GCP 기본 UTC. 18:30 UTC = 03:30 KST):
#   PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
#   30 18 * * * root /opt/knowgate/deploy/backup.sh --env-file /etc/knowgate/admin.env >>/var/log/knowgate-backup.log 2>&1
set -euo pipefail

# shellcheck source=deploy/lib/pg-docker.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/pg-docker.sh"

usage() {
    cat <<'EOF'
사용법: deploy/backup.sh [--env-file 파일] [-h|--help]

관리자 접속으로 public 스키마를 pg_dump -Fc로 저장하고(표별 행 수는 .counts 파일), 보관 기간이 지난 백업을 지운다.
KNOWGATE_BACKUP_GCS_BUCKET이 있으면 GCS에도 올린다. 이때 gcloud를 찾지 못하거나 업로드가 실패하면
0이 아닌 값으로 끝난다(로컬 백업은 남음).

필수 환경변수
  KNOWGATE_ADMIN_DATABASE_URL       관리자 접속 URL (deploy/apply-migrations.sh와 같음)

선택 환경변수
  KNOWGATE_BACKUP_DIR               저장 디렉터리 (기본: /var/backups/knowgate)
  KNOWGATE_BACKUP_RETENTION_DAYS    로컬 보관 일수 (기본: 14)
  KNOWGATE_BACKUP_GCS_BUCKET        GCS 버킷 이름 또는 gs://버킷[/경로] (기본: 없음 → 업로드 안 함)
  KNOWGATE_GCLOUD                   gcloud 실행 파일 경로 (기본: PATH, /snap/bin, /usr/lib/google-cloud-sdk/bin 순으로 찾음)
  KNOWGATE_PG_CLIENT_IMAGE          pg_dump 도커 이미지 (기본: 서버 메이저 버전에 맞춘 postgres:<N>-alpine)
  KNOWGATE_PG_DOCKER_NETWORK        클라이언트 컨테이너를 붙일 도커 네트워크 (기본: 도커 기본 bridge)

옵션
  --env-file 파일   KEY=VALUE 파일에서 위 변수를 읽는다(셸로 실행하지 않음, 파일 값이 이미 설정된 환경변수보다 우선)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-file)
            [[ $# -ge 2 ]] || kg_die "--env-file 뒤에 파일 경로가 필요합니다"
            kg_load_env_file "$2"
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; kg_die "알 수 없는 인자: $1" ;;
    esac
done

[[ -n "${KNOWGATE_ADMIN_DATABASE_URL:-}" ]] || { usage >&2; kg_die "KNOWGATE_ADMIN_DATABASE_URL이 비어 있습니다"; }
kg_require_cmd docker

backup_dir="${KNOWGATE_BACKUP_DIR:-/var/backups/knowgate}"
retention_days="${KNOWGATE_BACKUP_RETENTION_DAYS:-14}"
[[ "$retention_days" =~ ^[0-9]+$ && "$retention_days" -ge 1 ]] || kg_die "KNOWGATE_BACKUP_RETENTION_DAYS는 1 이상의 정수여야 합니다"

kg_parse_pg_url "$KNOWGATE_ADMIN_DATABASE_URL"
kg_log "백업 시작: $(kg_describe_pg_target)"

# 서버 메이저 버전에 맞는 pg_dump 이미지 고르기
if [[ -n "${KNOWGATE_PG_CLIENT_IMAGE:-}" ]]; then
    image="$KNOWGATE_PG_CLIENT_IMAGE"
else
    image="$(kg_server_major_image)" || exit 1
fi
kg_log "pg_dump 이미지: $image"

umask 077
mkdir -p "$backup_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$backup_dir/knowgate-$stamp.dump"
counts="${out%.dump}.counts"
tmp="$out.partial"
counts_tmp="$counts.partial"
trap 'rm -f "$tmp" "$counts_tmp"' EXIT

# 스냅샷 하나로 pg_dump를 먼저 실행하고, 이어서 같은 스냅샷에서 행 수를 센다. 이 순서여야 백업이 안전하다.
# - 먼저 세면 그 사이 들어온 TRUNCATE나 표를 다시 쓰는 ALTER TABLE 때문에 그 표가 빈 채로 백업될 수 있고,
#   센 잠금을 쥔 채 기다리면 ALTER TABLE과 서로 기다리며 멈춘다.
# - 나중에 세면 그런 변경이 행 수에만 영향을 준다. 백업은 온전하고 restore-check.sh가 다르다고 알린다.
# 덤프는 표준출력으로, 행 수는 "kg-count:"를 붙여 표준오류로 받는다. 행 수를 못 세어도 덤프가 끝났으면 성공으로 끝낸다.
dump_script() {
    cat <<'SQL'
DO $$ BEGIN
    PERFORM set_config(name, '0', false) FROM pg_settings
    WHERE name IN ('idle_in_transaction_session_timeout', 'transaction_timeout');
END $$;
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT pg_export_snapshot() AS snapshot \gset
\setenv KG_SNAPSHOT :snapshot
\! pg_dump -Fc --schema=public --no-password --snapshot="$KG_SNAPSHOT" </dev/null && touch /tmp/kg-dumped
\o /tmp/kg-counts
SQL
    cat "$KG_DEPLOY_DIR/lib/table-counts.sql"
    cat <<'SQL'
\o
\! sed 's/^/kg-count:/' /tmp/kg-counts >&2
SQL
}
dump_script |
    kg_pg_docker "$image" sh -c 'psql -X -q -At --no-password -v ON_ERROR_STOP=1; test -e /tmp/kg-dumped' 2>&1 >"$tmp" |
    while IFS= read -r line; do
        if [[ "$line" == kg-count:* ]]; then printf '%s\n' "${line#kg-count:}" >&3; else printf '%s\n' "$line" >&2; fi
    done 3>"$counts_tmp" || kg_die "pg_dump 실패"
[[ -s "$tmp" ]] || kg_die "백업 파일이 비어 있습니다"
# 아카이브 목차를 읽어 손상 여부를 확인한다
kg_pg_docker "$image" pg_restore --list <"$tmp" >/dev/null || kg_die "백업 파일 검증(pg_restore --list) 실패"
files=("$out")
if [[ -s "$counts_tmp" ]]; then
    mv "$counts_tmp" "$counts"
    files+=("$counts")
fi
mv "$tmp" "$out"
rm -f "$counts_tmp"
trap - EXIT
kg_log "백업 저장: $out ($(wc -c <"$out" | tr -d ' ') bytes)"

# 로컬 보관 기간 정리 (이 스크립트가 만든 이름만 대상)
find "$backup_dir" -maxdepth 1 -type f \( -name 'knowgate-*.dump' -o -name 'knowgate-*.counts' \) -mtime +"$retention_days" -print -delete |
    while IFS= read -r old; do kg_log "보관 기간 경과 삭제: $old"; done

# gcloud 실행 파일 찾기: KNOWGATE_GCLOUD → PATH → 흔한 설치 경로
# (GCE Ubuntu 이미지는 snap으로 /snap/bin/gcloud에 설치하는데, cron 기본 PATH에는 /snap/bin이 없다)
find_gcloud() {
    local c
    if [[ -n "${KNOWGATE_GCLOUD:-}" ]]; then
        [[ -x "$KNOWGATE_GCLOUD" ]] || return 1
        echo "$KNOWGATE_GCLOUD"
        return 0
    fi
    if c="$(command -v gcloud 2>/dev/null)" && [[ -n "$c" ]]; then
        echo "$c"
        return 0
    fi
    for c in /snap/bin/gcloud /usr/lib/google-cloud-sdk/bin/gcloud /usr/local/bin/gcloud /opt/google-cloud-sdk/bin/gcloud; do
        if [[ -x "$c" ]]; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

# 선택: GCS 업로드 (버킷 수명 주기 규칙으로 원격 보관 기간을 따로 정한다)
# 버킷을 지정했으면 업로드는 필수로 본다. 실패하면 로그에 ERROR를 남기고 0이 아닌 값으로 끝난다.
# (README cron 예시는 출력을 로그 파일로 보내므로 cron 메일은 가지 않는다. 알림은 README 10장의 실패 알림 방법을 쓴다)
if [[ -n "${KNOWGATE_BACKUP_GCS_BUCKET:-}" ]]; then
    if ! gcloud_bin="$(find_gcloud)"; then
        if [[ -n "${KNOWGATE_GCLOUD:-}" ]]; then
            kg_die "KNOWGATE_GCLOUD=$KNOWGATE_GCLOUD 가 실행 파일이 아니라 GCS 업로드를 못 했습니다(로컬 백업은 저장됨: $out)"
        fi
        kg_die "KNOWGATE_BACKUP_GCS_BUCKET이 있지만 gcloud를 찾지 못해 GCS 업로드를 못 했습니다(로컬 백업은 저장됨: $out). cron 파일의 PATH에 /snap/bin을 넣거나 KNOWGATE_GCLOUD로 경로를 지정하세요"
    fi
    dest="gs://${KNOWGATE_BACKUP_GCS_BUCKET#gs://}"
    dest="${dest%/}/"
    "$gcloud_bin" storage cp --quiet "${files[@]}" "$dest" || kg_die "GCS 업로드 실패: $dest (로컬 백업은 저장됨: $out)"
    kg_log "GCS 업로드 완료: $dest$(basename "$out")"
fi

[[ ${#files[@]} -eq 2 ]] || kg_die "백업은 저장했지만 표별 행 수를 적지 못했습니다: $out (복원 점검은 --without-counts로만 할 수 있음)"
kg_log "백업 완료"
