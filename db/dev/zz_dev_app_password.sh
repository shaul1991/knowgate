#!/usr/bin/env bash
# [로컬 개발 전용] 새 DB 초기화의 마지막 단계에서 knowgate_app 롤 비밀번호를 설정한다.
#
# - 001_init.sql은 공개 저장소에 비밀번호를 두지 않도록 앱 롤을 비밀번호 없이 만든다.
#   로컬 docker compose에서는 이 스크립트가 KNOWGATE_APP_DB_PASSWORD 값을 비밀번호로 넣는다.
# - 루트 docker-compose.yml이 /docker-entrypoint-initdb.d/zz_dev_app_password.sh로 단일 파일 마운트하며,
#   pgdata 볼륨이 비어 있을 때(최초 초기화)만 실행된다. 기존 볼륨의 비밀번호는 바꾸지 않는다.
# - 서버(Supabase)에서는 쓰지 않는다. 서버 비밀번호는 deploy/apply-migrations.sh가 설정한다.
# - 값은 psql \getenv로 읽어 명령줄 인자에 남기지 않는다.
#
# 이미지 진입점은 실행 권한이 있으면 실행하고 없으면 source 하므로, 어느 쪽이든 진입점 셸 옵션을
# 바꾸지 않도록 본문을 서브셸에서 실행한다. 실패하면 0이 아닌 값으로 끝나 초기화가 중단된다.
(
    set -euo pipefail
    if [[ -z "${KNOWGATE_APP_DB_PASSWORD:-}" ]]; then
        echo "ERROR: KNOWGATE_APP_DB_PASSWORD가 비어 있습니다(docker-compose.yml의 postgres environment 확인)" >&2
        exit 1
    fi
    echo "knowgate-dev: knowgate_app 비밀번호 설정"
    psql -v ON_ERROR_STOP=1 --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv kg_app_password KNOWGATE_APP_DB_PASSWORD
ALTER ROLE knowgate_app WITH LOGIN PASSWORD :'kg_app_password';
SQL
)
