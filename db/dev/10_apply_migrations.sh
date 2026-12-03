#!/usr/bin/env bash
# [로컬 개발 전용] postgres 컨테이너의 새 DB 초기화 때 db/migrations/*.sql을 이름 순서대로 적용한다.
#
# 루트 docker-compose.yml이 /docker-entrypoint-initdb.d/10_apply_migrations.sh로 단일 파일 마운트한다.
# 마이그레이션 디렉터리를 /docker-entrypoint-initdb.d 자체에 읽기 전용으로 마운트하면 그 안에
# zz_dev_app_password.sh를 추가로 마운트할 수 없으므로(마운트 지점 생성 불가), 마이그레이션은
# /knowgate/migrations에 따로 마운트하고 이 스크립트가 적용한다.
#
# 이미지 진입점은 실행 권한이 있으면 실행하고 없으면 source 하므로, 어느 쪽이든 진입점 셸 옵션을
# 바꾸지 않도록 본문을 서브셸에서 실행한다. 실패하면 0이 아닌 값으로 끝나 초기화가 중단된다.
(
    set -euo pipefail
    shopt -s nullglob
    files=(/knowgate/migrations/*.sql)
    if [[ ${#files[@]} -eq 0 ]]; then
        echo "ERROR: /knowgate/migrations/*.sql 이 없습니다(docker-compose.yml 마운트 확인)" >&2
        exit 1
    fi
    for f in "${files[@]}"; do
        echo "knowgate-dev: 마이그레이션 적용 $(basename "$f")"
        psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f "$f"
    done
)
