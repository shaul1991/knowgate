#!/usr/bin/env bash
# 서버용 docker compose 얇은 래퍼.
# deploy/.env.server를 api 컨테이너 환경(env_file)과 compose 보간(caddy의 KNOWGATE_DOMAIN)에 함께 쓰므로
# 매번 --env-file과 -f를 붙여야 한다. 이 래퍼가 그 두 인자를 고정한다.
#   예) deploy/compose.sh up -d --build
#       deploy/compose.sh ps
#       deploy/compose.sh logs -f api
set -euo pipefail

deploy_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
env_file="$deploy_dir/.env.server"
if [[ ! -f "$env_file" ]]; then
    echo "ERROR: $env_file 이 없습니다. deploy/env.server.example을 복사해 작성하세요." >&2
    exit 2
fi
exec docker compose --env-file "$env_file" -f "$deploy_dir/docker-compose.server.yml" "$@"
