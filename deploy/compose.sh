#!/usr/bin/env bash
# 서버용 docker compose 얇은 래퍼.
# 환경 파일을 api 컨테이너 환경(env_file)과 compose 보간에 함께 쓰므로 매번 --env-file과 -f를 붙여야 한다.
# 이 래퍼가 있는 환경 파일을 보고 그 두 인자를 고정한다.
#   deploy/.env.server   → docker-compose.server.yml
#   deploy/.env.selfhost → docker-compose.selfhost.yml (.env.server가 없을 때만)
#   예) deploy/compose.sh up -d --build
#       deploy/compose.sh ps
#       deploy/compose.sh logs -f api
set -euo pipefail

deploy_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for kind in server selfhost; do
    env_file="$deploy_dir/.env.$kind"
    if [[ -f "$env_file" ]]; then
        exec docker compose --env-file "$env_file" -f "$deploy_dir/docker-compose.$kind.yml" "$@"
    fi
done
echo "ERROR: $deploy_dir 에 환경 파일이 없습니다. env.server.example을 .env.server로, 자체 호스팅이면 env.selfhost.example을 .env.selfhost로 복사해 작성하세요." >&2
exit 2
