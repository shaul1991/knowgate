# KnowGate 서버 배포 가이드 (GCP VM + Supabase)

팀 파일럿용 중앙 서버 구성입니다. 팀원은 회사 메일로 로그인해 받은 개인 토큰(또는 운영자가 만든 고정 토큰)으로 HTTPS MCP(`https://<도메인>/mcp`)에 접속하고, DB는 Supabase(PostgreSQL + pgvector)를 씁니다.

```text
팀원 Claude Code·Codex·agy ──HTTPS(Bearer 토큰)──▶ GCP VM ─ caddy(80·443, 자동 TLS)
                                                          └─ api(외부 포트 없음, api:8000)
                                                                │ TLS verify-full, knowgate_app 롤
                                                                ▼
                                                  Supabase session 풀러(5432) → PostgreSQL(Forced RLS)
```

- 이 문서의 `<...>`는 자리표시자입니다. 실제 비밀값·회사 도메인은 저장소에 쓰지 않습니다.
- 콘솔 메뉴 이름과 요금·한도는 바뀔 수 있습니다. 자원을 만들기 직전에 공식 문서와 대시보드에서 다시 확인하세요.

## 이 디렉터리의 파일

| 파일 | 용도 |
| --- | --- |
| `docker-compose.server.yml` | 서버용 compose. `api`(Dockerfile 빌드)와 `caddy`(공식 `caddy:2`) |
| `compose.sh` | `docker compose`에 `--env-file`과 `-f`를 붙이는 래퍼. `deploy/.env.server`가 있으면 `docker-compose.server.yml`, 없고 `deploy/.env.selfhost`가 있으면 `docker-compose.selfhost.yml`을 쓴다. 그래서 이 문서의 `deploy/compose.sh` 명령은 두 구성에서 같다(`caddy`는 서버용에만 있다) |
| `Caddyfile` | `{$KNOWGATE_DOMAIN}` 자동 TLS, `reverse_proxy api:8000`, 타임아웃·보안 헤더 |
| `env.server.example` | 서버 환경 변수 예시. `deploy/.env.server`로 복사해 채운다(git 무시) |
| `docker-compose.selfhost.yml`, `env.selfhost.example` | 자체 호스팅용 compose(KnowGate와 PostgreSQL을 한 서버에)와 환경 변수 예시. 실행 방법은 compose 파일 머리말, 복구는 [자체 호스팅 복구](#자체-호스팅-복구) |
| `apply-migrations.sh` | `db/migrations/*.sql` 적용 + `knowgate_app` 비밀번호 설정 + 앱 롤 확인 |
| `backup.sh` | `pg_dump -Fc` 일일 백업, 보관 기간 정리, 선택적 GCS 업로드 |
| `pg-client.sh` | 관리자 접속으로 psql·pg_dump·pg_restore 실행(점검·복원용) |
| `lib/` | 스크립트 공용 함수(`pg-docker.sh`)와 마이그레이션 파일 사전 검사(`check-migration.awk`) |
| `certs/` | Supabase CA 인증서 `supabase-ca.crt`를 두는 곳(git 무시) |

스크립트는 로컬에 psql·pg_dump가 없어도 되도록 도커 이미지(`postgres:*-alpine`)의 클라이언트를 쓰고, 접속 URL을 libpq 환경변수로 풀어 넘깁니다. 그래서 비밀번호가 명령줄 인자(`ps`)나 스크립트 출력에 남지 않습니다.

## 관련 문서

- [AI-Native 실행 기반 운영 가이드](../docs/ai-native-operations-guide.md): 실행 러너(`EXECUTION_MODE`)와 rustsso NHI 읽기 경로(`AGENT_NHI_READ_ENABLED`)의 설정, `038_task_execution.sql` 배포, 단계적 활성화, 긴급 정지와 롤백, 자가회복(`KNOWGATE_HEALING_MODE`, `knowgate heal`)의 정기 실행과 대응. 모두 기본 꺼짐이라 이 문서의 절차만으로 배포하면 켜지지 않습니다.

## 1. Supabase 준비

1. **회사 조직**에서 새 프로젝트를 만듭니다(개인 조직이 아님).
2. 리전은 **Northeast Asia (Seoul) `ap-northeast-2`를 직접 지정**합니다. 생성 후에는 바꿀 수 없습니다.
3. DB 비밀번호는 생성기로 만든 강한 값을 쓰고 회사 비밀번호 관리자에 보관합니다. 이 값은 관리자(`postgres`) 비밀번호이며 서버의 앱 설정에는 넣지 않습니다.
4. **Data API를 끕니다**(프로젝트 생성 화면의 옵션 또는 프로젝트 설정의 Data API 항목). KnowGate는 REST Data API를 쓰지 않으며, 켜 두면 `public` 스키마 테이블이 `anon`·`authenticated` 권한으로 노출될 수 있습니다.
5. Database 설정의 SSL 항목에서 **Enforce SSL on incoming connections**를 켭니다.
6. 같은 화면에서 **CA 인증서를 내려받아** 서버의 `deploy/certs/supabase-ca.crt`로 둡니다(4장).
7. 상단 **Connect**에서 **Session pooler**(IPv4, 포트 5432) 접속 문자열을 확인합니다. 직접 연결(`db.<ref>.supabase.co`)은 IPv6 전용이라 GCP VM에서 쓰지 않습니다.
   - 관리자(마이그레이션·백업): `postgresql://postgres.<project-ref>:<관리자-비밀번호>@aws-<N>-ap-northeast-2.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/certs/supabase-ca.crt`
   - 앱(api 컨테이너): 사용자만 `knowgate_app.<project-ref>`로 바꾸고 비밀번호는 앱 롤 비밀번호(5장)
   - `sslrootcert=/certs/...`는 컨테이너 안 경로이며 `deploy/certs/...` 파일을 가리킵니다.
8. 무료 플랜 주의: 자동 백업이 없고(10장), 1주 비활성 시 일시 정지되며, DB 용량 500MB입니다(11장).

## 2. GCP 서버

서울 리전 `asia-northeast3`, `e2-small`(2 vCPU 공유, 2GB), Ubuntu 24.04 LTS로 시작합니다. 아래는 `gcloud` 예시이며 콘솔에서 같은 설정으로 만들어도 됩니다.

```bash
PROJECT=<gcp-프로젝트-ID>; ZONE=asia-northeast3-a; REGION=asia-northeast3
gcloud config set project "$PROJECT"

# 고정 외부 IP
gcloud compute addresses create knowgate-ip --region="$REGION"

# 백업 업로드용 서비스 계정(선택, 10장의 GCS 업로드를 쓸 때)
gcloud iam service-accounts create knowgate-vm --display-name="KnowGate VM"

# VM (네트워크 태그 knowgate-web으로 방화벽 규칙을 붙인다)
gcloud compute instances create knowgate-1 \
  --zone="$ZONE" --machine-type=e2-small \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=20GB --address=knowgate-ip --tags=knowgate-web \
  --service-account="knowgate-vm@$PROJECT.iam.gserviceaccount.com" --scopes=cloud-platform

# 방화벽: 웹은 80·443만(80은 Let's Encrypt 인증서 발급·갱신과 HTTPS 리디렉트에 필요)
gcloud compute firewall-rules create knowgate-allow-web \
  --network=default --direction=INGRESS --allow=tcp:80,tcp:443 \
  --target-tags=knowgate-web --source-ranges=0.0.0.0/0
#   사무실 IP로만 제한하려면 --source-ranges=<사무실-CIDR>로 좁힌다(그래도 80은 인증서 갱신에 필요)

# SSH: IAP 터널 대역만 허용
gcloud compute firewall-rules create knowgate-allow-iap-ssh \
  --network=default --direction=INGRESS --allow=tcp:22 \
  --target-tags=knowgate-web --source-ranges=35.235.240.0/20
gcloud compute ssh knowgate-1 --zone="$ZONE" --tunnel-through-iap
```

- 기본 네트워크의 `default-allow-ssh`(0.0.0.0/0 → 22)와 `default-allow-rdp`는 지웁니다. 같은 네트워크의 다른 VM이 그 규칙에 의존하지 않는지 먼저 확인합니다.
  ```bash
  gcloud compute firewall-rules list --filter="network:default"
  gcloud compute firewall-rules delete default-allow-ssh default-allow-rdp
  ```
- IAP를 쓰지 않으면 SSH 키 접속만 허용하고 22번 소스 대역을 관리자 IP로 좁힙니다.
- 메모리가 부족하면 `e2-medium`(4GB)으로 올립니다(`gcloud compute instances set-machine-type`, VM 정지 필요).

## 3. DNS

쓸 도메인(예: `knowgate.<회사도메인>`)의 **A 레코드**를 고정 외부 IP로 지정합니다(TTL 300 정도).

```bash
gcloud compute addresses describe knowgate-ip --region=asia-northeast3 --format='value(address)'
dig +short knowgate.<회사도메인>    # 위 IP가 나와야 한다
```

Cloudflare 같은 프록시형 DNS를 쓰면 프록시를 끄고(DNS only) 시작해야 Caddy가 인증서를 직접 받습니다.

## 4. 서버 준비: Docker, 저장소, .env.server, 인증서

```bash
# Docker Engine + compose 플러그인 (docs.docker.com의 Ubuntu 공식 저장소 방식)
sudo apt-get update && sudo apt-get install -y ca-certificates curl git python3
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"    # 다시 로그인해야 적용. docker 그룹은 root와 같은 권한이다

# 저장소 (배포할 커밋·태그를 고정한다)
sudo install -d -o "$USER" -g "$USER" /opt/knowgate
git clone <knowgate-저장소-URL> /opt/knowgate
cd /opt/knowgate && git checkout <배포할-커밋-또는-태그>

# 서버 환경 파일 (소유자만 읽기)
cp deploy/env.server.example deploy/.env.server
chmod 600 deploy/.env.server
editor deploy/.env.server      # 모든 <...> 자리표시자를 채운다

# Supabase CA 인증서 (1장에서 내려받은 파일)
install -m 644 <내려받은-인증서-파일> deploy/certs/supabase-ca.crt
```

- 앱 롤 비밀번호는 `openssl rand -hex 24`로 만들고, `.env.server`의 `KNOWGATE_DATABASE_URL`에 넣습니다. 영숫자만 쓰면 URL 인코딩이 필요 없습니다.
- `docker compose config`·`deploy/compose.sh config`는 비밀값을 그대로 출력하므로 결과를 채팅·이슈에 붙이지 않습니다.

관리자 접속 정보는 저장소 밖의 root 전용 파일에 둡니다(백업 cron도 이 파일을 씁니다).

```bash
sudo install -d -m 700 /etc/knowgate
sudo install -m 600 /dev/null /etc/knowgate/admin.env
sudoedit /etc/knowgate/admin.env
```

```dotenv
# /etc/knowgate/admin.env  (KEY=VALUE 형식. 스크립트는 이 파일을 셸로 실행하지 않고 읽기만 한다)
KNOWGATE_ADMIN_DATABASE_URL='postgresql://postgres.<project-ref>:<관리자-비밀번호>@aws-<N>-ap-northeast-2.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/certs/supabase-ca.crt'
# 선택: 백업 GCS 업로드 (10장)
KNOWGATE_BACKUP_GCS_BUCKET=<백업-버킷>/knowgate
```

- `deploy/*.sh`의 `--env-file`로 준 파일 값은 셸에 이미 설정된 같은 이름의 환경변수보다 우선합니다(덮어쓰면 변수 이름만 `WARN`으로 알림). 셸에 다른 DB URL이 export되어 있어도 지정한 파일의 대상으로만 접속합니다. 파일에서는 `KNOWGATE_`로 시작하는 키만 읽습니다.

## 5. 마이그레이션 적용

`db/migrations/*.sql`을 이름 순서대로 적용하고, `knowgate_app`의 권한을 검사하고, 비밀번호를 설정한 뒤 앱 롤로 실제 로그인해 봅니다. `001_init.sql`은 공개 저장소에 비밀번호를 두지 않도록 앱 롤을 비밀번호 없이 만들기 때문에 이 단계가 필요합니다.

```bash
cd /opt/knowgate
# 앱 롤 비밀번호는 프롬프트로 두 번 입력한다(.env.server의 KNOWGATE_DATABASE_URL에 넣은 값과 같아야 함)
sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env
```

- 파일마다 한 트랜잭션(`psql --single-transaction`)으로 적용합니다. 중간에 실패하면 그 파일의 변경은 되돌리고 멈춥니다(앞선 파일은 적용된 상태). 그래서 마이그레이션 파일에는 `BEGIN`·`COMMIT`·`ROLLBACK` 같은 트랜잭션 제어문과 `CREATE INDEX CONCURRENTLY`, `VACUUM`, `CREATE DATABASE`처럼 트랜잭션 안에서 쓸 수 없는 문장, psql 메타 명령(`\connect` 등)을 넣지 않습니다(`DO` 블록·함수 본문 안의 `BEGIN … END`는 괜찮음). 스크립트가 적용 전에 모든 파일을 검사해(`deploy/lib/check-migration.awk`) 이런 문장이 하나라도 있으면 아무것도 적용하지 않고 실패합니다. 마이그레이션은 여러 번 적용해도 안전하게(멱등) 작성하는 것이 전제입니다.
- `db/migrations/*.sql`을 파일 이름 순서로 모두 적용하므로 `003_...sql`처럼 새 파일을 추가하면 다음 실행에서 자동으로 적용됩니다. 번호는 세 자리로 맞춥니다(이름 정렬이 곧 적용 순서).
- 권한 검사는 관리자 접속으로 항상 실행합니다. `knowgate_app`이 superuser·BYPASSRLS이거나, 그런 롤의 멤버(`SET ROLE`로 RLS 우회 가능)이면 실패로 끝납니다.
- 비밀번호는 로컬에서 SCRAM-SHA-256 검증값으로 바꿔 보내므로 평문이 서버 문장 로그에도 남지 않습니다(`python3` 필요).
- 앱 롤 로그인은 풀러 반영 지연을 고려해 5·10·20초 간격으로 최대 4번 시도하고, 끝내 실패하면 0이 아닌 값으로 끝납니다. 이때 마이그레이션·비밀번호 설정은 이미 끝난 상태이므로, 잠시 뒤 바꾸는 것 없이 확인만 다시 합니다. `--check-only`는 입력한 비밀번호가 틀렸을 때 인증 실패를 반복하지 않도록 기본 1번만 시도합니다(같은 서버 IP에서 인증 실패가 반복되면 풀러가 그 IP를 잠시 막아 운영 앱 접속까지 막힐 수 있음. 횟수는 `KNOWGATE_APP_LOGIN_ATTEMPTS`로 조정).
  ```bash
  sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env --check-only   # 비밀번호를 한 번 입력
  ```
  로그인 사용자명은 관리자 사용자명에 점(`.`)이 있으면 첫 점 뒤의 나머지 전체를 풀러의 ref로 보고 `knowgate_app.<ref>`로 정합니다(예: `postgres.<ref>` → `knowgate_app.<ref>`). 점이 없으면 `knowgate_app`입니다. 일반 PostgreSQL에서 관리자 이름에 점이 들어 있거나 규칙과 다른 이름을 쓰면 `KNOWGATE_APP_DB_USER`로 지정합니다.
- 새 마이그레이션 파일이 추가된 버전으로 올릴 때는 다시 실행합니다. 비밀번호를 바꾸지 않으려면 `--skip-app-password`를 붙입니다(권한 검사는 실행).
- `003_auth.sql`은 이메일 로그인용 테이블(`auth_login_codes`·`auth_api_tokens`·`auth_rate_events`)을 만듭니다. 이메일 로그인을 쓰지 않아도 적용해 둡니다. 이 마이그레이션이 없는 버전에서 올릴 때는 **api를 새 코드로 기동하기 전에** 이 단계를 먼저 실행합니다.

적용 후 점검(Data API 롤의 KnowGate 테이블 권한 회수 확인, 0행이어야 함). `service_role`은 BYPASSRLS라 권한이 남으면 Forced RLS와 무관하게 모든 행을 읽으므로 함께 봅니다. `has_table_privilege`는 PUBLIC·롤 상속으로 받은 권한까지 셉니다.

```bash
sudo deploy/pg-client.sh --env-file /etc/knowgate/admin.env psql -c \
  "select r.rolname, c.relname, p.priv
   from pg_class c
   join pg_namespace n on n.oid = c.relnamespace and n.nspname = 'public'
   join pg_roles r on r.rolname in ('anon', 'authenticated', 'service_role')
   cross join (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(priv)
   where c.relkind in ('r', 'p', 'v', 'm')
     and has_table_privilege(r.oid, c.oid, p.priv)
   order by 1, 2, 3"
```

## 6. 기동과 확인

```bash
cd /opt/knowgate
deploy/compose.sh up -d --build
deploy/compose.sh ps                 # api가 healthy, caddy가 running
deploy/compose.sh logs -f caddy      # "certificate obtained successfully" 확인 후 Ctrl-C

curl -fsS https://<도메인>/health   # 서버 모드는 {"status":"ok"}만 돌려준다(구성 정보 비공개)
# 토큰 없이 /mcp를 부르면 401이어야 한다(본문 형식이 틀려도 인증 실패가 먼저다)
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://<도메인>/mcp \
  -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# 이메일 로그인을 켰다면 로그인 페이지가 200이어야 한다(끄면 404)
curl -s -o /dev/null -w '%{http_code}\n' https://<도메인>/login
```

- `docker-compose.server.yml`은 `KNOWGATE_DEPLOYMENT=server`, `KNOWGATE_AUTH_MODE=token`, `KNOWGATE_STORAGE_BACKEND=postgres`를 고정합니다. `.env.server`에 다른 값을 써도 무시됩니다.
- 컨테이너 권한: api는 권한 없는 사용자(uid 10001)·읽기 전용 루트 파일시스템(`/tmp`만 메모리 tmpfs)·권한(capability) 전부 제거로, caddy는 80·443 바인딩 권한(`NET_BIND_SERVICE`)만 남기고 실행합니다. 둘 다 `no-new-privileges`와 메모리·프로세스 수 상한(api 768MB·256개, caddy 256MB·128개)이 있습니다. 메모리가 더 큰 서버에서 큰 문서를 많이 올리면 `mem_limit`을 늘립니다.
- api는 외부 포트가 없습니다. 서버 안에서 직접 확인하려면 `deploy/compose.sh exec api python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').read().decode())"`.
- 코드 업데이트: `git fetch && git checkout <새-커밋>` → (새 마이그레이션이 있으면 5장) → `deploy/compose.sh up -d --build`.

## 7. 팀원 토큰 발급·회수

서버는 토큰에 묶인 `user_id`·`roles`·`tenant_id`만 신뢰합니다. 토큰을 받는 방법은 두 가지이며 함께 켤 수 있습니다.

### 7-1. 이메일 로그인 (팀 사용 권장)

`.env.server`의 '이메일 로그인' 절(허용 도메인·공개 주소·pepper·SMTP)을 채우고 `deploy/compose.sh up -d api`로 반영합니다. 이때 `KNOWGATE_API_TOKENS`는 비워 둘 수 있습니다.

1. 팀원이 브라우저로 `https://<도메인>/login`을 열고 회사 메일 주소를 입력합니다.
2. 메일로 받은 6자리 코드를 입력하면 개인 토큰이 **한 번만** 화면에 표시됩니다. 바로 8장대로 클라이언트에 등록합니다.
   - 같은 화면의 '내 토큰'에서 본인 메일의 토큰 목록을 보고 하나씩 또는 전부 회수할 수 있습니다. 코드 입력 뒤 '토큰 관리만'을 누르면 새 토큰 없이 관리만 합니다. 이 관리 권한은 서버에 저장하지 않는 서명 값으로, 인증 뒤 15분 동안만 유효하고 MCP·API 호출에는 쓸 수 없습니다.
3. 토큰의 신원은 `user_id`=메일 주소, `tenant_id`=`KNOWGATE_DEFAULT_TENANT`, 역할=`KNOWGATE_AUTH_TOKEN_ROLES`(비면 `KNOWGATE_DEFAULT_ROLES`), 유효 기간=`KNOWGATE_AUTH_TOKEN_TTL_DAYS`입니다. 만료되면 다시 로그인합니다. 역할·테넌트는 발급할 때 토큰에 기록되므로 설정을 바꾸면 그 뒤 발급한 토큰부터 적용됩니다(기존 토큰은 회수 후 재로그인).

- 서버는 코드와 토큰 원문을 저장하지 않고 pepper로 만든 해시만 저장합니다. pepper를 바꾸면 발급한 토큰이 모두 무효가 됩니다.
- 코드 요청 응답은 주소가 허용 도메인인지와 관계없이 같습니다(가입 여부 노출 방지). 허용 도메인 밖이면 메일이 가지 않습니다.
- 남용 방지 한도(이메일·IP별 코드 요청, IP별·전체 코드 확인 실패, 전체 코드 발송)를 넘으면 한 시간 동안 새 코드 요청·확인이 거부됩니다. **전체 한도는 공격자가 다 써 버리면 정상 사용자도 그 시간 동안 로그인할 수 없다**는 뜻이므로, 이미 받은 토큰은 계속 쓸 수 있다는 점과 함께 팀에 안내합니다. 급하면 아래 `tokens issue`로 발급합니다.
- IP별 한도는 api 컨테이너의 `FORWARDED_ALLOW_IPS`(compose가 caddy 네트워크 대역으로 고정)를 기준으로 실제 클라이언트 IP에 걸립니다. 다른 프록시 구성에서는 그 프록시 주소를 지정해야 하며, server 모드에서 이메일 로그인을 켜고 이 값이 없으면 기동을 거부합니다.
- 이메일 토큰 역할에는 `sec_admin`(관리 API 권한)을 넣을 수 없습니다. 관리 API가 필요하면 7-2의 고정 토큰을 관리자에게만 줍니다.

운영자용 명령(api 이미지의 CLI가 `.env.server`의 DB로 직접 접속):

```bash
cd /opt/knowgate
# 발급 목록(토큰 원문은 표시되지 않음)
deploy/compose.sh run --rm --no-deps -T api knowgate tokens list
# 회수: 한 사람의 토큰 전부 또는 토큰 ID 하나
deploy/compose.sh run --rm --no-deps -T api knowgate tokens revoke --email <메일-주소>
deploy/compose.sh run --rm --no-deps -T api knowgate tokens revoke --id <토큰-ID>
# 비상·초기 발급(메일을 받을 수 없을 때). 토큰이 이번 출력에 한 번만 나오므로 터미널 기록에 남지 않게 다룬다
deploy/compose.sh run --rm --no-deps -T api knowgate tokens issue --email <메일-주소>
```

회수는 즉시 반영됩니다(api 재기동 불필요).

### 사용자 분류 태그와 동료 공유

사용자 태그는 `dev`, `design`, `manager`, `admin` 같은 분류 메타데이터입니다. `admin` 태그에도 관리자 권한이 없으며, 기존 토큰 `roles`·개발자 접근 정책·문서 ACL·검색 RLS·로그인 경로는 바뀌지 않습니다. 태그를 MCP 응답이나 외부 LLM 입력에 전달하지 않습니다. 동료에게는 이 서버의 `/login` 주소와 8장의 연결 방법을 안내하고, 각자 회사 메일로 본인 토큰을 발급받도록 합니다. 태그를 등록하거나 공용 토큰을 나누어 쓰는 방식으로 로그인을 대신하지 않습니다.

`004_user_tags.sql`을 001~003 다음에 적용한 서버에서 운영자가 CLI로 관리합니다(적용은 별도 운영 작업). 기존 migration을 수정하거나 태그에 맞춰 ACL·토큰 역할을 바꾸지 않습니다. 앱 이미지와 인스턴스 프로필은 개인·회사에서 동일한 코드를 사용합니다.

```bash
deploy/compose.sh run --rm --no-deps -T api knowgate user-tags set --email alice@example.com --tags dev,design
deploy/compose.sh run --rm --no-deps -T api knowgate user-tags list --email alice@example.com --json
deploy/compose.sh run --rm --no-deps -T api knowgate user-tags list --tag dev --json
deploy/compose.sh run --rm --no-deps -T api knowgate user-tags clear --email alice@example.com
```

`set`은 태그 전체를 원자적으로 교체하고 `clear`는 전체 삭제하며, 재실행은 멱등입니다. 이메일·slug는 공백 제거와 소문자화, 태그 중복 제거를 거칩니다(태그당 1~63자, 최대 32개, 빈 CSV 항목 거부). `list`는 이메일 또는 태그 하나로 조회하며 이메일 오름차순 기본 100명입니다. `--limit`(최대 1000)과 `--after-email <마지막-이메일>`로 이어서 조회합니다. tenant는 컨테이너 프로필의 `KNOWGATE_DEFAULT_TENANT`만 신뢰하고 모든 SQL에 필터를 적용합니다. 회사 모드의 이메일은 기존 허용 도메인 정책으로 검증합니다. 앱 롤에는 SELECT·INSERT·DELETE만 허용하고, PUBLIC·Supabase Data API 롤은 접근할 수 없습니다. 태그 목록도 운영용 분류 정보이므로 필요한 사람에게만 공유합니다.

### 7-2. 고정 토큰

```bash
openssl rand -hex 32     # 팀원 1명당 1개
```

1. `deploy/.env.server`의 `KNOWGATE_API_TOKENS` JSON(한 줄, 작은따옴표로 감쌈)에 항목을 추가합니다.
   ```text
   KNOWGATE_API_TOKENS='{"<기존-토큰>":{...},"<새-토큰>":{"user_id":"<팀원-ID>","roles":["dev_general"],"tenant_id":"<테넌트-ID>"}}'
   ```
   `tenant_id`는 `KNOWGATE_DEFAULT_TENANT`와 같아야 하고, `sec_admin` 역할은 관리자에게만 줍니다.
2. 적용 전에 JSON을 검사합니다(토큰 값은 출력하지 않음, 실행 중인 api는 건드리지 않음).
   ```bash
   deploy/compose.sh run --rm --no-deps -T api python -c "import json,os; d=json.loads(os.environ['KNOWGATE_API_TOKENS']); [print(v['user_id'], v.get('roles'), v.get('tenant_id')) for v in d.values()]"
   ```
3. 반영: `deploy/compose.sh up -d api`. **`restart`는 env 파일을 다시 읽지 않으므로** `up -d`로 컨테이너를 다시 만듭니다.
4. 토큰은 비밀번호 관리자의 1:1 공유처럼 안전한 경로로 전달합니다. 채팅방·메일 본문에 붙이지 않습니다.

회수: 해당 항목을 지우고 `deploy/compose.sh up -d api`. 유출이 의심되면 즉시 회수하고 새 토큰을 발급합니다.

## 8. 클라이언트 연결

토큰은 아래 방식에 따라 **클라이언트 설정 파일에 평문으로 저장**됩니다(Claude Code는 `~/.claude.json`, agy는 자체 설정 파일). 개인 장비에서만 쓰고, 설정 파일을 저장소·백업 공유 폴더에 올리지 않습니다. 토큰 원문을 명령줄에 쓰지 않고 `read -rs`로 셸 변수에 받아 쓰면 화면과 셸 기록에 남지 않습니다(`/login` 화면의 예시도 같은 방식).

```bash
# 1. 토큰을 셸 변수로 받기: 실행 후 토큰을 붙여넣고 Enter(화면에 표시되지 않음)
read -rs KNOWGATE_TOKEN && export KNOWGATE_TOKEN

# Claude Code (사용자 범위 -s user, 토큰이 ~/.claude.json에 평문 저장됨). 같은 이름이 있으면 먼저 claude mcp remove knowgate-company -s user
claude mcp add --transport http -s user knowgate-company https://<도메인>/mcp --header "Authorization: Bearer $KNOWGATE_TOKEN"

# Codex (설정에는 환경변수 이름만 저장, 실행할 때마다 KNOWGATE_TOKEN에서 읽음 — Codex를 여는 셸에 이 변수가 있어야 한다)
codex mcp add knowgate-company --url https://<도메인>/mcp --bearer-token-env-var KNOWGATE_TOKEN

# agy (토큰이 agy 설정 파일에 평문 저장됨)
agy mcp add --type http --header "Authorization: Bearer $KNOWGATE_TOKEN" knowgate-company https://<도메인>/mcp
```

연결 확인: `claude mcp list`, `codex mcp list`처럼 각 클라이언트의 목록 명령으로 연결 상태를 보고, `list_knowgate_documents` 도구를 한 번 호출해 봅니다. 워크스페이스가 여러 개면 질문할 때 워크스페이스를 명시하도록 팀원에게 안내합니다.

## 9. 문서 동기화

문서 저장소는 서버에 **읽기 전용**으로 받습니다(예: GitHub 읽기 전용 Deploy key). 동기화는 api 이미지의 `knowgate sync`를 일회성 컨테이너로 실행하며, 문서 폴더는 읽기 전용으로 마운트합니다.

```bash
# 읽기 전용 배포 키로 문서 저장소 받기
ssh-keygen -t ed25519 -f ~/.ssh/knowgate_docs -N '' -C knowgate-docs-readonly   # 공개키를 저장소 Deploy key(쓰기 권한 없음)로 등록
sudo install -d -o "$USER" -g "$USER" /srv/knowgate
GIT_SSH_COMMAND='ssh -i ~/.ssh/knowgate_docs -o IdentitiesOnly=yes' git clone <문서-저장소-SSH-URL> /srv/knowgate/docs
git -C /srv/knowgate/docs config core.sshCommand 'ssh -i ~/.ssh/knowgate_docs -o IdentitiesOnly=yes'

# 먼저 dry-run으로 생성·갱신·보관 예정 내역 확인
cd /opt/knowgate
deploy/compose.sh run --rm --no-deps -T -v /srv/knowgate/docs:/docs:ro api \
  knowgate sync /docs --tier company --workspace <워크스페이스-ID> --prune --dry-run
# 실제 동기화
deploy/compose.sh run --rm --no-deps -T -v /srv/knowgate/docs:/docs:ro api \
  knowgate sync /docs --tier company --workspace <워크스페이스-ID> --prune
```

- `--tier` 기본값은 `personal`(Fail-Closed)입니다. 팀 전체 공개 문서는 `company`, 역할 제한 문서는 `--tier group --roles <역할>`로 따로 동기화합니다.
- `--prune`은 같은 출처 경로(컨테이너 안 경로, 위 예시는 `/docs`)로 올린 문서만 보관 처리합니다. **같은 폴더는 항상 같은 마운트 경로로** 동기화하고, 폴더가 여러 개면 `/sources/<이름>`처럼 서로 다른 경로에 마운트합니다. `knowgate sync /sources/a /sources/b`처럼 한 번에 적으면 한 폴더가 실패해도 나머지는 이어서 동기화합니다.
- 폴더가 비었거나 사라진 문서가 10건과 20%를 모두 넘으면 보관하지 않고 0이 아닌 코드로 끝납니다. 직접 확인한 정리만 `--allow-mass-archive`를 붙여 한 번 실행하고, cron에는 넣지 않습니다.
- 형식 오류나 읽기 실패로 건너뛴 파일은 이전본을 유지하고 로그의 `ERROR` 줄에 파일 이름을 남깁니다(종료 코드 1). 읽지 못한 파일과 폴더는 이전본이 없어도 같습니다. 이전본이 없는 형식 오류 파일은 `skipped_` 줄에만 이름이 나오고 종료 코드를 바꾸지 않습니다.
- 바뀐 문서만 다시 임베딩하므로(Gemini 비용) 주기를 너무 짧게 잡을 필요는 없습니다.
- api 컨테이너는 권한 없는 사용자(uid 10001)로 실행되므로 문서 파일·폴더를 다른 사용자도 읽을 수 있어야 합니다(기본 `git clone`이면 문제없음).

cron 예시(`/etc/cron.d/knowgate-sync`, 매시 15분, 서버 사용자 `<배포-사용자>`):

```cron
15 * * * * <배포-사용자> cd /opt/knowgate && flock -n /tmp/knowgate-sync.lock sh -c 'git -C /srv/knowgate/docs pull --ff-only -q && deploy/compose.sh run --rm --no-deps -T -v /srv/knowgate/docs:/docs:ro api knowgate sync /docs --tier company --workspace <워크스페이스-ID> --prune' >>/var/log/knowgate/sync.log 2>&1
```

`sudo install -d -o <배포-사용자> /var/log/knowgate`로 로그 디렉터리를 먼저 만듭니다.

**대량 보관이 막혔을 때** — 먼저 원본 폴더의 경로, 마운트, 권한, 최근 커밋을 봅니다. 문서가 실수로 사라졌다면 원본만 복구합니다. 막힌 문서는 아직 활성이므로 되살릴 필요가 없습니다. 정리한 것이 맞을 때만 한 번 허용합니다.

```bash
# 1) 자동 동기화와 같은 잠금을 쥔 셸을 연다
flock /tmp/knowgate-sync.lock bash
# 2) 보관될 문서를 미리 본다. [archived] 줄이 모두 정리한 문서인지 확인한다
deploy/compose.sh run --rm --no-deps -T -v /srv/knowgate/docs:/docs:ro api knowgate sync /docs --tier company --workspace <워크스페이스-ID> --prune --allow-mass-archive --dry-run
# 3) 목록이 맞으면 --dry-run만 빼고 한 번 실행한다
deploy/compose.sh run --rm --no-deps -T -v /srv/knowgate/docs:/docs:ro api knowgate sync /docs --tier company --workspace <워크스페이스-ID> --prune --allow-mass-archive
# 4) 잠금을 푼다. 다음 자동 동기화부터는 다시 막는다
exit
```

**대량 보관 방지가 없는 이전 버전으로 되돌리기 전에** — 자동 동기화를 먼저 끕니다. 막힌 상태로 되돌리면 이전 버전의 다음 `--prune` 동기화가 막아 둔 문서를 모두 보관합니다. 형식 오류 파일과 읽지 못한 폴더에서 유지하던 이전본도 보관됩니다.

1. 동기화 스크립트가 `knowgate rule-check sync-5min-change-detect`로 실행 여부를 정하면 `/status`에서 그 규칙을 먼저 끕니다.
2. 동기화를 부르는 cron 줄(위 예시는 `/etc/cron.d/knowgate-sync`)도 주석으로 바꿉니다. 이전 버전의 `rule-check`는 규칙을 조회하지 못하면 켜짐으로 답하므로 규칙만 끄면 동기화가 돌 수 있습니다. `knowgate sync` 자체는 규칙을 확인하지 않습니다.
3. 진행 중인 동기화가 끝난 것을 확인하고 되돌립니다.
4. 되돌린 뒤 읽지 못하는 파일의 권한부터 고칩니다. 이전 버전은 그런 파일에서 동기화가 중단됩니다. `--prune --dry-run`으로 보관 예정 문서를 확인하고 나서 cron과 규칙을 다시 켭니다.

**잘못 보관된 문서 되살리기** — 원본 폴더를 고치기 전에 자동 동기화부터 멈춥니다. 원본만 복구된 상태에서 cron이 먼저 돌면 문서를 새로 임베딩해 비용이 듭니다. 원본을 복구하지 않으면 다음 동기화가 다시 보관할 수 있습니다.

```bash
# 1) cron과 같은 잠금을 쥔 셸을 연다. 이 셸을 닫을 때까지 자동 동기화가 돌지 않는다
flock /tmp/knowgate-sync.lock bash
# 2) 이 셸에서 원본 폴더를 복구한 뒤 미리 본다. 폴더는 동기화할 때 쓴 컨테이너 안 경로, 시각은 시간대를 포함해 적는다
deploy/compose.sh run --rm --no-deps -T api knowgate restore-archived /docs --workspace <워크스페이스-ID> --since 2026-01-31T09:00+09:00 --until 2026-01-31T10:00+09:00
# 3) 목록을 확인하고 같은 명령에 --apply를 붙여 실행한다
deploy/compose.sh run --rm --no-deps -T api knowgate restore-archived /docs --workspace <워크스페이스-ID> --since 2026-01-31T09:00+09:00 --until 2026-01-31T10:00+09:00 --apply
# 4) 잠금을 푼다
exit
```

경로마다 가장 최근 보관본 하나만 되살리고, 활성본이 있는 경로는 건너뜁니다. 일부러 제외한 문서도 범위에 들면 함께 돌아오므로 목록을 확인합니다. 영구 삭제한 문서는 백업으로만 되살릴 수 있습니다.

## 10. 백업 (매일)

Supabase 무료 플랜에는 자동 백업·PITR이 없습니다. `deploy/backup.sh`가 public 스키마를 `pg_dump -Fc`로 `/var/backups/knowgate/knowgate-<UTC시각>.dump`에 저장하고(소유자 전용 권한), 목차를 읽어 파일을 검증하고 같은 순간의 표별 행 수를 `knowgate-<UTC시각>.counts`에 적은 뒤, 기본 14일이 지난 파일을 지웁니다. 매일 DB에 접속하므로 무료 플랜의 1주 비활성 일시 정지를 막는 역할도 합니다(정지 경고 메일은 계속 확인).

```bash
sudo deploy/backup.sh --env-file /etc/knowgate/admin.env    # 수동 1회 실행으로 확인
```

```cron
# /etc/cron.d/knowgate-backup  (서버 시간대 기준 — GCP 기본 UTC. 18:30 UTC = 03:30 KST)
# cron 기본 PATH(/usr/bin:/bin)에는 snap으로 설치된 gcloud(/snap/bin)가 없으므로 PATH를 적는다
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
30 18 * * * root /opt/knowgate/deploy/backup.sh --env-file /etc/knowgate/admin.env >>/var/log/knowgate-backup.log 2>&1
```

- 설정: `KNOWGATE_BACKUP_DIR`(기본 `/var/backups/knowgate`), `KNOWGATE_BACKUP_RETENTION_DAYS`(기본 14), `KNOWGATE_PG_CLIENT_IMAGE`(기본: 서버 메이저 버전에 맞춘 `postgres:<N>-alpine`).
- 서버 밖 보관: `KNOWGATE_BACKUP_GCS_BUCKET`이 있으면 업로드합니다. 버킷을 지정했는데 `gcloud`를 찾지 못하거나 업로드가 실패하면 스크립트가 0이 아닌 값으로 끝납니다(로컬 백업 파일은 남음). `gcloud`는 PATH, `/snap/bin`, `/usr/lib/google-cloud-sdk/bin` 순으로 찾고, 다른 곳에 있으면 `KNOWGATE_GCLOUD`에 경로를 적습니다. 버킷은 서울 리전·공개 차단으로 만들고 수명 주기 규칙으로 원격 보관 기간을 정합니다.
  ```bash
  gcloud storage buckets create gs://<백업-버킷> --location=asia-northeast3 --uniform-bucket-level-access --public-access-prevention
  gcloud storage buckets add-iam-policy-binding gs://<백업-버킷> \
    --member="serviceAccount:knowgate-vm@<gcp-프로젝트-ID>.iam.gserviceaccount.com" --role=roles/storage.objectCreator
  echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":30}}]}' > /tmp/lifecycle.json
  gcloud storage buckets update gs://<백업-버킷> --lifecycle-file=/tmp/lifecycle.json
  ```
- 실패 알림: 위 cron 예시는 출력을 로그 파일로 보내므로 cron 메일은 가지 않고, 실패(0이 아닌 종료코드)는 로그의 `ERROR` 줄로만 남습니다. 알림이 필요하면 cron 줄 끝에 `|| logger -t knowgate-backup -p user.err "backup failed"`를 붙여 시스템 로그(journal)에서 감시하거나, 쓰고 있는 모니터링·헬스체크 서비스에 성공 신호를 보내게 합니다. 수동 확인은 `sudo find /var/backups/knowgate -name 'knowgate-*.dump' -mtime -1`(최근 하루 안의 파일이 있어야 함)과 `sudo grep ERROR /var/log/knowgate-backup.log`로 합니다.

**복원 점검(최소 1회, 그 뒤 정기적으로)** — `deploy/restore-check.sh`가 백업을 일회용 PostgreSQL 컨테이너에 통째로 복원하고, `.counts` 파일과 표별 행 수를 비교하고, 앱 계정으로 표를 읽어 본 뒤 컨테이너를 지웁니다. 운영 DB에는 접속하지 않으며, DB 주소를 인자나 환경변수로 주면 멈춥니다.

```bash
sudo deploy/restore-check.sh                                                  # 가장 최근 백업
sudo deploy/restore-check.sh /var/backups/knowgate/knowgate-<UTC시각>.dump     # 특정 백업
sudo deploy/restore-check.sh --hold                                           # 확인 뒤 DB를 잠시 열어 둔다
```

- 하나라도 어긋나면 0이 아닌 값으로 끝나고 다른 표를 출력합니다. 백업하는 동안 표를 비우거나 구조를 바꿨다면 백업이 온전해도 다르다고 나올 수 있으니 다음 백업으로 다시 확인합니다. 걸린 시간도 출력하므로 적어 두면 실제 복구에 걸릴 시간을 가늠할 수 있습니다.
- 백업은 마이그레이션이 도는 시간을 피해 실행합니다. 표를 다시 쓰는 변경이 끝나기 전에 백업을 시작하면 `pg_dump`의 특성 때문에 그 표가 백업과 행 수 양쪽에서 비어 보일 수 있고, 이때는 점검도 통과합니다.
- 행 수가 맞아도 서비스가 뜬다는 뜻은 아닙니다. 첫 점검 때는 `--hold`로 실행하고, 출력된 `KNOWGATE_DATABASE_URL`로 KnowGate를 띄워 검색을 한 번 해 봅니다. Enter를 누르면 DB를 지웁니다.
- `.counts`가 없는 백업(이 기능 이전의 백업, 다른 스크립트로 만든 백업)은 `--without-counts`로 복원만 확인합니다. 이때는 백업에서 표나 행이 빠졌어도 알 수 없습니다. 다른 스크립트로 백업한다면 `pg_dump`와 같은 스냅샷에서 `deploy/lib/table-counts.sql`을 실행한 결과를 같은 이름의 `.counts`로 저장합니다.
- 복원본에는 원래 자료가 그대로 들어 있습니다. `kill -9`나 서버 재시작으로 스크립트가 정리하지 못했다면 `docker ps -a --filter name=knowgate-restore-check`로 찾아 `docker rm -f -v <이름>`으로 지웁니다.
- 백업한 서버와 같은 메이저 버전의 `pgvector/pgvector:pg<N>` 이미지를 씁니다. 다른 이미지는 `KNOWGATE_RESTORE_IMAGE`로 지정합니다.

**실제 복구** — 외부 PostgreSQL(Supabase 등)을 잃었을 때 새로 만든 빈 DB에 전체를 되살리는 절차입니다. `docker-compose.selfhost.yml`을 쓴다면 이 절 대신 [자체 호스팅 복구](#자체-호스팅-복구)를 따릅니다. 새 DB의 관리자 URL을 `/etc/knowgate/restore.env`(`KNOWGATE_ADMIN_DATABASE_URL=...`)에 따로 적습니다. 스크립트는 확인 질문 없이 바로 실행하므로 첫 명령의 출력으로 대상이 새 DB인지 확인합니다. `--env-file` 값이 셸의 환경변수보다 우선합니다. 백업과 `/etc/knowgate`는 root 전용 권한이라 root 셸에서 실행합니다.

```bash
sudo -i
cd /opt/knowgate
DUMP=/var/backups/knowgate/knowgate-<UTC시각>.dump
RESTORE_DB=<restore.env-URL의-DB이름>   # URL 끝의 /<DB이름>. Supabase는 보통 postgres
deploy/pg-client.sh --env-file /etc/knowgate/restore.env psql -c "select current_database(), version()" -c '\dt public.*'   # 새 DB이고 표가 없어야 함
# 백업에 들어 있지 않은 확장 기능과 앱 롤을 먼저 만든다
deploy/pg-client.sh --env-file /etc/knowgate/restore.env psql -v ON_ERROR_STOP=1 \
  -c "CREATE EXTENSION IF NOT EXISTS vector" -c "CREATE EXTENSION IF NOT EXISTS pgcrypto" -c "CREATE EXTENSION IF NOT EXISTS pg_trgm" \
  -c "CREATE ROLE knowgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
# 표, 자료, 색인, RLS 정책을 모두 복원한다. -n public은 이미 있는 public 스키마를 다시 만들지 않게 한다
deploy/pg-client.sh --env-file /etc/knowgate/restore.env pg_restore -n public --no-owner --no-privileges --exit-on-error -d "$RESTORE_DB" <"$DUMP"
# 앱 롤의 권한과 비밀번호를 설정한다. 이 단계 전에는 앱 계정이 표를 읽지 못한다
deploy/apply-migrations.sh --env-file /etc/knowgate/restore.env
exit
```

- 확장 기능은 원래 DB와 같은 스키마에 있어야 합니다. 백업이 `extensions.vector`를 가리키면(`pg-client.sh … pg_restore --schema-only -f - <"$DUMP" | grep -m1 'extensions\.'`) `CREATE EXTENSION … SCHEMA extensions`로 만듭니다.
- 발급 토큰(`auth_api_tokens`)도 복원되므로 팀원은 다시 로그인하지 않아도 됩니다. 새 서버의 pepper(`KNOWGATE_AUTH_PEPPER`)가 원래 서버와 같아야 토큰이 유효합니다.
- `pg-client.sh`로 `pg_restore`를 DB에 복원할 때는 `-d <DB이름>`을 반드시 주어야 하고, 그 값이 `--env-file` URL의 DB 이름과 다르면 접속하기 전에 거부합니다. `-d`를 빠뜨린 명령이 URL의 DB를 바로 바꾸거나, URL과 다른 DB(예: 옛 문서의 `-d postgres`)에 복원하는 실수를 막기 위해서입니다. 내용만 보려면 `-l`(목차)이나 `-f -`(SQL 출력)를 씁니다. 백업 전체를 복원할 때 대상 DB에 표가 있으면 시작하기 전에 멈춥니다. `--data-only`, `-t`처럼 일부만 고르거나 `--clean`을 주면 이 검사를 하지 않습니다.
- `pg-client.sh`는 `pg_dump`·`pg_restore` 이미지를 접속 대상 서버의 메이저 버전(`postgres:<N>-alpine`)으로 고릅니다. 새 버전 `pg_restore`는 옛 서버에 없는 설정(예: 17의 `transaction_timeout`)을 보내 `--exit-on-error`에서 바로 실패하기 때문입니다.
- 백업한 서버보다 낮은 메이저 버전의 DB에는 복원하지 않습니다(옛 `pg_restore`가 새 아카이브 형식을 읽지 못할 수 있음). 복원 대상은 운영과 같은 메이저 버전으로 만듭니다.

### 자체 호스팅 복구

`docker-compose.selfhost.yml`로 띄운 서버를 잃었을 때 백업, 이 저장소, 환경 파일로 새 서버에 되살리는 절차입니다. 위에서 아래로 한 셸에서 이어서 실행합니다. 원래 서버가 아직 돌고 있으면 먼저 멈춥니다. 둘이 함께 돌면 알림이 겹치고 자료가 갈라집니다.

**DB만 먼저 띄우고 복원한 뒤 전체를 띄웁니다.** 전체를 먼저 띄우면 `migrate`가 빈 표를 만듭니다. 표가 있는 DB에는 `pg-client.sh`가 복원을 시작하지 않고 멈춥니다.

#### 1) 준비물

- Docker와 compose, `git`, `python3`, `openssl`이 있는 서버(설치는 [4장](#4-서버-준비-docker-저장소-envserver-인증서)의 첫 부분). `docker` 명령을 쓸 수 있는 사용자로 진행합니다.
- 백업 `.dump`와 같은 이름의 `.counts`. DB 백업에는 환경 파일의 값이 들어 있지 않습니다.
- 원래 `deploy/.env.selfhost`. 없으면 아래 표를 보고 다시 만듭니다.

| 값 | 원래 값이 없으면 |
| --- | --- |
| `POSTGRES_PASSWORD`, `KNOWGATE_APP_DB_PASSWORD` | 새로 만든다(`openssl rand -hex 24`) |
| `KNOWGATE_API_TOKENS`의 토큰 | 새로 만든다. 모든 클라이언트의 토큰도 바꾼다 |
| `KNOWGATE_DEFAULT_TENANT`, `KNOWGATE_DEFAULT_WORKSPACE`, `KNOWGATE_DEFAULT_USER`와 토큰의 `user_id`, `tenant_id` | **원래와 같아야 문서가 보인다.** 5)에서 DB를 조회해 맞춘다 |
| `KNOWGATE_EMBED_PROVIDER`, `GEMINI_EMBED_MODEL`, `GEMINI_EMBED_DIM`, `GEMINI_EMBED_TASK_TYPES` | **원래와 같아야 검색된다.** 5)에서 확인한다. `GEMINI_API_KEY`는 새 키여도 되고 `GEMINI_CHAT_MODEL`은 지금 쓸 수 있는 모델이면 된다 |
| `KNOWGATE_AUTH_PEPPER` | 새로 만든다. 이메일 로그인으로 발급한 토큰이 모두 무효가 되어 다시 로그인한다 |
| `APPROVAL_TOKEN_PEPPER`(비어 있었으면 `KNOWGATE_AUTH_PEPPER`), `APPROVAL_PASSKEY_PIN` | 승인함을 쓸 때만 필요하다. 6)을 따른다 |

pepper는 DB 백업에 없고 다시 계산할 수도 없습니다. 켜 두었던 선택 기능과 그 설정도 백업에 없습니다. 평소에 환경 파일의 사본을 서버 밖의 비밀번호 관리자에, 백업 파일과 따로 보관합니다.

#### 2) 코드와 환경 파일

```bash
sudo install -d -o "$USER" -g "$(id -gn)" /opt/knowgate
git clone <knowgate-저장소-URL> /opt/knowgate
cd /opt/knowgate    # 기본 브랜치의 최신 커밋을 쓴다. 원래 서버의 커밋보다 옛 것은 쓰지 않는다
install -m 600 deploy/env.selfhost.example deploy/.env.selfhost    # 원래 파일이 있으면 예시 대신 그 파일
"${EDITOR:-vi}" deploy/.env.selfhost
```

예시 파일의 **기동 필수** 절을 채웁니다. 나머지는 복구가 끝난 뒤에 켜도 됩니다.

- 원래 테넌트, 워크스페이스, 사용자 ID를 모르면 `<...>`를 그대로 두고 5)에서 채웁니다. 누가 임시로 채워 둔 값이 있어도 5)에서 다시 맞춥니다. DB만 띄우는 4)까지는 쓰이지 않습니다. 비밀번호 두 개, API 토큰, 프록시 네트워크 이름은 지금 채웁니다.
- Gemini 키가 아직 없으면 `KNOWGATE_EMBED_PROVIDER`와 `KNOWGATE_CHAT_PROVIDER`를 `deterministic`으로 두고 `GEMINI_API_KEY`와 `GEMINI_CHAT_MODEL`은 비웁니다. 문서 목록은 보이지만 기존 문서의 검색은 되지 않습니다. 키를 받으면 두 공급자를 `gemini`로 되돌립니다. 그 전에는 문서를 동기화하거나 저장하지 않습니다(다른 임베딩으로 색인됩니다).
- `KNOWGATE_PROXY_NETWORK`의 도커 네트워크는 미리 있어야 합니다. 리버스 프록시를 아직 띄우지 않았다면 `docker network create <이름>`으로 먼저 만듭니다.

#### 3) 백업 옮기기

새 서버에서 받을 폴더를 만듭니다.

```bash
install -d -m 700 ~/knowgate-restore
```

백업이 있는 컴퓨터에서 보냅니다. 백업이 이미 새 서버에 있으면 `cp`로 그 폴더에 옮깁니다.

```bash
scp <백업-폴더>/<백업-이름>.dump <백업-폴더>/<백업-이름>.counts <새-서버>:knowgate-restore/
```

양쪽에서 `sha256sum <파일>`(macOS는 `shasum -a 256 <파일>`)을 실행해 값이 같은지 봅니다. 그다음 새 서버에서 백업이 온전한지 [복원 점검](#10-백업-매일)을 합니다. `.counts`가 없는 백업이면 `--without-counts`를 붙입니다. `행 수 일치`가 나오고 종료 코드가 0이면 통과입니다. `앱 계정에 읽기 권한이 없는 표`가 함께 나와도 백업할 때와 같은 상태라 정상입니다.

```bash
DUMP=~/knowgate-restore/<백업-이름>.dump
deploy/restore-check.sh "$DUMP"
```

#### 4) DB만 띄우고 복원

```bash
pg() { deploy/pg-client.sh --env-file deploy/.env.restore "$@"; }
value() { sed -n "s/^$1=//p" deploy/.env.selfhost; }

deploy/compose.sh up -d --wait postgres

# DB는 호스트 포트를 열지 않으므로 스크립트를 DB와 같은 도커 네트워크에 붙인다(보통 knowgate-selfhost_internal)
network=$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' "$(deploy/compose.sh ps -q postgres)")
install -m 600 /dev/null deploy/.env.restore
cat >deploy/.env.restore <<EOF
KNOWGATE_ADMIN_DATABASE_URL=postgresql://knowgate:$(value POSTGRES_PASSWORD)@postgres:5432/knowgate
KNOWGATE_APP_DB_PASSWORD=$(value KNOWGATE_APP_DB_PASSWORD)
KNOWGATE_PG_DOCKER_NETWORK=$network
EOF

pg psql -c '\dt public.*'
```

`Did not find any relation`으로 시작하는 줄이 나와야 합니다. 표가 보이면 다음 묶음을 건너뛰고 아래의 '표가 이미 있을 때'로 갑니다.

```bash
# 백업에 없는 확장 기능과 앱 롤
pg psql -v ON_ERROR_STOP=1 \
  -c "CREATE EXTENSION IF NOT EXISTS vector" -c "CREATE EXTENSION IF NOT EXISTS pgcrypto" -c "CREATE EXTENSION IF NOT EXISTS pg_trgm" \
  -c "CREATE ROLE knowgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
# 표, 자료, 색인, RLS 정책
pg pg_restore -n public --no-owner --no-privileges --exit-on-error -d knowgate <"$DUMP"
# 마이그레이션, 앱 롤 권한과 비밀번호
deploy/apply-migrations.sh --env-file deploy/.env.restore
```

`pg-client.sh`의 `-d` 검사와 이미지 버전은 [위의 설명](#10-백업-매일)과 같습니다. `psql`은 서버와 버전이 달라도 되므로 `postgres:17-alpine`으로 표시됩니다. `apply-migrations.sh`가 출력하는 `NOTICE: … already exists, skipping`은 정상이고, 마지막 줄이 `완료`면 성공입니다.

**표가 이미 있을 때** — 그대로 진행했더라도 `CREATE ROLE`이 `already exists`로 실패하고 `pg_restore`가 `복원을 시작하지 않았습니다`로 멈추므로 자료는 그대로입니다. 어떤 자료가 있는지 먼저 봅니다. 행이 있는 표만 나옵니다.

```bash
pg psql -X -q -At --single-transaction -f - <deploy/lib/table-counts.sql | awk -F'|' '$2 > 0 { print $1, $2 }'
```

- `대상:`과 `이미지:` 줄만 나오면 전체를 먼저 띄워 생긴 빈 표입니다. `deploy/compose.sh down -v`로 **DB 볼륨을 지우고** 4)를 처음부터 다시 합니다.
- 행이 있으면 지우지 않습니다. 쓰던 DB이거나 복원이 이미 된 DB일 수 있습니다. 어디서 온 자료인지 확인하고, 필요한 자료면 먼저 백업합니다. 없어도 된다고 확인한 뒤에만 위와 같이 볼륨을 지웁니다.

#### 5) 앱을 띄우기 전에 확인

```bash
# 백업할 때와 표별 행 수, 앱 읽기 권한이 같은지 비교한다. '같음'이 나와야 한다
pg psql -X -q -At --single-transaction -f - <deploy/lib/table-counts.sql | diff "${DUMP%.dump}.counts" - && echo 같음
# 환경 파일의 신원과 임베딩 설정을 맞출 값
pg psql -c "SELECT tenant_id, workspace_id, owner_id, count(*) AS total, count(*) FILTER (WHERE status = 'active') AS active FROM documents GROUP BY 1, 2, 3 ORDER BY 4 DESC" \
  -c "SELECT embedding_model, vector_dims(embedding) AS dim, count(*) FROM document_chunks GROUP BY 1, 2"
```

- 원래 서버보다 새 커밋을 받았다면 새로 생긴 표가 `>` 줄로 더 나올 수 있습니다. `<` 줄이 있으면 복원이 덜 된 것이니 진행하지 않습니다.
- `tenant_id`, `workspace_id`, `owner_id`를 `KNOWGATE_DEFAULT_TENANT`, `KNOWGATE_DEFAULT_WORKSPACE`, `KNOWGATE_DEFAULT_USER`와 토큰의 `tenant_id`, `user_id`에 맞춥니다. 여러 줄이 나오면 기본으로 쓰던 워크스페이스를 고르고, 기억나지 않으면 `total`이 가장 큰 줄을 씁니다. 기본 워크스페이스는 요청에 `workspace_id`가 없을 때의 대상일 뿐이라 나중에 바꿔도 문서는 그대로입니다. `total`은 7)에서 비교하므로 적어 둡니다.
- `embedding_model`에서 끝의 `+retrieval-task`를 뺀 이름이 `GEMINI_EMBED_MODEL`입니다. `+retrieval-task`가 붙어 있으면 `GEMINI_EMBED_TASK_TYPES=true`, 없으면 `false`입니다. `dim`은 `GEMINI_EMBED_DIM`입니다. 다르면 검색이 `Embedding space mismatch`로 실패합니다.

#### 6) 승인함의 예전 로그인 지우기

백업 뒤에 로그아웃한 로그인도 함께 되살아나므로 앱을 띄우기 전에 지웁니다. 앞으로 승인함을 쓰지 않더라도 실행합니다. 쓴 적이 없으면 0건입니다.

```bash
pg psql -v ON_ERROR_STOP=1 -c "DELETE FROM public.approval_inbox WHERE kind = 'view'"
```

승인함을 쓰지 않으면 7)로 갑니다. 쓴다면 환경 파일의 '승인 중계와 승인함' 절에서 필요한 줄의 맨 앞 `# `를 지우고 채웁니다. 웹 푸시와 모바일 앱의 값만 나중에 넣어도 되고 나머지는 모두 필요합니다. `FORWARDED_ALLOW_IPS`도 채웁니다(8)의 1번). `APPROVAL_OWNER_TENANT`와 `APPROVAL_OWNER_USER`는 원래 값이어야 하고, 모르면 아래에서 찾습니다. 승인함은 복구가 끝난 뒤에 켜도 되지만, 그때도 켜기 전에 아래의 해당하는 경우를 먼저 따릅니다.

```bash
pg psql -c "SELECT tenant_id, user_id, kind, count(*) FROM public.approval_inbox GROUP BY 1, 2, 3"
```

pepper와 핀은 남아 있는 값에 따라 나뉩니다.

- **pepper와 핀이 모두 있다**: 원래 값을 그대로 넣습니다. 맞는지는 7)에서 띄울 때 확인됩니다. 틀리면 승인함만 닫히고 로그에 나오며, 원래 pepper를 찾을 수 없으면 아래의 'pepper가 없다'를 따릅니다. 이미 띄운 상태에서 해도 되고, 환경 파일을 고친 뒤 `deploy/compose.sh up -d`를 합니다.
- **핀만 없다**: 표를 더 지우지 않습니다. [지문을 다시 확인하는 절차](../docs/approval-inbox.md#recover-the-comparison-display-before-cutover)로 핀을 찾습니다.
- **pepper가 없다**: 저장된 패스키와 알림 구독을 풀 수 없습니다. 원래 핀으로 띄우든 등록 모드로 띄우든, 예전 행이 있는 동안 승인함과 승인 중계는 닫혀 있습니다. 나머지 기능은 뜨므로 승인함은 나중에 고쳐도 됩니다. 아래 명령으로 승인함의 행을 모두 지우고, 새 pepper를 넣고, `APPROVAL_PASSKEY_PIN=`처럼 핀은 빈 값으로 두고 `APPROVAL_ENROLLMENT=true`로 둡니다. 등록에는 공개 HTTPS 주소가 필요하므로 8)의 1번까지 마친 뒤 [Deployment and recovery의 4번](../docs/approval-inbox.md#deployment-and-recovery)대로 패스키를 새로 등록하고 핀을 고정합니다. 알림 구독과 모바일 앱도 다시 등록합니다.

```bash
# pepper를 잃었고 승인함을 다시 쓸 때만 실행한다. 되돌리려면 백업에서 다시 복원해야 한다
pg psql -v ON_ERROR_STOP=1 -c "DELETE FROM public.approval_inbox"
```

#### 7) 전체 기동과 확인

```bash
deploy/compose.sh up -d --build
sleep 40; deploy/compose.sh ps -a    # migrate는 Exited (0), api는 healthy
deploy/compose.sh logs api | grep -E 'ERROR|승인|Approval' || echo '오류 없음'
deploy/compose.sh exec -T api knowgate status    # total이 5)에서 적은 기본 워크스페이스의 total과 같아야 한다
# 환경 파일의 첫 토큰으로 기본 워크스페이스의 문서 목록을 읽는다. 소유자의 토큰이면 위와 같은 수다. 0이면 토큰의 user_id와 tenant_id를 확인한다
deploy/compose.sh exec -T api python - <<'PY'
import json, os
from urllib.request import Request, urlopen
token = next(iter(json.loads(os.environ["KNOWGATE_API_TOKENS"])))
call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}}
headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}
with urlopen(Request("http://127.0.0.1:8000/mcp", json.dumps(call).encode(), headers), timeout=30) as response:
    result = json.load(response)["result"]
print("문서", len(json.loads(result["content"][0]["text"])["documents"]))
PY
```

api가 `healthy`가 아니면 `deploy/compose.sh logs api`의 오류를 봅니다.

| 오류 | 할 일 |
| --- | --- |
| `GEMINI_API_KEY is required` | 키를 넣거나, 2)의 방법으로 키 없이 먼저 띄운다 |
| `Task Hub 활성화 시 ... 필요합니다` | Jira 값 3개를 넣거나 `KNOWGATE_TASK_HUB_ENABLED=false`로 둔다 |
| `승인함 설정이 맞지 않아 승인함과 승인 중계를 닫습니다` 또는 `Approval Relay가 활성화되었으나 설정이 미비` | pepper가 없거나 짧다, 또는 pepper나 핀이 원래와 다르다. 이어지는 문장에 볼 설정의 이름이 나온다. 문서 조회 같은 나머지 기능은 쓸 수 있고, 고칠 때까지 api는 2분쯤 뒤 `unhealthy`로 표시된다. 6)을 다시 본다 |

환경 파일을 고친 뒤에는 `deploy/compose.sh up -d`로 다시 띄웁니다(`restart`는 새 값을 읽지 않습니다).

#### 8) 연결과 정리

1. 리버스 프록시를 `KNOWGATE_PROXY_NETWORK`에 붙이고 `knowgate-api:8000`으로 넘깁니다(compose 파일 머리말). DNS를 새 서버로 바꾸고 [6장](#6-기동과-확인)의 `curl`로 `/health`와 토큰 없는 `/mcp`의 401을 확인합니다. 이메일 로그인이나 승인함을 쓰면 환경 파일의 `FORWARDED_ALLOW_IPS`도 채웁니다. 없으면 모든 접속이 프록시 주소 하나로 보여 요청 한도를 함께 씁니다.
2. 매일 백업([10장](#10-백업-매일))을 다시 예약합니다. [4장](#4-서버-준비-docker-저장소-envserver-인증서)처럼 `/etc/knowgate/admin.env`를 만들고 `deploy/.env.restore`의 `KNOWGATE_ADMIN_DATABASE_URL`과 `KNOWGATE_PG_DOCKER_NETWORK` 두 줄을 넣습니다.
3. 문서 동기화를 썼다면 **임베딩 공급자가 원래 값으로 돌아온 뒤에** 원본 폴더를 갖추고 아래처럼 미리 봅니다. 마운트 경로, `--workspace`, `--tier`는 원래 쓰던 값과 같아야 합니다. 경로가 다르면 문서가 새로 색인되어 비용이 들고 중복됩니다. 모르면 첫 명령으로 찾습니다(`source_type`이 `local_sync`인 줄의 `linked_repo`가 원래의 컨테이너 안 경로). 줄이 여러 개면 폴더마다 실행합니다. 출력 앞쪽의 합계에서 대부분이 `unchanged`면 `--dry-run`을 빼고 실행하고 같은 명령을 예약합니다. 종료 코드 1과 `archive_blocked`는 원본 폴더나 경로가 원래와 다르다는 뜻이니 실행하지 않습니다.

```bash
pg psql -c "SELECT workspace_id, source_type, linked_repo, tier, count(*) FROM documents WHERE status = 'active' GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC"
deploy/compose.sh run --rm --no-deps -T -v <원본-폴더>:<컨테이너-안-경로>:ro api \
  knowgate sync <컨테이너-안-경로> --tier <tier> --workspace <워크스페이스-ID> --prune --dry-run
```

4. 미뤄 둔 일을 끝냅니다. Gemini 키 없이 띄웠다면 키를 넣고 두 공급자를 되돌린 뒤 `deploy/compose.sh up -d`를 하고 검색을 한 번 해 봅니다. 승인함을 등록 모드로 띄웠다면 6)의 패스키 등록과 핀 고정까지 마칩니다. 새 셸을 열었다면 4)의 `pg` 함수를 다시 정의합니다.
5. 1~4번을 모두 마친 뒤 옮긴 백업과 비밀번호가 든 임시 파일을 지웁니다.

```bash
rm -r ~/knowgate-restore deploy/.env.restore
```

## 11. 보관 청크 정리와 용량 관리

문서를 갱신하면 이전 버전 청크가 보관(archived) 상태로 남아 무료 플랜 500MB를 빠르게 씁니다. `knowgate purge-archived`로 정리합니다.

```bash
cd /opt/knowgate
# 먼저 dry-run
deploy/compose.sh run --rm --no-deps -T api knowgate purge-archived --tenant <테넌트-ID> --workspace <워크스페이스-ID> --older-than-days 30 --dry-run
deploy/compose.sh run --rm --no-deps -T api knowgate purge-archived --tenant <테넌트-ID> --workspace <워크스페이스-ID> --older-than-days 30

# DB 크기 확인
sudo deploy/pg-client.sh --env-file /etc/knowgate/admin.env psql -c "select pg_size_pretty(pg_database_size(current_database()))"
```

```cron
# /etc/cron.d/knowgate-purge (매주 일요일 19:00 UTC = 월요일 04:00 KST, 백업 이후)
0 19 * * 0 <배포-사용자> cd /opt/knowgate && deploy/compose.sh run --rm --no-deps -T api knowgate purge-archived --tenant <테넌트-ID> --workspace <워크스페이스-ID> --older-than-days 30 >>/var/log/knowgate/purge.log 2>&1
```

- **변경 안내**: 실제 삭제에는 `--older-than-days N`(1 이상)이 필요합니다. 기간 없이 실행하던 예약 작업은 종료 코드 2로 끝나고 아무것도 지우지 않습니다. `sync`와 `rule-check`도 전에 0이던 실패를 이제 0이 아닌 코드로 알리므로 감싸는 스크립트를 확인합니다. 전체 삭제는 `--all-ages --yes`를 함께 줄 때만 합니다.
- `--workspace`를 생략하면 기본 워크스페이스(`KNOWGATE_DEFAULT_WORKSPACE`)만 정리합니다. 여러 워크스페이스는 각각 실행합니다.
- 운영 규칙 `ops-archive-purge`가 꺼져 있으면(종료 코드 1) 또는 조회에 실패하면(종료 코드 2) 지우지 않습니다. 등록하지 않았다면 기간만 확인합니다. `knowgate rule-check <키>`는 켜짐·미등록 0, 꺼짐 1, 조회 실패 2로 답합니다.
- 지운 공간은 PostgreSQL이 재사용하지만 DB 크기 수치가 바로 줄지는 않습니다. 줄여야 하면 사용이 적은 시간에 `VACUUM FULL document_chunks`(테이블 잠금)를 실행합니다.
- 400MB를 넘거나 정식 백업·정지 없는 운영이 필요해지면 Supabase Pro 전환을 검토합니다.

## 12. 문제 해결

| 증상 | 확인할 것 |
| --- | --- |
| `deploy/compose.sh up`이 `supabase-ca.crt` 관련 마운트 오류로 실패 | `deploy/certs/supabase-ca.crt` 파일이 있는지. 없으면 빈 디렉터리를 만들지 않고 실패하도록 되어 있다 |
| `required variable KNOWGATE_DOMAIN is missing` | `docker compose`를 직접 부르지 말고 `deploy/compose.sh`를 쓴다(`--env-file`이 필요) |
| 인증서 발급 실패(caddy 로그) | DNS A 레코드 전파(`dig`), 방화벽 80·443, Cloudflare 프록시 끄기. 실패를 반복하면 Let's Encrypt 요청 제한에 걸리므로 원인을 고친 뒤 재시도 |
| api가 `unhealthy`·재시작 반복 | `deploy/compose.sh logs api`. 서버 모드에서 안전하지 않은 설정(약한 sslmode, superuser·BYPASSRLS 롤, demo 인증 등)이면 기동을 거부한다. `KNOWGATE_API_TOKENS` JSON 오류도 여기서 보인다 |
| api가 `unhealthy`인데 문서 조회는 된다 | 승인함의 pepper나 핀이 저장된 패스키와 다르다. `deploy/compose.sh logs api`에 볼 설정의 이름이 나온다. [승인함 문서](../docs/approval-inbox.md#mismatched-pepper-or-pin) |
| `password authentication failed for user "knowgate_app"` | `.env.server` URL의 비밀번호와 5장에서 설정한 값이 같은지. 특수문자는 URL 인코딩. 바꾸려면 5장을 다시 실행 |
| `Tenant or user not found` | 풀러 사용자명에 `.<project-ref>`가 붙었는지(`knowgate_app.<ref>`), 호스트의 `aws-<N>` 리전 접두가 대시보드 값과 같은지 |
| `root certificate file ... does not exist` 또는 인증서 검증 실패 | URL의 `sslrootcert=/certs/supabase-ca.crt`와 마운트 경로, 내려받은 CA가 해당 프로젝트 것인지 |
| 접속 시간 초과·`connection refused` | Supabase 프로젝트가 일시 정지되었는지(대시보드에서 재개). 백업 cron이 매일 돌았는지 `/var/log/knowgate-backup.log` 확인 |
| MCP 401 | 클라이언트 헤더가 `Authorization: Bearer <토큰>` 형식인지. 이메일 토큰이면 만료·회수 여부(`knowgate tokens list --include-revoked`), 고정 토큰이면 `KNOWGATE_API_TOKENS`에 있는지와 `.env.server`를 고친 뒤 `restart`가 아니라 `up -d`를 했는지 |
| 로그인 코드 메일이 오지 않음 | `deploy/compose.sh logs api`의 SMTP 오류(인증 실패면 메일 서비스의 앱 비밀번호 사용 여부), 허용 도메인(`KNOWGATE_AUTH_EMAIL_DOMAINS`, 하위 도메인은 따로 적어야 함), 스팸함, 요청 한도 초과 여부 |
| api가 `FORWARDED_ALLOW_IPS가 필요하다`며 기동 거부 | server 모드 이메일 로그인에 필요. `docker-compose.server.yml`을 쓰면 자동으로 들어가므로 compose 파일을 직접 고쳤는지 확인. 다른 프록시를 쓰면 그 프록시 주소를 지정 |
| `Pool overlaps with other one on this address space` | `KNOWGATE_NET_SUBNET`을 서버의 다른 도커 네트워크와 겹치지 않는 /24 대역으로 지정 |
| 브라우저 기반 클라이언트만 403 | `KNOWGATE_MCP_ALLOWED_ORIGINS`에 그 Origin을 추가 |
| 답변이 120초 뒤 502·504 | Caddy `response_header_timeout`(120s). 모델 응답 지연이면 `GEMINI_CHAT_MODEL`과 api 로그 확인 |
| `Embedding space mismatch` | 임베딩 모델·`GEMINI_EMBED_TASK_TYPES`를 바꾼 경우. 9장 동기화를 다시 돌리면 폴더 문서가 다시 임베딩된다 |
| 동기화가 `Permission denied` | 문서 파일·폴더를 다른 사용자도 읽을 수 있게(`chmod -R o+rX /srv/knowgate/docs`) |
| 백업이 `server version mismatch` | `KNOWGATE_PG_CLIENT_IMAGE`를 서버 메이저 버전 이상의 `postgres:<N>-alpine`으로 지정 |
| 백업 로그에 `gcloud를 찾지 못해` 오류 | cron 파일에 `PATH=...:/snap/bin` 줄이 있는지, `sudo -i which gcloud`로 위치를 확인하고 필요하면 admin.env에 `KNOWGATE_GCLOUD=<경로>`. 로컬 백업은 저장된 상태다 |
| 복원이 `unrecognized configuration parameter "transaction_timeout"` | 대상 서버보다 새 `pg_restore`를 썼다. `KNOWGATE_PG_CLIENT_IMAGE`를 지우거나 대상 메이저 버전(`postgres:<N>-alpine`)으로 지정 |
| `apply-migrations.sh`가 앱 롤 로그인 실패로 끝남 | 비밀번호 설정은 끝난 상태. 잠시 뒤 `--check-only`로 다시 확인(기본 1번 시도). 계속 실패하면 풀러 사용자명(`KNOWGATE_APP_DB_USER`)과 `Tenant or user not found` 여부 확인 |
| `apply-migrations.sh`가 `superuser·BYPASSRLS 롤의 멤버` 오류 | 오류에 표시된 **직접 받은 멤버십** 롤에 대해 관리자 접속으로 `REVOKE <그 롤> FROM knowgate_app` 뒤 다시 실행. 특권 롤을 다른 롤을 거쳐 받았으면 특권 롤이 아니라 직접 받은 롤을 끊어야 한다 |
| `apply-migrations.sh`가 `한 트랜잭션으로 적용할 수 없는 문장` 오류 | 표시된 파일·줄의 `BEGIN`·`COMMIT`을 빼고, `CONCURRENTLY`·`VACUUM` 등은 마이그레이션 밖의 수동 절차로 옮긴다. 이때는 어떤 파일도 적용되지 않은 상태다 |
| `pg_restore -d 값이 접속 URL의 DB 이름과 다릅니다` | `-d`에 `--env-file` URL 끝의 DB 이름을 그대로 쓴다. 다른 DB에 복원해야 하면 그 DB를 가리키는 env 파일을 따로 만든다 |

## 회사 질의 평가

회사용 PostgreSQL 마이그레이션을 적용하고 이메일 인증을 켠 토큰 모드에서 API를 재시작합니다. 기존 서버를 업그레이드할 때 `KNOWGATE_EVALUATION_ADMIN_EMAILS`는 초기 관리자 승계에 사용합니다. 관리자 이메일은 쉼표로 여러 개 지정할 수 있습니다. 가입자와 지정 관리자가 없는 새 회사에서는 최초 이메일 인증 가입자가 자동으로 관리자가 됩니다.

```dotenv
KNOWGATE_EVALUATION_ENABLED=true
KNOWGATE_EVALUATION_ADMIN_EMAILS=<평가-관리자-이메일>
```

브라우저에서 서버의 `/evaluation`을 열고 회사 이메일을 인증합니다. 지정된 평가 관리자는 같은 회사 범위의 질의를, 일반 사용자는 본인 질의를 봅니다. 관리 권한은 사용자 역할 화면에서 부여한 `admin`으로 확인합니다. 이전 CLI 분류용 `admin` 태그는 관리 권한을 부여하지 않습니다. 관리자가 다른 사용자의 기록을 볼 때도 답변과 인용은 현재 열람 가능한 문서에 근거한 경우만 표시합니다. 각 평가자의 판정·사유·메모는 다른 평가자의 판정과 별도로 저장됩니다.

기존 질의는 저장된 질문과 메타데이터만 표시합니다. 활성화 이후 MCP가 반환한 답변 본문과 인용 제목·문서 ID를 해당 질의에 저장합니다. 채팅 클라이언트가 반환 내용을 재서술한 최종 문장은 이 기록 범위 밖입니다. 세 회사 웹 화면의 브라우저 인증은 아래 보안 쿠키 정책을 사용합니다.

### 관리자 홈

`/admin`은 회사 질의 평가와 같은 이메일 인증과 현재 `admin` 역할을 사용합니다. 평가 관리자는 최근 7일 질의 수, 오답 신고가 남은 질의 수, 본인이 평가한 질의 수 및 열람 가능한 활성 문서의 워크스페이스별 현황을 확인할 수 있습니다. 문서 갱신일은 색인된 문서 레코드의 갱신일입니다.

오답 신고와 미평가 링크는 같은 인증 세션에서 해당 조건으로 필터링한 질의 평가 화면을 엽니다. 일반 사용자는 `/evaluation`에서 본인 질의를 계속 평가할 수 있습니다.

`/admin`의 **프로젝트 관리**에서 프로젝트를 추가하고 이름을 수정할 수 있습니다. 프로젝트를 선택한 다음 GitHub 저장소 주소와 용도를 등록하거나 수정합니다. 등록한 저장소 목록은 회사 범위에서 관리하며, GitHub 접근 권한과 MCP 문서 동기화 설정은 별도로 관리합니다.

**프로젝트 담당자**에는 허용된 회사 이메일을 여러 개 지정할 수 있습니다. 담당자 배정은 분류 태그, 기존 문서 열람 권한, GitHub 권한과 독립적입니다. 직원 접근 관리에서는 회사 이메일의 접근 상태를 조회하고 비활성화하거나 다시 허용할 수 있습니다. 비활성화된 직원의 로그인과 기존 웹·MCP 요청은 차단됩니다. 다시 허용한 뒤에는 새 이메일 인증과 MCP 토큰이 필요합니다. 관리자를 비활성화하려면 사용자 역할 화면에서 `admin`을 먼저 해제하세요. 직원 접근 상태는 현재 관리자 화면에서 직접 변경합니다.

**사용자 역할 관리**에서는 인증 가입자의 분류 역할과 `admin`을 관리합니다. 관리자를 여러 명 지정할 수 있습니다. 마지막 관리자의 역할을 해제하려면 다른 관리자를 먼저 지정하세요. 역할 변경은 다음 화면 요청부터 반영됩니다. 운영 전환 전에 발급된 개인 토큰의 이메일은 가입자 목록에 가져오고, 토큰 없이 화면만 이용한 기존 사용자는 다음 이메일 인증 시 추가합니다.

### 브라우저 로그인 유지

`/login`, `/evaluation`, `/admin`은 HTTPS에서 같은 `HttpOnly`, `Secure`, `SameSite=Lax` 쿠키를 사용합니다. 이메일 인증을 완료한 뒤 **최대 18시간** 동안 브라우저를 다시 열어도 로그인할 수 있습니다. 요청이나 화면 이동으로 만료가 연장되지 않으며, 서버는 18시간 경계에서 로그인 상태를 거부합니다. 만료된 세션은 이메일 인증으로 갱신합니다.

`009_browser_sessions.sql`을 적용하면 회사 DB에 원문이 아닌 세션 해시, 인증·발급·만료·회수 시각을 저장합니다. 로그아웃은 현재 브라우저 세션을 회수하고, 직원 비활성화는 해당 직원의 모든 웹 세션을 회수합니다. 다시 허용해도 회수된 세션은 복구되지 않습니다. 세션 기록은 만료 30일 이후 새 브라우저 세션을 발급할 때 정리합니다. 새 MCP 토큰 발급은 별도 이메일 인증을 사용합니다.

### 범위별 스킬

회사용 PostgreSQL에 `010_company_skills.sql`을 적용하면 기존 회사 이메일 세션으로 `/skills`에서 관리할 수 있습니다.

| 범위 | 스킬 내용 | 편집·게시 |
| --- | --- | --- |
| 회사 전체 | 문서 위치, 티켓 접수·인수인계 기준 | 회사 관리자 |
| 전문영역 전체 | 백엔드·프론트엔드·앱·기획·디자인·마케팅 등 업무 기준 | 회사 관리자와 전문영역별 지정 편집자 |
| 프로젝트 전체 | 프로젝트 내 공통 용어와 운영 기준 | 회사 관리자와 프로젝트 담당자 |
| 저장소별 | 저장소의 빌드·테스트·작업 규칙 | 회사 관리자와 해당 프로젝트 담당자 |

회사의 관리자는 전문영역과 편집자를 등록하고 저장소에 전문영역을 여러 개 연결할 수 있습니다. 공개 범위는 회사 내부입니다. 초안 저장은 기존 게시본을 유지하고, 게시를 선택하면 새 게시본이 노출됩니다. 사용자 분류 태그와 문서 접근 권한은 스킬 편집 권한과 별도로 관리합니다.

`/skills` 목록에서 전문영역 버튼을 선택하고 스킬 제목을 눌러 상세 내용을 확인합니다. 권한이 있는 사용자는 별도 편집 화면에서 초안을 저장하거나 게시할 수 있습니다. 상세에서 게시를 해제하면 편집본은 초안으로 남습니다. 삭제하면 웹 목록과 MCP에서 제외되며, 같은 범위에서 삭제한 ID는 다시 사용할 수 없습니다. 새 화면을 배포하기 전에 `012_company_skill_deletion.sql`을 적용합니다.

회사의 MCP에서 `get_knowgate_skills` 도구에 프로젝트 ID 또는 정확한 GitHub 조직/저장소를 지정하면 회사 공통, 연결된 전문영역, 프로젝트, 저장소의 게시본이 버전과 함께 반환됩니다. 저장소 없이 확인할 때는 `role_id`로 전문영역을 지정할 수 있습니다. 범위별 지침이 충돌하면 회사 정책을 먼저 확인하고, 범위가 좁은 지침은 그 안에서 구체화에 사용합니다.

### 개인 서버 Gemini 장애 알림

021 마이그레이션을 적용하고 상태 화면 인증을 먼저 확인한다. 서버 환경 파일에
`KNOWGATE_INCIDENTS_ENABLED=true`를 설정하고 필요한 채널만 연결한다.
`KNOWGATE_SENTRY_DSN`은 Sentry SaaS 프로젝트의 공개 DSN,
`KNOWGATE_DISCORD_WEBHOOK`은 Discord의 채널 웹훅이다. 설정값을 저장소에 올리지 않는다.
API 컨테이너를 재생성한 후 인증된 상태 화면 개요에서 채널 설정을 확인한다.
ON은 주소 형식이 맞다는 뜻이며 전송 성공 여부는 수신처에서 확인한다.

기본 테넌트의 임베딩·답변·재정렬별 최근 장애 한 건을 유지한다. 최초 실패 또는 원인 변경 시
Sentry와 Discord에 알리고, 동일 오류는 횟수만 누적한다. 다음 성공 시 Discord에 복구를 알린다.
실제 호출이나 라이브 점검이 없으면 복구 시각을 추정하지 않는다. 외부 전송에는 사전에 정한
진단 항목만 사용하고 요청 본문·원본 예외·사용자 식별자는 제외한다.
전송은 프로세스의 제한된 대기열에서 처리하며 실패 시 로그를 남긴다. 종료·과부하·통신 장애 시
알림은 유실될 수 있으므로 상태 화면과 함께 확인한다. 채널을 비우거나 관측 설정을 끄고
컨테이너를 재생성하면 전송을 중지한다.
