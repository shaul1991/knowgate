# deploy/certs

Supabase 대시보드에서 내려받은 CA 인증서를 `supabase-ca.crt` 이름으로 이 디렉터리에 둡니다(서버에서만).

- 이 디렉터리의 인증서 파일은 git에서 무시됩니다(`.gitignore`). 이 README만 추적합니다.
- api 컨테이너에는 `/certs/supabase-ca.crt`로 읽기 전용 마운트되고, `KNOWGATE_DATABASE_URL`의 `sslrootcert=/certs/supabase-ca.crt`가 이 파일을 가리킵니다.
- `deploy/apply-migrations.sh`·`deploy/backup.sh`의 psql·pg_dump 컨테이너에도 같은 경로로 마운트됩니다.
- 파일이 없으면 `deploy/compose.sh up`이 실패합니다(빈 디렉터리를 대신 만들지 않음).
