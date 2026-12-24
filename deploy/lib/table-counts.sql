-- public 스키마의 표마다 "이름|행 수|knowgate_app이 읽을 수 있는지(t/f)"를 한 줄씩 출력한다. 트랜잭션 안에서 psql -X -q -At로 실행한다.
-- deploy/backup.sh가 백업과 같은 스냅샷에서, deploy/restore-check.sh가 복원한 DB에서 실행해 두 결과를 비교한다.
SET statement_timeout = 0;
SET lock_timeout = 0;
-- RLS 때문에 일부 행만 세느니 오류로 멈춘다(pg_dump와 같은 방식)
SET row_security = off;
-- 표를 하나 셀 때마다 잠금을 풀어, 여러 표를 바꾸는 마이그레이션과 교착에 빠지지 않게 한다
SELECT 'SAVEPOINT one_table',
       format('SELECT %L, count(*), %L FROM %I.%I',
              n.nspname || '.' || c.relname,
              COALESCE((SELECT has_table_privilege(r.oid, c.oid, 'SELECT') FROM pg_roles r WHERE r.rolname = 'knowgate_app'), false),
              n.nspname, c.relname),
       'ROLLBACK TO SAVEPOINT one_table'
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
  -- 확장 기능이 만든 표는 pg_dump에 들어가지 않는다
  AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
ORDER BY c.relname COLLATE "C"
\gexec
