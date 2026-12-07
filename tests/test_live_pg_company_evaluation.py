"""Synthetic email logins and MCP review against the disposable PostgreSQL fixture."""

import io
import json
from unittest.mock import patch
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from auth_helpers import last_code
from test_live_pg_auth import _apply, _settings, live  # noqa: F401 - pytest fixture

from knowgate.api.app import create_app
from knowgate.auth.mailer import MemoryEmailSender
from knowgate.domain.models import AskResponse, Citation, DocumentCreateRequest, KnowledgeTier, Principal, QueryTrace
from knowgate.eval.company_store import CompanyEvaluationStore
from knowgate.mcp.server import run_stdio

from test_live_pg_auth import ADMIN_URL

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Set KNOWGATE_LIVE_PG_ADMIN_URL to a disposable pgvector cluster")


def _login(client, sender, email, purpose):
    assert client.post("/auth/login/request", json={"email": email}).status_code == 202
    result = client.post("/auth/login/verify", json={
        "email": email, "code": last_code(sender), "purpose": purpose,
    })
    assert result.status_code == 200
    return result.json()


def test_company_admin_all_others_own_and_mcp_response_retained(live, monkeypatch):
    with psycopg.connect(live.admin_url(live.plain_db), autocommit=True) as conn:
        _apply(conn, "005_mcp_evaluation.sql")
        _apply(conn, "005_mcp_evaluation.sql")
    suffix = uuid4().hex[:8]
    owner = f"owner-{suffix}@example.com"
    peer = f"peer-{suffix}@example.com"
    admin = f"admin-{suffix}@example.com"
    cfg = _settings(
        live.app_url(live.plain_db), knowgate_evaluation_enabled=True,
        knowgate_evaluation_admin_emails=admin.upper(),
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    repo = app.state.repo
    try:
        old = repo.save_trace(QueryTrace(
            user_id=peer, tenant_id=cfg.knowgate_default_tenant, query_text="Old synthetic record",
            abstained=True, abstain_reason="DENIED_ACL",
        ))
        foreign = repo.save_trace(QueryTrace(
            user_id=owner, tenant_id="different-tenant", query_text="Not in this company", abstained=True,
        ))
        with TestClient(app) as client:
            page = client.get("/evaluation")
            assert page.status_code == 200 and "질의 평가" in page.text
            assert page.headers["cache-control"] == "no-store"
            assert client.get("/evaluation/traces").status_code == 401
            creds = _login(client, sender, owner, "")
            api = {"Authorization": "Bearer " + creds["token"]}
            owner_auth = {"Authorization": "Bearer " + creds["session"]}
            peer_auth = {"Authorization": "Bearer " + _login(client, sender, peer, "manage")["session"]}
            admin_auth = {"Authorization": "Bearer " + _login(client, sender, admin, "manage")["session"]}

            call = client.post("/mcp", headers=api, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "ask_knowgate",
                    "arguments": {"query": "Synthetic MCP question", "user_id": peer},
                },
            })
            result = json.loads(call.json()["result"]["content"][0]["text"])
            trace_id = result["trace_id"]
            assert client.get("/evaluation/traces", headers=api).status_code == 401
            first = client.get("/evaluation/traces", headers=owner_auth).json()
            assert first["admin"] is False
            assert [row["trace_id"] for row in first["traces"]] == [trace_id]
            assert first["traces"][0]["mcp_answer"] == result["answer"]
            assert first["traces"][0]["mcp_citations"] == []
            second = client.get("/evaluation/traces", headers=peer_auth).json()
            assert [row["trace_id"] for row in second["traces"]] == [str(old.trace_id)]
            assert second["traces"][0]["mcp_answer"] is None
            assert second["traces"][0]["abstain_reason"] == "LOW_RELEVANCE"

            all_rows = client.get("/evaluation/traces", headers=admin_auth).json()
            assert all_rows["admin"] is True
            assert {trace_id, str(old.trace_id)} <= {row["trace_id"] for row in all_rows["traces"]}
            assert str(foreign.trace_id) not in {row["trace_id"] for row in all_rows["traces"]}
            path = f"/evaluation/traces/{trace_id}"
            assert client.post(path, headers=peer_auth, json={"verdict": "fail"}).status_code == 404
            assert client.post(path, headers=owner_auth, json={"verdict": "invalid"}).status_code == 422
            assert client.post(path, headers=owner_auth, json={"verdict": "fail", "note": "Owner review"}).status_code == 200
            assert client.post(path, headers=admin_auth, json={"verdict": "pass", "note": "Admin review"}).status_code == 200
            for caller, expected in ((owner_auth, "fail"), (admin_auth, "pass")):
                rows = client.get("/evaluation/traces", headers=caller).json()["traces"]
                assert next(row for row in rows if row["trace_id"] == trace_id)["verdict"] == expected
            assert client.post(f"/evaluation/traces/{foreign.trace_id}", headers=admin_auth,
                               json={"verdict": "fail"}).status_code == 404


            monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", creds["token"])
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "ask_knowgate", "arguments": {"query": "Synthetic stdio query"},
            }}
            stdout = io.StringIO()
            stdio_app = create_app(cfg, serve_http=False)
            try:
                with patch("knowgate.config.get_settings", return_value=cfg), patch(
                    "knowgate.api.app.create_app", return_value=stdio_app
                ), patch("sys.stdin", io.StringIO(json.dumps(rpc) + "\n")), patch("sys.stdout", stdout):
                    run_stdio()
                response = json.loads(json.loads(stdout.getvalue())["result"]["content"][0]["text"])
                rows = client.get("/evaluation/traces", headers=owner_auth).json()["traces"]
                captured = next(row for row in rows if row["trace_id"] == response["trace_id"])
                assert captured["mcp_answer"] == response["answer"]
                assert captured["user_id"] == owner
            finally:
                stdio_app.state.repo.close()
    finally:
        repo.close()


def test_admin_sees_trace_but_not_answer_from_unavailable_documents(live):
    with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
        _apply(conn, "005_mcp_evaluation.sql")
    suffix = uuid4().hex[:8]
    owner, admin = f"owner-{suffix}@example.com", f"admin-{suffix}@example.com"
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True,
        knowgate_evaluation_admin_emails=admin,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    repo = app.state.repo
    store = CompanyEvaluationStore(repo)
    tenant = cfg.knowgate_default_tenant
    workspace = cfg.knowgate_default_workspace
    try:
        for allowed_role in ("restricted-review-test", "dev_general"):
            doc, _ = app.state.knowledge_service.ingest_document(DocumentCreateRequest(
                title=f"Synthetic evidence {allowed_role}", content="Synthetic document for evaluation boundary.",
                tenant_id=tenant, workspace_id=workspace, tier=KnowledgeTier.GROUP, owner_id=owner,
                allowed_roles=[allowed_role],
            ))
            with repo._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                cur.execute("SELECT id FROM document_chunks WHERE document_id=%s", (doc.id,))
                chunk_ids = [row["id"] for row in cur.fetchall()]
                assert chunk_ids
            trace = repo.save_trace(QueryTrace(
                tenant_id=tenant, workspace_id=workspace, user_id=owner, query_text=allowed_role,
                abstained=False, retrieved_chunk_ids=chunk_ids,
            ))
            citations = [Citation(
                chunk_id=chunk_ids[0], document_id=doc.id, document_title=doc.title,
                tier=KnowledgeTier.GROUP, section_path="Synthetic section", snippet="Do not store this excerpt.",
            )] if allowed_role == "dev_general" else []
            store.capture(
                Principal(user_id=owner, tenant_id=tenant, workspace_id=workspace, roles=[allowed_role]),
                AskResponse(
                    trace_id=trace.trace_id, answer=f"Answer from {allowed_role}", abstained=False,
                    citations=citations,
                ),
            )
        with TestClient(app) as client:
            owner_auth = {"Authorization": "Bearer " + _login(client, sender, owner, "manage")["session"]}
            admin_auth = {"Authorization": "Bearer " + _login(client, sender, admin, "manage")["session"]}
            rows = {r["query_text"]: r for r in client.get("/evaluation/traces", headers=owner_auth).json()["traces"]}
            assert rows["restricted-review-test"]["mcp_answer"] == "Answer from restricted-review-test"
            rows = {r["query_text"]: r for r in client.get("/evaluation/traces", headers=admin_auth).json()["traces"]}
            assert rows["restricted-review-test"]["mcp_answer"] is None
            assert rows["restricted-review-test"]["mcp_citations"] is None
            assert rows["dev_general"]["mcp_answer"] == "Answer from dev_general"
            assert rows["dev_general"]["mcp_citations"] == [{
                "title": "Synthetic evidence dev_general", "document_id": str(doc.id),
            }]
    finally:
        repo.close()


def test_admin_overview_only_counts_authorized_company_data_and_links_to_filtered_queue(live):
    with psycopg.connect(live.admin_url(live.plain_db), autocommit=True) as conn:
        _apply(conn, "005_mcp_evaluation.sql")
    suffix = uuid4().hex[:8]
    tenant = "dashboard-" + suffix
    owner, administrator = f"reader-{suffix}@example.com", f"reviewer-{suffix}@example.com"
    cfg = _settings(
        live.app_url(live.plain_db), knowgate_evaluation_enabled=True,
        knowgate_evaluation_admin_emails=administrator, knowgate_default_tenant=tenant,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    repo = app.state.repo
    try:
        def trace(question, scope=tenant):
            return repo.save_trace(QueryTrace(
                user_id=owner, tenant_id=scope, workspace_id="dashboard-tests", query_text=question, abstained=True,
            ))

        reported = trace("Synthetic reported question")
        regular = trace("Synthetic ordinary question")
        foreign = trace("Synthetic out-of-tenant question", scope="other-dashboard")
        repo.update_feedback(reported.trace_id, "down", "WRONG_CITATION")
        repo.update_feedback(foreign.trace_id, "down", "WRONG_CITATION")
        for tier, roles, scope_labels, scope in (
            (KnowledgeTier.GROUP, ["dev_general"], {}, tenant),
            (KnowledgeTier.GROUP, ["restricted"], {}, tenant),
            (KnowledgeTier.GROUP, ["dev_general"], {"project": "limited"}, tenant),
            (KnowledgeTier.COMPANY, [], {}, "other-dashboard"),
            (KnowledgeTier.PERSONAL, [], {}, tenant),
        ):
            app.state.knowledge_service.ingest_document(DocumentCreateRequest(
                title=f"Synthetic {tier.value} evidence", content="Synthetic administrator dashboard fixture.",
                tenant_id=scope, workspace_id="dashboard-tests", owner_id=owner, tier=tier,
                allowed_roles=roles, scope_labels=scope_labels,
            ))
        with TestClient(app) as client:
            assert client.get("/admin").status_code == 200
            assert client.get("/admin/overview").status_code == 401
            head = lambda email: {"Authorization": "Bearer " + _login(client, sender, email, "manage")["session"]}
            owner_auth = head(owner)
            admin_auth = head(administrator)
            assert client.get("/admin/overview", headers=owner_auth).status_code == 403
            assert client.post(f"/evaluation/traces/{reported.trace_id}", headers=admin_auth,
                               json={"verdict": "fail"}).status_code == 200
            result = client.get("/admin/overview", headers=admin_auth)
            assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
            data = result.json()
            assert {k: data[k] for k in (
                "recent_queries", "reported_queries", "reviewed_by_you", "active_documents", "workspace_count",
            )} == {
                "recent_queries": 2, "reported_queries": 1, "reviewed_by_you": 1,
                "active_documents": 1, "workspace_count": 1,
            }
            assert len(data["workspaces"]) == 1
            assert data["workspaces"][0]["workspace_id"] == "dashboard-tests"
            assert data["workspaces"][0]["active_documents"] == 1
            assert "title" not in data["workspaces"][0]
            for headers in (admin_auth, owner_auth):
                rows = client.get("/evaluation/traces?filter=reported", headers=headers).json()["traces"]
                assert [row["trace_id"] for row in rows] == [str(reported.trace_id)]
            pending = client.get("/evaluation/traces?filter=pending", headers=admin_auth).json()["traces"]
            assert [row["trace_id"] for row in pending] == [str(regular.trace_id)]
    finally:
        repo.close()


def test_project_repository_catalog_persists_and_isolated_by_tenant(live):
    with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
        _apply(conn, "005_mcp_evaluation.sql")
        _apply(conn, "006_company_projects.sql")
        _apply(conn, "006_company_projects.sql")
    suffix = uuid4().hex[:8]
    admin = f"catalog-admin-{suffix}@example.com"
    tenant = f"catalog-{suffix}"
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True,
        knowgate_evaluation_admin_emails=admin, knowgate_default_tenant=tenant,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    repo = app.state.repo
    try:
        with repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', 'other', true)")
            cur.execute("INSERT INTO public.company_projects (tenant_id, project_id, name) VALUES ('other', 'foreign', 'Other')")
            conn.commit()
        with TestClient(app) as client:
            headers = {"Authorization": "Bearer " + _login(client, sender, admin, "manage")["session"]}
            root = "/admin/projects"
            assert client.post(root, headers=headers, json={"project_id": "example", "name": " Demo "}).status_code == 201
            assert client.post(root, headers=headers, json={"project_id": "example", "name": "Duplicate"}).status_code == 409
            assert client.patch(root + "/example", headers=headers, json={"name": "Updated"}).status_code == 200
            assert client.patch(root + "/foreign", headers=headers, json={"name": "Foreign update"}).status_code == 404
            url = root + "/example/repositories"
            assert client.get(url, headers=headers).json()["repositories"] == []
            payload = {"github_url": "https://github.com/Example-org/example-repo.git/", "role": "API"}
            added = client.post(url, headers=headers, json=payload)
            assert added.status_code == 201
            repo_id = added.json()["repository_id"]
            assert client.post(url, headers=headers, json={
                "github_url": "https://github.com/example-org/EXAMPLE-REPO", "role": "Duplicate",
            }).status_code == 409
            assert client.get(root + "/foreign/repositories", headers=headers).status_code == 404
            assert client.get(root + "/foreign/repositories?offset=25", headers=headers).status_code == 404
            assert client.post(root + "/foreign/repositories", headers=headers, json=payload).status_code == 404
            assert client.patch(url + "/" + repo_id, headers=headers, json={
                "github_url": "https://github.com/Example-org/example-repo", "role": "Updated API",
            }).status_code == 200
            assert client.patch(root + "/foreign/repositories/" + repo_id, headers=headers, json=payload).status_code == 404
            assert client.get(root, headers=headers).json()["projects"] == [{
                "name": "Updated", "project_id": "example", "repository_count": 1,
            }]
            assert client.get(url, headers=headers).json()["repositories"] == [{
                "repository_id": repo_id, "github_url": "https://github.com/Example-org/example-repo",
                "role": "Updated API",
            }]
            assert client.get(url + "?offset=25", headers=headers).json()["repositories"] == []
        with repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM public.company_projects")
            assert cur.fetchall() == []
    finally:
        repo.close()


def test_staff_offboarding_blocks_existing_web_and_mcp_credentials(live):
    with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
        for migration in ("005_mcp_evaluation.sql", "006_company_projects.sql", "007_company_staff.sql"):
            _apply(conn, migration)
        for role in ("anon", "authenticated", "service_role"):
            for table in ("auth_employee_access", "company_project_managers"):
                assert conn.execute(
                    "SELECT has_table_privilege(%s, %s, 'SELECT')", (role, table),
                ).fetchone() == (False,)
    key = uuid4().hex[:8]
    admin = f"admin-{key}@example.com"
    employee = f"employee-{key}@example.com"
    another = f"another-{key}@example.com"
    tenant = f"staff-{key}"
    static = {"Authorization": "Bearer static-fixture"}
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True,
        knowgate_default_tenant=tenant, knowgate_evaluation_admin_emails=admin,
        knowgate_api_tokens=json.dumps({"static-fixture": {"user_id": employee, "tenant_id": tenant}}),
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    auth = app.state.auth_service
    root = "/admin/projects"
    status = "/admin/employees/status"
    managers = root + "/example/managers"
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    with TestClient(app) as client:
        creds = _login(client, sender, employee, "")
        service_headers = {"Authorization": "Bearer " + creds["token"]}
        employee_headers = {"Authorization": "Bearer " + creds["session"]}
        admin_headers = {"Authorization": "Bearer " + _login(client, sender, admin, "manage")["session"]}
        assert client.post(root, headers=admin_headers, json={"project_id": "example", "name": "Example"}).status_code == 201
        assert client.patch(managers, headers=employee_headers, json={"email": employee, "assigned": True}).status_code == 403
        assert client.patch(status, headers=employee_headers, json={"email": employee, "disabled": True}).status_code == 403
        assert client.patch(status, headers=admin_headers, json={"email": admin, "disabled": True}).status_code == 409
        assert client.patch(status, headers={**admin_headers, "Origin": "https://wrong.example"},
                            json={"email": employee, "disabled": True}).status_code == 403
        for email in (employee.upper(), employee, another):
            assert client.patch(managers, headers=admin_headers, json={"email": email, "assigned": True}).status_code == 200
        assert client.patch(root + "/absent/managers", headers=admin_headers,
                            json={"email": employee, "assigned": True}).status_code == 404
        assert client.post("/mcp", headers=static, json=rpc).status_code == 200
        assert client.post("/mcp", headers=service_headers, json=rpc).status_code == 200
        assert client.get("/evaluation/traces", headers=employee_headers).status_code == 200
        assert client.post("/auth/login/request", json={"email": employee}).status_code == 202
        old_code = last_code(sender)

        assert client.patch(status, headers=admin_headers, json={"email": employee, "disabled": True}).json()["disabled"]
        assert not auth.store.employee_access("another-tenant", employee).disabled
        assert client.post("/auth/login/request", json={"email": employee}).status_code == 202
        assert last_code(sender) == old_code
        assert client.post("/mcp", headers=static, json=rpc).status_code == 401
        assert client.post("/mcp", headers=service_headers, json=rpc).status_code == 401
        assert client.get("/evaluation/traces", headers=employee_headers).status_code == 401
        assert client.get(managers, headers=admin_headers).json()["managers"] == [
            {"email": another, "disabled": False}, {"email": employee, "disabled": True},
        ]
        assert client.patch(status, headers=admin_headers, json={"email": employee, "disabled": False}).status_code == 200
        assert client.post("/mcp", headers=service_headers, json=rpc).status_code == 401
        assert client.get("/evaluation/traces", headers=employee_headers).status_code == 401
        assert client.post("/auth/login/verify", json={"email": employee, "code": old_code}).status_code == 400
        fresh = _login(client, sender, employee, "")
        assert client.post("/mcp", headers={"Authorization": "Bearer " + fresh["token"]}, json=rpc).status_code == 200
        assert client.patch(managers, headers=admin_headers,
                            json={"email": another, "assigned": False}).status_code == 200
        assert client.get(managers, headers=admin_headers).json()["managers"] == [{"email": employee, "disabled": False}]


def test_verified_signup_bootstraps_admin_and_manages_other_members(live):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    from knowgate.eval.company_members import CompanyMemberStore

    for migration in ("004_user_tags.sql", "005_mcp_evaluation.sql", "006_company_projects.sql"):
        with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
            _apply(conn, migration)
    suffix = uuid4().hex[:8]
    first = f"first-{suffix}@example.com"
    second = f"second-{suffix}@example.com"
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True,
        knowgate_evaluation_admin_emails="", knowgate_default_tenant=f"roles-{suffix}",
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    root = "/admin/members"
    with TestClient(app) as client:
        assert client.get(root).status_code == 401
        assert client.post("/auth/login/request", json={"email": second}).status_code == 202
        one = {"Authorization": "Bearer " + _login(client, sender, first, "manage")["session"]}
        two = {"Authorization": "Bearer " + _login(client, sender, second, "")["session"]}
        assert client.get(root, headers=two).status_code == 403
        assert client.get(root, headers=one).json()["members"] == [
            {"email": first, "is_admin": True, "disabled": False, "tags": []},
            {"email": second, "is_admin": False, "disabled": False, "tags": []},
        ]
        def update(headers, email, admin, tags):
            return client.patch(root, headers=headers, json={"email": email, "admin": admin, "tags": tags})
        assert update(one, first, False, []).status_code == 409
        assert update(one, second, False, ["admin"]).status_code == 422
        assert update(two, second, True, []).status_code == 403
        assert update(one, "not-signed-up@example.com", True, []).status_code == 404
        assert update(one, second, True, ["Design", "manager"]).status_code == 200
        assert client.get("/admin/overview", headers=two).status_code == 200
        assert app.state.auth_service.store.list_user_tags(cfg.knowgate_default_tenant, email=second)[0]["tags"] == [
            "design", "manager",
        ]
        assert client.patch("/admin/employees/status", headers=one,
                            json={"email": second, "disabled": True}).status_code == 409
        assert update(two, first, False, ["dev"]).status_code == 200
        assert client.get(root, headers=one).status_code == 403
        assert update(two, second, False, []).status_code == 409
        store = CompanyMemberStore(app.state.repo, cfg.knowgate_default_tenant, frozenset({"example.com"}))
        store.initialize(frozenset({first}))
        assert not store.is_admin(first)
        assert store.is_admin(second)

        other = CompanyMemberStore(app.state.repo, f"concurrent-{suffix}", frozenset({"example.com"}))
        other.initialize(frozenset())
        now = datetime.now(timezone.utc)
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda email: other.register_verified(email, now), (first, second)))
        assert all(results)
        assert sum(other.is_admin(email) for email in (first, second)) == 1
        assert store.is_admin(second)


def test_browser_cookie_reopens_company_pages_and_is_revoked_on_employee_disable(live):
    from knowgate.auth.web import BROWSER_SESSION_COOKIE

    with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
        for migration in ("004_user_tags.sql", "005_mcp_evaluation.sql", "006_company_projects.sql", "009_browser_sessions.sql"):
            _apply(conn, migration)
        for role in ("anon", "authenticated", "service_role"):
            assert conn.execute(
                "SELECT has_table_privilege(%s, 'public.auth_browser_sessions', 'SELECT')", (role,),
            ).fetchone() == (False,)
    suffix = uuid4().hex[:8]
    admin = f"admin-{suffix}@example.com"
    employee = f"employee-{suffix}@example.com"
    tenant = f"cookie-{suffix}"
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True, knowgate_default_tenant=tenant,
        knowgate_evaluation_admin_emails=admin,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    headers = {"X-KnowGate-Browser": "1"}

    def authenticate(client, email):
        assert client.post("/auth/login/request", headers=headers, json={"email": email}).status_code == 202
        response = client.post("/auth/login/verify", headers=headers, json={
            "email": email, "code": last_code(sender), "purpose": "manage", "browser": True,
        })
        assert response.status_code == 200

    with TestClient(app, base_url="https://example.com") as admin_browser:
        authenticate(admin_browser, admin)
        assert admin_browser.get("/admin/members").status_code == 200
        with TestClient(app, base_url="https://example.com") as employee_browser:
            authenticate(employee_browser, employee)
            cookie = employee_browser.cookies[BROWSER_SESSION_COOKIE]
        # A new HTTP client reads the same server-side session under the same origin.
        with TestClient(app, base_url="https://example.com", cookies={BROWSER_SESSION_COOKIE: cookie}) as reopened:
            assert reopened.get("/evaluation/traces").status_code == 200
            assert reopened.get("/admin/overview").status_code == 403
            assert reopened.post("/auth/tokens/list", headers=headers, json={}).status_code == 200
            assert reopened.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
            assert admin_browser.patch("/admin/employees/status", headers=headers,
                                       json={"email": employee, "disabled": True}).status_code == 200
            assert reopened.get("/evaluation/traces").status_code == 401
            assert admin_browser.patch("/admin/employees/status", headers=headers,
                                       json={"email": employee, "disabled": False}).status_code == 200
            assert reopened.get("/evaluation/traces").status_code == 401
        with app.state.repo._connect() as conn, conn.cursor() as cursor:
            cursor.execute("""
                SELECT session_hash, expires_at - issued_at AS lifetime, revoked_at
                FROM public.auth_browser_sessions WHERE tenant_id = %s AND email = %s
            """, (tenant, employee))
            row = cursor.fetchone()
            assert row["session_hash"] != cookie and len(row["session_hash"]) == 64
            assert row["lifetime"].total_seconds() == 64_800 and row["revoked_at"] is not None


def test_membership_roles_scope_company_review_and_document_counts(live):
    from knowgate.auth.membership import MembershipService

    with psycopg.connect(live.admin_url(live.plain_db), autocommit=True) as conn:
        for migration in ("004_user_tags.sql", "005_mcp_evaluation.sql", "006_company_projects.sql", "011_membership.sql"):
            _apply(conn, migration)
    tenant = "scoped-review"
    email = "workspace-reviewer@example.com"
    cfg = _settings(
        live.app_url(live.plain_db), knowgate_authz_mode="membership", knowgate_evaluation_enabled=True,
        knowgate_default_tenant=tenant, knowgate_evaluation_admin_emails=email,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    with TestClient(app) as client:
        service = MembershipService(app.state.auth_service.membership_store, frozenset({"example.com"}))
        change = dict(tenant_id=tenant, email=email, actor="operator@example.com", reason="Verify review access")
        service.change(action="add", **change)
        service.change(action="grant", workspace_id="lab", roles=("design",), **change)
        service.change(action="grant", workspace_id="main", roles=("dev",), **change)
        lab_trace = None
        for workspace in ("lab", "main", "archive"):
            trace = app.state.repo.save_trace(QueryTrace(
                tenant_id=tenant, workspace_id=workspace, user_id=email, query_text=workspace, abstained=True,
            ))
            if workspace == "lab":
                lab_trace = trace.trace_id
            for role in ("dev", "design"):
                app.state.knowledge_service.ingest_document(DocumentCreateRequest(
                    title=f"{workspace}-{role}", content=f"Guide for {role}", tenant_id=tenant,
                    workspace_id=workspace, tier=KnowledgeTier.GROUP, allowed_roles=[role],
                ))
        headers = {"Authorization": "Bearer " + _login(client, sender, email, "manage")["session"]}
        overview = client.get("/admin/overview", headers=headers)
        assert overview.status_code == 200, overview.text
        summary = overview.json()
        assert summary["workspaces"]
        assert {row["workspace_id"]: row["active_documents"] for row in summary["workspaces"]} == {
            "lab": 1, "main": 1,
        }
        assert summary["active_documents"] == 2
        assert summary["recent_queries"] == 2
        traces = client.get("/evaluation/traces", headers=headers)
        assert {row["workspace_id"] for row in traces.json()["traces"]} == {"main", "lab"}
        service.change(action="revoke", workspace_id="lab", roles=("design",), **change)
        assert client.post(f"/evaluation/traces/{lab_trace}", headers=headers, json={"verdict": "pass"}).status_code == 404
        remaining = client.get("/evaluation/traces", headers=headers)
        assert [row["workspace_id"] for row in remaining.json()["traces"]] == ["main"]
