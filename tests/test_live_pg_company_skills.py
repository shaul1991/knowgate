"""Exercise the four skill scopes with real PostgreSQL, HTTP authorization and MCP."""

import json
from unittest.mock import patch
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.auth.mailer import MemoryEmailSender
from test_live_pg_auth import ADMIN_URL, _apply, _settings, live  # noqa: F401 - pytest fixture
from test_live_pg_company_evaluation import _login

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Requires a disposable pgvector cluster")


def test_scoped_skill_editors_publish_to_the_right_repo_context(live):
    with psycopg.connect(live.admin_url(live.supa_db), autocommit=True) as conn:
        for migration in (
            "004_user_tags.sql", "005_mcp_evaluation.sql", "006_company_projects.sql", "010_company_skills.sql",
            "010_company_skills.sql",
        ):
            _apply(conn, migration)

    suffix = uuid4().hex[:8]
    admin, editor, manager, employee = (f"{role}-{suffix}@example.com" for role in ("admin", "editor", "manager", "reader"))
    cfg = _settings(
        live.app_url(live.supa_db), knowgate_evaluation_enabled=True, knowgate_default_tenant=f"skills-{suffix}",
        knowgate_evaluation_admin_emails=admin,
    )
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)

    def bearer(token):
        return {"Authorization": "Bearer " + token}

    item_path = "/skills/api/items"

    def skill(scope, scope_id="", *, revision=0, action="publish", markdown="Published guide"):
        return {
            "scope": scope, "scope_id": scope_id, "skill_key": "work-guide",
            "title": f"{scope} guide", "markdown": markdown, "revision": revision, "action": action,
        }

    with TestClient(app) as client:
        admin_session = bearer(_login(client, sender, admin, "manage")["session"])
        role_session = bearer(_login(client, sender, editor, "manage")["session"])
        manager_session = bearer(_login(client, sender, manager, "manage")["session"])
        reader = _login(client, sender, employee, "")
        reader_session = bearer(reader["session"])
        assert client.get("/skills/api/catalog").status_code == 401
        assert client.get("/skills").status_code == 200
        role_data = {"role_id": "backend", "name": "Backend", "editor_emails": [editor]}
        assert client.post("/skills/api/roles", headers=role_session, json=role_data).status_code == 403
        assert client.post("/skills/api/roles", headers=admin_session, json=role_data).status_code == 200
        assert client.get("/skills/api/catalog", headers=reader_session).json()["roles"][0]["editor_emails"] == []
        for project in ("example", "other"):
            assert client.post("/admin/projects", headers=admin_session,
                               json={"project_id": project, "name": project}).status_code == 201
        assert client.patch("/admin/projects/example/managers", headers=admin_session,
                            json={"email": manager, "assigned": True}).status_code == 200
        repo = client.post("/admin/projects/example/repositories", headers=admin_session,
                           json={"github_url": "https://github.com/demo/example-api", "role": "API"}).json()["repository_id"]
        mapping = {"repo_id": repo, "role_ids": ["backend"]}
        assert client.post("/skills/api/repository-roles", headers=admin_session, json=mapping).status_code == 200
        assert client.post(item_path, headers=reader_session, json=skill("company")).status_code == 403
        assert client.post(item_path, headers=manager_session, json=skill("project", "other")).status_code == 403
        assert client.post(item_path, headers=role_session, json=skill("project", "example")).status_code == 403
        for headers, payload in (
            (admin_session, skill("company")), (role_session, skill("role", "backend")),
            (manager_session, skill("project", "example")), (manager_session, skill("repo", repo)),
        ):
            assert client.post(item_path, headers=headers, json=payload).status_code == 200

        draft = skill("repo", repo, revision=1, action="draft", markdown="Unpublished change")
        assert client.post(item_path, headers=manager_session, json=draft).status_code == 200
        assert client.post(item_path, headers=manager_session, json=draft).status_code == 409
        query = {"scope": "repo", "scope_id": repo}
        assert client.get(item_path, headers=manager_session, params=query).json()["skills"][0]["markdown"] == "Unpublished change"
        visible = client.get(item_path, headers=reader_session, params=query).json()["skills"][0]
        assert visible["markdown"] == "Published guide" and visible["revision"] == 1

        rpc = {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
            "name": "get_knowgate_skills", "arguments": {"github_repo": "demo/example-api"},
        }}
        result = client.post("/mcp", headers=bearer(reader["token"]), json=rpc).json()["result"]
        assert not result["isError"]
        skills = json.loads(result["content"][0]["text"])["skills"]
        assert [item["scope"] for item in skills] == ["company", "role", "project", "repo"]
        assert all(item["markdown"] == "Published guide" for item in skills)

        assert client.post("/skills/api/roles", headers=admin_session,
                           json={**role_data, "editor_emails": []}).status_code == 200
        assert client.post(item_path, headers=role_session,
                           json=skill("role", "backend", revision=1)).status_code == 403
        assert client.post(item_path, headers=manager_session,
                           json=skill("repo", repo, revision=2, action="unpublish")).status_code == 200
        assert client.get(item_path, headers=reader_session, params=query).json()["skills"] == []
