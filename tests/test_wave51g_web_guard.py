"""Wave 5.1g: the shared request guard, and evaluation and skills that no longer import each other."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth_helpers import make_service
from knowgate.auth import web, web_guard
from knowgate.eval import company_projects, company_store, company_types
from knowgate.eval.company_web import register_company_evaluation
from knowgate.skills import models as skill_models
from knowgate.skills import store as skill_store
from knowgate.skills import web as skill_web

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_URL = "https://knowgate.example.com"
ADMIN = "reviewer@example.com"
TRACE = "/evaluation/traces/00000000-0000-0000-0000-000000000001"
# One write route of each module that uses the guard.
WRITES = [
    "/auth/tokens/list", TRACE, "/admin/projects", "/skills/api/items", "/skills/api/items/delete",
    "/skills/api/roles", "/skills/api/repository-roles",
]
READS = ["/admin/overview", "/evaluation/traces", "/admin/projects", "/skills/api/catalog"]


@pytest.fixture
def site():
    auth, _, _, _ = make_service()
    stores = Mock(spec=company_store.CompanyEvaluationStore), Mock(spec=company_projects.CompanyProjectStore), Mock()
    app = FastAPI()
    web.register_email_auth_routes(app, auth, public_base_url=PUBLIC_URL, mcp_server_name="knowgate")
    register_company_evaluation(
        app, auth, stores[0], tenant="acme", admins=frozenset({ADMIN}), public_url=PUBLIC_URL,
        project_store=stores[1], skill_store=skill_store.CompanySkillStore(stores[2]),
    )
    with TestClient(app) as client:
        yield client, auth, stores


def bearer(auth, email=ADMIN):
    return {"Authorization": "Bearer " + auth.open_manage_session(email).session}


@pytest.mark.parametrize(("old", "new"), [
    ("_secure", "secure"), ("_json_error", "json_error"), ("_origin_of", "origin_of"),
    ("_browser_request", "browser_request"), ("_cross_site_rejection", "cross_site_rejection"),
    ("_read_json_object", "read_json_object"), ("_bearer", "bearer"), ("_INVALID_BODY", "INVALID_BODY"),
    ("_ALLOWED_FETCH_SITES", "ALLOWED_FETCH_SITES"),
    *((name, name) for name in (
        "resolve_web_session", "SECURITY_HEADERS", "CONTENT_SECURITY_POLICY", "MAX_BODY_BYTES",
        "BROWSER_SESSION_COOKIE", "BROWSER_REQUEST_HEADER",
    )),
])
def test_auth_web_keeps_the_guard_under_its_old_names(old, new):
    assert getattr(web, old) is getattr(web_guard, new)


def test_shared_types_are_the_same_objects_everywhere():
    for module in (company_store, company_projects, skill_store, skill_web):
        assert module.Reviewer is company_types.Reviewer
    for module in (company_projects, skill_models):
        assert module.ProjectRepository is company_types.ProjectRepository


@pytest.mark.parametrize("path", WRITES)
@pytest.mark.parametrize(("headers", "status", "detail"), [
    ({"Origin": "https://attacker.example.net"}, 403, "cross-site request rejected"),
    ({"Origin": "null"}, 403, "cross-site request rejected"),
    ({"Origin": PUBLIC_URL + ".attacker.example.net"}, 403, "cross-site request rejected"),
    ({"Sec-Fetch-Site": "cross-site"}, 403, "cross-site request rejected"),
    ({"Origin": PUBLIC_URL, "Sec-Fetch-Site": "same-site"}, 403, "cross-site request rejected"),
    ({"Content-Type": "text/plain"}, 415, "content type must be application/json"),
    ({"Content-Type": "application/x-www-form-urlencoded"}, 415, "content type must be application/json"),
])
def test_every_write_rejects_other_sites_even_for_an_administrator(site, path, headers, status, detail):
    client, auth, stores = site
    response = client.post(path, content="{}", headers={"Content-Type": "application/json", **bearer(auth), **headers})
    assert (response.status_code, response.json()) == (status, {"detail": detail})
    assert web_guard.SECURITY_HEADERS.items() <= {name: response.headers.get(name) for name in web_guard.SECURITY_HEADERS}.items()
    assert not any(store.mock_calls for store in stores)


@pytest.mark.parametrize("path", WRITES)
def test_every_write_needs_the_browser_header_with_a_session_cookie(site, path):
    client, _, stores = site
    headers = {"Cookie": f"{web_guard.BROWSER_SESSION_COOKIE}=stolen", "Origin": PUBLIC_URL}
    response = client.post(path, json={}, headers=headers)
    assert (response.status_code, response.json()) == (403, {"detail": "browser request header required"})
    # With the header the request reaches the session check, which refuses the unknown cookie.
    assert client.post(path, json={}, headers={**headers, web_guard.BROWSER_REQUEST_HEADER: "1"}).status_code == 401
    assert not any(store.mock_calls for store in stores)


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer forged"}, {"Authorization": "Basic x"}])
def test_every_route_needs_a_session(site, headers):
    client, _, stores = site
    for path in WRITES:
        assert client.post(path, json={}, headers=headers).status_code == 401, path
    for path in READS:
        assert client.get(path, headers=headers).status_code == 401, path
    assert not any(store.mock_calls for store in stores)


def test_an_invalid_bearer_does_not_fall_back_to_the_browser_session():
    service = Mock()
    service.resolve_manage_session.return_value = None
    request = Mock(headers={"authorization": "Bearer forged"}, cookies={web_guard.BROWSER_SESSION_COOKIE: "valid"})
    assert web_guard.resolve_web_session(service, request) is None
    service.resolve_browser_session.assert_not_called()


def test_a_session_of_another_tenant_is_refused(site):
    client, _, stores = site
    other, _, _, _ = make_service(tenant_id="other")
    assert client.get("/skills/api/catalog", headers=bearer(other)).status_code == 401
    assert not stores[2].mock_calls


def test_a_same_origin_request_passes_the_guard(site):
    client, auth, _ = site
    for origin in (PUBLIC_URL, "http://testserver"):
        headers = {**bearer(auth), "Origin": origin, "Sec-Fetch-Site": "same-origin"}
        assert client.post("/skills/api/items", json={}, headers=headers).status_code == 422  # reached validation
        assert client.post("/admin/projects", json={}, headers=headers).status_code == 422


def test_evaluation_hands_the_skill_routes_its_own_session_check():
    auth, _, _, _ = make_service()
    routes, app = Mock(spec=["register_routes"]), FastAPI()
    register_company_evaluation(
        app, auth, Mock(), tenant="acme", admins=frozenset({ADMIN}), public_url=PUBLIC_URL + "/base", skill_store=routes,
    )
    (given, reviewer_for, origin, domains), _ = routes.register_routes.call_args
    assert (given, origin, domains) == (app, PUBLIC_URL, frozenset({"example.com"}))
    headers = {name.lower(): value for name, value in bearer(auth).items()}
    assert reviewer_for(Mock(headers=headers, cookies={})) == company_types.Reviewer("acme", ADMIN, True, ("dev_general",))
    assert reviewer_for(Mock(headers={}, cookies={})) is None


def test_skill_routes_exist_only_with_a_skill_store():
    auth, _, _, _ = make_service()
    app = FastAPI()
    register_company_evaluation(app, auth, Mock(), tenant="acme", admins=frozenset(), public_url=PUBLIC_URL)
    with TestClient(app) as client:
        assert client.get("/skills").status_code == 404
        assert client.get("/skills/api/catalog").status_code == 404


def test_no_boundary_exception_is_left_for_this_work():
    done = subprocess.run([sys.executable, ROOT / "tools/check_boundaries.py", "--json"], capture_output=True, text=True)
    result = json.loads(done.stdout)
    assert result["ok"], result["problems"]
    assert not result["known"].get("5.1g.txt")
    assert not [entry for entry in result["allowed"] if entry.startswith(("knowgate.eval.company", "knowgate.skills"))]


@pytest.mark.parametrize(("module", "absent"), [
    ("knowgate.skills.web", "knowgate.eval.company_store"), ("knowgate.eval.company_web", "knowgate.skills"),
])
def test_each_block_loads_without_the_other(module, absent):
    code = f"import sys, {module}; sys.exit({absent!r} in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
