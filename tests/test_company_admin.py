from unittest.mock import Mock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth_helpers import make_service
from knowgate.eval.company_store import CompanyEvaluationStore, Reviewer
from knowgate.eval.company_web import register_company_evaluation


def test_admin_route_rejects_regular_session_before_accessing_aggregate():
    auth, _, _, _ = make_service()
    admin = "reviewer@example.com"
    employee = "employee@example.com"
    store = Mock(spec=CompanyEvaluationStore)
    store.admin_overview.return_value = {"recent_queries": 2, "workspaces": []}
    store.list.return_value = []
    app = FastAPI()
    register_company_evaluation(
        app, auth, store, tenant="acme", admins=frozenset({admin}),
        public_url="https://example.com",
    )
    employee_headers = {"Authorization": "Bearer " + auth.open_manage_session(employee).session}
    admin_headers = {"Authorization": "Bearer " + auth.open_manage_session(admin).session}
    with TestClient(app) as client:
        shell = client.get("/admin")
        assert shell.status_code == 200
        assert "recent_queries" not in shell.text
        assert client.get("/admin/overview").status_code == 401
        assert client.get("/admin/overview", headers=employee_headers).status_code == 403
        store.admin_overview.assert_not_called()

        response = client.get("/admin/overview", headers=admin_headers)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["recent_queries"] == 2
        store.admin_overview.assert_called_once_with(Reviewer("acme", admin, True, ("dev_general",)))

        response = client.get("/evaluation/traces?filter=reported", headers=employee_headers)
        assert response.status_code == 200 and response.json()["admin"] is False
        store.list.assert_called_once_with(
            Reviewer("acme", employee, False, ("dev_general",)), offset=0, limit=26, review_filter="reported",
        )
