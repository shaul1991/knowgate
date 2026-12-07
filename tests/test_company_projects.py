from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from auth_helpers import make_service
from knowgate.eval.company_projects import CompanyProjectStore, ProjectRepository
from knowgate.eval.company_store import CompanyEvaluationStore, Reviewer
from knowgate.eval.company_web import register_company_evaluation


@pytest.mark.parametrize("url", [
    "http://github.com/owner/repo",
    "https://evil.example/owner/repo",
    "https://x@github.com/owner/repo",
    "https://github.com/owner/repo/issues",
    "https://github.com/owner/repo?token=unexpected",
    "https://github.com/owner/%2E%2E",
])
def test_repository_url_must_be_a_github_repository_root(url):
    with pytest.raises(ValidationError):
        ProjectRepository(github_url=url, role="Application")


def test_projects_require_existing_admin_authorization_even_when_input_is_valid():
    auth, _, _, _ = make_service()
    admin = "reviewer@example.com"
    employee = "employee@example.com"
    project_store = Mock(spec=CompanyProjectStore)
    project_store.list_projects.return_value = []
    project_store.create_project.return_value = True
    app = FastAPI()
    register_company_evaluation(
        app, auth, Mock(spec=CompanyEvaluationStore), tenant="acme", admins=frozenset({admin}),
        public_url="https://example.com", project_store=project_store,
    )
    employee_headers = {"Authorization": "Bearer " + auth.open_manage_session(employee).session}
    admin_headers = {"Authorization": "Bearer " + auth.open_manage_session(admin).session}
    payload = {"project_id": "sample-project", "name": "Example"}
    with TestClient(app) as client:
        assert client.get("/admin/projects").status_code == 401
        assert client.get("/admin/projects", headers=employee_headers).status_code == 403
        assert client.post("/admin/projects", headers=employee_headers, json=payload).status_code == 403
        assert client.post("/admin/projects", headers={**admin_headers, "Origin": "https://wrong.example"},
                           json=payload).status_code == 403
        project_store.list_projects.assert_not_called()
        project_store.create_project.assert_not_called()
        assert client.get("/admin/projects", headers=admin_headers).status_code == 200
        project_store.list_projects.assert_called_once_with(
            Reviewer("acme", admin, True, ("dev_general",)), offset=0, limit=26,
        )
        assert client.post("/admin/projects", headers=admin_headers, json=payload).status_code == 201
