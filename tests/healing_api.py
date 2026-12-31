"""What the two contract files of the owner's read-only healing API share: the host with a fake login, and the paths."""

from __future__ import annotations

import importlib
import json
from types import SimpleNamespace
from typing import Any

from auth_helpers import PEPPER, make_service
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings

URL = "https://kg.example.com"
OWNER = "owner@" + "example.com"
SUMMARY, EVENTS = "/api/v1/healing/summary", "/api/v1/healing/events"
PATHS = (SUMMARY, EVENTS)
STATIC_TOKEN = "static-grant-synthetic-pr6-" + "0123456789abcdef"
PASSWORD = "canary-of-the-database-password"
NOWHERE = f"postgresql://nobody:{PASSWORD}@127.0.0.1:1/none"
LIMITS = ["runs_not_recorded", "findings_not_recorded"]
SUMMARY_LIMITS = [*LIMITS, "other_probes_not_run"]
PROBE_KEYS = {"probe", "status", "anomaly_count", "examined", "truncated"}
SUMMARY_KEYS = {"schema_version", "tenant_id", "mode", "status", "evaluated_at", "errors", "probes", "anomalies", "ledger",
                "limits"}
LEDGER_KEYS = {"status", "last_event_at", "open", "waiting", "retry_allowed", "targets", "truncated", "chronic_actions"}
TARGET_KEYS = {"action_kind", "target_key", "state", "consecutive_failures", "unfinished_attempts", "retry_after"}
PAGE_KEYS = {"schema_version", "tenant_id", "mode", "events", "next_cursor", "limits"}
EVENT_KEYS = {"event_id", "run_id", "attempt_id", "event_kind", "action_kind", "target_key", "reason_code", "actor",
              "occurred_at"}


def module(name: str) -> Any:
    """Imported inside a test, so that a module that is still missing fails that test and not the collection."""
    return importlib.import_module(f"knowgate.healing.{name}")


def settings(tenant: str, dsn: str = NOWHERE, **changes: Any) -> Settings:
    """Everything the routes need. Each change takes one thing away or adds another feature."""
    grant = {STATIC_TOKEN: {"user_id": OWNER, "tenant_id": tenant, "roles": ["sec_admin"], "allow_approvals": True}}
    return Settings(**{
        "_env_file": None, "knowgate_storage_backend": "postgres", "knowgate_database_url": dsn,
        "knowgate_auth_mode": "token", "knowgate_api_" + "tokens": json.dumps(grant), "knowgate_default_tenant": tenant,
        "knowgate_auth_email_enabled": True, "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER, "knowgate_smtp_host": "smtp.example.com",
        "knowgate_smtp_from": "kg@" + "example.com", "knowgate_public_base_url": URL,
        "approval_owner_tenant": tenant, "approval_owner_email": OWNER, "healing_mode": "observe"} | changes)


def client_of(app: Any, auth: Any) -> SimpleNamespace:
    client = TestClient(app, base_url=URL, raise_server_exceptions=False)

    def get(path: str, *, email: str | None = OWNER, headers: dict[str, str] | None = None, method: str = "GET", **query: Any) -> Any:
        login = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        return client.request(method, path, params=query, headers=login | (headers or {}))

    return SimpleNamespace(app=app, auth=auth, client=client, get=get)


_built: list[Any] = []


def close_all() -> None:
    """The connections of the applications that a test has built."""
    while _built:
        repo = _built.pop().state.repo
        if hasattr(repo, "close"):  # not the one in memory
            repo.close()


def host(tenant: str, dsn: str = NOWHERE, *, login_tenant: str | None = None, **changes: Any) -> SimpleNamespace:
    """The real application, with a login that keeps its sessions in memory."""
    auth, _, _, clock = make_service(tenant_id=login_tenant or tenant)
    built = client_of(create_app(settings(tenant, dsn, **changes), email_auth=auth), auth)
    built.clock = clock
    _built.append(built.app)
    return built


def own_log(caplog: Any) -> str:
    """Without psycopg.pool: the pool is shared by the whole server, and it warned about lost connections before."""
    return "\n".join(f"{record.getMessage()} {record.exc_text or ''}" for record in caplog.records
                     if not record.name.startswith("psycopg"))
