"""What the owner asked for and what an AI decided, per project (db/migrations/053_project_log.sql).

Bots add entries through the MCP tool, only the owner reads them. Nothing here is searchable or counts as an approval.
"""

from __future__ import annotations

import json
import logging
import re
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.project_log import PROJECT, REFUSED, STATES, Batch, may_set
from knowgate.status.cf_access import normalize_team_domain, parse_allowed_emails
from knowgate.status.weekly import unique_fields

if TYPE_CHECKING:
    from collections.abc import Iterator

    from knowgate.config import Settings

logger = logging.getLogger(__name__)
PAGE_SIZE = 50
_COMPARED = ("said_at", "text", "origin", "title", "reason", "rejected", "revert", "about", "sets")
_COLUMNS = ("tenant_id", "project", "kind", "source", "item", *_COMPARED, "agent", "device")
_INSERT = f"""INSERT INTO public.project_log ({", ".join(_COLUMNS)}) VALUES ({", ".join(["%s"] * len(_COLUMNS))})
ON CONFLICT (tenant_id, project, kind, source, item) DO NOTHING RETURNING id"""
_EXISTING = f"""SELECT id, ({", ".join(_COMPARED)}) IS NOT DISTINCT FROM ({", ".join(["%s"] * len(_COMPARED))}) AS same
FROM public.project_log WHERE tenant_id = %s AND project = %s AND kind = %s AND source = %s AND item = %s"""
NEXT_STEP = (
    "different: this source and item already hold an entry, and yours differs in the text, the time or another field, so it was "
    "not saved. If it is the same matter you are done: keep the returned id. If it is another matter, send it again with another "
    "item. To correct the saved entry, send a new one with another item, about=the returned id and sets=replaced. To correct an "
    "update, send another update with another item, the same about and a said_at that is not earlier."
)


def _utc(column: str) -> str:
    """As text, because Python cannot load every time PostgreSQL holds."""
    return f"""to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')"""


_FROM = f"""FROM public.project_log l LEFT JOIN LATERAL (
    SELECT u.id, u.kind, u.sets, u.origin, u.text, u.source, {_utc("u.said_at")} AS said_at, {_utc("u.recorded_at")} AS recorded_at,
           u.agent, u.device
    FROM public.project_log u WHERE u.tenant_id = l.tenant_id AND u.about = l.id ORDER BY u.said_at DESC, u.id DESC LIMIT 1) c ON true
WHERE l.tenant_id = %(tenant)s AND l.project = %(project)s AND l.kind = %(kind)s"""
_COUNTS = f"SELECT COALESCE(c.sets, 'active') AS state, count(*) AS n {_FROM} GROUP BY 1"
_PAGE = f"""SELECT l.id, COALESCE(c.sets, 'active') AS state, {_utc("l.said_at")} AS said_at, {_utc("l.recorded_at")} AS recorded_at,
    l.text, l.origin, l.title, l.reason, l.rejected, l.revert, l.source, l.agent, l.device, to_jsonb(c) AS change {_FROM}
  AND (%(state)s::text IS NULL OR COALESCE(c.sets, 'active') = %(state)s)
  AND (%(q)s::text IS NULL OR position(lower(%(q)s) IN
       lower(concat_ws(' ', l.text, l.title, l.reason, l.rejected, l.revert, l.source))) > 0)
  AND (%(before)s::bigint IS NULL OR (l.said_at, l.id) < (
       SELECT b.said_at, b.id FROM public.project_log b WHERE b.tenant_id = %(tenant)s AND b.id = %(before)s))
ORDER BY l.said_at DESC, l.id DESC LIMIT {PAGE_SIZE + 1}"""


@dataclass(frozen=True)
class ProjectLog:
    repo: PostgresKnowledgeRepository
    tenant: str
    owner: str  # the one email that may read, lower case
    projects: dict[str, str]  # name -> label on the page

    @contextmanager
    def _cursor(self) -> Iterator[Any]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true), set_config('statement_timeout', '5000', true)", (self.tenant,))
            yield cur

    def record(self, args: dict[str, Any]) -> dict[str, Any]:
        """Save a batch or nothing. A ValueError reaches the caller, so it never quotes the input."""
        batch = Batch.parse(args)
        if batch.project not in self.projects:
            raise ValueError(f"{REFUSED}Unknown project. Use one of: {', '.join(self.projects)}")
        results: list[dict[str, Any]] = []
        with self._cursor() as cur:
            cur.execute("SELECT id, kind FROM public.project_log WHERE tenant_id = %s AND project = %s AND id = ANY(%s::bigint[])",
                        (self.tenant, batch.project, [entry.about for entry in batch.entries if entry.about is not None]))
            kinds = {row["id"]: row["kind"] for row in cur.fetchall()}
            for number, entry in enumerate(batch.entries):
                if entry.about is not None and (entry.about not in kinds or entry.sets not in may_set(
                        entry.kind, entry.origin is not None, kinds[entry.about])):
                    raise ValueError(f"{REFUSED}entries.{number}.about is not an entry of this project, "
                                     "or an entry like this may not set it to that state")
            for entry in batch.entries:
                key = (self.tenant, batch.project, entry.kind, entry.source, entry.item)
                values = [getattr(entry, name) for name in _COMPARED]
                cur.execute(_INSERT, (*key, *values, batch.agent, batch.device))
                if row := cur.fetchone():
                    results.append({"id": row["id"], "result": "saved"})
                    continue
                cur.execute(_EXISTING, (*values, *key))
                row = cur.fetchone()
                results.append({"id": row["id"], "result": "already" if row["same"] else "different"})
        answer: dict[str, Any] = {"entries": results, "grants_authority": False}
        if any(result["result"] == "different" for result in results):
            answer["next_step"] = NEXT_STEP
        return answer

    def page(self, project: str, kind: str, *, state: str | None, before: int | None, q: str | None) -> dict[str, Any]:
        """One page, newest first. LookupError: no such project or kind. ValueError: a wrong filter."""
        if project not in self.projects or kind not in ("owner_request", "ai_decision"):
            raise LookupError("No such project or kind")
        q = (q or "").strip() or None
        if (state is not None and state not in STATES) or (before is not None and not 1 <= before < 2**63) or (
                q is not None and (len(q) > 100 or "\x00" in q)):
            raise ValueError("Invalid state, before or q")
        values = {"tenant": self.tenant, "project": project, "kind": kind, "state": state, "before": before, "q": q}
        with self._cursor() as cur:
            cur.execute(_COUNTS, values)
            counts = dict.fromkeys(STATES, 0) | {row["state"]: row["n"] for row in cur.fetchall()}
            cur.execute(_PAGE, values)
            rows = cur.fetchall()
        entries = rows[:PAGE_SIZE]
        return {"version": 1, "counts": counts, "entries": entries,
                "next_before": entries[-1]["id"] if len(rows) > PAGE_SIZE else None}


def _projects(raw: str) -> dict[str, str] | None:
    try:
        projects = json.loads(raw, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return None
    if not isinstance(projects, dict) or not 1 <= len(projects) <= 50:
        return None
    if all(re.fullmatch(PROJECT, name) and isinstance(label, str) and label.strip() and len(label) <= 40
           for name, label in projects.items()):
        return projects
    return None


def _may_open_status(cfg: Settings, owner: str) -> bool:
    try:
        normalize_team_domain(cfg.knowgate_status_cf_access_team_domain)
        allowed = parse_allowed_emails(cfg.knowgate_status_allowed_emails)
    except ValueError:
        return False
    return bool(cfg.knowgate_status_page_enabled and cfg.knowgate_status_cf_access_aud.strip() and owner in allowed)


def build_project_log(cfg: Settings, repo: object) -> ProjectLog | None:
    """None unless every condition holds. A wrong setting turns off only this feature and is logged without its value."""
    owner = cfg.knowgate_project_log_owner.strip().lower()
    raw = cfg.knowgate_project_log_projects.strip()
    if not owner and not raw:
        return None
    projects = _projects(raw)
    if not owner or projects is None:
        reason = "it needs an owner and a JSON object of 1 to 50 project names with labels"
    elif not (isinstance(repo, PostgresKnowledgeRepository) and cfg.knowgate_jev_profile == "personal"
              and cfg.knowgate_auth_mode == "token"):
        reason = "it needs PostgreSQL, the personal profile and token authentication"
    elif not _may_open_status(cfg, owner):
        reason = "it needs the status page with Cloudflare Access, and the owner among its allowed emails"
    else:
        return ProjectLog(repo=repo, tenant=cfg.knowgate_default_tenant, owner=owner, projects=projects)
    logger.warning("The project log is off: %s", reason)
    return None
