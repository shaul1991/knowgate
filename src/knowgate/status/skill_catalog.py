from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.activity import _has_any_secret, sanitize_summary

VALID_CATALOG_KINDS = frozenset({"role", "tool", "workflow", "meta"})
VALID_CATALOG_FILTER_KINDS = frozenset({"all", "role", "tool", "workflow", "meta"})
VALID_REFRESH_CADENCES = frozenset(
    {"weekly", "monthly", "quarterly", "biannual", "on-release", "on-incident", "manual"}
)
MAX_CATALOG_SKILLS = 200

_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_KIND_ORDER = {"role": 0, "tool": 1, "workflow": 2, "meta": 3}


def validate_catalog_kind(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if val not in VALID_CATALOG_KINDS:
        raise ValueError(f"Invalid skill kind '{val}'. Allowed: {', '.join(sorted(VALID_CATALOG_KINDS))}")
    return val


def validate_catalog_filter_kind(raw: str | None) -> str:
    val = (raw or "all").strip().lower()
    if val not in VALID_CATALOG_FILTER_KINDS:
        raise ValueError(
            f"Invalid kind filter '{val}'. Allowed: {', '.join(sorted(VALID_CATALOG_FILTER_KINDS))}"
        )
    return val


def validate_refresh_cadence(raw: str | None) -> str:
    val = (raw or "manual").strip().lower()
    if val not in VALID_REFRESH_CADENCES:
        raise ValueError(
            f"Invalid refresh_cadence '{val}'. Allowed: {', '.join(sorted(VALID_REFRESH_CADENCES))}"
        )
    return val


def validate_skill_name(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if not _SKILL_NAME_RE.fullmatch(val):
        raise ValueError(f"Invalid skill_name '{val}'")
    return val


def validate_source_path(raw: str | None) -> str:
    val = (raw or "").strip().replace("\\", "/")
    if not val:
        return ""
    if (
        val.startswith("/")
        or val.startswith("~")
        or ".." in val.split("/")
        or ":" in val
        or _has_any_secret(val)
    ):
        raise ValueError("source_path must be a safe repository-relative path")
    return val[:240]


def validate_source_repo(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if not _REPO_RE.fullmatch(val) or ".." in val or _has_any_secret(val):
        raise ValueError("Invalid source_repo")
    return val


def validate_source_commit(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if not _COMMIT_RE.fullmatch(val):
        raise ValueError("source_commit must be a 7-40 character hex commit SHA")
    return val


def sanitize_catalog_description(raw: str | None) -> str:
    text = " ".join(str(raw or "").split()).strip()
    if _has_any_secret(text):
        raise ValueError("description must not contain secret or credential patterns")
    return sanitize_summary(text, max_len=400)


@dataclass(frozen=True)
class SkillCatalogEntry:
    tenant_id: str
    skill_name: str
    kind: str
    refresh_cadence: str
    description: str
    source_repo: str
    source_path: str
    source_commit: str
    external: bool
    updated_at: datetime
    synced_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_name": self.skill_name,
            "kind": self.kind,
            "refresh_cadence": self.refresh_cadence,
            "description": self.description,
            "source_repo": self.source_repo,
            "source_path": self.source_path,
            "source_commit": self.source_commit,
            "external": self.external,
            "updated_at": self.updated_at.isoformat(),
            "synced_at": self.synced_at.isoformat(),
        }


def _normalize_entries(
    tenant_id: str,
    raw_skills: list[dict[str, Any]],
    *,
    source_repo: str = "",
    source_commit: str = "",
) -> list[SkillCatalogEntry]:
    if len(raw_skills) > MAX_CATALOG_SKILLS:
        raise ValueError(f"Too many skills (max {MAX_CATALOG_SKILLS})")
    repo_clean = validate_source_repo(source_repo)
    commit_clean = validate_source_commit(source_commit)
    now = datetime.now(timezone.utc)
    seen: set[str] = set()
    entries: list[SkillCatalogEntry] = []
    for item in raw_skills:
        name = validate_skill_name(item.get("skill_name"))
        if name in seen:
            raise ValueError(f"Duplicate skill_name '{name}'")
        seen.add(name)
        kind = validate_catalog_kind(item.get("kind"))
        cadence = validate_refresh_cadence(item.get("refresh_cadence"))
        desc = sanitize_catalog_description(item.get("description"))
        item_repo = validate_source_repo(item.get("source_repo")) or repo_clean
        item_path = validate_source_path(item.get("source_path"))
        item_commit = validate_source_commit(item.get("source_commit")) or commit_clean
        external = bool(item.get("external", False))
        raw_updated = item.get("updated_at")
        if isinstance(raw_updated, datetime):
            updated_at = raw_updated if raw_updated.tzinfo else raw_updated.replace(tzinfo=timezone.utc)
        elif isinstance(raw_updated, str) and raw_updated.strip():
            parsed = datetime.fromisoformat(raw_updated.strip().replace("Z", "+00:00"))
            updated_at = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        else:
            updated_at = now
        entries.append(
            SkillCatalogEntry(
                tenant_id=tenant_id,
                skill_name=name,
                kind=kind,
                refresh_cadence=cadence,
                description=desc,
                source_repo=item_repo,
                source_path=item_path,
                source_commit=item_commit,
                external=external,
                updated_at=updated_at,
                synced_at=now,
            )
        )
    return entries


def _build_summary(entries: list[SkillCatalogEntry]) -> dict[str, Any]:
    by_kind = {k: 0 for k in ("role", "tool", "workflow", "meta")}
    latest_synced: datetime | None = None
    source_repo = ""
    source_commit = ""
    for e in entries:
        if e.kind in by_kind:
            by_kind[e.kind] += 1
        if latest_synced is None or e.synced_at > latest_synced:
            latest_synced = e.synced_at
            if e.source_repo:
                source_repo = e.source_repo
            if e.source_commit:
                source_commit = e.source_commit
    return {
        "total": len(entries),
        "by_kind": by_kind,
        "source_repo": source_repo,
        "source_commit": source_commit,
        "last_synced_at": latest_synced.isoformat() if latest_synced else None,
    }


def _sort_entries(entries: list[SkillCatalogEntry]) -> list[SkillCatalogEntry]:
    return sorted(entries, key=lambda e: (_KIND_ORDER.get(e.kind, 99), e.skill_name))


class SkillCatalogStore(Protocol):
    def replace_catalog(
        self,
        tenant_id: str,
        skills: list[dict[str, Any]],
        *,
        source_repo: str = "",
        source_commit: str = "",
        prune: bool = True,
    ) -> dict[str, Any]: ...

    def list_catalog(self, tenant_id: str, *, kind: str = "all") -> list[SkillCatalogEntry]: ...

    def summary(self, tenant_id: str) -> dict[str, Any]: ...


class InMemorySkillCatalogStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[tuple[str, str], SkillCatalogEntry] = {}

    def replace_catalog(
        self,
        tenant_id: str,
        skills: list[dict[str, Any]],
        *,
        source_repo: str = "",
        source_commit: str = "",
        prune: bool = True,
    ) -> dict[str, Any]:
        entries = _normalize_entries(tenant_id, skills, source_repo=source_repo, source_commit=source_commit)
        keep_names = {e.skill_name for e in entries}
        pruned = 0
        with self._lock:
            if prune:
                stale_keys = [
                    key for key in self._rows if key[0] == tenant_id and key[1] not in keep_names
                ]
                for key in stale_keys:
                    del self._rows[key]
                pruned = len(stale_keys)
            for entry in entries:
                self._rows[(tenant_id, entry.skill_name)] = entry
            all_tenant = _sort_entries([v for k, v in self._rows.items() if k[0] == tenant_id])
        return {
            "upserted": len(entries),
            "pruned": pruned,
            "total": len(all_tenant),
            "summary": _build_summary(all_tenant),
        }

    def list_catalog(self, tenant_id: str, *, kind: str = "all") -> list[SkillCatalogEntry]:
        kind_filter = validate_catalog_filter_kind(kind)
        with self._lock:
            rows = [
                v
                for k, v in self._rows.items()
                if k[0] == tenant_id and (kind_filter == "all" or v.kind == kind_filter)
            ]
        return _sort_entries(rows)

    def summary(self, tenant_id: str) -> dict[str, Any]:
        return _build_summary(self.list_catalog(tenant_id))


class PostgresSkillCatalogStore:
    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    def replace_catalog(
        self,
        tenant_id: str,
        skills: list[dict[str, Any]],
        *,
        source_repo: str = "",
        source_commit: str = "",
        prune: bool = True,
    ) -> dict[str, Any]:
        entries = _normalize_entries(tenant_id, skills, source_repo=source_repo, source_commit=source_commit)
        keep_names = [e.skill_name for e in entries]
        pruned = 0
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            for e in entries:
                cur.execute(
                    """
                    INSERT INTO public.skill_catalog (
                        tenant_id, skill_name, kind, refresh_cadence, description,
                        source_repo, source_path, source_commit, external, updated_at, synced_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, skill_name) DO UPDATE SET
                        kind = EXCLUDED.kind,
                        refresh_cadence = EXCLUDED.refresh_cadence,
                        description = EXCLUDED.description,
                        source_repo = EXCLUDED.source_repo,
                        source_path = EXCLUDED.source_path,
                        source_commit = EXCLUDED.source_commit,
                        external = EXCLUDED.external,
                        updated_at = EXCLUDED.updated_at,
                        synced_at = EXCLUDED.synced_at
                    """,
                    (
                        e.tenant_id,
                        e.skill_name,
                        e.kind,
                        e.refresh_cadence,
                        e.description,
                        e.source_repo,
                        e.source_path,
                        e.source_commit,
                        e.external,
                        e.updated_at,
                        e.synced_at,
                    ),
                )
            if prune:
                if keep_names:
                    cur.execute(
                        "DELETE FROM public.skill_catalog WHERE tenant_id = %s AND NOT (skill_name = ANY(%s))",
                        (tenant_id, keep_names),
                    )
                else:
                    cur.execute("DELETE FROM public.skill_catalog WHERE tenant_id = %s", (tenant_id,))
                pruned = cur.rowcount or 0
            conn.commit()
        all_entries = self.list_catalog(tenant_id)
        return {
            "upserted": len(entries),
            "pruned": pruned,
            "total": len(all_entries),
            "summary": _build_summary(all_entries),
        }

    def list_catalog(self, tenant_id: str, *, kind: str = "all") -> list[SkillCatalogEntry]:
        kind_filter = validate_catalog_filter_kind(kind)
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            if kind_filter == "all":
                cur.execute(
                    """
                    SELECT tenant_id, skill_name, kind, refresh_cadence, description,
                           source_repo, source_path, source_commit, external, updated_at, synced_at
                    FROM public.skill_catalog
                    WHERE tenant_id = %s
                    """,
                    (tenant_id,),
                )
            else:
                cur.execute(
                    """
                    SELECT tenant_id, skill_name, kind, refresh_cadence, description,
                           source_repo, source_path, source_commit, external, updated_at, synced_at
                    FROM public.skill_catalog
                    WHERE tenant_id = %s AND kind = %s
                    """,
                    (tenant_id, kind_filter),
                )
            rows = cur.fetchall()
        entries = [
            SkillCatalogEntry(
                tenant_id=r["tenant_id"],
                skill_name=r["skill_name"],
                kind=r["kind"],
                refresh_cadence=r["refresh_cadence"],
                description=r["description"],
                source_repo=r["source_repo"],
                source_path=r["source_path"],
                source_commit=r["source_commit"],
                external=bool(r["external"]),
                updated_at=r["updated_at"],
                synced_at=r["synced_at"],
            )
            for r in rows
        ]
        return _sort_entries(entries)

    def summary(self, tenant_id: str) -> dict[str, Any]:
        return _build_summary(self.list_catalog(tenant_id))
