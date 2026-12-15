from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.activity import _has_any_secret, sanitize_summary

VALID_RULE_CATEGORIES = frozenset({"workflow", "sync", "quality", "security", "mcp", "ops"})
VALID_RULE_TARGETS = frozenset({"all", "mcp", "sync", "ci", "status", "local"})
_RULE_KEY_RE = re.compile(r"[^a-z0-9_-]+")


def normalize_rule_key(raw: str | None, fallback_title: str = "") -> str:
    base = (raw or "").strip().lower()
    if not base:
        base = re.sub(r"\s+", "-", fallback_title.strip().lower())
    cleaned = _RULE_KEY_RE.sub("-", base).strip("-_")[:64]
    if not cleaned:
        cleaned = f"rule-{uuid4().hex[:8]}"
    return cleaned


def validate_rule_category(raw: str | None) -> str:
    val = (raw or "workflow").strip().lower()
    if val not in VALID_RULE_CATEGORIES:
        raise ValueError(f"Invalid category '{val}'. Allowed: {', '.join(sorted(VALID_RULE_CATEGORIES))}")
    return val


def validate_rule_target(raw: str | None) -> str:
    val = (raw or "all").strip().lower()
    if val not in VALID_RULE_TARGETS:
        raise ValueError(f"Invalid target '{val}'. Allowed: {', '.join(sorted(VALID_RULE_TARGETS))}")
    return val


def sanitize_rule_text(raw: str | None, *, field_name: str, max_len: int, required: bool = False) -> str:
    text = " ".join(str(raw or "").split()).strip()
    if required and not text:
        raise ValueError(f"{field_name} is required")
    if _has_any_secret(text):
        raise ValueError(f"{field_name} must not contain secret or credential patterns")
    return sanitize_summary(text, max_len=max_len)


@dataclass(frozen=True)
class OperatingRule:
    id: UUID
    tenant_id: str
    rule_key: str
    category: str
    title: str
    description: str
    target: str
    enabled: bool
    priority: int
    created_at: datetime
    updated_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "tenant_id": self.tenant_id,
            "rule_key": self.rule_key,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "target": self.target,
            "enabled": self.enabled,
            "priority": self.priority,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


class OperatingRulesStore(Protocol):
    def list_rules(self, tenant_id: str, *, enabled_only: bool = False) -> list[OperatingRule]: ...
    def create_rule(
        self,
        *,
        tenant_id: str,
        title: str,
        description: str = "",
        category: str = "workflow",
        target: str = "all",
        enabled: bool = True,
        priority: int = 100,
        rule_key: str | None = None,
    ) -> OperatingRule: ...
    def update_rule(
        self,
        *,
        tenant_id: str,
        rule_id: UUID,
        title: str | None = None,
        description: str | None = None,
        category: str | None = None,
        target: str | None = None,
        enabled: bool | None = None,
        priority: int | None = None,
    ) -> OperatingRule | None: ...
    def delete_rule(self, *, tenant_id: str, rule_id: UUID) -> bool: ...
    def summary(self, tenant_id: str) -> dict[str, int]: ...


class InMemoryOperatingRulesStore:
    """테스트 및 memory 백엔드용 스레드 안전 운영 규칙 저장소."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: dict[tuple[str, UUID], OperatingRule] = {}

    def list_rules(self, tenant_id: str, *, enabled_only: bool = False) -> list[OperatingRule]:
        with self._lock:
            items = [r for (tid, _), r in self._rules.items() if tid == tenant_id]
        if enabled_only:
            items = [r for r in items if r.enabled]
        items.sort(key=lambda r: (not r.enabled, r.priority, r.created_at))
        return items

    def create_rule(
        self,
        *,
        tenant_id: str,
        title: str,
        description: str = "",
        category: str = "workflow",
        target: str = "all",
        enabled: bool = True,
        priority: int = 100,
        rule_key: str | None = None,
    ) -> OperatingRule:
        clean_title = sanitize_rule_text(title, field_name="title", max_len=140, required=True)
        clean_desc = sanitize_rule_text(description, field_name="description", max_len=600, required=False)
        clean_cat = validate_rule_category(category)
        clean_target = validate_rule_target(target)
        clean_prio = max(1, min(999, int(priority)))
        key = normalize_rule_key(rule_key, clean_title)
        now = datetime.now(timezone.utc)

        with self._lock:
            existing_keys = {r.rule_key for (tid, _), r in self._rules.items() if tid == tenant_id}
            if key in existing_keys:
                key = f"{key[:55]}-{uuid4().hex[:6]}"
            rule = OperatingRule(
                id=uuid4(),
                tenant_id=tenant_id,
                rule_key=key,
                category=clean_cat,
                title=clean_title,
                description=clean_desc,
                target=clean_target,
                enabled=bool(enabled),
                priority=clean_prio,
                created_at=now,
                updated_at=now,
            )
            self._rules[(tenant_id, rule.id)] = rule
            return rule

    def update_rule(
        self,
        *,
        tenant_id: str,
        rule_id: UUID,
        title: str | None = None,
        description: str | None = None,
        category: str | None = None,
        target: str | None = None,
        enabled: bool | None = None,
        priority: int | None = None,
    ) -> OperatingRule | None:
        with self._lock:
            existing = self._rules.get((tenant_id, rule_id))
            if existing is None:
                return None
            updated = OperatingRule(
                id=existing.id,
                tenant_id=existing.tenant_id,
                rule_key=existing.rule_key,
                category=validate_rule_category(category) if category is not None else existing.category,
                title=sanitize_rule_text(title, field_name="title", max_len=140, required=True)
                if title is not None
                else existing.title,
                description=sanitize_rule_text(description, field_name="description", max_len=600, required=False)
                if description is not None
                else existing.description,
                target=validate_rule_target(target) if target is not None else existing.target,
                enabled=bool(enabled) if enabled is not None else existing.enabled,
                priority=max(1, min(999, int(priority))) if priority is not None else existing.priority,
                created_at=existing.created_at,
                updated_at=datetime.now(timezone.utc),
            )
            self._rules[(tenant_id, rule_id)] = updated
            return updated

    def delete_rule(self, *, tenant_id: str, rule_id: UUID) -> bool:
        with self._lock:
            return self._rules.pop((tenant_id, rule_id), None) is not None

    def summary(self, tenant_id: str) -> dict[str, int]:
        items = self.list_rules(tenant_id)
        enabled = sum(1 for r in items if r.enabled)
        return {"total": len(items), "enabled": enabled, "disabled": len(items) - enabled}


class PostgresOperatingRulesStore:
    """PostgreSQL 16 Forced RLS 기반 운영 규칙 저장소."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    @staticmethod
    def _row_to_rule(row: dict[str, Any]) -> OperatingRule:
        rid = row["id"]
        return OperatingRule(
            id=rid if isinstance(rid, UUID) else UUID(str(rid)),
            tenant_id=str(row["tenant_id"]),
            rule_key=str(row["rule_key"]),
            category=str(row["category"]),
            title=str(row["title"]),
            description=str(row["description"] or ""),
            target=str(row["target"]),
            enabled=bool(row["enabled"]),
            priority=int(row["priority"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_rules(self, tenant_id: str, *, enabled_only: bool = False) -> list[OperatingRule]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            where_extra = " AND enabled = true" if enabled_only else ""
            cur.execute(
                f"""
                SELECT id, tenant_id, rule_key, category, title, description, target, enabled, priority, created_at, updated_at
                FROM public.operating_rules
                WHERE tenant_id = %s{where_extra}
                ORDER BY enabled DESC, priority ASC, created_at ASC
                """,
                (tenant_id,),
            )
            return [self._row_to_rule(r) for r in cur.fetchall()]

    def create_rule(
        self,
        *,
        tenant_id: str,
        title: str,
        description: str = "",
        category: str = "workflow",
        target: str = "all",
        enabled: bool = True,
        priority: int = 100,
        rule_key: str | None = None,
    ) -> OperatingRule:
        clean_title = sanitize_rule_text(title, field_name="title", max_len=140, required=True)
        clean_desc = sanitize_rule_text(description, field_name="description", max_len=600, required=False)
        clean_cat = validate_rule_category(category)
        clean_target = validate_rule_target(target)
        clean_prio = max(1, min(999, int(priority)))
        key = normalize_rule_key(rule_key, clean_title)
        rid = uuid4()

        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                "SELECT 1 FROM public.operating_rules WHERE tenant_id = %s AND rule_key = %s",
                (tenant_id, key),
            )
            if cur.fetchone():
                key = f"{key[:55]}-{uuid4().hex[:6]}"
            cur.execute(
                """
                INSERT INTO public.operating_rules (
                    id, tenant_id, rule_key, category, title, description, target, enabled, priority
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id, tenant_id, rule_key, category, title, description, target, enabled, priority, created_at, updated_at
                """,
                (rid, tenant_id, key, clean_cat, clean_title, clean_desc, clean_target, bool(enabled), clean_prio),
            )
            row = cur.fetchone()
            conn.commit()
        assert row is not None
        return self._row_to_rule(row)

    def update_rule(
        self,
        *,
        tenant_id: str,
        rule_id: UUID,
        title: str | None = None,
        description: str | None = None,
        category: str | None = None,
        target: str | None = None,
        enabled: bool | None = None,
        priority: int | None = None,
    ) -> OperatingRule | None:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                """
                SELECT id, tenant_id, rule_key, category, title, description, target, enabled, priority, created_at, updated_at
                FROM public.operating_rules
                WHERE tenant_id = %s AND id = %s
                """,
                (tenant_id, rule_id),
            )
            existing = cur.fetchone()
            if not existing:
                return None
            new_title = (
                sanitize_rule_text(title, field_name="title", max_len=140, required=True)
                if title is not None
                else str(existing["title"])
            )
            new_desc = (
                sanitize_rule_text(description, field_name="description", max_len=600, required=False)
                if description is not None
                else str(existing["description"] or "")
            )
            new_cat = validate_rule_category(category) if category is not None else str(existing["category"])
            new_target = validate_rule_target(target) if target is not None else str(existing["target"])
            new_enabled = bool(enabled) if enabled is not None else bool(existing["enabled"])
            new_prio = max(1, min(999, int(priority))) if priority is not None else int(existing["priority"])
            cur.execute(
                """
                UPDATE public.operating_rules
                SET title = %s, description = %s, category = %s, target = %s,
                    enabled = %s, priority = %s, updated_at = now()
                WHERE tenant_id = %s AND id = %s
                RETURNING id, tenant_id, rule_key, category, title, description, target, enabled, priority, created_at, updated_at
                """,
                (new_title, new_desc, new_cat, new_target, new_enabled, new_prio, tenant_id, rule_id),
            )
            row = cur.fetchone()
            conn.commit()
        return self._row_to_rule(row) if row else None

    def delete_rule(self, *, tenant_id: str, rule_id: UUID) -> bool:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                "DELETE FROM public.operating_rules WHERE tenant_id = %s AND id = %s",
                (tenant_id, rule_id),
            )
            deleted = cur.rowcount > 0
            conn.commit()
        return deleted

    def summary(self, tenant_id: str) -> dict[str, int]:
        try:
            items = self.list_rules(tenant_id)
        except Exception:
            return {"total": 0, "enabled": 0, "disabled": 0}
        enabled = sum(1 for r in items if r.enabled)
        return {"total": len(items), "enabled": enabled, "disabled": len(items) - enabled}
