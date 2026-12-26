from __future__ import annotations

import json
import re
import threading
import time
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.activity import _has_any_secret, sanitize_summary
from knowgate.status.learned import POLICY_KEY, LearnedRuleInput, RuleConflict, check_change, duplicate_guidance

VALID_RULE_CATEGORIES = frozenset({"workflow", "sync", "quality", "security", "mcp", "ops"})
VALID_RULE_TARGETS = frozenset({"all", "mcp", "sync", "ci", "status", "local"})
VALID_MATCH_MODES = frozenset({"any", "all"})
SKILL_KIND_SPECS: tuple[dict[str, str], ...] = (
    {"kind": "role", "tag": "skill-role", "label": "역할 스킬", "cadence": "주기적 자기개발 · 주/월/분기"},
    {"kind": "tool", "tag": "skill-tool", "label": "도구·SDK 스킬", "cadence": "버전·공식 문서 변경 시"},
    {"kind": "workflow", "tag": "skill-workflow", "label": "업무 절차 스킬", "cadence": "회고·이슈 발생 시"},
    {"kind": "meta", "tag": "skill-meta", "label": "메타·기준 스킬", "cadence": "수동 관리"},
    {"kind": "general", "tag": "", "label": "일반 운영 규칙", "cadence": "필요 시"},
)
SKILL_KIND_TAG_TO_KIND: dict[str, str] = {
    spec["tag"]: spec["kind"] for spec in SKILL_KIND_SPECS if spec["tag"]
}
VALID_SKILL_KIND_FILTERS = frozenset({"all", "role", "tool", "workflow", "meta", "learned", "general"})
MAX_RULE_TAGS = 16
_RULE_KEY_RE = re.compile(r"[^a-z0-9_-]+")
_RULE_TAG_RE = re.compile(r"[^a-z0-9가-힣._+-]+")

# 실제 서버·CLI·cron 런타임이 DB에서 실시간으로 읽어 동작을 제어하는 시스템 규칙 키
RUNTIME_BOUND_RULE_KEYS: dict[str, str] = {
    "ops-archive-purge": "일간 백업 후 14일 경과 archived 정리 + VACUUM 실행 여부",
    "sync-path-auto-tags": "knowgate sync 경로 기반 자동 태그 추출 여부",
    "sync-5min-change-detect": "5분 변경감지 자동 동기화 실행 여부",
    "ci-github-drift-signal": "POST /api/v1/signals/git-sync Drift 처리 활성 여부",
    "quality-citation-abstention": "대괄호 묶음([uuid1, uuid2]/[chunk_id=uuid]) 인용 파싱 활성 여부",
}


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


def validate_match_mode(raw: str | None) -> str:
    val = (raw or "any").strip().lower()
    if val not in VALID_MATCH_MODES:
        raise ValueError(f"Invalid match_mode '{val}'. Allowed: any, all")
    return val


def validate_skill_kind_filter(raw: str | None) -> str:
    val = (raw or "all").strip().lower()
    if val not in VALID_SKILL_KIND_FILTERS:
        raise ValueError(
            f"Invalid skill_kind '{val}'. Allowed: {', '.join(sorted(VALID_SKILL_KIND_FILTERS))}"
        )
    return val


def _extract_rule_classification_fields(rule: OperatingRule | dict[str, Any]) -> tuple[list[str], str, bool]:
    if isinstance(rule, OperatingRule):
        return list(rule.tags), rule.rule_key, rule.enabled
    raw_tags = rule.get("tags") or []
    tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]
    return tags, str(rule.get("rule_key") or "").strip().lower(), bool(rule.get("enabled", False))


def classify_rule_skill_kind(rule: OperatingRule | dict[str, Any]) -> str:
    tags, _, _ = _extract_rule_classification_fields(rule)
    tag_set = set(tags)
    for spec in SKILL_KIND_SPECS:
        tag = spec["tag"]
        if tag and tag in tag_set:
            return spec["kind"]
    return "general"


def is_learned_rule(rule: OperatingRule | dict[str, Any]) -> bool:
    tags, rule_key, _ = _extract_rule_classification_fields(rule)
    return rule_key.startswith("learned-") or "learned" in tags


def matches_skill_kind(rule: OperatingRule | dict[str, Any], skill_kind: str) -> bool:
    kind = validate_skill_kind_filter(skill_kind)
    if kind == "all":
        return True
    if kind == "learned":
        return is_learned_rule(rule)
    return classify_rule_skill_kind(rule) == kind


def summarize_skill_taxonomy(rules: list[OperatingRule] | list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, dict[str, int]] = {
        spec["kind"]: {"total": 0, "enabled": 0, "learned": 0} for spec in SKILL_KIND_SPECS
    }
    learned_total = 0
    learned_enabled = 0
    for rule in rules:
        _, _, enabled = _extract_rule_classification_fields(rule)
        kind = classify_rule_skill_kind(rule)
        learned = is_learned_rule(rule)
        bucket = counts[kind]
        bucket["total"] += 1
        if enabled:
            bucket["enabled"] += 1
        if learned:
            bucket["learned"] += 1
            learned_total += 1
            if enabled:
                learned_enabled += 1
    return {
        "kinds": [
            {
                "kind": spec["kind"],
                "tag": spec["tag"],
                "label": spec["label"],
                "cadence": spec["cadence"],
                "total": counts[spec["kind"]]["total"],
                "enabled": counts[spec["kind"]]["enabled"],
                "learned": counts[spec["kind"]]["learned"],
            }
            for spec in SKILL_KIND_SPECS
        ],
        "learned_total": learned_total,
        "learned_enabled": learned_enabled,
    }


def normalize_rule_tags(raw: list[str] | str | None) -> list[str]:
    """태그 배열 또는 쉼표 구분 문자열을 소문자 정규화 리스트로 변환한다(비어 있으면 공통/항상 적용)."""
    if raw is None:
        return []
    parts: list[str]
    if isinstance(raw, str):
        parts = [p for p in raw.split(",")]
    elif isinstance(raw, list):
        parts = [str(p) for p in raw]
    else:
        raise ValueError("tags must be a list of strings or a comma-separated string")

    out: list[str] = []
    seen: set[str] = set()
    for part in parts:
        text = part.strip().lstrip("#").lower()
        if not text:
            continue
        if _has_any_secret(text):
            raise ValueError("tags must not contain secret or credential patterns")
        cleaned = _RULE_TAG_RE.sub("-", text).strip("-.")[:48]
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
            if len(out) >= MAX_RULE_TAGS:
                break
    return out


def sanitize_rule_text(raw: str | None, *, field_name: str, max_len: int, required: bool = False) -> str:
    text = " ".join(str(raw or "").split()).strip()
    if required and not text:
        raise ValueError(f"{field_name} is required")
    if _has_any_secret(text):
        raise ValueError(f"{field_name} must not contain secret or credential patterns")
    return sanitize_summary(text, max_len=max_len)


def rule_matches_context(
    rule: OperatingRule,
    *,
    context_tags: set[str],
    target: str | None = None,
    include_global: bool = True,
) -> tuple[bool, str, list[str]]:
    """규칙이 주어진 컨텍스트(태그·대상)에 매칭되는지 판별해 (matched, matched_by, matched_tags)를 반환한다."""
    if not rule.enabled:
        return False, "", []
    if target and target != "all" and rule.target != "all" and rule.target != target:
        return False, "", []
    if not rule.tags:
        return (True, "global", []) if include_global else (False, "", [])
    if not context_tags:
        return False, "", []
    rule_tag_set = set(rule.tags)
    overlap = sorted(rule_tag_set & context_tags)
    if rule.match_mode == "all":
        matched = rule_tag_set.issubset(context_tags)
    else:
        matched = bool(overlap)
    return (matched, "tags" if matched else "", overlap if matched else [])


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
    tags: tuple[str, ...] = field(default_factory=tuple)
    match_mode: str = "any"

    @property
    def enforcement(self) -> str:
        return "runtime" if self.rule_key in RUNTIME_BOUND_RULE_KEYS else "ai_mcp"

    @property
    def scope_type(self) -> str:
        return "global" if not self.tags else "tagged"

    @property
    def skill_kind(self) -> str:
        return classify_rule_skill_kind(self)

    @property
    def is_learned(self) -> bool:
        return is_learned_rule(self)

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "rule_key": self.rule_key,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "target": self.target,
            "enabled": self.enabled,
            "priority": self.priority,
            "tags": list(self.tags),
            "match_mode": self.match_mode,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.snapshot(),
            "tenant_id": self.tenant_id,
            "scope_type": self.scope_type,
            "enforcement": self.enforcement,
            "skill_kind": self.skill_kind,
            "is_learned": self.is_learned,
        }


def _check_version(current: datetime, expected: datetime | None) -> None:
    if expected is not None and current != expected:
        raise RuleConflict("Rule changed. Reload before editing.")


def _restore_target(
    tenant_id: str, rule_id: UUID, change: dict[str, Any], current: OperatingRule | None,
    expected_updated_at: datetime | None,
) -> OperatingRule:
    """Resolve the exact before-image. Never take replacement fields from the client."""
    if change["operation"] == "deleted":
        if current is not None or expected_updated_at is not None:
            raise RuleConflict("The deleted rule has changed.")
    elif change["operation"] == "updated":
        if current is None or expected_updated_at != current.updated_at:
            raise RuleConflict("Rule changed. Reload before restoring.")
    else:
        raise RuleConflict("This event has no prior version.")

    raw = change["before_rule"]
    try:
        prior = OperatingRule(
            id=rule_id, tenant_id=tenant_id, rule_key=change["rule_key"],
            title=sanitize_rule_text(raw["title"], field_name="title", max_len=140, required=True),
            description=sanitize_rule_text(raw["description"], field_name="description", max_len=600),
            category=validate_rule_category(raw["category"]), target=validate_rule_target(raw["target"]),
            enabled=raw["enabled"], priority=raw["priority"], tags=tuple(normalize_rule_tags(raw["tags"])),
            match_mode=validate_match_mode(raw["match_mode"]),
            created_at=datetime.fromisoformat(raw["created_at"]), updated_at=datetime.fromisoformat(raw["updated_at"]),
        )
        # Reject lossy normalisation, malformed types and a different rule's snapshot.
        if (type(prior.enabled) is not bool or type(prior.priority) is not int or not 1 <= prior.priority <= 999
                or not prior.created_at.tzinfo or not prior.updated_at.tzinfo
                or prior.snapshot() != {**raw, "created_at": prior.created_at.isoformat(),
                                        "updated_at": prior.updated_at.isoformat()}):
            raise ValueError
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
        raise RuleConflict("Cannot safely restore this history entry.") from None
    if current:
        if current.rule_key != prior.rule_key or current.created_at != prior.created_at:
            raise RuleConflict("Rule identity changed.")
        if replace(prior, updated_at=current.updated_at) == current:
            raise RuleConflict("This version is already current.")
    return prior


def _restore_actor(change_id: int, prior: OperatingRule) -> dict[str, Any]:
    return {"source": "manual", "restored_from": change_id, "restored_version_at": prior.updated_at.isoformat()}


class OperatingRulesStore(Protocol):
    def history(
        self, tenant_id: str, *, rule_id: UUID | None = None, before: int | None = None, limit: int = 20,
    ) -> list[dict[str, Any]]: ...
    def restore_rule(
        self, *, tenant_id: str, rule_id: UUID, change_id: int, expected_updated_at: datetime | None,
    ) -> OperatingRule | None: ...
    def apply_learned(
        self, tenant_id: str, user_id: str, request: LearnedRuleInput, lease: datetime,
    ) -> OperatingRule | None: ...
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
        tags: list[str] | str | None = None,
        match_mode: str = "any",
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
        tags: list[str] | str | None = None,
        match_mode: str | None = None,
        expected_updated_at: datetime | None = None,
    ) -> OperatingRule | None: ...
    def delete_rule(self, *, tenant_id: str, rule_id: UUID) -> bool: ...
    def lookup_rule_enabled(self, tenant_id: str, rule_key: str) -> bool | None: ...
    def is_rule_enabled(self, tenant_id: str, rule_key: str, *, default: bool = True) -> bool: ...
    def match_rules(
        self,
        tenant_id: str,
        *,
        context_tags: list[str] | str | None = None,
        target: str | None = None,
        include_global: bool = True,
    ) -> list[dict[str, Any]]: ...
    def summary(self, tenant_id: str) -> dict[str, int]: ...


class InMemoryOperatingRulesStore:
    """테스트 및 memory 백엔드용 스레드 안전 운영 규칙 저장소."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: dict[tuple[str, UUID], OperatingRule] = {}
        self._history: dict[str, list[dict[str, Any]]] = {}

    def _record(
        self, before: OperatingRule | None, after: OperatingRule | None, actor: dict[str, Any] | None = None,
    ) -> None:
        rule = after or before
        assert rule
        entries = self._history.setdefault(rule.tenant_id, [])
        entries.append({
            "id": len(entries) + 1, "rule_id": str(rule.id), "rule_key": rule.rule_key,
            "operation": "deleted" if not after else "updated" if before else "created",
            "occurred_at": (after.updated_at if after else datetime.now(timezone.utc)).isoformat(),
            "actor": actor or {"source": "manual"},
            "before_rule": before.snapshot() if before else None,
            "after_rule": after.snapshot() if after else None,
        })

    def history(
        self, tenant_id: str, *, rule_id: UUID | None = None, before: int | None = None, limit: int = 20,
    ) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy([e for e in reversed(self._history.get(tenant_id, []))
                             if (not rule_id or e["rule_id"] == str(rule_id))
                             and (before is None or e["id"] < before)][:limit])

    def restore_rule(
        self, *, tenant_id: str, rule_id: UUID, change_id: int, expected_updated_at: datetime | None,
    ) -> OperatingRule | None:
        with self._lock:
            history = self._history.get(tenant_id, [])
            event = next((e for e in reversed(history) if e["id"] == change_id and e["rule_id"] == str(rule_id)), None)
            if not event:
                return None
            current = self._rules.get((tenant_id, rule_id))
            prior = _restore_target(tenant_id, rule_id, event, current, expected_updated_at)
            if current is None:
                latest = next(e for e in reversed(history) if e["rule_key"] == prior.rule_key)
                if latest["id"] != change_id or any(
                    r.rule_key == prior.rule_key for (tid, _), r in self._rules.items() if tid == tenant_id
                ):
                    raise RuleConflict("Deletion superseded or key already used.")
            restored = replace(prior, updated_at=datetime.now(timezone.utc))
            self._record(current, restored, _restore_actor(change_id, prior))
            self._rules[(tenant_id, rule_id)] = restored
            return restored

    def apply_learned(
        self, tenant_id: str, user_id: str, request: LearnedRuleInput, lease: datetime,
    ) -> OperatingRule | None:
        with self._lock:
            rules = {rule.rule_key: rule for (tid, _), rule in self._rules.items() if tid == tenant_id}
            current = rules.get(request.rule_key)
            last = next((e for e in reversed(self._history.get(tenant_id, []))
                         if e["rule_key"] == request.rule_key), None)
            check_change(request, rules.get(POLICY_KEY), current, last)
            if (
                any(duplicate_guidance(request, rule.snapshot()) for rule in rules.values())
                or any(duplicate_guidance(request, e["before_rule"]) for e in self._history.get(tenant_id, [])
                       if e["before_rule"] and (e["operation"] == "deleted" or e["actor"].get("source") != "agent"))
            ):
                raise RuleConflict("Similar guidance already exists or was removed")
            now = datetime.now(timezone.utc)
            if lease <= now:
                raise PermissionError("Active matching task claim required")
            if request.dry_run:
                return None
            rule = (replace(current, description=request.description, updated_at=now) if current else
                    OperatingRule(id=uuid4(), tenant_id=tenant_id, rule_key=request.rule_key, category="quality",
                                  title=request.title, description=request.description, target="mcp", enabled=True,
                                  priority=150, created_at=now, updated_at=now, tags=tuple(request.tags), match_mode="all"))
            self._rules[(tenant_id, rule.id)] = rule
            self._record(current, rule, request.actor())
            return rule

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
        tags: list[str] | str | None = None,
        match_mode: str = "any",
    ) -> OperatingRule:
        clean_title = sanitize_rule_text(title, field_name="title", max_len=140, required=True)
        clean_desc = sanitize_rule_text(description, field_name="description", max_len=600, required=False)
        clean_cat = validate_rule_category(category)
        clean_target = validate_rule_target(target)
        clean_prio = max(1, min(999, int(priority)))
        clean_tags = tuple(normalize_rule_tags(tags))
        clean_mode = validate_match_mode(match_mode)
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
                tags=clean_tags,
                match_mode=clean_mode,
            )
            self._rules[(tenant_id, rule.id)] = rule
            self._record(None, rule)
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
        tags: list[str] | str | None = None,
        match_mode: str | None = None,
        expected_updated_at: datetime | None = None,
    ) -> OperatingRule | None:
        with self._lock:
            existing = self._rules.get((tenant_id, rule_id))
            if existing is None:
                return None
            _check_version(existing.updated_at, expected_updated_at)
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
                tags=tuple(normalize_rule_tags(tags)) if tags is not None else existing.tags,
                match_mode=validate_match_mode(match_mode) if match_mode is not None else existing.match_mode,
            )
            self._rules[(tenant_id, rule_id)] = updated
            self._record(existing, updated)
            return updated

    def delete_rule(self, *, tenant_id: str, rule_id: UUID) -> bool:
        with self._lock:
            rule = self._rules.pop((tenant_id, rule_id), None)
            if rule:
                self._record(rule, None)
            return rule is not None

    def lookup_rule_enabled(self, tenant_id: str, rule_key: str) -> bool | None:
        with self._lock:
            for (tid, _), r in self._rules.items():
                if tid == tenant_id and r.rule_key == rule_key:
                    return r.enabled
        return None

    def is_rule_enabled(self, tenant_id: str, rule_key: str, *, default: bool = True) -> bool:
        found = self.lookup_rule_enabled(tenant_id, rule_key)
        return default if found is None else found

    def match_rules(
        self,
        tenant_id: str,
        *,
        context_tags: list[str] | str | None = None,
        target: str | None = None,
        include_global: bool = True,
    ) -> list[dict[str, Any]]:
        ctx_set = set(normalize_rule_tags(context_tags))
        norm_target = validate_rule_target(target) if target else None
        out: list[dict[str, Any]] = []
        for r in self.list_rules(tenant_id, enabled_only=True):
            matched, matched_by, matched_tags = rule_matches_context(
                r, context_tags=ctx_set, target=norm_target, include_global=include_global
            )
            if matched:
                entry = r.to_dict()
                entry["matched_by"] = matched_by
                entry["matched_tags"] = matched_tags
                out.append(entry)
        return out

    def summary(self, tenant_id: str) -> dict[str, int]:
        items = self.list_rules(tenant_id)
        enabled = sum(1 for r in items if r.enabled)
        tagged = sum(1 for r in items if r.tags)
        return {
            "total": len(items),
            "enabled": enabled,
            "disabled": len(items) - enabled,
            "global": len(items) - tagged,
            "tagged": tagged,
        }


class PostgresOperatingRulesStore:
    """PostgreSQL 16 Forced RLS 기반 운영 규칙 저장소 (5초 TTL 플래그 캐시 포함)."""

    def __init__(self, repo: PostgresKnowledgeRepository, *, flag_cache_ttl: float = 5.0) -> None:
        self._repo = repo
        self._flag_cache_ttl = flag_cache_ttl
        self._flag_lock = threading.Lock()
        self._flag_cache: dict[tuple[str, str], tuple[float, bool]] = {}

    def _invalidate_tenant_cache(self, tenant_id: str) -> None:
        with self._flag_lock:
            for k in [k for k in self._flag_cache if k[0] == tenant_id]:
                self._flag_cache.pop(k, None)

    @staticmethod
    def _row_to_rule(row: dict[str, Any]) -> OperatingRule:
        rid = row["id"]
        raw_tags = row.get("tags") or []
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
            tags=tuple(str(t) for t in raw_tags if str(t).strip()),
            match_mode=str(row.get("match_mode") or "any"),
        )

    def history(
        self, tenant_id: str, *, rule_id: UUID | None = None, before: int | None = None, limit: int = 20,
    ) -> list[dict[str, Any]]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                """
                SELECT id, rule_id::text, rule_key, operation, occurred_at, actor, before_rule, after_rule
                FROM public.operating_rule_history
                WHERE tenant_id = %s AND (%s::uuid IS NULL OR rule_id = %s)
                    AND (%s::bigint IS NULL OR id < %s)
                ORDER BY id DESC LIMIT %s
                """, (tenant_id, rule_id, rule_id, before, before, limit),
            )
            return [{**row, "occurred_at": row["occurred_at"].isoformat()} for row in cur.fetchall()]

    def restore_rule(
        self, *, tenant_id: str, rule_id: UUID, change_id: int, expected_updated_at: datetime | None,
    ) -> OperatingRule | None:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                """SELECT operation, rule_key, before_rule FROM public.operating_rule_history
                   WHERE tenant_id = %s AND rule_id = %s AND id = %s""",
                (tenant_id, rule_id, change_id),
            )
            event = cur.fetchone()
            if not event:
                return None
            cur.execute("SELECT * FROM public.operating_rules WHERE tenant_id = %s AND id = %s FOR UPDATE",
                        (tenant_id, rule_id))
            row = cur.fetchone()
            current = self._row_to_rule(row) if row else None
            prior = _restore_target(tenant_id, rule_id, event, current, expected_updated_at)
            actor = _restore_actor(change_id, prior)
            cur.execute("SELECT set_config('app.rule_actor', %s, true)", (json.dumps(actor),))
            values = (prior.title, prior.description, prior.category, prior.target, prior.enabled,
                      prior.priority, list(prior.tags), prior.match_mode, tenant_id, rule_id)
            if current:
                cur.execute(
                    """UPDATE public.operating_rules
                       SET title = %s, description = %s, category = %s, target = %s, enabled = %s,
                           priority = %s, tags = %s, match_mode = %s, updated_at = clock_timestamp()
                       WHERE tenant_id = %s AND id = %s RETURNING *""", values,
                )
            else:
                cur.execute(
                    """INSERT INTO public.operating_rules
                       (title, description, category, target, enabled, priority, tags, match_mode,
                        tenant_id, id, rule_key, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, clock_timestamp())
                       ON CONFLICT DO NOTHING RETURNING *""", (*values, prior.rule_key, prior.created_at),
                )
            saved = cur.fetchone()
            if not saved:
                raise RuleConflict("Rule changed or key already used.")
            restored = self._row_to_rule(saved)
            # Check the trigger while we own the live row and its unique key. Checking before
            # INSERT alone would miss a concurrent reuse and deletion of the same key.
            cur.execute(
                """SELECT id, rule_id, occurred_at, actor FROM public.operating_rule_history
                   WHERE tenant_id = %s AND rule_key = %s ORDER BY id DESC LIMIT 2""",
                (tenant_id, prior.rule_key),
            )
            audit = cur.fetchone()
            if (not audit or audit["rule_id"] != rule_id or audit["actor"] != actor
                    or audit["occurred_at"] != restored.updated_at):
                raise RuleConflict("Could not verify the restore history entry.")
            if current is None:
                previous = cur.fetchone()
                if not previous or previous["id"] != change_id:
                    raise RuleConflict("Deletion superseded or key already used.")
            conn.commit()
        self._invalidate_tenant_cache(tenant_id)
        return restored

    def apply_learned(
        self, tenant_id: str, user_id: str, request: LearnedRuleInput, lease: datetime,
    ) -> OperatingRule | None:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            # Serialize learned writes (including absent keys) and manual policy changes.
            cur.execute(
                "SELECT * FROM public.operating_rules WHERE tenant_id = %s AND rule_key = %s FOR UPDATE",
                (tenant_id, POLICY_KEY),
            )
            policy = cur.fetchone()
            cur.execute(
                "SELECT * FROM public.operating_rules WHERE tenant_id = %s AND rule_key = %s FOR UPDATE",
                (tenant_id, request.rule_key),
            )
            current = cur.fetchone()
            cur.execute(
                """SELECT actor, after_rule FROM public.operating_rule_history
                   WHERE tenant_id = %s AND rule_key = %s ORDER BY id DESC LIMIT 1""",
                (tenant_id, request.rule_key),
            )
            check_change(request, self._row_to_rule(policy) if policy else None,
                         self._row_to_rule(current) if current else None, cur.fetchone())
            cur.execute(
                """SELECT title, description FROM public.operating_rules WHERE tenant_id = %s
                   UNION ALL
                   SELECT before_rule->>'title', before_rule->>'description' FROM public.operating_rule_history
                   WHERE tenant_id = %s AND before_rule IS NOT NULL
                     AND (operation = 'deleted' OR actor->>'source' IS DISTINCT FROM 'agent')""",
                (tenant_id, tenant_id),
            )
            if any(duplicate_guidance(request, item) for item in cur):
                raise RuleConflict("Similar guidance already exists or was removed")
            # The task may have been handed off while contacting the tracker or waiting for the rule.
            cur.execute(
                """SELECT 1 FROM public.task_hub_state
                   WHERE tenant_id = %s AND task_key = %s AND claimed_by_user = %s
                     AND claimed_by_device = %s AND claimed_by_agent = %s
                     AND lease_id IS NOT DISTINCT FROM %s::uuid
                     AND lease_until = %s AND lease_until > clock_timestamp()
                   FOR SHARE""",
                (tenant_id, request.task_key, user_id, request.device, request.agent, request.lease_id, lease),
            )
            if not cur.fetchone():
                raise PermissionError("Active matching task claim required")
            if request.dry_run:
                return None
            cur.execute("SELECT set_config('app.rule_actor', %s, true)", (json.dumps(request.actor()),))
            if current:
                cur.execute(
                    """UPDATE public.operating_rules SET description = %s, updated_at = clock_timestamp()
                       WHERE tenant_id = %s AND id = %s RETURNING *""",
                    (request.description, tenant_id, current["id"]),
                )
            else:
                cur.execute(
                    """INSERT INTO public.operating_rules
                           (id, tenant_id, rule_key, title, description, tags, category, target, priority, match_mode)
                       VALUES (%s, %s, %s, %s, %s, %s, 'quality', 'mcp', 150, 'all')
                       ON CONFLICT (tenant_id, rule_key) DO NOTHING RETURNING *""",
                    (uuid4(), tenant_id, request.rule_key, request.title, request.description, request.tags),
                )
            row = cur.fetchone()
            if row is None:
                raise RuleConflict("Rule changed. Read operating rules again.")
            result = self._row_to_rule(row)
            conn.commit()
        self._invalidate_tenant_cache(tenant_id)
        return result

    def list_rules(self, tenant_id: str, *, enabled_only: bool = False) -> list[OperatingRule]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            where_extra = " AND enabled = true" if enabled_only else ""
            cur.execute(
                f"""
                SELECT id, tenant_id, rule_key, category, title, description, target, enabled, priority,
                       tags, match_mode, created_at, updated_at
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
        tags: list[str] | str | None = None,
        match_mode: str = "any",
    ) -> OperatingRule:
        clean_title = sanitize_rule_text(title, field_name="title", max_len=140, required=True)
        clean_desc = sanitize_rule_text(description, field_name="description", max_len=600, required=False)
        clean_cat = validate_rule_category(category)
        clean_target = validate_rule_target(target)
        clean_prio = max(1, min(999, int(priority)))
        clean_tags = normalize_rule_tags(tags)
        clean_mode = validate_match_mode(match_mode)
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
                    id, tenant_id, rule_key, category, title, description, target, enabled, priority, tags, match_mode
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id, tenant_id, rule_key, category, title, description, target, enabled, priority,
                          tags, match_mode, created_at, updated_at
                """,
                (
                    rid,
                    tenant_id,
                    key,
                    clean_cat,
                    clean_title,
                    clean_desc,
                    clean_target,
                    bool(enabled),
                    clean_prio,
                    clean_tags,
                    clean_mode,
                ),
            )
            row = cur.fetchone()
            conn.commit()
        self._invalidate_tenant_cache(tenant_id)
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
        tags: list[str] | str | None = None,
        match_mode: str | None = None,
        expected_updated_at: datetime | None = None,
    ) -> OperatingRule | None:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                """
                SELECT id, tenant_id, rule_key, category, title, description, target, enabled, priority,
                       tags, match_mode, created_at, updated_at
                FROM public.operating_rules
                WHERE tenant_id = %s AND id = %s FOR UPDATE
                """,
                (tenant_id, rule_id),
            )
            existing = cur.fetchone()
            if not existing:
                return None
            _check_version(existing["updated_at"], expected_updated_at)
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
            new_tags = normalize_rule_tags(tags) if tags is not None else list(existing.get("tags") or [])
            new_mode = validate_match_mode(match_mode) if match_mode is not None else str(existing.get("match_mode") or "any")
            cur.execute(
                """
                UPDATE public.operating_rules
                SET title = %s, description = %s, category = %s, target = %s,
                    enabled = %s, priority = %s, tags = %s, match_mode = %s, updated_at = clock_timestamp()
                WHERE tenant_id = %s AND id = %s
                RETURNING id, tenant_id, rule_key, category, title, description, target, enabled, priority,
                          tags, match_mode, created_at, updated_at
                """,
                (
                    new_title,
                    new_desc,
                    new_cat,
                    new_target,
                    new_enabled,
                    new_prio,
                    new_tags,
                    new_mode,
                    tenant_id,
                    rule_id,
                ),
            )
            row = cur.fetchone()
            conn.commit()
        self._invalidate_tenant_cache(tenant_id)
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
        if deleted:
            self._invalidate_tenant_cache(tenant_id)
        return deleted

    def lookup_rule_enabled(self, tenant_id: str, rule_key: str) -> bool | None:
        """캐시 없이 규칙을 읽는다. 미등록이면 None이고, 조회 실패는 예외로 알린다."""
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute(
                "SELECT enabled FROM public.operating_rules WHERE tenant_id = %s AND rule_key = %s LIMIT 1",
                (tenant_id, rule_key),
            )
            row = cur.fetchone()
        return bool(row["enabled"]) if row is not None else None

    def is_rule_enabled(self, tenant_id: str, rule_key: str, *, default: bool = True) -> bool:
        """미등록과 조회 실패를 모두 default로 답한다. 삭제처럼 되돌릴 수 없는 일에는 lookup_rule_enabled를 쓴다."""
        now = time.monotonic()
        ck = (tenant_id, rule_key)
        if self._flag_cache_ttl > 0:
            with self._flag_lock:
                cached = self._flag_cache.get(ck)
                if cached and (now - cached[0]) <= self._flag_cache_ttl:
                    return cached[1]
        try:
            found = self.lookup_rule_enabled(tenant_id, rule_key)
            val = default if found is None else found
        except Exception:
            # 마이그레이션 전/일시 오류 시 기본 동작(default)을 유지
            return default
        if self._flag_cache_ttl > 0:
            with self._flag_lock:
                self._flag_cache[ck] = (now, val)
        return val

    def match_rules(
        self,
        tenant_id: str,
        *,
        context_tags: list[str] | str | None = None,
        target: str | None = None,
        include_global: bool = True,
    ) -> list[dict[str, Any]]:
        ctx_set = set(normalize_rule_tags(context_tags))
        norm_target = validate_rule_target(target) if target else None
        out: list[dict[str, Any]] = []
        for r in self.list_rules(tenant_id, enabled_only=True):
            matched, matched_by, matched_tags = rule_matches_context(
                r, context_tags=ctx_set, target=norm_target, include_global=include_global
            )
            if matched:
                entry = r.to_dict()
                entry["matched_by"] = matched_by
                entry["matched_tags"] = matched_tags
                out.append(entry)
        return out

    def summary(self, tenant_id: str) -> dict[str, int]:
        try:
            items = self.list_rules(tenant_id)
        except Exception:
            return {"total": 0, "enabled": 0, "disabled": 0, "global": 0, "tagged": 0}
        enabled = sum(1 for r in items if r.enabled)
        tagged = sum(1 for r in items if r.tags)
        return {
            "total": len(items),
            "enabled": enabled,
            "disabled": len(items) - enabled,
            "global": len(items) - tagged,
            "tagged": tagged,
        }
