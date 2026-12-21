from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime, timezone
from typing import Any

from knowgate.adapters.ai.failure import describe
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.tasks.jira_client import JiraClientError, TaskTrackerPort
from knowgate.tasks.models import (
    ClaimTaskInput,
    CompleteTaskInput,
    CreateTaskInput,
    GetTaskContextInput,
    HandoffTaskInput,
    ListTasksInput,
    TaskItem,
    TaskState,
)
from knowgate.tasks.store import InMemoryTaskStateStore, PostgresTaskStateStore, TaskStateStore

logger = logging.getLogger(__name__)

_IN_PROGRESS_STATUSES = ("In Progress", "진행 중")
_DONE_STATUSES = ("Done", "완료")


def _knowledge_error(exc: Exception) -> dict[str, Any]:
    return describe(exc) or {
        "operation": None,
        "reason": "internal",
        "http_status": None,
        "message": "지식 처리 실패 · 서비스 로그를 확인하세요. 자료가 없다는 뜻이 아닙니다.",
    }


def _escape_jql_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _extract_area(labels: list[str]) -> str | None:
    for lb in labels:
        if lb.startswith("area:"):
            return lb.split(":", 1)[1]
    return None


def _extract_alm_track(labels: list[str]) -> str | None:
    for lb in labels:
        if lb.startswith("alm:"):
            val = lb.split(":", 1)[1].strip().lower()
            if val in ("new", "enhance", "maint", "retire"):
                return val
    return None


def _usage_mode(labels: list[str]) -> str:
    # 여러 영역이 섞였거나 영역을 확정할 수 없으면 최소 항목만 허용한다.
    areas = {label for label in labels if label.startswith("area:")}
    allowed = {"area:startup", "area:personal", "area:oss", "area:infra", "area:research"}
    return "full" if len(areas) == 1 and areas <= allowed else "minimal"


def _extract_requires(labels: list[str]) -> list[str]:
    return [lb.split(":", 1)[1] for lb in labels if lb.startswith("req:")]


def _is_compatible(requires: list[str], capabilities: list[str]) -> bool:
    if not capabilities:
        return True
    if not requires or "any" in requires:
        return True
    cap_set = set(capabilities)
    return all(req in cap_set for req in requires)


def _format_lease(state: TaskState | None) -> dict[str, Any] | None:
    if state is None:
        return None
    now = datetime.now(timezone.utc)
    active = state.lease_until is not None and state.lease_until > now
    return {
        "active": active,
        "claimed_by_device": state.claimed_by_device if active else None,
        "claimed_by_agent": state.claimed_by_agent if active else None,
        "lease_until": state.lease_until.isoformat() if active and state.lease_until else None,
        "handoff_summary": state.handoff_summary,
        "next_step": state.next_step,
        "git_ref": state.git_ref,
        "artifacts": state.artifacts,
        "blocked_reason": state.blocked_reason,
        "updated_at": state.updated_at.isoformat() if state.updated_at else None,
    }


def _issue_summary_dict(item: TaskItem, state: TaskState | None) -> dict[str, Any]:
    return {
        "key": item.key,
        "url": item.url,
        "summary": item.summary,
        "status": item.status,
        "priority": item.priority,
        "issue_type": item.issue_type,
        "area": _extract_area(item.labels),
        "alm_track": _extract_alm_track(item.labels),
        "requires": _extract_requires(item.labels),
        "labels": item.labels,
        "parent_key": item.parent_key,
        "updated": item.updated,
        "hub_state": _format_lease(state),
    }


_CUSTOM_FIELD_RE = re.compile(r"^customfield_[0-9]+$")


class TaskHubService:
    """Unified multi-device task orchestration facade over Jira + KnowGate RAG."""

    def __init__(
        self,
        tracker: TaskTrackerPort,
        state_store: TaskStateStore,
        ask_service: AskService | None = None,
        *,
        knowledge_service: KnowledgeService | None = None,
        record_to_knowledge: bool = True,
        worklog_workspace: str = "main",
        default_project: str = "HUB",
        followup_link_type: str = "Relates",
        area_field_id: str = "",
        area_field_map: dict[str, str] | None = None,
        allowed_tenant: str | None = None,
        allowed_users: frozenset[str] | None = None,
    ) -> None:
        self.tracker = tracker
        self.state_store = state_store
        self.ask_service = ask_service
        self.knowledge_service = knowledge_service
        self.record_to_knowledge = record_to_knowledge
        self.worklog_workspace = worklog_workspace.strip() or "main"
        self.default_project = default_project.strip().upper() or "HUB"
        self.followup_link_type = followup_link_type.strip()
        clean_field_id = area_field_id.strip()
        if clean_field_id and not _CUSTOM_FIELD_RE.fullmatch(clean_field_id):
            raise ValueError("area_field_id must match customfield_<digits>")
        self.area_field_id = clean_field_id
        self.area_field_map = {
            k.strip().lower(): v.strip()
            for k, v in (area_field_map or {}).items()
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
        }
        self.allowed_tenant = allowed_tenant.strip() if isinstance(allowed_tenant, str) and allowed_tenant.strip() else None
        self.allowed_users = frozenset(u.strip() for u in (allowed_users or ()) if u.strip())

    def _resolve_area_extra_fields(self, labels: list[str]) -> dict[str, Any] | None:
        if not self.area_field_id or not self.area_field_map:
            return None
        areas = {
            lb.split(":", 1)[1].strip().lower()
            for lb in labels
            if lb.startswith("area:") and lb.split(":", 1)[1].strip()
        }
        if len(areas) != 1:
            return None
        mapped = self.area_field_map.get(next(iter(areas)))
        if not mapped:
            return None
        return {self.area_field_id: {"value": mapped}}

    def _authorize(self, principal: Principal) -> None:
        if self.allowed_tenant is not None and principal.tenant_id != self.allowed_tenant:
            raise PermissionError("Task Hub access denied for this tenant")
        if self.allowed_users and principal.user_id not in self.allowed_users:
            raise PermissionError("Task Hub access denied for this user")

    @contextmanager
    def personal_claim(self, principal: Principal, task_key: str, device: str, agent: str) -> Iterator[datetime]:
        """Verify a live, unambiguous personal claim without copying any tracker text."""
        self._authorize(principal)
        if task_key.split("-", 1)[0] != self.default_project:
            raise PermissionError("Task outside the default project")
        state = self.state_store.get_state(principal.tenant_id, task_key)
        if (not state or not state.lease_until or state.lease_until <= datetime.now(timezone.utc)
                or state.claimed_by_user != principal.user_id or state.claimed_by_device != device
                or state.claimed_by_agent != agent):
            raise PermissionError("Active matching task claim required")
        try:
            issue = self.tracker.get_issue(task_key)
        except Exception:
            raise PermissionError("Cannot verify task eligibility") from None
        if (issue.key != task_key or issue.status not in _IN_PROGRESS_STATUSES
                or _usage_mode([label.strip().lower() for label in issue.labels]) != "full"):
            raise PermissionError("An in-progress personal task is required")
        if isinstance(self.state_store, InMemoryTaskStateStore):
            with self.state_store.hold_claim(principal.tenant_id, state):
                yield state.lease_until
        elif isinstance(self.state_store, PostgresTaskStateStore):
            # The SQL store locks the same lease in the rule transaction itself.
            yield state.lease_until
        else:
            raise PermissionError("Cannot guarantee an atomic claim check")

    def list_tasks(self, principal: Principal, params: ListTasksInput) -> dict[str, Any]:
        self._authorize(principal)
        project = params.project_key or self.default_project
        clauses = [f'project = "{_escape_jql_str(project)}"']
        if params.area:
            clauses.append(f'labels = "area:{_escape_jql_str(params.area)}"')
        if params.alm_track:
            clauses.append(f'labels = "alm:{_escape_jql_str(params.alm_track)}"')
        if params.status:
            clauses.append(f'status = "{_escape_jql_str(params.status)}"')
        elif not params.include_done:
            clauses.append("statusCategory != Done")
        jql = " AND ".join(clauses) + " ORDER BY updated DESC"

        issues = self.tracker.search_issues(jql, max_results=params.limit)
        if params.capabilities:
            issues = [item for item in issues if _is_compatible(_extract_requires(item.labels), params.capabilities)]

        states = self.state_store.get_states(principal.tenant_id, [i.key for i in issues])
        return {
            "project_key": project,
            "count": len(issues),
            "tasks": [_issue_summary_dict(item, states.get(item.key)) for item in issues],
        }

    def get_task_context(self, principal: Principal, params: GetTaskContextInput) -> dict[str, Any]:
        self._authorize(principal)
        issue = self.tracker.get_issue(params.task_key)
        state = self.state_store.get_state(principal.tenant_id, issue.key)

        related_knowledge: dict[str, Any] | None = None
        if params.include_knowledge and self.ask_service is not None:
            query_parts = [issue.summary]
            if state and state.next_step:
                query_parts.append(state.next_step)
            query = " — ".join(p for p in query_parts if p)[:400]
            rag_principal = Principal(
                user_id=principal.user_id,
                roles=list(principal.roles),
                tenant_id=principal.tenant_id,
                workspace_id=params.workspace_id or principal.workspace_id,
                context=dict(principal.context),
            )
            try:
                rag_res = self.ask_service.ask(rag_principal, query)
                related_knowledge = {
                    "abstained": rag_res.abstained,
                    "answer": None if rag_res.abstained else rag_res.answer,
                    "citations": [
                        {
                            "document_title": c.document_title,
                            "section_path": c.section_path,
                            "snippet": c.snippet[:300],
                        }
                        for c in rag_res.citations[:5]
                    ],
                    "ai_failures": rag_res.ai_failures,
                    "error": None,
                }
            except Exception as exc:
                logger.warning("Task context RAG lookup failed for %s: %s", issue.key, type(exc).__name__)
                # 기권(근거 부족 판단)이 아니라 조회 자체가 실패한 것이다.
                related_knowledge = {
                    "abstained": False,
                    "answer": None,
                    "citations": [],
                    "ai_failures": [],
                    "error": _knowledge_error(exc),
                }

        return {
            "task": {
                **_issue_summary_dict(issue, state),
                "description": issue.description,
                "created": issue.created,
                "comments": [c.model_dump() for c in issue.comments],
            },
            "related_knowledge": related_knowledge,
        }

    def create_task(self, principal: Principal, params: CreateTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        project = params.project_key or self.default_project
        labels: list[str] = [f"area:{params.area}"]
        if params.alm_track:
            labels.append(f"alm:{params.alm_track}")
        for req in params.requires or ["any"]:
            tag = req if req.startswith("req:") else f"req:{req}"
            if tag not in labels:
                labels.append(tag)
        for extra in params.labels:
            if extra not in labels:
                labels.append(extra)

        extra_fields = self._resolve_area_extra_fields(labels)
        create_kwargs: dict[str, Any] = {
            "project_key": project,
            "summary": params.title,
            "description": params.description,
            "issue_type": params.issue_type,
            "labels": labels,
            "priority": params.priority,
            "parent_key": params.parent_key,
        }
        if extra_fields:
            create_kwargs["extra_fields"] = extra_fields
        created = self.tracker.create_issue(**create_kwargs)
        return {
            "created": True,
            "task": _issue_summary_dict(created, None),
        }

    def claim_task(self, principal: Principal, params: ClaimTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        # Verify task exists before claiming so typos do not create orphan lease rows.
        issue = self.tracker.get_issue(params.task_key)
        state = self.state_store.claim(
            tenant_id=principal.tenant_id,
            task_key=issue.key,
            device=params.device,
            agent=params.agent,
            user_id=principal.user_id,
            lease_minutes=params.lease_minutes,
            force=params.force,
        )
        new_status = self.tracker.transition_issue(issue.key, _IN_PROGRESS_STATUSES)
        self.tracker.add_comment(
            issue.key,
            f"[TaskHub Claim] device={params.device} agent={params.agent} lease_until={state.lease_until.isoformat() if state.lease_until else ''}",
        )
        return {
            "claimed": True,
            "usage_mode": _usage_mode(issue.labels),
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "hub_state": _format_lease(state),
        }

    def handoff_task(self, principal: Principal, params: HandoffTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        issue = self.tracker.get_issue(params.task_key)
        state = self.state_store.handoff(
            tenant_id=principal.tenant_id,
            task_key=issue.key,
            summary=params.summary,
            next_step=params.next_step,
            git_ref=params.git_ref,
            artifacts=params.artifacts,
            blocked_reason=params.blocked_reason,
        )
        lines = ["[TaskHub Handoff]"]
        if params.device or params.agent:
            lines.append(f"From: {params.device or '-'} / {params.agent or '-'}")
        lines.append(f"Summary: {params.summary}")
        lines.append(f"Next step: {params.next_step}")
        if params.git_ref:
            lines.append(f"Git ref: {params.git_ref}")
        if params.artifacts:
            lines.append("Artifacts: " + ", ".join(params.artifacts))
        if params.blocked_reason:
            lines.append(f"Blocked: {params.blocked_reason}")
        self.tracker.add_comment(issue.key, "\n".join(lines))

        new_status = None
        if params.target_status:
            new_status = self.tracker.transition_issue(issue.key, (params.target_status,))

        return {
            "handed_off": True,
            "usage_mode": _usage_mode(issue.labels),
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "hub_state": _format_lease(state),
        }

    def complete_task(
        self,
        principal: Principal,
        params: CompleteTaskInput,
        *,
        allowed_workspaces: list[str] | None = None,
    ) -> dict[str, Any]:
        self._authorize(principal)
        issue = self.tracker.get_issue(params.task_key)
        state = self.state_store.complete(
            tenant_id=principal.tenant_id,
            task_key=issue.key,
            summary=params.summary,
            artifacts=params.artifacts,
        )
        lines = ["[TaskHub Completed]"]
        if params.device or params.agent:
            lines.append(f"By: {params.device or '-'} / {params.agent or '-'}")
        lines.append(f"Summary: {params.summary}")
        if params.artifacts:
            lines.append("Artifacts: " + ", ".join(params.artifacts))

        created_followups: list[dict[str, Any]] = []
        parent_project = issue.key.split("-", 1)[0]
        parent_area = _extract_area(issue.labels) or "personal"
        for fu in params.followups:
            fu_area = fu.area or parent_area
            fu_desc = (fu.description + "\n\n" if fu.description else "") + f"Follow-up from {issue.key}"
            fu_res = self.create_task(
                principal,
                CreateTaskInput(
                    title=fu.title,
                    description=fu_desc,
                    project_key=parent_project,
                    area=fu_area,  # type: ignore[arg-type]
                    alm_track=fu.alm_track,
                    requires=fu.requires,
                    priority=fu.priority,
                    parent_key=issue.parent_key,
                ),
            )
            fu_task = fu_res["task"]
            fu_task["linked_to_source"] = self._link_followup(issue.key, fu_task["key"])
            created_followups.append(fu_task)

        if created_followups:
            lines.append("Follow-ups: " + ", ".join(f["key"] for f in created_followups))

        self.tracker.add_comment(issue.key, "\n".join(lines))
        new_status = self.tracker.transition_issue(issue.key, _DONE_STATUSES)

        knowledge_indexed = False
        knowledge_document_id: str | None = None
        knowledge_error: dict[str, Any] | None = None
        can_write_worklog = allowed_workspaces is None or self.worklog_workspace in allowed_workspaces
        if self.knowledge_service is not None and self.record_to_knowledge and can_write_worklog:
            try:
                knowledge_document_id = self._index_completed_worklog(
                    principal=principal,
                    issue=issue,
                    parent_area=parent_area,
                    params=params,
                    created_followups=created_followups,
                )
                knowledge_indexed = True
            except Exception as exc:
                logger.warning("Failed to auto-index completed worklog for %s: %s", issue.key, type(exc).__name__)
                knowledge_error = _knowledge_error(exc)

        return {
            "completed": True,
            "usage_mode": _usage_mode(issue.labels),
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "followups_created": created_followups,
            "hub_state": _format_lease(state),
            "knowledge_indexed": knowledge_indexed,
            "knowledge_document_id": knowledge_document_id,
            "knowledge_error": knowledge_error,
        }

    def _link_followup(self, source_key: str, followup_key: str) -> bool:
        # 설명의 "Follow-up from" 문구는 항상 남으므로 연결 실패가 완료 처리를 막지 않게 한다.
        if not self.followup_link_type:
            return False
        try:
            self.tracker.link_issues(source_key, followup_key, self.followup_link_type)
        except (JiraClientError, LookupError) as exc:
            logger.warning("Failed to link follow-up %s to %s: %s", followup_key, source_key, exc)
            return False
        return True

    def _index_completed_worklog(
        self,
        *,
        principal: Principal,
        issue: TaskItem,
        parent_area: str,
        params: CompleteTaskInput,
        created_followups: list[dict[str, Any]],
    ) -> str:
        assert self.knowledge_service is not None
        today = date.today()
        source_filename = f"worklog/{issue.key}.md"

        body_lines = [
            f"# {issue.key}: {issue.summary}",
            "",
            f"- 완료일: {today.isoformat()}",
            f"- 영역: {parent_area}",
        ]
        if params.device or params.agent:
            body_lines.append(f"- 수행 주체: {params.device or '-'} / {params.agent or '-'}")
        if issue.url:
            body_lines.append(f"- Jira: {issue.url}")
        body_lines.extend(["", "## 요약", params.summary.strip()])
        if params.artifacts:
            body_lines.extend(["", "## 산출물", *(f"- {a}" for a in params.artifacts)])
        if created_followups:
            body_lines.extend(
                ["", "## 후속 작업", *(f"- {f['key']}: {f['summary']}" for f in created_followups)]
            )

        tags: list[str] = ["worklog", parent_area.lower(), issue.key.lower()]
        for lb in issue.labels:
            norm = lb.strip().lower()
            if norm and norm not in tags:
                tags.append(norm)

        prev_docs = [
            d
            for d in self.knowledge_service.list_documents(
                tenant_id=principal.tenant_id,
                workspace_id=self.worklog_workspace,
            )
            if d.source_type == "task_hub_worklog"
            and d.source_filename == source_filename
            and d.status == DocumentStatus.ACTIVE
            and d.owner_id == principal.user_id
        ]

        saved_doc, _ = self.knowledge_service.ingest_document(
            DocumentCreateRequest(
                title=f"[Worklog] {issue.key}: {issue.summary}",
                content="\n".join(body_lines),
                tier=KnowledgeTier.PERSONAL,
                owner_id=principal.user_id,
                allowed_roles=list(principal.roles),
                scope_labels={},
                tags=tags,
                status=DocumentStatus.ACTIVE,
                doc_version=today.isoformat(),
                effective_date=today,
                source_type="task_hub_worklog",
                source_filename=source_filename,
                workspace_id=self.worklog_workspace,
                tenant_id=principal.tenant_id,
            )
        )
        for old_doc in prev_docs:
            self.knowledge_service.patch_document(
                old_doc.id,
                DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
            )
        return str(saved_doc.id)
