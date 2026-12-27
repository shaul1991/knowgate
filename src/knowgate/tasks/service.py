from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, get_args
from uuid import UUID, NAMESPACE_URL, uuid5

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
from knowgate.tasks.completion import Caller, CompletionGate, CompletionRefused, Unmanaged
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.jira_client import JiraClientError, JiraWriteRejected, TaskTrackerPort
from knowgate.tasks.models import (
    AreaType,
    ClaimTaskInput,
    CompleteTaskInput,
    CreateTaskInput,
    FollowupSpec,
    GetTaskContextInput,
    HandoffTaskInput,
    ListTasksInput,
    OversightType,
    TaskItem,
    TaskState,
    TrustedVerification,
    TASK_KEY_RE,
)
from knowgate.tasks.store import InMemoryTaskStateStore, PostgresTaskStateStore, ReleaseGuard, TaskClaimConflict, TaskStateStore

logger = logging.getLogger(__name__)

_IN_PROGRESS_STATUSES = ("In Progress", "진행 중")
_DONE_STATUSES = ("Done", "완료")
_CREATE_MARKER = "kg-request-"
# JiraClient's own wording for a failed read. The method sits before the path, so a response body, which only
# ever follows the path, cannot look like one.
_JIRA_GET_FAILED = re.compile(r"Jira (?:network error|API \d{3}) on GET /\S*(?:: .*)?", re.DOTALL)
_UNCONFIRMED_CREATION = "Task creation is unconfirmed. Retry with the same request_id and inputs to check Jira."


class TaskNotFinished(ValueError):
    """Raised when a completion or handoff stopped early; the lease is kept and the message says what to do next."""

    jira_outcome_unknown = False  # True when Jira may have applied the write that stopped the call


def _knowledge_error(exc: Exception) -> dict[str, Any]:
    return describe(exc) or {
        "operation": None,
        "reason": "internal",
        "http_status": None,
        "message": "지식 처리 실패 · 서비스 로그를 확인하세요. 자료가 없다는 뜻이 아닙니다.",
    }


def _escape_jql_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _same_title(left: str, right: str) -> bool:
    return " ".join(left.split()) == " ".join(right.split())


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


def extract_oversight(labels: list[str]) -> OversightType | None:
    found: set[str] = set()
    for lb in labels:
        norm = lb.strip().lower()
        if norm.startswith("oversight:"):
            val = norm.split(":", 1)[1].strip()
            if val in ("hitl", "hotl", "hootl"):
                found.add(val)
    # Multiple oversight labels on one ticket resolve to the strictest level.
    for strict in ("hitl", "hotl", "hootl"):
        if strict in found:
            return strict  # type: ignore[return-value]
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
        "session_bound": active and state.lease_id is not None,
        "claimed_by_device": state.claimed_by_device if active else None,
        "claimed_by_agent": state.claimed_by_agent if active else None,
        "lease_until": state.lease_until.isoformat() if active and state.lease_until else None,
        "oversight": state.oversight,
        "handoff_summary": state.handoff_summary,
        "next_step": state.next_step,
        "git_ref": state.git_ref,
        "artifacts": state.artifacts,
        "blocked_reason": state.blocked_reason,
        "updated_at": state.updated_at.isoformat() if state.updated_at else None,
    }


def _completion_payload(state: TaskState | None, *, jira_done: bool = True) -> dict[str, Any] | None:
    if state is None or state.completion is None:
        return None
    return {
        **state.completion.model_dump(mode="json", exclude={"request_fingerprint", "followups", "knowledge_document_id", "knowledge_workspace"}),
        "current": jira_done and state.updated_at == state.completion.recorded_at,
    }


def _jira_is_done(issue: TaskItem) -> bool:
    return issue.status in _DONE_STATUSES or issue.status_category == "done"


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
        "oversight": extract_oversight(item.labels),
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
        execution_store: PostgresExecutionStore | None = None,
        execution_policy_digest: str | None = None,
    ) -> None:
        # The completion check reads the execution ledger on the connection that records the completion, so it is
        # on whenever the state lives in PostgreSQL and needs nothing passed in. An in-memory store has no ledger.
        in_postgres = isinstance(state_store, PostgresTaskStateStore)
        if execution_store is not None and not (in_postgres and execution_store.repo is state_store.repo):
            raise ValueError("execution_store must use the same PostgreSQL repository as state_store")
        self.completion_gate = CompletionGate(policy_digest=execution_policy_digest) if in_postgres else None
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
    def personal_claim(
        self, principal: Principal, task_key: str, device: str, agent: str, lease_id: UUID | None = None,
    ) -> Iterator[datetime]:
        """Verify a live, unambiguous personal claim without copying any tracker text."""
        self._authorize(principal)
        if task_key.split("-", 1)[0] != self.default_project:
            raise PermissionError("Task outside the default project")
        state = self.state_store.get_state(principal.tenant_id, task_key)
        if (not state or not state.lease_until or state.lease_until <= datetime.now(timezone.utc)
                or state.claimed_by_user != principal.user_id or state.claimed_by_device != device
                or state.claimed_by_agent != agent or state.lease_id != lease_id):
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
        if params.oversight:
            clauses.append(f'labels = "oversight:{_escape_jql_str(params.oversight)}"')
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
                            "document_id": str(c.document_id),
                            "chunk_id": str(c.chunk_id),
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
                "completion": _completion_payload(state, jira_done=_jira_is_done(issue)),
            },
            "related_knowledge": related_knowledge,
            "related_knowledge_source": (
                {
                    "provenance": "retrieved_reference" if related_knowledge["citations"] else "retrieval_outcome",
                    "grants_authority": False,
                }
                if related_knowledge is not None else None
            ),
        }

    def _create_kwargs(self, params: CreateTaskInput) -> dict[str, Any]:
        project = params.project_key or self.default_project
        labels: list[str] = [f"area:{params.area}"]
        if params.alm_track:
            labels.append(f"alm:{params.alm_track}")
        if params.oversight:
            labels.append(f"oversight:{params.oversight}")
        for req in params.requires or ["any"]:
            tag = req if req.startswith("req:") else f"req:{req}"
            if tag not in labels:
                labels.append(tag)
        for extra in params.labels:
            if extra.startswith(_CREATE_MARKER):
                raise ValueError("kg-request- labels are reserved for task creation receipts")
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
        return create_kwargs

    def create_task(self, principal: Principal, params: CreateTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        create_kwargs = self._create_kwargs(params)
        if params.request_id is not None:
            return self._create_once(principal, params, create_kwargs)
        created = self.tracker.create_issue(**create_kwargs)
        return {
            "created": True,
            "task": _issue_summary_dict(created, None),
        }

    @staticmethod
    def _creation_receipt_key(
        principal: Principal, params: CreateTaskInput, create_kwargs: dict[str, Any],
    ) -> tuple[tuple[str, str, UUID], str, str]:
        assert params.request_id is not None
        scope = principal.tenant_id, principal.user_id, params.request_id
        fingerprint = sha256(json.dumps(create_kwargs, sort_keys=True).encode()).hexdigest()
        return scope, fingerprint, _CREATE_MARKER + sha256(json.dumps(scope, default=str).encode()).hexdigest()[:40]

    def _marked_issue(self, project: str, marker: str) -> TaskItem | None:
        """The one issue of the project that carries a creation marker. None when there is none or more than one."""
        matches = self.tracker.search_issues(f'project = "{project}" AND labels = "{marker}"', max_results=2)
        exact = [item for item in matches if marker in item.labels and item.key.startswith(project + "-")]
        return exact[0] if len(exact) == 1 else None

    def recover_creation(self, principal: Principal, params: CreateTaskInput) -> TaskItem | None:
        """The issue that an earlier create_task with this exact request made. Never creates one.

        None when the request was never reserved or Jira does not show exactly one issue with its marker.
        """
        self._authorize(principal)
        create_kwargs = self._create_kwargs(params)
        scope, fingerprint, marker = self._creation_receipt_key(principal, params, create_kwargs)
        receipt = self.state_store.get_creation_receipt(*scope, fingerprint)
        if receipt is None:
            return None
        found = self._marked_issue(create_kwargs["project_key"], marker) if receipt[0] is None else self.tracker.get_issue(receipt[0])
        if found is None or marker not in found.labels or not TASK_KEY_RE.fullmatch(found.key) or receipt[0] not in (None, found.key):
            return None
        self.state_store.record_creation(*scope, found.key)
        return found

    def _create_once(
        self, principal: Principal, params: CreateTaskInput, create_kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        scope, fingerprint, marker = self._creation_receipt_key(principal, params, create_kwargs)
        new, issue_key = self.state_store.reserve_creation(*scope, fingerprint)
        if issue_key is not None:
            task = self.tracker.get_issue(issue_key)
        else:
            try:
                if new:
                    create_kwargs["labels"].append(marker)
                    task = self.tracker.create_issue(**create_kwargs)
                else:
                    found = self._marked_issue(create_kwargs["project_key"], marker)
                    if found is None:
                        raise ValueError(_UNCONFIRMED_CREATION)
                    task = found
            except JiraWriteRejected:
                if new:
                    self.state_store.clear_rejected_creation(*scope)
                raise
            except (JiraClientError, LookupError) as exc:
                raise ValueError(_UNCONFIRMED_CREATION) from exc
            if not TASK_KEY_RE.fullmatch(task.key):
                raise ValueError(_UNCONFIRMED_CREATION)
            self.state_store.record_creation(*scope, task.key)
        state = self.state_store.get_state(principal.tenant_id, task.key) if not new else None
        return {"created": True, "replayed": not new, "task": _issue_summary_dict(task, state)}

    def claim_task(self, principal: Principal, params: ClaimTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        # Verify task exists before claiming so typos do not create orphan lease rows.
        issue = self.tracker.get_issue(params.task_key)
        with self.state_store.mutation(principal.tenant_id, issue.key):
            return self._claim_task(principal, params, self.tracker.get_issue(issue.key))

    def _claim_task(self, principal: Principal, params: ClaimTaskInput, issue: TaskItem) -> dict[str, Any]:
        oversight = extract_oversight(issue.labels)
        state = self.state_store.claim(
            tenant_id=principal.tenant_id,
            task_key=issue.key,
            device=params.device,
            agent=params.agent,
            user_id=principal.user_id,
            lease_minutes=params.lease_minutes,
            lease_id=params.lease_id,
            oversight=oversight,
            force=params.force,
        )
        new_status = self.tracker.transition_issue(issue.key, _IN_PROGRESS_STATUSES)
        if params.lease_id is not None:
            confirmed = self.tracker.get_issue(issue.key)
            if confirmed.status not in _IN_PROGRESS_STATUSES and confirmed.status_category != "indeterminate":
                raise TaskNotFinished(
                    "Task is leased but Jira did not confirm In Progress. Check the task context before proceeding."
                )
            new_status = confirmed.status
        self.tracker.add_comment(
            issue.key,
            f"[TaskHub Claim] device={params.device} agent={params.agent} lease_until={state.lease_until.isoformat() if state.lease_until else ''}",
        )
        return {
            "claimed": True,
            "usage_mode": _usage_mode(issue.labels),
            "oversight": oversight,
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "hub_state": _format_lease(state),
        }

    def _check_holder(
        self, principal: Principal, task_key: str, params: HandoffTaskInput | CompleteTaskInput,
        state: TaskState | None,
    ) -> tuple[tuple[str, str], str | None]:
        """Refuse to pass another holder's active lease unless forced.

        Returns the only holder whose lease may be released later, and a description of the lease being overridden.
        """
        own = (params.device, params.agent)
        if state is None or state.lease_until is None or state.lease_until <= datetime.now(timezone.utc):
            if params.lease_id is None and (state is None or (not state.has_lease_history and state.lease_id is None)):
                return own, None
            raise TaskClaimConflict("No matching active session lease. Check the task context before retrying.")
        current = (state.claimed_by_device or "", state.claimed_by_agent or "")
        if params.lease_id is not None or state.lease_id is not None:
            if current == own and state.lease_id == params.lease_id and state.claimed_by_user == principal.user_id:
                return own, None
            raise TaskClaimConflict("No matching active session lease. Check the task context before retrying.")
        if current == own:
            return own, None
        described = f"{current[0]}/{current[1]} until {state.lease_until.isoformat()}"
        if not params.force:
            raise TaskClaimConflict(
                f"{task_key} is already claimed by {described}. Nothing was changed. "
                "Pass the device and agent that claimed it, or force=true to override that lease."
            )
        return current, described

    def _transition_or_fail(self, issue: TaskItem, target_names: tuple[str, ...]) -> str:
        unknown = False  # whether Jira may have moved the issue although the call failed
        try:
            new_status = self.tracker.transition_issue(issue.key, target_names)
            if new_status is not None:
                return new_status
            reason = f"Jira offers no such transition from '{issue.status}'"
            outcome = "Nothing was changed and any lease is kept."
        except (JiraClientError, LookupError) as exc:
            reason = str(exc)
            outcome = "Any lease is kept. If the request timed out, check the current status before trying again."
            # transition_issue first reads the transitions (GET) and then sends one (POST). Nothing is written
            # before the POST, and a rejected POST wrote nothing either. Only its other failures leave it open.
            method = getattr(exc, "method", None)
            read_only = method.upper() == "GET" if isinstance(method, str) else bool(_JIRA_GET_FAILED.fullmatch(str(exc)))
            sent = isinstance(exc, JiraClientError) and not read_only
            unknown = sent and not isinstance(exc, JiraWriteRejected)
        stopped = TaskNotFinished(
            f"{issue.key} was not confirmed as moved to {' / '.join(target_names)}: {reason}. "
            f"Available statuses: {self._available(issue.key)}. {outcome}"
        )
        stopped.jira_outcome_unknown = unknown
        raise stopped

    def _available(self, issue_key: str) -> str:
        try:
            return ", ".join(self.tracker.available_statuses(issue_key)) or "none"
        except (JiraClientError, LookupError):
            return "could not be read"

    @staticmethod
    def _finish_request_id(principal: Principal, task_key: str, kind: str, guard: ReleaseGuard) -> UUID:
        identity = f"{principal.tenant_id}:{principal.user_id}:{task_key}:{kind}:{guard.lease_id or guard.updated_at}"
        return uuid5(NAMESPACE_URL, f"knowgate:comment:{identity}")

    @classmethod
    def _finish_receipt_key(
        cls, principal: Principal, task_key: str, kind: str, guard: ReleaseGuard,
        params: HandoffTaskInput | CompleteTaskInput,
    ) -> tuple[tuple[str, str, UUID], str]:
        request_id = cls._finish_request_id(principal, task_key, kind, guard)
        fingerprint = sha256(json.dumps(params.model_dump(
            mode="json", exclude={"task_key"},
        ), sort_keys=True).encode()).hexdigest()
        return (principal.tenant_id, principal.user_id, request_id), fingerprint

    def _resume_finish(
        self, issue: TaskItem, scope: tuple[str, str, UUID], fingerprint: str,
        *, require_done: bool = False, confirm: bool = True,
    ) -> dict[str, Any] | None:
        try:
            receipt = self.state_store.get_creation_receipt(*scope, fingerprint)
        except ValueError as exc:
            raise JiraClientError("Finish inputs changed; retry with the original inputs") from exc
        if receipt is None:
            return None
        confirmed, context = receipt
        self._check_finish_status(issue, context)
        if require_done and not _jira_is_done(issue):
            raise JiraClientError("Cannot confirm the current Jira status as completed; check Jira before retrying")
        marker = f"[TaskHub Receipt {scope[2]}]"
        if not any(
            marker in comment.body.splitlines() and self._comment_digest(comment.body) == context.get("comment_digest")
            for comment in issue.comments
        ):
            raise JiraClientError("Jira comment is unconfirmed; check Jira and retry with the same inputs")
        if confirm and not confirmed:
            self.state_store.record_creation(*scope, issue.key)
        return context

    @staticmethod
    def _comment_digest(body: str) -> str:
        # Jira's plain-text to ADF adapter omits blank paragraphs.
        canonical = "\n".join(line for line in body.splitlines() if line.strip())
        return sha256(canonical.encode()).hexdigest()

    @staticmethod
    def _finish_body(scope: tuple[str, str, UUID], lines: list[str]) -> str:
        return "\n".join([lines[0], f"[TaskHub Receipt {scope[2]}]", *lines[1:]])

    @staticmethod
    def _completion_lines(
        params: CompleteTaskInput, trusted: TrustedVerification | None, *, overridden: str | None = None,
        followup_keys: tuple[str, ...] = (),
    ) -> list[str]:
        """The completion comment. It depends on nothing but its arguments, so a recovery can rebuild it exactly."""
        lines = ["[TaskHub Completed]"]
        if params.device or params.agent:
            lines.append(f"By: {params.device or '-'} / {params.agent or '-'}")
        lines.append(f"Summary: {params.summary}")
        if params.artifacts:
            lines.append("Artifacts: " + ", ".join(params.artifacts))
        if params.verification:
            lines.append(f"Caller-reported verification: {params.verification.check}")
            lines.append("Verification references: " + ", ".join(params.verification.references))
        if trusted:
            lines.append(f"Trusted verification ({', '.join(trusted.sources)}): " + ", ".join(trusted.evidence_digests))
        if overridden:
            lines.append(f"Forced over lease: {overridden}")
        if followup_keys:
            lines.append("Follow-ups: " + ", ".join(followup_keys))
        return lines

    @staticmethod
    def _check_finish_status(issue: TaskItem, context: dict[str, Any] | None) -> None:
        if context is None or context["status"].strip().casefold() != issue.status.strip().casefold():
            raise JiraClientError("Jira status does not match the recorded finish attempt; check Jira before retrying")

    def _post_finish_comment(
        self, issue: TaskItem, scope: tuple[str, str, UUID], fingerprint: str,
        lines: list[str], context: dict[str, Any],
    ) -> None:
        body = self._finish_body(scope, lines)
        context = {**context, "comment_digest": self._comment_digest(body)}
        new, _ = self.state_store.reserve_creation(*scope, fingerprint, context)
        if not new:
            raise JiraClientError("A finish receipt already exists; check Jira and retry with the same inputs")
        try:
            self.tracker.add_comment(issue.key, body)
        except JiraWriteRejected:
            self.state_store.clear_rejected_creation(*scope)
            raise
        self.state_store.record_creation(*scope, issue.key)

    @staticmethod
    def _stopped(issue_key: str, status: str, step: str, exc: Exception, retry: str, done: str = "") -> TaskNotFinished:
        logger.warning("Finishing %s stopped while %s: %s", issue_key, step, type(exc).__name__)
        # 저장소 예외에는 접속 정보가 섞일 수 있어 Jira와 선점 오류의 문구만 전달한다.
        reason = str(exc) if isinstance(exc, (JiraClientError, LookupError, TaskClaimConflict)) else "internal error"
        if isinstance(exc, TaskClaimConflict):
            retry = "That lease was left alone; coordinate with its holder instead of calling again."
        return TaskNotFinished(f"{issue_key} is '{status}' in Jira, but the call stopped while {step}: {reason}. {done}{retry}")

    def handoff_task(self, principal: Principal, params: HandoffTaskInput) -> dict[str, Any]:
        self._authorize(principal)
        issue = self.tracker.get_issue(params.task_key)
        with self.state_store.mutation(principal.tenant_id, issue.key):
            return self._handoff_task(principal, params, self.tracker.get_issue(issue.key))

    def _handoff_task(self, principal: Principal, params: HandoffTaskInput, issue: TaskItem) -> dict[str, Any]:
        observed = self.state_store.get_state(principal.tenant_id, issue.key)
        holder, overridden = self._check_holder(principal, issue.key, params, observed)
        guard = ReleaseGuard(observed.updated_at if observed else None, params.lease_id)

        scope, fingerprint = self._finish_receipt_key(principal, issue.key, "handoff", guard, params)
        retry = "Check Jira, then retry handoff_task with identical inputs."
        try:
            resumed = self._resume_finish(issue, scope, fingerprint)
        except JiraClientError as exc:
            raise self._stopped(issue.key, issue.status, "checking the handoff comment", exc, retry) from None
        new_status = None
        target = (params.target_status or "").strip()
        if resumed is None and target:
            transition_scope = (*scope[:2], uuid5(scope[2], f"handoff-transition:{target.casefold()}"))
            earlier = self.state_store.get_creation_receipt(*transition_scope, target.casefold())
            if earlier is not None:
                try:
                    self._check_finish_status(issue, earlier[1])
                except JiraClientError as exc:
                    raise self._stopped(issue.key, issue.status, "checking the handoff transition", exc, retry) from None
            elif target.casefold() != issue.status.strip().casefold():
                new_status = self._transition_or_fail(issue, (target,))
                self.state_store.reserve_creation(*transition_scope, target.casefold(), {"status": new_status})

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
        if overridden:
            lines.append(f"Forced over lease: {overridden}")
        final_status = new_status or issue.status
        oversight = extract_oversight(issue.labels)
        step = "adding the handoff comment"
        try:
            if resumed is None:
                self._post_finish_comment(issue, scope, fingerprint, lines, {"status": final_status})
            step = "releasing the lease"
            state = self.state_store.handoff(
                tenant_id=principal.tenant_id,
                task_key=issue.key,
                summary=params.summary,
                next_step=params.next_step,
                git_ref=params.git_ref,
                artifacts=params.artifacts,
                blocked_reason=params.blocked_reason,
                oversight=oversight,
                holder=holder,
                guard=guard,
            )
        except Exception as exc:
            raise self._stopped(issue.key, final_status, step, exc, retry) from None

        return {
            "handed_off": True,
            "usage_mode": _usage_mode(issue.labels),
            "oversight": oversight,
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "status": final_status,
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
        if params.verification is not None and params.verification.result != "passed":
            raise ValueError("Completion requires passing verification when provided. Keep the task open for further work.")
        issue = self.tracker.get_issue(params.task_key)
        with self.state_store.mutation(principal.tenant_id, issue.key):
            issue = self.tracker.get_issue(issue.key)
            result = self._complete_task(principal, params, issue)
        return self._with_worklog(principal, params, issue, result, allowed_workspaces)

    def _with_worklog(
        self, principal: Principal, params: CompleteTaskInput, issue: TaskItem, result: dict[str, Any],
        allowed_workspaces: list[str] | None,
    ) -> dict[str, Any]:
        """Index the worklog of a committed completion, at most once, and add how that went to the result."""
        can_write_worklog = allowed_workspaces is None or self.worklog_workspace in allowed_workspaces
        document_id = None
        knowledge_error = None
        pending = False
        if result["completion"]:
            recorded_at = datetime.fromisoformat(result["completion"]["recorded_at"])
            tenant_id, task_key = principal.tenant_id, issue.key
            can_index = can_write_worklog and self.knowledge_service is not None and self.record_to_knowledge
            started = can_index and self.state_store.begin_worklog(tenant_id, task_key, recorded_at)
            if started:
                try:
                    document_id = self._index_completed_worklog(
                        principal=principal,
                        issue=issue,
                        parent_area=_extract_area(issue.labels) or "personal",
                        params=params,
                        followups=result["followups_existing"] + result["followups_created"],
                        recorded_at=recorded_at,
                    )
                except Exception as exc:
                    logger.warning("Failed to auto-index completed worklog for %s: %s", task_key, type(exc).__name__)
                    knowledge_error = _knowledge_error(exc)
                finally:
                    self.state_store.finish_worklog(
                        tenant_id, task_key, recorded_at, document_id, self.worklog_workspace,
                    )
            observed = self.state_store.get_state(tenant_id, task_key)
            result["hub_state"] = _format_lease(observed)
            result["completion"]["current"] = bool(observed and observed.updated_at == recorded_at)
            receipt = observed.completion if observed else None
            if receipt and receipt.recorded_at == recorded_at:
                if can_write_worklog and receipt.knowledge_workspace == self.worklog_workspace:
                    document_id = receipt.knowledge_document_id
                pending = bool(can_index and not started and not receipt.knowledge_document_id
                               and result["completion"]["current"])
        return {
            **result,
            "knowledge_indexed": document_id is not None,
            "knowledge_document_id": document_id,
            "knowledge_error": knowledge_error,
            "knowledge_pending": pending,
        }

    @staticmethod
    def _completion_fingerprint(principal: Principal, params: CompleteTaskInput) -> str:
        return sha256(json.dumps(
            [principal.user_id, params.model_dump(mode="json", exclude={"task_key"})], sort_keys=True,
        ).encode()).hexdigest()

    @staticmethod
    def _replayed_completion(issue: TaskItem, observed: TaskState | None, fingerprint: str) -> dict[str, Any] | None:
        """The recorded completion when it is this very request and still the task's current state."""
        if (observed and observed.lease_until is None and observed.completion
                and observed.updated_at == observed.completion.recorded_at
                and observed.completion.request_fingerprint == fingerprint
                and _jira_is_done(issue)):
            return {
                "completed": True, "replayed": True, "usage_mode": _usage_mode(issue.labels),
                "oversight": extract_oversight(issue.labels), "task_key": issue.key, "url": issue.url,
                "transitioned_to": None, "status": issue.status,
                "completion": _completion_payload(observed), "followups_created": [],
                "followups_existing": observed.completion.followups, "hub_state": _format_lease(observed),
            }
        return None

    # The managed completion of an enrolled task (tasks/reconcile.py). Its writes to Jira are here, with all others.
    # The caller holds the task's mutation, has passed the gate and has committed the phase's intent before.

    def _send_managed_move(self, issue: TaskItem, gate_receipt: tuple[str, str, UUID]) -> bool:
        """Move the issue to Done, once. False only when Jira certainly did not: then the stored pass is dropped too.

        True does not say that the issue is done. The response may be lost, so the caller reads the issue again.
        """
        try:
            self._finish_issue(issue)
        except TaskNotFinished as exc:
            if not exc.jira_outcome_unknown:
                self.state_store.clear_rejected_creation(*gate_receipt)
                return False
        return True

    def _send_managed_comment(
        self, issue: TaskItem, scope: tuple[str, str, UUID], fingerprint: str, lines: list[str],
        gate_receipt: tuple[str, str, UUID],
    ) -> None:
        """Post the completion comment and confirm its receipt. A certain rejection drops the stored pass as well."""
        try:
            self._post_finish_comment(issue, scope, fingerprint, lines, {"status": issue.status, "followups": []})
        except JiraWriteRejected:
            self.state_store.clear_rejected_creation(*gate_receipt)
            raise

    def _record_managed_completion(
        self, principal: Principal, params: CompleteTaskInput, issue: TaskItem, trusted: TrustedVerification,
    ) -> dict[str, Any]:
        """Record the completion and release the caller's own live lease, in the transaction that confirmed the comment."""
        observed = self.state_store.get_state(principal.tenant_id, issue.key)
        fingerprint = self._completion_fingerprint(principal, params)
        state = self.state_store.complete(
            tenant_id=principal.tenant_id, task_key=issue.key, summary=params.summary, artifacts=params.artifacts,
            verification=trusted, request_fingerprint=fingerprint, followups=[],  # type: ignore[arg-type]
            oversight=extract_oversight(issue.labels), holder=(params.device, params.agent),
            guard=ReleaseGuard(observed.updated_at if observed else None, params.lease_id),
        )
        result = self._replayed_completion(issue, state, fingerprint)
        assert result is not None
        return {**result, "replayed": False}

    @staticmethod
    def _refuse_reserved(cur: Any, tenant_id: str, caller: Caller) -> None:
        """Stop an ordinary completion that could repeat a Jira write the managed path has reserved under this lease."""
        if not cur.execute("SELECT to_regclass('public.task_execution_jira_intents') IS NOT NULL AS present").fetchone()["present"]:
            return
        if cur.execute(
            "SELECT 1 FROM public.task_execution_jira_intents WHERE tenant_id = %s AND user_id = %s AND hub_lease_id = %s LIMIT 1",
            (tenant_id, caller.user_id, caller.lease_id),
        ).fetchone() is not None:
            raise CompletionRefused(
                f"{caller.claim_key} has a managed completion under way; an ordinary one could repeat its Jira write. "
                "Resume the managed completion. Nothing was changed and any lease is kept."
            )

    def _complete_task(self, principal: Principal, params: CompleteTaskInput, issue: TaskItem) -> dict[str, Any]:
        observed = self.state_store.get_state(principal.tenant_id, issue.key)
        fingerprint = self._completion_fingerprint(principal, params)
        oversight = extract_oversight(issue.labels)
        if (replayed := self._replayed_completion(issue, observed, fingerprint)) is not None:
            return replayed
        holder, overridden = self._check_holder(principal, issue.key, params, observed)
        guard = ReleaseGuard(observed.updated_at if observed else None, params.lease_id)
        scope, comment_fingerprint = self._finish_receipt_key(principal, issue.key, "completion", guard, params)
        retry = "Check Jira, then retry complete_task with identical inputs, including all follow-ups."
        try:
            resumed = self._resume_finish(issue, scope, comment_fingerprint, require_done=True, confirm=False)
        except JiraClientError as exc:
            raise self._stopped(issue.key, issue.status, "checking the completion comment", exc, retry) from None
        # The last step before the Jira write. The ledger rows it locks stay locked until this call has ended.
        gate_receipt = (*scope[:2], uuid5(scope[2], "completion-gate"))
        trusted = self._trusted_evidence(
            principal, params, issue, gate_receipt[2], comment_fingerprint, resumed=resumed is not None,
        )
        if resumed is not None:  # confirmed only now: the gate has locked the ledger and seen the caller's live claim
            self.state_store.record_creation(*scope, issue.key)
        try:
            new_status = self._finish_issue(issue) if resumed is None else None
        except TaskNotFinished as exc:
            if trusted is not None and not exc.jira_outcome_unknown:
                self.state_store.clear_rejected_creation(*gate_receipt)  # Jira refused: a later retry is checked afresh
            raise
        final_status = new_status or issue.status

        parent_area = _extract_area(issue.labels) or "personal"
        created_followups: list[dict[str, Any]] = []
        existing_followups: list[dict[str, Any]] = []
        creating = False
        step = "looking up earlier follow-ups"
        try:
            if resumed is not None:
                existing_followups = all_followups = resumed["followups"]
            else:
                # 앞선 시도가 중간에 멈췄을 수 있으므로 같은 제목의 후속이 이미 있으면 다시 만들지 않는다.
                earlier: list[TaskItem] = []
                if params.followups or new_status is None:
                    try:
                        earlier = self._find_followups(issue.key)
                    except (JiraClientError, LookupError) as exc:
                        if params.followups:
                            raise  # 확인하지 못한 채 만들면 중복될 수 있다.
                        logger.warning("Earlier follow-ups of %s could not be listed: %s", issue.key, type(exc).__name__)
                existing_followups = [_issue_summary_dict(item, None) for item in earlier]
                for fu in params.followups:
                    match = next((item for item in earlier if _same_title(item.summary, fu.title)), None)
                    if match is not None:
                        earlier.remove(match)
                        continue
                    step, creating = f"creating follow-up '{fu.title}'", True
                    task, replayed = self._create_followup(principal, issue, fu, parent_area)
                    (existing_followups if replayed else created_followups).append(task)
                    creating = False

                step = "adding the completion comment"
                all_followups = existing_followups + created_followups
                lines = self._completion_lines(
                    params, trusted, overridden=overridden, followup_keys=tuple(f["key"] for f in all_followups),
                )
                self._post_finish_comment(issue, scope, comment_fingerprint, lines, {"status": final_status, "followups": all_followups})

            step = "releasing the lease"
            state = self.state_store.complete(
                tenant_id=principal.tenant_id,
                task_key=issue.key,
                summary=params.summary,
                artifacts=params.artifacts,
                verification=trusted or params.verification,  # type: ignore[arg-type]
                request_fingerprint=fingerprint,
                followups=all_followups,
                oversight=oversight,
                holder=holder,
                guard=guard,
            )
        except Exception as exc:
            if trusted is not None and isinstance(exc, JiraWriteRejected):
                self.state_store.clear_rejected_creation(*gate_receipt)
            keys = ", ".join(f["key"] for f in existing_followups + created_followups)
            done = f"Follow-ups that already exist: {keys or 'none known'}. "
            if creating:
                done += "The one being created may exist too, so check Jira first. "
            raise self._stopped(issue.key, final_status, step, exc, retry, done) from None

        return {
            "completed": True,
            "usage_mode": _usage_mode(issue.labels),
            "oversight": oversight,
            "task_key": issue.key,
            "url": issue.url,
            "transitioned_to": new_status,
            "status": final_status,
            "completion": _completion_payload(state),
            "followups_created": created_followups,
            "followups_existing": existing_followups,
            "hub_state": _format_lease(state),
        }

    def _trusted_evidence(
        self, principal: Principal, params: CompleteTaskInput, issue: TaskItem, receipt_id: UUID, fingerprint: str,
        *, resumed: bool, reserved: bool = False,
    ) -> TrustedVerification | None:
        """Ask the completion gate, once per completion. None means the ledger does not manage the task.

        The gate stores a pass before the Jira write. When Jira already shows the issue finished, a retry with the
        same inputs by the same live holder gets that pass back: the node lease may have run out or the commit moved
        on since, and neither may strand the completion or replace what was verified. `reserved` is the managed path,
        which has reserved the Jira write itself; anyone else is refused once it has, and always when the gate leaves
        the task's plan to the managed path.
        """
        gate, store, tenant_id = self.completion_gate, self.state_store, principal.tenant_id
        if gate is None or not isinstance(store, PostgresTaskStateStore):
            return None
        caller = Caller(issue.key, principal.user_id, params.device, params.agent, params.lease_id, receipt_id, fingerprint)
        names = {params.task_key, issue.key}
        try:
            with store._cursor(tenant_id) as cur:
                others = gate.other_tasks(cur, tenant_id, names)
            if others is None:
                return None
            if resumed or _jira_is_done(issue):
                try:
                    with store._cursor(tenant_id) as cur:
                        trusted = gate.stored_pass(cur, tenant_id, caller)
                        if not reserved:
                            gate.refuse_ordinary(cur, tenant_id, trusted)
                            self._refuse_reserved(cur, tenant_id, caller)
                        return trusted
                except Unmanaged:
                    pass  # no pass was stored: the locked check below says whether the ledger manages the task now
            # A moved issue still answers to its earlier keys, and its nodes may be planned under one of them.
            # A key Jira cannot resolve to an issue is not known to be another issue, so it stops the completion.
            for key in others:
                current = getattr(self.tracker.get_issue(key), "key", None)
                if not isinstance(current, str) or not TASK_KEY_RE.fullmatch(current):
                    raise LookupError("Jira did not name the issue")
                if current == issue.key:
                    names.add(key)
            with store._cursor(tenant_id) as cur:
                trusted = gate.check(
                    cur, tenant_id, names, {*names, *others}, caller, params.verification, resuming=resumed,
                )
                if trusted is not None and not reserved:
                    gate.refuse_ordinary(cur, tenant_id, trusted)
                    self._refuse_reserved(cur, tenant_id, caller)  # a refusal undoes the pass with the locks
                return trusted
        except Unmanaged:
            return None
        except CompletionRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - 관리 대상인지 알 수 없으면 거부한다. 접속 정보가 섞일 수 있어 종류만 남긴다
            logger.warning("Completion gate could not check %s: %s", issue.key, type(exc).__name__)
            raise CompletionRefused(
                f"{issue.key} cannot be completed: the execution ledger or an earlier key of the issue could not be "
                "checked. Nothing was changed and any lease is kept."
            ) from None

    def _finish_issue(self, issue: TaskItem) -> str | None:
        """Move the issue to Done. Returns None when Jira already counts it as finished."""
        if _jira_is_done(issue):
            return None
        new_status = self._transition_or_fail(issue, _DONE_STATUSES)
        if new_status not in _DONE_STATUSES:
            # 전환 이름만 'Done'이고 도착 상태는 다를 수 있으므로 Jira가 끝난 상태로 보는지 확인한다.
            # The transition was sent. Only an answer that names another status category says it did not finish
            # the issue; a failed read or an answer without the category leaves that open.
            category: object = None
            try:
                category = getattr(self.tracker.get_issue(issue.key), "status_category", None)
            except (JiraClientError, LookupError):
                pass
            finished = category == "done"
            unconfirmed = not (isinstance(category, str) and category.strip())
            if not finished:
                stopped = TaskNotFinished(
                    f"{issue.key} moved to '{new_status}', which Jira does not confirm as finished. Any lease is kept. "
                    f"Available statuses: {self._available(issue.key)}. "
                    "Move it on from there and call complete_task again."
                )
                stopped.jira_outcome_unknown = unconfirmed
                raise stopped
        return new_status

    def _find_followups(self, source_key: str) -> list[TaskItem]:
        marker = f"Follow-up from {source_key}"
        project = _escape_jql_str(source_key.split("-", 1)[0])
        phrase = _escape_jql_str(f'"{marker}"')
        found = self.tracker.search_issues(
            f'project = "{project}" AND description ~ "{phrase}" ORDER BY created DESC', max_results=100,
        )
        # Jira 본문 검색은 근사 일치이므로 표시 문구가 한 줄 그대로 있는 것만 남긴다.
        return [i for i in found if marker in (line.strip() for line in i.description.splitlines())]

    def _create_followup(
        self, principal: Principal, issue: TaskItem, fu: FollowupSpec, parent_area: str,
    ) -> tuple[dict[str, Any], bool]:
        area = fu.area or (parent_area if parent_area in get_args(AreaType) else "personal")
        title = " ".join(fu.title.split())
        receipt = self.create_task(
            principal,
            CreateTaskInput(
                title=fu.title,
                description=(fu.description + "\n\n" if fu.description else "") + f"Follow-up from {issue.key}",
                project_key=issue.key.split("-", 1)[0],
                area=area,  # type: ignore[arg-type]
                alm_track=fu.alm_track,
                oversight=fu.oversight,
                requires=fu.requires,
                priority=fu.priority,
                parent_key=issue.parent_key,
                request_id=uuid5(NAMESPACE_URL, f"knowgate:followup:{issue.key}:{title}"),
            ),
        )
        task = receipt["task"]
        if not receipt["replayed"]:
            task["linked_to_source"] = self._link_followup(issue.key, task["key"])
        return task, receipt["replayed"]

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
        followups: list[dict[str, Any]],
        recorded_at: datetime,
    ) -> str:
        assert self.knowledge_service is not None
        today = recorded_at.date()
        version = recorded_at.isoformat()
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
        if params.verification:
            body_lines.extend([
                "", "## 호출자가 보고한 검증", params.verification.check,
                *(f"- {reference}" for reference in params.verification.references),
            ])
        if followups:
            body_lines.extend(
                ["", "## 후속 작업", *(f"- {f['key']}: {f['summary']}" for f in followups)]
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

        saved_doc = next((doc for doc in prev_docs if doc.doc_version == version), None)
        if saved_doc is None:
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
                    doc_version=version,
                    effective_date=today,
                    source_type="task_hub_worklog",
                    source_filename=source_filename,
                    workspace_id=self.worklog_workspace,
                    tenant_id=principal.tenant_id,
                )
            )
        for old_doc in prev_docs:
            if old_doc.id != saved_doc.id:
                self.knowledge_service.patch_document(
                    old_doc.id,
                    DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                )
        return str(saved_doc.id)
