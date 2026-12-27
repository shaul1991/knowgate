from __future__ import annotations

from typing import Any, Protocol

import httpx

from knowgate.tasks.models import TaskComment, TaskItem

COMMENT_PAGE, MAX_COMMENTS = 100, 1000  # read_comments gives up beyond this, rather than reading without end


class JiraClientError(RuntimeError):
    """Sanitized Jira API error without exposing credentials or tokens."""


class JiraWriteRejected(JiraClientError):
    """Jira returned a client error that confirms the write was rejected."""


class JiraCommentsIncomplete(JiraClientError):
    """Not every comment of the issue could be read as one consistent list, so nothing may be concluded from it."""


class TaskTrackerPort(Protocol):
    base_url: str

    def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]: ...

    def get_issue(self, issue_key: str) -> TaskItem: ...

    def create_issue(
        self,
        *,
        project_key: str,
        summary: str,
        description: str = "",
        issue_type: str = "Task",
        labels: list[str] | None = None,
        priority: str | None = None,
        parent_key: str | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> TaskItem: ...

    def add_comment(self, issue_key: str, body_text: str) -> None: ...

    def transition_issue(self, issue_key: str, target_names: tuple[str, ...]) -> str | None: ...

    def available_statuses(self, issue_key: str) -> list[str]: ...

    def link_issues(self, source_key: str, target_key: str, link_type: str) -> None: ...


class CommentReader(Protocol):
    """Optional: a tracker that can read every comment of an issue. Only the recovery of a lost comment asks for it."""

    def read_comments(self, issue_key: str) -> list[TaskComment]: ...


def text_to_adf(text: str) -> dict[str, Any]:
    """Convert plain/markdown-like text into a valid Jira Atlassian Document Format (ADF) payload."""
    lines = text.splitlines() if text else []
    content: list[dict[str, Any]] = []
    for line in lines:
        if not line.strip():
            continue
        content.append({
            "type": "paragraph",
            "content": [{"type": "text", "text": line}],
        })
    if not content:
        content.append({"type": "paragraph", "content": []})
    return {"type": "doc", "version": 1, "content": content}


def adf_to_text(node: Any) -> str:
    """Extract readable plain text from Jira ADF JSON (or return plain string as-is)."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if not isinstance(node, dict):
        return ""
    node_type = node.get("type")
    if node_type == "text":
        return str(node.get("text", ""))
    if node_type == "hardBreak":
        return "\n"
    children = node.get("content")
    if not isinstance(children, list):
        return ""
    parts = [adf_to_text(child) for child in children]
    if node_type in ("doc", "paragraph", "heading", "bulletList", "orderedList", "listItem", "blockquote"):
        return "\n".join(p for p in parts if p)
    return "".join(parts)


class JiraClient:
    """Jira Cloud REST API v3 adapter."""

    def __init__(
        self,
        base_url: str,
        email: str,
        api_token: str,
        *,
        timeout: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        if not cleaned_url.startswith("https://"):
            raise ValueError("KNOWGATE_JIRA_BASE_URL must start with https://")
        if not email.strip() or not api_token.strip():
            raise ValueError("Jira email and API token are required")
        self.base_url = cleaned_url
        self._email = email.strip()
        self._api_token = api_token.strip()
        self._timeout = timeout
        self._injected_client = client

    def _request(self, method: str, path: str, *, json_body: dict[str, Any] | None = None, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        try:
            if self._injected_client is not None:
                resp = self._injected_client.request(
                    method, url, json=json_body, params=params, headers=headers,
                    auth=(self._email, self._api_token), timeout=self._timeout,
                )
            else:
                with httpx.Client(timeout=self._timeout) as client:
                    resp = client.request(
                        method, url, json=json_body, params=params, headers=headers,
                        auth=(self._email, self._api_token),
                    )
        except httpx.HTTPError as exc:
            raise JiraClientError(f"Jira network error on {method} {path}: {type(exc).__name__}") from None

        if resp.status_code == 204 or not resp.content:
            if 200 <= resp.status_code < 300:
                return {}
        if resp.status_code >= 400:
            detail = ""
            try:
                err_json = resp.json()
                msgs = err_json.get("errorMessages") or []
                errs = err_json.get("errors") or {}
                parts = [str(m) for m in msgs] + [f"{k}: {v}" for k, v in errs.items()]
                detail = "; ".join(parts)[:300]
            except Exception:
                detail = ""
            is_write = method == "POST" and path != "/rest/api/3/search/jql"
            if resp.status_code == 404 and not is_write:
                raise LookupError(f"Jira resource not found ({path})")
            error = JiraClientError
            if is_write and resp.status_code < 500 and resp.status_code not in (408, 429):
                error = JiraWriteRejected
            raise error(f"Jira API {resp.status_code} on {method} {path}" + (f": {detail}" if detail else ""))

        try:
            return resp.json()
        except ValueError:
            return {}

    @staticmethod
    def _parse_comment(raw: dict[str, Any]) -> TaskComment:
        return TaskComment(
            author=str(((raw.get("author") or {}).get("displayName") or "")),
            body=adf_to_text(raw.get("body")),
            created=raw.get("created"),
        )

    def _parse_issue(self, raw: dict[str, Any]) -> TaskItem:
        key = str(raw.get("key", ""))
        fields = raw.get("fields") or {}
        status_obj = fields.get("status") or {}
        priority_obj = fields.get("priority") or {}
        issuetype_obj = fields.get("issuetype") or {}
        parent_obj = fields.get("parent") or {}
        comments_raw = ((fields.get("comment") or {}).get("comments") or [])[-10:]
        comments = [self._parse_comment(c) for c in comments_raw if isinstance(c, dict)]
        return TaskItem(
            key=key,
            url=f"{self.base_url}/browse/{key}" if key else "",
            summary=str(fields.get("summary") or ""),
            description=adf_to_text(fields.get("description")),
            status=str(status_obj.get("name") or ""),
            status_category=str((status_obj.get("statusCategory") or {}).get("key") or ""),
            priority=str(priority_obj.get("name")) if priority_obj.get("name") else None,
            issue_type=str(issuetype_obj.get("name") or "Task"),
            labels=[str(lb) for lb in (fields.get("labels") or [])],
            parent_key=str(parent_obj.get("key")) if parent_obj.get("key") else None,
            created=fields.get("created"),
            updated=fields.get("updated"),
            comments=comments,
        )

    def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
        payload = {
            "jql": jql,
            "maxResults": max_results,
            "fields": ["summary", "description", "status", "priority", "labels", "parent", "issuetype", "created", "updated"],
        }
        data = self._request("POST", "/rest/api/3/search/jql", json_body=payload)
        issues = data.get("issues") or []
        return [self._parse_issue(item) for item in issues if isinstance(item, dict)]

    def get_issue(self, issue_key: str) -> TaskItem:
        data = self._request(
            "GET",
            f"/rest/api/3/issue/{issue_key}",
            params={"fields": "summary,description,status,priority,labels,parent,issuetype,created,updated,comment"},
        )
        return self._parse_issue(data)

    def create_issue(
        self,
        *,
        project_key: str,
        summary: str,
        description: str = "",
        issue_type: str = "Task",
        labels: list[str] | None = None,
        priority: str | None = None,
        parent_key: str | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> TaskItem:
        fields: dict[str, Any] = {
            "project": {"key": project_key},
            "summary": summary,
            "issuetype": {"name": issue_type},
            "description": text_to_adf(description),
        }
        if labels:
            fields["labels"] = labels
        if priority:
            fields["priority"] = {"name": priority}
        if parent_key:
            fields["parent"] = {"key": parent_key}
        if extra_fields:
            reserved = {"project", "summary", "issuetype", "description", "labels", "priority", "parent"}
            for k, v in extra_fields.items():
                if k in reserved:
                    raise ValueError(f"Cannot override reserved Jira field: {k}")
                fields[k] = v
        created = self._request("POST", "/rest/api/3/issue", json_body={"fields": fields})
        key = str(created.get("key", ""))
        return TaskItem(
            key=key,
            url=f"{self.base_url}/browse/{key}" if key else "",
            summary=summary,
            description=description,
            status="",
            priority=priority,
            issue_type=issue_type,
            labels=list(labels or []),
            parent_key=parent_key,
        )

    def add_comment(self, issue_key: str, body_text: str) -> None:
        self._request("POST", f"/rest/api/3/issue/{issue_key}/comment", json_body={"body": text_to_adf(body_text)})

    def _identity(self, issue_key: str) -> tuple[str, str]:
        """The issue's permanent id and when it last changed. Refused when Jira answers with another key."""
        raw = self._request("GET", f"/rest/api/3/issue/{issue_key}", params={"fields": "updated"})
        identity, updated = (raw.get("id"), (raw.get("fields") or {}).get("updated")) if isinstance(raw, dict) else (None, None)
        if not isinstance(identity, str) or not identity.isdigit() or not isinstance(updated, str) or raw.get("key") != issue_key:
            raise JiraCommentsIncomplete("Jira did not identify the issue whose comments were asked for")
        return identity, updated

    def read_comments(self, issue_key: str) -> list[TaskComment]:
        """Every comment of the issue, oldest first, or JiraCommentsIncomplete.

        get_issue shows only the latest ten. The pages must join up, agree on the total and hold each comment once,
        and the issue must not have changed between the first page and the last.
        """
        before = self._identity(issue_key)
        found: dict[str, TaskComment] = {}
        total = None
        while total is None or len(found) < total:
            start = len(found)
            page = self._request(
                "GET", f"/rest/api/3/issue/{before[0]}/comment",
                params={"startAt": start, "maxResults": COMMENT_PAGE, "orderBy": "created"},
            )
            rows = page.get("comments") if isinstance(page, dict) else None
            count = page.get("total") if isinstance(page, dict) else None
            if type(count) is not int or not 0 <= count <= MAX_COMMENTS or total not in (None, count) or page.get("startAt") != start:
                raise JiraCommentsIncomplete("The pages of comments do not belong together or are too many")
            total = count
            if not isinstance(rows, list) or (not rows and start < total):
                raise JiraCommentsIncomplete("A page of comments is missing")
            for row in rows:
                identity = row.get("id") if isinstance(row, dict) else None
                if not isinstance(identity, str) or not identity or identity in found:
                    raise JiraCommentsIncomplete("A comment is repeated or has no id")
                found[identity] = self._parse_comment(row)
        if len(found) != total or self._identity(issue_key) != before:
            raise JiraCommentsIncomplete("The issue changed while its comments were read")
        return list(found.values())

    def link_issues(self, source_key: str, target_key: str, link_type: str) -> None:
        """Link two issues so the source shows the type's outward text and the target its inward text."""
        self._request(
            "POST",
            "/rest/api/3/issueLink",
            json_body={
                "type": {"name": link_type},
                "inwardIssue": {"key": source_key},
                "outwardIssue": {"key": target_key},
            },
        )

    def _list_transitions(self, issue_key: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/rest/api/3/issue/{issue_key}/transitions").get("transitions") or []

    def available_statuses(self, issue_key: str) -> list[str]:
        """Names of the statuses the issue can move to from its current status."""
        names = [str((tr.get("to") or {}).get("name") or tr.get("name") or "") for tr in self._list_transitions(issue_key)]
        return list(dict.fromkeys(name for name in names if name))

    def transition_issue(self, issue_key: str, target_names: tuple[str, ...]) -> str | None:
        transitions = self._list_transitions(issue_key)
        wanted = [name.strip().lower() for name in target_names if name.strip()]
        chosen: dict[str, Any] | None = None
        # 전환 이름이 'Done'이어도 다른 상태로 갈 수 있으므로 도착 상태의 이름을 먼저 맞춘다.
        by_target = [(str((tr.get("to") or {}).get("name") or ""), tr) for tr in transitions]
        by_name = [(str(tr.get("name") or ""), tr) for tr in transitions]
        for candidates in (by_target, by_name):
            for want in wanted:
                chosen = chosen or next((tr for name, tr in candidates if name.strip().lower() == want), None)
        if chosen is None:
            return None
        self._request(
            "POST",
            f"/rest/api/3/issue/{issue_key}/transitions",
            json_body={"transition": {"id": str(chosen["id"])}},
        )
        return str((chosen.get("to") or {}).get("name") or chosen.get("name") or "")
