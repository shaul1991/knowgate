"""Input of record_project_log and the rule for state changes. Standard library, pydantic and the secret patterns only."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, get_args

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from knowgate.domain.secret_text import has_any_secret_in_full

Kind = Literal["owner_request", "ai_decision", "update"]
State = Literal["active", "done", "deferred", "reverted", "replaced"]
STATES: tuple[str, ...] = get_args(State)
PROJECT = r"^[a-z][a-z0-9-]{0,39}$"
NAME = r"^[A-Za-z0-9가-힣][A-Za-z0-9가-힣 ._-]{0,63}$"
SOURCE = (
    r"^(https://github\.com/[A-Za-z0-9._/#-]+"
    r"|chat:[a-z][a-z0-9-]{0,39}@\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(Z|[+-]\d\d:\d\d)"
    r"|orca:[A-Za-z0-9_-]{1,64}@\d{1,12})$"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PERSONAL = re.compile(
    r"(?:/Users/|/home/|[A-Za-z]:\\Users\\)[^\s/\\]+|~/"  # a home directory
    r"|[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}"  # an email address, not package@1.2.3
    r"|(?<![\d.vV])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"  # an IPv4 address, not v1.2.3.4
    r"|(?i:http)://|(?i:https)://(?!github\.com/)"  # a web address outside github.com
)
_TEXTS = ("text", "title", "reason", "rejected", "revert")
REFUSED = "Nothing was saved. "


def may_set(kind: str, by_owner: bool, target: str) -> frozenset[str]:
    """States that a new entry of `kind` may give to an earlier entry of kind `target`.

    A new request or decision can only replace. Only the owner's own words put a request off, withdraw or replace it.
    """
    if kind == "update":
        if target == "owner_request":
            return frozenset(STATES if by_owner else {"active", "done"})
        return frozenset({"active", "reverted", "replaced"} if target == "ai_decision" else ())
    if target == "ai_decision" or (kind, target) == ("owner_request", "owner_request"):
        return frozenset({"replaced"})
    return frozenset()


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Kind = Field(description=(
        "owner_request: something the owner asked for, or a way of working to keep. Not approvals or plain questions. "
        "ai_decision: what you decided. update: only changes the state of an earlier entry."))
    source: str = Field(pattern=SOURCE, max_length=300, description=(
        "Where the original is: a https://github.com/ address without '?', chat:<bot>@<time of the message, to the second, "
        "with offset>, or orca:<item uid>@<event number>."))
    item: int = Field(1, ge=1, le=50, strict=True, description=(
        "1, 2, 3 when one source gives several entries of the same kind."))
    said_at: AwareDatetime = Field(description=(
        "When it was said, decided or changed, with offset. For a longer exchange, the last moment."))
    text: str | None = Field(None, max_length=2000, description=(
        "The request in the owner's words, or what you decided. One request per entry: copy only its sentences. "
        "If one request is still too long, shorten it and use origin=summary."))
    origin: Literal["said", "chose", "summary"] | None = Field(None, description=(
        "said: the owner's own words, unchanged. chose: the owner picked an option an AI wrote. summary: anything changed, "
        "shortened or masked. Required for owner_request, refused for ai_decision. On update it means the owner said so."))
    title: str | None = Field(None, max_length=80, description="ai_decision only.")
    reason: str | None = Field(None, max_length=1000, description="ai_decision only. Leave out if unknown.")
    rejected: str | None = Field(None, max_length=1000, description="ai_decision only. Options not taken.")
    revert: str | None = Field(None, max_length=1000, description="ai_decision only. How to undo it or when to look again.")
    about: int | None = Field(None, ge=1, le=2**63 - 1, strict=True, description=(
        "Id of one earlier entry, returned by an earlier call. Goes with sets."))
    sets: State | None = Field(None, description=(
        "New state of the entry in about. A new owner_request or ai_decision: replaced. If it replaces several, add an update "
        "with sets=replaced and a text saying what replaced it for each of the others. update on a request: active or done, "
        "and with origin also deferred, reverted, replaced. update on a decision: active, reverted, replaced."))

    @field_validator(*_TEXTS)
    @classmethod
    def blank_is_unknown(cls, value: str | None) -> str | None:
        return value if value and value.strip() else None

    @model_validator(mode="after")
    def fits_kind(self) -> Entry:
        if self.kind == "owner_request" and self.origin is None:
            raise ValueError("owner_request needs origin")
        if self.kind == "ai_decision" and self.origin is not None:
            raise ValueError("origin is not for ai_decision")
        if self.kind != "ai_decision" and (self.title or self.reason or self.rejected or self.revert):
            raise ValueError("title, reason, rejected and revert are only for ai_decision")
        if self.text is None and (self.kind != "update" or self.origin is not None or self.sets == "replaced"):
            raise ValueError("text is missing")
        if (self.about is None) != (self.sets is None) or (self.kind == "update" and self.about is None):
            raise ValueError("about and sets go together, and update needs both")
        if self.sets is not None and self.kind != "update" and self.sets != "replaced":
            raise ValueError("a new request or decision can only set replaced")
        if self.said_at > datetime.now(UTC) + timedelta(minutes=5):
            raise ValueError("said_at is in the future")
        if any(_CONTROL.search(value) for name in _TEXTS if (value := getattr(self, name))):
            raise ValueError("a text has control characters")
        return self


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project: str = Field(pattern=PROJECT, description="A wrong name is answered with the allowed ones.")
    agent: str = Field(pattern=NAME, description="Your bot name and AI.")
    device: str = Field(pattern=NAME, description="The device you run on.")
    entries: list[Entry] = Field(min_length=1, max_length=20)

    @classmethod
    def parse(cls, args: dict[str, Any]) -> Batch:
        """Every ValueError reaches the caller, so none of them quotes the input or an unknown field name."""
        try:
            batch = cls.model_validate(args)
        except ValidationError as error:
            known = Entry.model_fields.keys() | cls.model_fields.keys()
            wrong = []
            for item in error.errors(include_input=False, include_context=False, include_url=False):
                path = ".".join(str(part) for part in item["loc"] if isinstance(part, int) or part in known) or "input"
                why = item["msg"].removeprefix("Value error, ") if item["type"] == "value_error" else item["type"]
                wrong.append(f"{path} ({why})")
            raise ValueError(REFUSED + "Check: " + "; ".join(sorted(set(wrong))[:10])) from None
        values = [("agent", batch.agent), ("device", batch.device)]
        values += [(f"entries.{n}.{name}", getattr(e, name)) for n, e in enumerate(batch.entries) for name in ("source", *_TEXTS)]
        for where, value in values:
            if value and (has_any_secret_in_full(value) or _PERSONAL.search(value)):
                raise ValueError(f"{REFUSED}{where} looks like it holds a secret, a home directory, an email, an IP address or a "
                                 "web address outside github.com. Replace that part with [가림]; a changed owner text is "
                                 "origin=summary")
        if len({(entry.kind, entry.source, entry.item) for entry in batch.entries}) != len(batch.entries):
            raise ValueError(REFUSED + "Entries with the same kind and source need different item numbers")
        return batch
