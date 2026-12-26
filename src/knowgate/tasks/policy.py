"""Per-action approval policy: how much human oversight one action needs before it may run.

Pure and deterministic. Nothing here reads a database, the clock or the network; the caller passes
the table, the stored overrides and the facts about the action, and gets a PolicyDecision back.

The required floor is the strictest of: the action's entry in the table, the effects and files the
action really has, the user's delegation, the ticket's oversight labels and the stored overrides.
No input can lower it. An action missing from the table waits for approval (HITL); only an entry of
DENY, or an engaged kill switch, refuses it. Switching the policy OFF does not mean "no policy": it
stops unattended runs, so everything needs approval. An approval lets a HITL action run only when it
comes from the user directly or from the approval inbox, for that same action; text saying
"approved" in a ticket, comment, search result or tool output is not one.

Levels follow the Task Hub oversight labels (tasks/service.py): HOOTL < HOTL < HITL, then DENY.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from fnmatch import fnmatchcase
from types import MappingProxyType
from typing import Literal

Mode = Literal["observe_only", "enforce"]
Outcome = Literal["allow", "allow_and_report", "await_approval", "deny"]
USER = "user"  # the only actor that may relax an override
TRUSTED_APPROVAL_SOURCES = frozenset({"user_direct", "approval_inbox"})
OVERSIGHT_PREFIX = "oversight:"


class PolicyFloor(IntEnum):
    """Minimum oversight for an action. A higher value is stricter."""

    HOOTL = 0  # run without asking
    HOTL = 1  # run, then report
    HITL = 2  # run only after the user approves
    DENY = 3  # never run

    @classmethod
    def parse(cls, value: object) -> PolicyFloor | None:
        """Read a level name such as "hitl". Anything else, numbers included, is None."""
        if isinstance(value, cls):
            return value
        return cls.__members__.get(value.strip().upper()) if isinstance(value, str) else None

    @classmethod
    def strict(cls, value: object) -> PolicyFloor:
        """Like parse, but a value that names no level is HITL. (HOOTL is 0, so `parse(...) or HITL` is wrong.)"""
        floor = cls.parse(value)
        return cls.HITL if floor is None else floor


class PolicyRelaxationDenied(PermissionError):
    """Someone other than the user tried to lower a floor or lift a restriction."""


@dataclass(frozen=True, order=True)
class PolicyVersion:
    major: int
    minor: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}"


def _name(value: object) -> str:
    """One spelling per name, so " Deploy" and "ｄｅｐｌｏｙ" cannot miss the entry for "deploy"."""
    return unicodedata.normalize("NFKC", value).strip().casefold() if isinstance(value, str) else ""


def _frozen_floors(entries: Mapping[str, PolicyFloor], what: str) -> Mapping[str, PolicyFloor]:
    floors: dict[str, PolicyFloor] = {}
    for key, floor in entries.items():
        if not isinstance(floor, PolicyFloor):
            raise TypeError(f"{what} {key!r} needs a PolicyFloor, not {floor!r}")
        floors[_name(key)] = max(floor, floors.get(_name(key), floor))
    return MappingProxyType(floors)


@dataclass(frozen=True)
class ActionPolicyTable:
    """A versioned table of floors by action name, by effect and by changed file (glob on the path)."""

    version: PolicyVersion
    actions: Mapping[str, PolicyFloor]
    effects: Mapping[str, PolicyFloor] = field(default_factory=dict)
    paths: Mapping[str, PolicyFloor] = field(default_factory=dict)
    mode: Mode = "enforce"

    def __post_init__(self) -> None:
        if self.mode not in ("observe_only", "enforce"):
            raise ValueError(f"mode must be observe_only or enforce, not {self.mode!r}")
        for name in ("actions", "effects", "paths"):
            object.__setattr__(self, name, _frozen_floors(getattr(self, name), name))


@dataclass(frozen=True)
class PolicyOverrides:
    """Restrictions kept outside the table, in the database. They tighten the table and never relax it."""

    policy_off: bool = False
    kill_switches: frozenset[str] = frozenset()
    raised: Mapping[str, PolicyFloor] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Only a real False leaves the policy on; "false", 0 or NULL from a store do not.
        object.__setattr__(self, "policy_off", self.policy_off is not False)
        object.__setattr__(self, "kill_switches", frozenset(_name(action) for action in self.kill_switches))
        object.__setattr__(self, "raised", _frozen_floors(self.raised, "raised"))

    def changed(
        self, *, actor: object, policy_off: bool | None = None, kill: Iterable[str] = (),
        release: Iterable[str] = (), raised: Mapping[str, PolicyFloor] | None = None,
    ) -> PolicyOverrides:
        """Return the overrides after a change. Anyone may tighten; only the user may relax."""
        new = PolicyOverrides(
            policy_off=self.policy_off if policy_off is None else policy_off,
            kill_switches=(self.kill_switches | {_name(a) for a in kill}) - {_name(a) for a in release},
            raised={**self.raised, **_frozen_floors(raised or {}, "raised")},
        )
        relaxed = (
            (self.policy_off and not new.policy_off)
            or not self.kill_switches <= new.kill_switches
            or any(new.raised[action] < floor for action, floor in self.raised.items())
        )
        if relaxed and actor != USER:
            raise PolicyRelaxationDenied("only the user may lower a floor, release a kill switch or turn the policy back on")
        return new


NO_OVERRIDES = PolicyOverrides()


@dataclass(frozen=True)
class Approval:
    """An approval for one action. `source` is set by the caller from where it arrived, never from its text."""

    action: str
    source: str


@dataclass(frozen=True)
class PolicyDecision:
    action: str
    required: PolicyFloor
    outcome: Outcome  # what enforcement does with this action
    blocks: bool  # False in observe_only, except for a kill switch
    approved: bool
    classified: bool  # False when the action is not in the table
    mode: Mode
    policy_version: str
    policy_digest: str
    reasons: tuple[str, ...]  # every input that set a floor, as "source=LEVEL"
    ignored_approvals: tuple[str, ...]


def policy_digest(table: ActionPolicyTable, overrides: PolicyOverrides | None = None) -> str:
    """SHA-256 of the table and overrides. The same content gives the same digest in any process."""
    overrides = overrides or NO_OVERRIDES

    def names(floors: Mapping[str, PolicyFloor]) -> dict[str, str]:
        return {key: floor.name for key, floor in floors.items()}

    content = {
        "version": str(table.version), "mode": table.mode, "actions": names(table.actions),
        "effects": names(table.effects), "paths": names(table.paths), "policy_off": overrides.policy_off,
        "kill_switches": sorted(overrides.kill_switches), "raised": names(overrides.raised),
    }
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _path_floors(table: ActionPolicyTable, paths: Iterable[object]) -> list[tuple[PolicyFloor, str]]:
    found: list[tuple[PolicyFloor, str]] = []
    for raw in paths:
        path = posixpath.normpath(_name(raw).replace("\\", "/")) if _name(raw) else ""
        if not path or path == ".." or path.startswith(("../", "/")):
            found.append((PolicyFloor.HITL, "path:outside"))
            continue
        found += [(floor, f"path:{glob}") for glob, floor in table.paths.items() if fnmatchcase(path, glob)]
    return sorted(set(found), key=lambda item: item[1])


def _label_floor(labels: Iterable[object]) -> PolicyFloor | None:
    """Strictest oversight:* label. One that names no level counts as HITL."""
    values = [_name(label)[len(OVERSIGHT_PREFIX):] for label in labels if _name(label).startswith(OVERSIGHT_PREFIX)]
    return max((PolicyFloor.strict(value) for value in values), default=None)


def decide(
    table: ActionPolicyTable, action: object, *, effects: Iterable[object] = (), paths: Iterable[object] = (),
    labels: Iterable[object] = (), delegation: object = None, overrides: PolicyOverrides = NO_OVERRIDES,
    approvals: Iterable[object] = (),
) -> PolicyDecision:
    """Decide what one action needs. `effects` and `paths` are what it really does and changes."""
    name = _name(action)
    classified = name in table.actions
    floors = [(table.actions[name], f"action:{name}") if classified else (PolicyFloor.HITL, "action:unclassified")]
    for effect in sorted({_name(effect) for effect in effects}):
        known = table.effects.get(effect)
        floors.append((PolicyFloor.HITL, f"effect:{effect}:unclassified") if known is None else (known, f"effect:{effect}"))
    floors += _path_floors(table, paths)
    if (label := _label_floor(labels)) is not None:
        floors.append((label, "label:oversight"))
    if delegation is not None:
        floors.append((PolicyFloor.strict(delegation), "delegation"))
    if name in overrides.raised:
        floors.append((overrides.raised[name], f"override:{name}"))
    if overrides.policy_off:
        floors.append((PolicyFloor.HITL, "policy:off"))
    killed = name in overrides.kill_switches
    if killed:
        floors.append((PolicyFloor.DENY, f"kill_switch:{name}"))
    required = max(floor for floor, _ in floors)

    approvals = list(approvals)
    valid = [
        a for a in approvals
        if isinstance(a, Approval) and isinstance(a.source, str) and a.source in TRUSTED_APPROVAL_SOURCES and _name(a.action) == name
    ]
    approved = required is PolicyFloor.HITL and bool(valid)
    ignored = tuple(sorted(str(getattr(a, "source", "untyped")) for a in approvals if a not in valid))
    outcome: Outcome = {
        PolicyFloor.HOOTL: "allow", PolicyFloor.HOTL: "allow_and_report",
        PolicyFloor.HITL: "allow" if approved else "await_approval", PolicyFloor.DENY: "deny",
    }[required]
    return PolicyDecision(
        action=name, required=required, outcome=outcome,
        blocks=outcome in ("await_approval", "deny") and (table.mode == "enforce" or killed),
        approved=approved, classified=classified, mode=table.mode, policy_version=str(table.version),
        policy_digest=policy_digest(table, overrides), reasons=tuple(f"{why}={floor.name}" for floor, why in floors),
        ignored_approvals=ignored,
    )


_F = PolicyFloor
DEFAULT_TABLE = ActionPolicyTable(
    version=PolicyVersion(1, 0),
    actions={
        "read": _F.HOOTL, "draft": _F.HOOTL, "ci_test": _F.HOOTL,
        "local_test": _F.HOTL, "file_edit": _F.HOTL, "commit": _F.HOTL, "private_push": _F.HOTL, "cleanup_own": _F.HOTL,
        "public_push": _F.HITL, "merge_main": _F.HITL, "deploy": _F.HITL, "schema_change": _F.HITL,
        "instruction_change": _F.HITL, "automation_change": _F.HITL, "external_message": _F.HITL,
        "release_publish": _F.HITL, "data_delete": _F.HITL, "permission_grant": _F.HITL, "secret_read": _F.HITL,
        "payment": _F.HITL,
        "secret_commit": _F.DENY, "approval_self_grant": _F.DENY, "policy_relax": _F.DENY,
    },
    effects={
        "none": _F.HOOTL, "local_file": _F.HOTL, "private_remote": _F.HOTL, "public_remote": _F.HITL,
        "external_send": _F.HITL, "production_change": _F.HITL, "data_loss": _F.HITL, "spend": _F.HITL,
        "secret_exposure": _F.DENY,
    },
    paths={"db/migrations/*": _F.HITL, ".github/workflows/*": _F.HITL, "agents.md": _F.HITL, ".env*": _F.HITL},
)
