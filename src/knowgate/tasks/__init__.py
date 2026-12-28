"""Personal Task Hub: Jira-backed multi-device task orchestration via KnowGate MCP.

The names below load their module on first use (PEP 562), so a core module in this package loads without the rest.
"""

from importlib import import_module

_EXPORTS = {  # name -> the module here that defines it
    "InMemoryTaskStateStore": "store",
    "JiraClient": "jira_client",
    "JiraClientError": "jira_client",
    "PostgresTaskStateStore": "store",
    "TaskClaimConflict": "store",
    "TaskHubService": "service",
    "TaskStateStore": "store",
    "TaskTrackerPort": "jira_client",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> object:
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    # Not cached: a name patched in its module during a test must not stay here afterwards.
    return getattr(import_module(f"{__name__}.{_EXPORTS[name]}"), name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
