"""Operations status page, operating rules and MCP activity.

The names below load their module on first use (PEP 562), so a core module in this package loads without the rest.
"""

from importlib import import_module

_EXPORTS = {  # name -> the module here that defines it
    "CloudflareAccessVerifier": "cf_access",
    "InMemoryMcpActivityStore": "activity",
    "InMemoryOperatingRulesStore": "rules",
    "InMemorySkillCatalogStore": "skill_catalog",
    "McpActivityEvent": "activity",
    "McpActivityStore": "activity",
    "OperatingRule": "rules",
    "OperatingRulesStore": "rules",
    "PostgresMcpActivityStore": "activity",
    "PostgresOperatingRulesStore": "rules",
    "PostgresSkillCatalogStore": "skill_catalog",
    "SkillCatalogEntry": "skill_catalog",
    "SkillCatalogStore": "skill_catalog",
    "StatusService": "service",
    "VerifiedAccessIdentity": "cf_access",
    "register_status_routes": "web",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> object:
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    # Not cached: a name patched in its module during a test must not stay here afterwards.
    return getattr(import_module(f"{__name__}.{_EXPORTS[name]}"), name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
