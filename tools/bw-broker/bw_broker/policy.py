"""Policy loading, 0600 permission check, and fail-closed rule evaluation for bw-broker."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

PolicyAction = Literal["ask", "auto", "deny"]
VALID_POLICIES = frozenset({"ask", "auto", "deny"})
_STRICTNESS: dict[str, int] = {"auto": 0, "ask": 1, "deny": 2}

DEFAULT_POLICY_PATH = Path.home() / ".config" / "bw-broker" / "policy.yaml"


class PolicyError(RuntimeError):
    """Raised when the policy file is missing, insecure, or malformed."""


def normalize_domain(raw: str) -> str:
    val = raw.strip().lower()
    if not val:
        return ""
    if "://" in val:
        parsed = urlsplit(val)
        host = parsed.hostname or ""
    else:
        parsed = urlsplit(f"https://{val}")
        host = parsed.hostname or ""
    return host.rstrip(".").lower()


def domain_matches(candidate: str, pattern: str) -> bool:
    cand = normalize_domain(candidate)
    pat = pattern.strip().lower().rstrip(".")
    if not cand or not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]  # ".example.com"
        return cand.endswith(suffix) and len(cand) > len(suffix)
    return cand == normalize_domain(pat)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    out: list[str] = []
    for ch in line:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            break
        out.append(ch)
    return "".join(out).rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "~"):
        return None
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    try:
        return int(val)
    except ValueError:
        return val


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal pure-stdlib YAML subset parser fallback when PyYAML is not installed."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise PolicyError("Policy root must be a mapping")
        return parsed

    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if "\t" in cleaned[:indent]:
            raise PolicyError("Tabs are not allowed for indentation in policy.yaml")
        lines.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        indent0, content0 = lines[idx]
        if content0.startswith("- "):
            arr: list[Any] = []
            while idx < len(lines):
                ind, content = lines[idx]
                if ind < min_indent or ind != indent0 or not content.startswith("- "):
                    break
                arr.append(_parse_yaml_scalar(content[2:]))
                idx += 1
            return arr, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            ind, content = lines[idx]
            if ind < min_indent or ind != indent0:
                break
            if content.startswith("- ") or ":" not in content:
                raise PolicyError(f"Invalid YAML syntax near: {content}")
            key_raw, _, val_raw = content.partition(":")
            key = str(_parse_yaml_scalar(key_raw.strip()))
            val_str = val_raw.strip()
            idx += 1
            if val_str:
                mapping[key] = _parse_yaml_scalar(val_str)
            elif idx < len(lines) and lines[idx][0] > ind:
                child, idx = parse_block(idx, lines[idx][0])
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, idx

    result, _ = parse_block(0, lines[0][0])
    if not isinstance(result, dict):
        raise PolicyError("Policy root must be a YAML mapping")
    return result


def parse_policy_text(text: str) -> dict[str, Any]:
    try:
        import yaml  # type: ignore[import-untyped]

        loaded = yaml.safe_load(text) or {}
        if not isinstance(loaded, dict):
            raise PolicyError("Policy root must be a mapping")
        return loaded
    except ImportError:
        return _parse_simple_yaml(text)
    except Exception as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError(f"Failed to parse policy file: {exc}") from exc


def check_file_mode_0600(path: Path) -> None:
    """Fail closed if a sensitive local config file is group/world accessible."""
    if os.name == "nt":
        return
    st = path.stat()
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PolicyError(
            f"Insecure file permissions on {path} (expected 0600). Run: chmod 600 {path}"
        )


@dataclass(frozen=True)
class ItemRule:
    policy: PolicyAction
    allowed_domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class BrokerPolicy:
    relay_url: str = ""
    requester: str = "bw-broker"
    default_policy: PolicyAction = "ask"
    approval_ttl_seconds: int = 120
    relay_token_file: str = ""
    allowed_collection_ids: tuple[str, ...] = ()
    allowed_folder_ids: tuple[str, ...] = ()
    items: dict[str, ItemRule] = field(default_factory=dict)
    domains: dict[str, PolicyAction] = field(default_factory=dict)

    def evaluate(self, *, item_name: str, domain: str | None = None) -> PolicyAction:
        """Return effective policy (fail-closed; stricter of item vs domain wins)."""
        item_rule = self.items.get(item_name)
        item_policy: PolicyAction = item_rule.policy if item_rule is not None else self.default_policy
        if item_policy not in VALID_POLICIES:
            return "deny"

        if not domain:
            return item_policy

        norm = normalize_domain(domain)
        if not norm:
            return "deny"

        domain_policy: PolicyAction | None = None
        for pat, pol in self.domains.items():
            if domain_matches(norm, pat):
                if domain_policy is None or _STRICTNESS[pol] > _STRICTNESS[domain_policy]:
                    domain_policy = pol

        if domain_policy is None:
            return item_policy
        return domain_policy if _STRICTNESS[domain_policy] >= _STRICTNESS[item_policy] else item_policy

    def is_item_in_scope(self, *, collection_ids: list[str], folder_id: str | None) -> bool:
        """Enforce allowed_collection_ids / allowed_folder_ids when configured."""
        if not self.allowed_collection_ids and not self.allowed_folder_ids:
            return True
        col_match = bool(set(collection_ids) & set(self.allowed_collection_ids))
        folder_match = bool(folder_id and folder_id in self.allowed_folder_ids)
        return col_match or folder_match

    def is_domain_allowed(
        self,
        *,
        item_name: str,
        domain: str,
        vault_uris: list[str],
    ) -> bool:
        """Enforce domain allowlist (item policy allowed_domains AND Bitwarden login URIs)."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        item_rule = self.items.get(item_name)
        policy_domains = item_rule.allowed_domains if item_rule is not None else ()
        vault_hosts = [h for h in (normalize_domain(u) for u in vault_uris) if h]

        # Fail closed if neither policy nor Bitwarden item binds this credential to any domain.
        if not policy_domains and not vault_hosts:
            return False
        if policy_domains and not any(domain_matches(norm, pat) for pat in policy_domains):
            return False
        if vault_hosts and not any(domain_matches(norm, host) for host in vault_hosts):
            return False
        return True

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "relay_url": self.relay_url,
            "requester": self.requester,
            "default_policy": self.default_policy,
            "approval_ttl_seconds": self.approval_ttl_seconds,
            "allowed_collection_ids": list(self.allowed_collection_ids),
            "allowed_folder_ids": list(self.allowed_folder_ids),
            "items": {
                name: {
                    "policy": rule.policy,
                    "allowed_domains": list(rule.allowed_domains),
                }
                for name, rule in sorted(self.items.items())
            },
            "domains": dict(sorted(self.domains.items())),
        }


def _coerce_policy(raw: Any, *, field_name: str) -> PolicyAction:
    val = str(raw or "").strip().lower()
    if val not in VALID_POLICIES:
        raise PolicyError(f"Invalid policy '{val}' for {field_name} (expected ask|auto|deny)")
    return val  # type: ignore[return-value]


def _coerce_str_tuple(raw: Any, *, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError(f"{field_name} must be a list")
    return tuple(str(x).strip() for x in raw if str(x).strip())


def load_policy(path: Path | None = None, *, enforce_permissions: bool = True) -> BrokerPolicy:
    policy_path = path or Path(os.environ.get("BW_BROKER_POLICY_PATH", str(DEFAULT_POLICY_PATH))).expanduser()
    if not policy_path.is_file():
        raise PolicyError(f"Policy file not found: {policy_path}")
    if enforce_permissions:
        check_file_mode_0600(policy_path)
    raw = parse_policy_text(policy_path.read_text(encoding="utf-8"))

    default_pol = _coerce_policy(raw.get("default_policy", "ask"), field_name="default_policy")
    ttl_raw = raw.get("approval_ttl_seconds", 120)
    try:
        ttl = int(ttl_raw)
    except (TypeError, ValueError) as exc:
        raise PolicyError("approval_ttl_seconds must be an integer") from exc
    if ttl < 15 or ttl > 600:
        raise PolicyError("approval_ttl_seconds must be between 15 and 600")

    items_map: dict[str, ItemRule] = {}
    raw_items = raw.get("items") or {}
    if not isinstance(raw_items, dict):
        raise PolicyError("items must be a mapping")
    for item_name, entry in raw_items.items():
        name = str(item_name).strip()
        if not name:
            continue
        if isinstance(entry, str):
            items_map[name] = ItemRule(policy=_coerce_policy(entry, field_name=f"items.{name}"))
        elif isinstance(entry, dict):
            pol = _coerce_policy(entry.get("policy", default_pol), field_name=f"items.{name}.policy")
            domains = _coerce_str_tuple(
                entry.get("allowed_domains"), field_name=f"items.{name}.allowed_domains"
            )
            items_map[name] = ItemRule(policy=pol, allowed_domains=domains)
        else:
            raise PolicyError(f"Invalid item rule for {name}")

    domains_map: dict[str, PolicyAction] = {}
    raw_domains = raw.get("domains") or {}
    if not isinstance(raw_domains, dict):
        raise PolicyError("domains must be a mapping")
    for dom, entry in raw_domains.items():
        dom_key = str(dom).strip().lower()
        if not dom_key:
            continue
        if isinstance(entry, str):
            domains_map[dom_key] = _coerce_policy(entry, field_name=f"domains.{dom_key}")
        elif isinstance(entry, dict):
            domains_map[dom_key] = _coerce_policy(
                entry.get("policy", default_pol), field_name=f"domains.{dom_key}.policy"
            )
        else:
            raise PolicyError(f"Invalid domain rule for {dom_key}")

    return BrokerPolicy(
        relay_url=str(raw.get("relay_url") or "").strip().rstrip("/"),
        requester=str(raw.get("requester") or "bw-broker").strip() or "bw-broker",
        default_policy=default_pol,
        approval_ttl_seconds=ttl,
        relay_token_file=str(raw.get("relay_token_file") or "").strip(),
        allowed_collection_ids=_coerce_str_tuple(
            raw.get("allowed_collection_ids"), field_name="allowed_collection_ids"
        ),
        allowed_folder_ids=_coerce_str_tuple(
            raw.get("allowed_folder_ids"), field_name="allowed_folder_ids"
        ),
        items=items_map,
        domains=domains_map,
    )
