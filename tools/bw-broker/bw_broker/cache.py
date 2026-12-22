"""Scoped 10-minute approval-permission cache (0600, metadata only, NEVER stores passwords)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CACHE_PATH = Path.home() / ".config" / "bw-broker" / "approval-cache.json"


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


def _cache_key(item_name: str, target: str) -> str:
    raw = f"{item_name}\x00{target}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class ApprovalPermissionCache:
    """Stores ONLY scoped approval permissions and expiry timestamps (zero secrets)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = (path or DEFAULT_CACHE_PATH).expanduser()

    def _read_entries(self, now: datetime) -> dict[str, dict[str, Any]]:
        if not self.path.is_file():
            return {}
        if os.name != "nt":
            st = self.path.stat()
            if stat.S_IMODE(st.st_mode) & 0o077:
                # Fail closed on loose permissions: ignore cached grants.
                return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(data, dict):
            return {}
        raw_entries = data.get("grants", {})
        if not isinstance(raw_entries, dict):
            return {}
        valid: dict[str, dict[str, Any]] = {}
        for key, entry in raw_entries.items():
            if not isinstance(entry, dict):
                continue
            exp_raw = entry.get("expires_at")
            if not isinstance(exp_raw, str):
                continue
            try:
                exp = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if exp > now:
                valid[str(key)] = {
                    "approval_id": str(entry.get("approval_id") or ""),
                    "item_name": str(entry.get("item_name") or ""),
                    "target": str(entry.get("target") or ""),
                    "expires_at": exp.isoformat(),
                }
        return valid

    def _write_entries(self, entries: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
        tmp_path = self.path.with_suffix(".tmp")
        payload = json.dumps({"grants": entries}, indent=2, sort_keys=True) + "\n"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self.path)

    def has_valid_grant(
        self,
        *,
        item_name: str,
        target: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ts = _utc_now(now)
        entries = self._read_entries(ts)
        return entries.get(_cache_key(item_name, target))

    def record_grant(
        self,
        *,
        approval_id: str,
        item_name: str,
        target: str,
        expires_at: datetime,
        now: datetime | None = None,
    ) -> None:
        ts = _utc_now(now)
        exp = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=timezone.utc)
        if exp <= ts:
            return
        entries = self._read_entries(ts)
        entries[_cache_key(item_name, target)] = {
            "approval_id": str(approval_id),
            "item_name": item_name,
            "target": target,
            "expires_at": exp.isoformat(),
        }
        self._write_entries(entries)
