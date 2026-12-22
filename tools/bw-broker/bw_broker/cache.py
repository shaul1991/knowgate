"""Scoped 10-minute approval-permission cache (0600, mode-scoped, metadata only, NEVER stores passwords)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

DEFAULT_CACHE_PATH = Path.home() / ".config" / "bw-broker" / "approval-cache.json"
VALID_CACHE_MODES = frozenset({"browser", "cli"})


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


def _cache_key(mode: str, item_name: str, target: str) -> str:
    raw = f"{mode}\x00{item_name}\x00{target}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class ApprovalPermissionCache:
    """Stores ONLY mode-scoped approval permissions and expiry timestamps (zero secrets)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = (path or DEFAULT_CACHE_PATH).expanduser()

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
        if fcntl is None:
            yield
            return
        lock_path = self.path.parent / f".{self.path.name}.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name != "nt":
                try:
                    os.chmod(lock_path, 0o600)
                except OSError:
                    pass
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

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
            entry_mode = str(entry.get("mode") or "")
            if entry_mode not in VALID_CACHE_MODES:
                # Fail closed on legacy or malformed entries lacking explicit mode scope.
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
                    "mode": entry_mode,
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
        payload = json.dumps({"grants": entries}, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            try:
                os.write(fd, payload.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self.path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def has_valid_grant(
        self,
        *,
        mode: str,
        item_name: str,
        target: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        if mode not in VALID_CACHE_MODES:
            return None
        ts = _utc_now(now)
        entries = self._read_entries(ts)
        entry = entries.get(_cache_key(mode, item_name, target))
        if entry is None or entry.get("mode") != mode:
            return None
        return entry

    def record_grant(
        self,
        *,
        approval_id: str,
        mode: str,
        item_name: str,
        target: str,
        expires_at: datetime,
        now: datetime | None = None,
    ) -> None:
        if mode not in VALID_CACHE_MODES:
            return
        ts = _utc_now(now)
        exp = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=timezone.utc)
        if exp <= ts:
            return
        with self._file_lock():
            entries = self._read_entries(ts)
            entries[_cache_key(mode, item_name, target)] = {
                "approval_id": str(approval_id),
                "mode": mode,
                "item_name": item_name,
                "target": target,
                "expires_at": exp.isoformat(),
            }
            self._write_entries(entries)
