"""Bitwarden CLI wrapper keeping credentials strictly in memory (fail-closed)."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any


class VaultError(RuntimeError):
    """Raised when Bitwarden CLI is unavailable, locked, or item lookup fails."""


@dataclass(frozen=True)
class CredentialBundle:
    """In-memory credential container with redacted repr to prevent accidental logging."""

    item_name: str
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    totp: str = field(default="", repr=False)

    def secret_values(self) -> list[str]:
        vals = [s for s in (self.password, self.totp) if s]
        if self.username and self.password:
            basic = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            vals.append(basic)
        return vals


@dataclass(frozen=True)
class VaultItem:
    id: str
    name: str
    collection_ids: tuple[str, ...]
    folder_id: str | None
    uris: tuple[str, ...]
    credentials: CredentialBundle


class BitwardenVault:
    """Thin wrapper over the official `bw` CLI."""

    def __init__(self, bw_bin: str | None = None) -> None:
        self._bw_bin = bw_bin

    def _resolve_bin(self) -> str:
        if self._bw_bin:
            return self._bw_bin
        found = shutil.which("bw")
        if not found:
            raise VaultError("Bitwarden CLI (`bw`) not found in PATH")
        return found

    def _run_bw(self, args: list[str], *, timeout: float = 20.0) -> str:
        bw = self._resolve_bin()
        try:
            proc = subprocess.run(
                [bw, *args],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VaultError(f"Failed to run bw CLI: {type(exc).__name__}") from None
        if proc.returncode != 0:
            raise VaultError(f"Bitwarden CLI failed (exit {proc.returncode}); ensure vault is unlocked")
        return proc.stdout

    def status(self) -> dict[str, Any]:
        bw = self._bw_bin or shutil.which("bw")
        if not bw:
            return {"installed": False, "status": "missing"}
        try:
            raw = self._run_bw(["status"], timeout=10.0)
            parsed = json.loads(raw)
        except (VaultError, json.JSONDecodeError):
            return {"installed": True, "status": "error"}
        return {
            "installed": True,
            "status": str(parsed.get("status") or "unknown"),
            "server_url": parsed.get("serverUrl") or "",
        }

    def ensure_unlocked(self) -> None:
        st = self.status()
        if not st.get("installed"):
            raise VaultError("Bitwarden CLI (`bw`) is not installed")
        if st.get("status") != "unlocked":
            raise VaultError(
                f"Bitwarden vault is not unlocked (status={st.get('status')}). Run `bw unlock` and export BW_SESSION."
            )

    def _lookup_raw_item(self, item_name: str) -> dict[str, Any]:
        self.ensure_unlocked()
        # Use `--search=<value>` to defend against leading-dash option injection.
        raw = self._run_bw(["list", "items", f"--search={item_name}"])
        try:
            candidates = json.loads(raw)
        except json.JSONDecodeError:
            raise VaultError("Invalid JSON response from Bitwarden CLI") from None
        if not isinstance(candidates, list):
            raise VaultError("Unexpected Bitwarden CLI output format")

        exact = [c for c in candidates if isinstance(c, dict) and c.get("name") == item_name]
        if not exact:
            raise VaultError(f"Bitwarden item not found (exact name match required): {item_name}")
        if len(exact) > 1:
            raise VaultError(f"Ambiguous Bitwarden item name (multiple exact matches): {item_name}")
        return exact[0]

    @staticmethod
    def _extract_meta(item: dict[str, Any], item_name: str) -> tuple[str, tuple[str, ...], str | None, tuple[str, ...]]:
        item_id = str(item.get("id") or "")
        if not item_id:
            raise VaultError("Bitwarden item missing id")
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        raw_uris = login.get("uris") if isinstance(login.get("uris"), list) else []
        uris = tuple(
            str(u.get("uri")).strip()
            for u in raw_uris
            if isinstance(u, dict) and str(u.get("uri") or "").strip()
        )
        raw_cols = item.get("collectionIds") if isinstance(item.get("collectionIds"), list) else []
        collection_ids = tuple(str(c).strip() for c in raw_cols if str(c).strip())
        folder_id = str(item.get("folderId")).strip() if item.get("folderId") else None
        return item_id, collection_ids, folder_id, uris

    def get_item_metadata(self, item_name: str) -> VaultItem:
        """Read non-secret scope & URI metadata without retaining passwords or fetching TOTP."""
        item = self._lookup_raw_item(item_name)
        item_id, collection_ids, folder_id, uris = self._extract_meta(item, item_name)
        return VaultItem(
            id=item_id,
            name=item_name,
            collection_ids=collection_ids,
            folder_id=folder_id,
            uris=uris,
            credentials=CredentialBundle(item_name=item_name),
        )

    def get_item(self, item_name: str, *, include_totp: bool = False) -> VaultItem:
        item = self._lookup_raw_item(item_name)
        item_id, collection_ids, folder_id, uris = self._extract_meta(item, item_name)
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        username = str(login.get("username") or "")
        password = str(login.get("password") or "")
        totp = self._run_bw(["get", "totp", item_id]).strip() if include_totp else ""
        return VaultItem(
            id=item_id,
            name=item_name,
            collection_ids=collection_ids,
            folder_id=folder_id,
            uris=uris,
            credentials=CredentialBundle(
                item_name=item_name,
                username=username,
                password=password,
                totp=totp,
            ),
        )
