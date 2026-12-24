"""Bitwarden CLI wrapper keeping credentials strictly in memory (fail-closed)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from bw_broker.keychain import (
    KeychainError,
    delete_keychain_session,
    get_keychain_session,
    set_keychain_session,
)

_UNSET_SESSION = object()
_URI_MATCH_REGEX = 4  # Bitwarden UriMatchType.RegularExpression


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
    has_regex_uri: bool = False


class BitwardenVault:
    """Thin wrapper over the official `bw` CLI."""

    def __init__(
        self,
        bw_bin: str | None = None,
        *,
        keychain_get: Callable[[], str | None] | None = None,
        keychain_set: Callable[[str], None] | None = None,
        keychain_delete: Callable[[], bool] | None = None,
    ) -> None:
        self._bw_bin = bw_bin
        self._keychain_get = keychain_get
        self._keychain_set = keychain_set
        self._keychain_delete = keychain_delete

    def _resolve_bin(self) -> str:
        if self._bw_bin:
            return self._bw_bin
        found = shutil.which("bw")
        if not found:
            raise VaultError("Bitwarden CLI (`bw`) not found in PATH")
        return found

    def resolve_session(self) -> tuple[str | None, str]:
        """Resolve BW_SESSION in precedence order: env -> macOS Keychain -> none."""
        env_session = (os.environ.get("BW_SESSION") or "").strip()
        if env_session:
            return env_session, "env"
        getter = self._keychain_get if self._keychain_get is not None else get_keychain_session
        kc_session = getter()
        if kc_session:
            return kc_session, "macos_keychain"
        return None, "none"

    def _run_bw(
        self,
        args: list[str],
        *,
        timeout: float = 20.0,
        session: str | None | object = _UNSET_SESSION,
        error_hint: str = "ensure vault is unlocked",
    ) -> str:
        bw = self._resolve_bin()
        if session is _UNSET_SESSION:
            resolved_session, _ = self.resolve_session()
        else:
            resolved_session = session if isinstance(session, str) else None

        # Never mutate global os.environ; inject BW_SESSION strictly into the `bw` child env.
        child_env = dict(os.environ)
        if resolved_session:
            child_env["BW_SESSION"] = resolved_session
        else:
            child_env.pop("BW_SESSION", None)

        try:
            proc = subprocess.run(
                [bw, *args],
                env=child_env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VaultError(f"Failed to run bw CLI: {type(exc).__name__}") from None
        if proc.returncode != 0:
            raise VaultError(f"Bitwarden CLI failed (exit {proc.returncode}); {error_hint}")
        return proc.stdout

    def status(self) -> dict[str, Any]:
        resolved_session, session_source = self.resolve_session()
        bw = self._bw_bin or shutil.which("bw")
        if not bw:
            return {"installed": False, "status": "missing", "session_source": session_source}
        try:
            raw = self._run_bw(["status"], timeout=10.0, session=resolved_session)
            parsed = json.loads(raw)
        except (VaultError, json.JSONDecodeError):
            return {"installed": True, "status": "error", "session_source": session_source}
        return {
            "installed": True,
            "status": str(parsed.get("status") or "unknown"),
            "server_url": parsed.get("serverUrl") or "",
            "session_source": session_source,
        }

    def unlock_to_keychain(
        self,
        *,
        is_tty: Callable[[], bool] | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> dict[str, Any]:
        """Interactively unlock Bitwarden via `bw unlock --raw` and store BW_SESSION in macOS Keychain."""
        if sys.platform != "darwin":
            raise VaultError(
                "`bw-broker unlock` requires macOS Keychain (darwin). "
                "On other platforms, run `export BW_SESSION=\"$(bw unlock --raw)\"`."
            )
        tty_ok = is_tty() if is_tty is not None else (sys.stdin.isatty() and sys.stderr.isatty())
        if not tty_ok:
            raise VaultError(
                "`bw-broker unlock` requires an interactive terminal (TTY) to enter your Bitwarden master password."
            )

        bw = self._resolve_bin()
        child_env = dict(os.environ)
        child_env.pop("BW_SESSION", None)
        run_fn = runner if runner is not None else subprocess.run
        try:
            proc = run_fn(
                [bw, "unlock", "--raw"],
                stdin=None,
                stdout=subprocess.PIPE,
                stderr=None,
                text=True,
                errors="replace",
                env=child_env,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VaultError(f"Failed to run `bw unlock`: {type(exc).__name__}") from None
        if proc.returncode != 0:
            raise VaultError(f"Bitwarden unlock failed (exit {proc.returncode})")
        session = (proc.stdout or "").strip()
        if not session:
            raise VaultError("Bitwarden unlock returned an empty session token")

        setter = self._keychain_set if self._keychain_set is not None else set_keychain_session
        try:
            setter(session)
        except KeychainError as exc:
            raise VaultError(str(exc)) from None
        return {"unlocked": True, "session_stored": "macos_keychain"}

    def lock_and_clear_keychain(self) -> dict[str, Any]:
        """Remove BW_SESSION from macOS Keychain and lock the Bitwarden vault."""
        deleter = self._keychain_delete if self._keychain_delete is not None else delete_keychain_session
        try:
            keychain_cleared = bool(deleter())
        except KeychainError as exc:
            raise VaultError(str(exc)) from None

        self._run_bw(
            ["lock"],
            timeout=15.0,
            session=None,
            error_hint="ensure Bitwarden CLI is logged in",
        )
        return {"locked": True, "keychain_cleared": keychain_cleared}

    def ensure_unlocked(self) -> None:
        st = self.status()
        if not st.get("installed"):
            raise VaultError("Bitwarden CLI (`bw`) is not installed")
        if st.get("status") != "unlocked":
            raise VaultError(
                f"Bitwarden vault is not unlocked (status={st.get('status')}). "
                "Run `bw-broker unlock` (macOS Keychain) or export BW_SESSION."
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

    @staticmethod
    def _has_regex_uri(item: dict[str, Any]) -> bool:
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        raw_uris = login.get("uris") if isinstance(login.get("uris"), list) else []
        return any(isinstance(u, dict) and u.get("match") == _URI_MATCH_REGEX for u in raw_uris)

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
            has_regex_uri=self._has_regex_uri(item),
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
            has_regex_uri=self._has_regex_uri(item),
        )
