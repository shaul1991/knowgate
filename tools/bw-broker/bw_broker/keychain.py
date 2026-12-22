"""macOS Keychain session store for Bitwarden BW_SESSION (zero plaintext files, zero argv secrets)."""

from __future__ import annotations

import subprocess
import sys

KEYCHAIN_SERVICE = "bw-broker"
KEYCHAIN_ACCOUNT = "BW_SESSION"
SECURITY_BIN = "/usr/bin/security"


class KeychainError(RuntimeError):
    """Raised when storing or deleting a Bitwarden session in macOS Keychain fails."""


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_token_part(value: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise KeychainError(f"Keychain {label} cannot be empty")
    if _has_control_chars(value):
        raise KeychainError(f"Keychain {label} contains invalid control characters")
    return value


def _quote_security_arg(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def get_keychain_session(
    *,
    service: str = KEYCHAIN_SERVICE,
    account: str = KEYCHAIN_ACCOUNT,
    timeout: float = 5.0,
    security_bin: str = SECURITY_BIN,
) -> str | None:
    """Read BW_SESSION from macOS Keychain, returning None if unavailable/absent/non-macOS."""
    if sys.platform != "darwin":
        return None
    if not service or not account or _has_control_chars(service) or _has_control_chars(account):
        return None
    try:
        proc = subprocess.run(
            [security_bin, "find-generic-password", "-s", service, "-a", account, "-w"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    token = (proc.stdout or "").strip()
    if not token or _has_control_chars(token):
        return None
    return token


def set_keychain_session(
    session: str,
    *,
    service: str = KEYCHAIN_SERVICE,
    account: str = KEYCHAIN_ACCOUNT,
    timeout: float = 10.0,
    security_bin: str = SECURITY_BIN,
) -> None:
    """Store BW_SESSION in macOS Keychain via `security -i` stdin (never passing secret on argv)."""
    if sys.platform != "darwin":
        raise KeychainError("macOS Keychain session storage is only supported on macOS (darwin)")
    _validate_token_part(session, "session token")
    _validate_token_part(service, "service name")
    _validate_token_part(account, "account name")

    stdin_cmd = (
        f"add-generic-password -U "
        f"-s {_quote_security_arg(service)} "
        f"-a {_quote_security_arg(account)} "
        f"-w {_quote_security_arg(session)}\n"
    )
    try:
        proc = subprocess.run(
            [security_bin, "-i"],
            input=stdin_cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise KeychainError(f"Failed to store session in macOS Keychain: {type(exc).__name__}") from None
    if proc.returncode != 0:
        raise KeychainError(f"macOS Keychain store failed (exit {proc.returncode})")


def delete_keychain_session(
    *,
    service: str = KEYCHAIN_SERVICE,
    account: str = KEYCHAIN_ACCOUNT,
    timeout: float = 5.0,
    security_bin: str = SECURITY_BIN,
) -> bool:
    """Delete BW_SESSION from macOS Keychain (idempotent: returns False if entry is absent)."""
    if sys.platform != "darwin":
        return False
    _validate_token_part(service, "service name")
    _validate_token_part(account, "account name")
    try:
        proc = subprocess.run(
            [security_bin, "delete-generic-password", "-s", service, "-a", account],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise KeychainError(f"Failed to delete session from macOS Keychain: {type(exc).__name__}") from None
    if proc.returncode == 0:
        return True
    stderr_lower = (proc.stderr or "").lower()
    if proc.returncode == 44 or "could not be found" in stderr_lower:
        return False
    raise KeychainError(f"macOS Keychain delete failed (exit {proc.returncode})")
