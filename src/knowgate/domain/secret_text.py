"""Secret patterns in text. Standard library only, so every block can use them."""

from __future__ import annotations

import re

_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bATATT3x[A-Za-z0-9_=-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
    re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----"),
)
_DSN_SECRET_RE = re.compile(r"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}://[^/\s:@]{0,64}:[^/\s@]{1,128}@", re.IGNORECASE)
_BEARER_SECRET_RE = re.compile(
    r"(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}",
    re.IGNORECASE,
)
_SECRET_KV_RE = re.compile(
    r"""(?:(?<![A-Za-z0-9_.-])["']?[A-Za-z0-9_.-]{0,32}(?:key|token|password|passwd|pwd|secret|credential)[A-Za-z0-9_.-]{0,24}["']?"""
    r"""|(?:비밀번호|패스워드|암호|시크릿|토큰|인증키|액세스키))"""
    r"""\s{0,8}[:=]\s{0,8}(?:"[^"\n]{1,256}"|'[^'\n]{1,256}'|[^\s,&;\]}]{1,256})""",
    re.IGNORECASE,
)
_ASCII_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"kg_[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"
    r"|[srp]k_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|ATATT3x[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|(?:npm|hf|dop_v1|sg)_[A-Za-z0-9_-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r")"
)
_MAX_SCAN_CHARS = 2048


def contains_secret(text: str) -> bool:
    """Known key and token formats, anywhere in the text. Blocks what would be sent or stored."""
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def has_any_secret(text: str) -> bool:
    """has_any_secret_in_full for the first 2048 characters. For short fields."""
    return has_any_secret_in_full(text[:_MAX_SCAN_CHARS])


def has_any_secret_in_full(text: str) -> bool:
    """contains_secret plus URL passwords and `key: value` pairs, anywhere in the text. Blocks what would be stored."""
    return bool(
        contains_secret(text)
        or _ASCII_SECRET_RE.search(text)
        or _DSN_SECRET_RE.search(text)
        or _BEARER_SECRET_RE.search(text)
        or _SECRET_KV_RE.search(text)
    )
