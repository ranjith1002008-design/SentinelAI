"""Security helpers: secret redaction, input validation, safe file output.

This module has no project imports so every other module can depend on it.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_JSON_BYTES = 2 * 1024 * 1024  # 2 MB cap for inventory / knowledge files
REDACTED = "[REDACTED]"

_KNOWN_SECRETS: set[str] = set()

_OPENAI_KEY = re.compile(r"sk-[A-Za-z0-9_\-]{16,}")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_KEY_VALUE = re.compile(
    r"(?i)([A-Za-z0-9_]*(?:api[_-]?key|token|secret|password|passwd|authorization))"
    r"(\s*[=:]\s*)([^\s,;&'\"]+)"
)
_URL_CREDENTIALS = re.compile(r"(?i)(https?://)([^/\s:@]+):([^/\s@]+)@")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_EXCEPT_NEWLINE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


# ---------------------------------------------------------------- redaction
def register_secret(value: str) -> None:
    """Remember an exact secret so it is masked anywhere it appears."""
    if value and len(value) >= 8:
        _KNOWN_SECRETS.add(value)


def clear_secrets() -> None:
    """Forget registered secrets (used by tests)."""
    _KNOWN_SECRETS.clear()


def redact(text: object) -> str:
    """Mask API keys, bearer tokens, key=value secrets and URL credentials."""
    cleaned = str(text)
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        cleaned = cleaned.replace(secret, REDACTED)
    cleaned = _OPENAI_KEY.sub(REDACTED, cleaned)
    cleaned = _BEARER.sub(f"Bearer {REDACTED}", cleaned)
    cleaned = _KEY_VALUE.sub(rf"\1\2{REDACTED}", cleaned)
    cleaned = _URL_CREDENTIALS.sub(rf"\1{REDACTED}@", cleaned)
    return cleaned


# --------------------------------------------------------------- validation
def validate_json_file(path: Path | str) -> Path:
    """Validate a user-supplied JSON path and return its resolved form."""
    candidate = Path(path).expanduser()
    if candidate.suffix.lower() != ".json":
        raise ValueError("file must have a .json extension")
    if not candidate.is_file():
        raise FileNotFoundError(f"file not found: {candidate}")
    if candidate.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"file is larger than {MAX_JSON_BYTES // 1024} KB limit")
    return candidate.resolve()


# ------------------------------------------------------------ LLM hygiene
def sanitize_for_prompt(text: object, max_len: int = 200) -> str:
    """Flatten untrusted text (device names etc.) before it enters an LLM prompt."""
    flattened = _CONTROL_CHARS.sub(" ", str(text))
    flattened = " ".join(flattened.split())
    return flattened[:max_len]


def clean_llm_output(text: object, max_len: int = 800) -> str:
    """Strip control characters, redact secrets and cap the length of model output."""
    cleaned = _CONTROL_EXCEPT_NEWLINE.sub("", str(text)).strip()
    return redact(cleaned)[:max_len]


# --------------------------------------------------------------- exports
def csv_safe(value: object) -> object:
    """Neutralise spreadsheet formula injection in string cells."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


# ---------------------------------------------------------- file permissions
def restrict_permissions(path: Path | str, mode: int = 0o600) -> None:
    """Best-effort chmod (no-op on filesystems that do not support it)."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def write_text_private(path: Path | str, text: str) -> Path:
    """Write UTF-8 text readable only by the current user."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    restrict_permissions(target, 0o600)
    return target


def env_permission_warning(path: Path | str) -> str | None:
    """Warn when a secrets file is accessible to group/other users (POSIX only)."""
    if os.name == "nt":
        return None
    target = Path(path)
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except OSError:
        return None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        return f"{target.name} is accessible by other users (mode {mode:04o}); run: chmod 600 {target.name}"
    return None
