"""Redaction and terminal-safety helpers.

All untrusted evidence passes through these helpers before persistence or rendering.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_TEXT = 2_000
_SECRET_KEY = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|auth)")
_SECRET_ASSIGNMENT = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key)\s*[=:]\s*([^\s;&]+)")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def sanitize_text(value: str, limit: int = MAX_TEXT) -> str:
    """Return bounded, printable text safe for terminals and structured output."""
    value = value[:limit].encode("utf-8", "replace").decode("utf-8")
    value = _ANSI.sub("[control-sequence]", value)
    value = _CONTROL.sub("�", value)
    value = unicodedata.normalize("NFKC", value)
    return value.replace("\r", "\\r").replace("\n", "\\n")


def redact_secrets(value: str) -> str:
    """Redact likely secret values in text, userinfo, and query strings."""
    value = _SECRET_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", value)
    if "://" not in value:
        return value
    try:
        parsed = urlsplit(value)
        username = parsed.username
        password = parsed.password
        netloc = parsed.netloc
        if username is not None or password is not None:
            host = parsed.hostname or ""
            port = f":{parsed.port}" if parsed.port else ""
            netloc = f"{username or '[REDACTED]'}:[REDACTED]@{host}{port}"
        query = []
        for key, item in parse_qsl(parsed.query, keep_blank_values=True):
            query.append((key, "[REDACTED]" if _SECRET_KEY.search(key) else item))
        return urlunsplit((parsed.scheme, netloc, parsed.path, urlencode(query), parsed.fragment))
    except ValueError:
        return value


def safe_evidence(value: str, limit: int = MAX_TEXT) -> str:
    return sanitize_text(redact_secrets(value), limit)


def redact_mapping(mapping: dict[str, str]) -> dict[str, str]:
    return {sanitize_text(key, 200): safe_evidence(value) for key, value in mapping.items()}
