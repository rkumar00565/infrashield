"""Redact secrets from evidence before it is stored, reported or sent to AI."""
import re

_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)\S+"), r"\1\2[REDACTED]"),
    (re.compile(r"\$[156y]\$[./A-Za-z0-9$]{8,}"), "[REDACTED HASH]"),
]


def redact(text: str, limit: int = 4000) -> str:
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text if len(text) <= limit else text[:limit] + "\n[truncated]"
