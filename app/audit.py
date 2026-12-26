"""Structured JSON Lines audit logger with secret redaction and log-injection protection.

Every recorded event is emitted as a single sanitized JSON line (JSONL) so that
untrusted values (usernames, target names, HTTP headers) cannot inject fake log
entries or leak secrets.
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, TextIO

REDACTED = "[REDACTED]"
VALID_OUTCOMES = frozenset({"success", "failure", "denied", "error", "info"})

_EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "csrf",
    "session_id",
    "sessionid",
    "credential",
    "private_key",
)

_MAX_STRING_LEN = 512
_MAX_KEY_LEN = 64
_MAX_DICT_KEYS = 32
_MAX_LIST_ITEMS = 32
_MAX_DEPTH = 5


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(token in normalized for token in _SENSITIVE_KEY_TOKENS)


def sanitize_text(value: str, max_length: int = _MAX_STRING_LEN) -> str:
    """Neutralize control characters (CR, LF, NUL, ANSI ESC) and truncate text."""
    out: list[str] = []
    truncated = False
    for ch in value:
        if len(out) >= max_length:
            truncated = True
            break
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    sanitized = "".join(out)
    if truncated:
        return sanitized + "...[TRUNCATED]"
    return sanitized


def sanitize_value(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys, escape control characters, and bound size."""
    if _depth >= _MAX_DEPTH:
        return "[MAX_DEPTH]"

    if value is None or isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, str):
        return sanitize_text(value)

    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for idx, (raw_key, raw_val) in enumerate(value.items()):
            if idx >= _MAX_DICT_KEYS:
                clean["_truncated"] = True
                break
            key = sanitize_text(str(raw_key), max_length=_MAX_KEY_LEN)
            if _is_sensitive_key(key):
                clean[key] = REDACTED
            else:
                clean[key] = sanitize_value(raw_val, _depth=_depth + 1)
        return clean

    if isinstance(value, (list, tuple, set)):
        items = list(value)
        cleaned = [sanitize_value(item, _depth=_depth + 1) for item in items[:_MAX_LIST_ITEMS]]
        if len(items) > _MAX_LIST_ITEMS:
            cleaned.append("[TRUNCATED]")
        return cleaned

    return sanitize_text(str(value))


def _normalize_event_name(event: str) -> str:
    candidate = event.strip().lower()
    if not _EVENT_NAME_RE.fullmatch(candidate):
        raise ValueError(f"Invalid audit event name: {event!r}")
    return candidate


def _normalize_outcome(outcome: str) -> str:
    candidate = outcome.strip().lower()
    if candidate not in VALID_OUTCOMES:
        raise ValueError(f"Invalid audit outcome {outcome!r}; expected one of {sorted(VALID_OUTCOMES)}.")
    return candidate


def _optional_field(value: str | int | None) -> str | int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return sanitize_text(str(value), max_length=128)


class AuditLogger:
    """Thread-safe JSONL audit logger writing to a file path or a writable text stream."""

    def __init__(self, log_path: Path | str | None = None, *, stream: TextIO | None = None) -> None:
        if (log_path is None) == (stream is None):
            raise ValueError("Provide exactly one of log_path or stream.")
        self._log_path = Path(log_path) if log_path is not None else None
        self._stream = stream
        self._lock = threading.Lock()

        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self._log_path.parent, 0o700)
            except OSError:
                # Windows or restricted filesystems may not honor POSIX chmod bits.
                pass

    def record(
        self,
        event: str,
        outcome: str,
        *,
        actor_id: int | str | None = None,
        client_ip: str | None = None,
        target: str | None = None,
        request_id: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate, sanitize, serialize, and persist a single audit event."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "event": _normalize_event_name(event),
            "outcome": _normalize_outcome(outcome),
            "actor_id": _optional_field(actor_id),
            "client_ip": _optional_field(client_ip),
            "target": _optional_field(target),
            "request_id": _optional_field(request_id),
            "details": sanitize_value(details or {}),
        }
        line = json.dumps(entry, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n"

        with self._lock:
            if self._stream is not None:
                self._stream.write(line)
                self._stream.flush()
            elif self._log_path is not None:
                with self._log_path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(line)

        return entry
