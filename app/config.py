"""Application configuration loaded from environment variables and optional .env file.

Design goals:
- Fail fast if required secrets are missing or obviously weak.
- Never silently fall back to hardcoded credentials or insecure defaults.
- Redact secrets in repr() so they do not leak into logs or tracebacks.
- Require SESSION_COOKIE_SECURE=true in production.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

VALID_ENVS = frozenset({"production", "development", "test"})
ALLOWED_SCHEMES = frozenset({"http", "https"})

WEAK_SECRET_SUBSTRINGS = (
    "changeme",
    "change-me",
    "replace-me",
    "your-secret",
    "secret-key",
    "default",
    "example",
    "password",
    "webguard-dev",
)

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MIN_SECRET_LENGTH = 32
_MIN_UNIQUE_SECRET_CHARS = 8


class ConfigError(ValueError):
    """Raised when configuration is missing, invalid, or insecure."""


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without shell evaluation or expansion."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            raise ConfigError(f"Invalid line {line_no} in {path.name}: expected KEY=VALUE.")

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            raise ConfigError(f"Invalid variable name on line {line_no} in {path.name}.")

        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        elif " #" in value:
            # Support inline comments only for unquoted values.
            value = value.split(" #", 1)[0].rstrip()

        values[key] = value
    return values


def _parse_bool(raw: str, name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    raise ConfigError(f"{name} must be a boolean (true/false), got {raw!r}.")


def _parse_int(raw: str, name: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}.") from exc
    if not (minimum <= value <= maximum):
        raise ConfigError(f"{name} must be between {minimum} and {maximum}, got {value}.")
    return value


def _validate_secret_key(secret: str) -> str:
    if not secret:
        raise ConfigError("SECRET_KEY is required and cannot be empty.")
    if len(secret) < _MIN_SECRET_LENGTH:
        raise ConfigError(f"SECRET_KEY must be at least {_MIN_SECRET_LENGTH} characters long.")
    lowered = secret.lower()
    if any(bad in lowered for bad in WEAK_SECRET_SUBSTRINGS):
        raise ConfigError("SECRET_KEY looks like a placeholder or weak value.")
    if len(set(secret)) < _MIN_UNIQUE_SECRET_CHARS:
        raise ConfigError("SECRET_KEY does not have enough character diversity.")
    return secret


def _validate_allowlist_entries(raw: str) -> tuple[str, ...]:
    entries = [item.strip() for item in raw.split(",") if item.strip()]
    if not entries:
        raise ConfigError("ALLOWED_TARGETS must contain at least one authorized target.")

    validated: list[str] = []
    for entry in entries:
        if "*" in entry:
            raise ConfigError("ALLOWED_TARGETS must not contain wildcards ('*').")
        parsed = urlsplit(entry)
        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            raise ConfigError(f"ALLOWED_TARGETS entry must use http or https: {entry!r}.")
        if not parsed.hostname:
            raise ConfigError(f"ALLOWED_TARGETS entry is missing a hostname: {entry!r}.")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ConfigError(f"ALLOWED_TARGETS entry must not contain credentials: {entry!r}.")
        if parsed.query or parsed.fragment:
            raise ConfigError(f"ALLOWED_TARGETS entry must not contain query or fragment: {entry!r}.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ConfigError(f"ALLOWED_TARGETS entry has invalid port: {entry!r}.") from exc
        if port is not None and not (1 <= port <= 65535):
            raise ConfigError(f"ALLOWED_TARGETS entry has invalid port: {entry!r}.")
        validated.append(entry)
    return tuple(validated)


def _validate_nvd_url(raw: str) -> str:
    url = raw.strip()
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ConfigError("NVD_API_BASE_URL must be a valid https:// URL.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError("NVD_API_BASE_URL must not contain embedded credentials.")
    return url


@dataclass(frozen=True, repr=False)
class Settings:
    """Validated, immutable runtime configuration."""

    app_env: str
    secret_key: str = field(repr=False)
    session_cookie_secure: bool
    database_url: str
    allowed_targets: tuple[str, ...]
    nvd_api_key: str | None = field(repr=False)
    nvd_api_base_url: str
    http_timeout_seconds: int
    nmap_timeout_seconds: int
    scan_max_response_bytes: int
    scan_rate_limit_per_minute: int
    login_rate_limit_per_minute: int
    enable_reflection_check: bool
    audit_log_path: Path

    def __repr__(self) -> str:
        nvd_state = "[REDACTED]" if self.nvd_api_key else None
        return (
            f"Settings(app_env={self.app_env!r}, "
            f"secret_key='[REDACTED]', "
            f"session_cookie_secure={self.session_cookie_secure!r}, "
            f"database_url={self.database_url!r}, "
            f"allowed_targets={self.allowed_targets!r}, "
            f"nvd_api_key={nvd_state!r}, "
            f"nvd_api_base_url={self.nvd_api_base_url!r}, "
            f"http_timeout_seconds={self.http_timeout_seconds!r}, "
            f"nmap_timeout_seconds={self.nmap_timeout_seconds!r}, "
            f"scan_max_response_bytes={self.scan_max_response_bytes!r}, "
            f"scan_rate_limit_per_minute={self.scan_rate_limit_per_minute!r}, "
            f"login_rate_limit_per_minute={self.login_rate_limit_per_minute!r}, "
            f"enable_reflection_check={self.enable_reflection_check!r}, "
            f"audit_log_path={self.audit_log_path!r})"
        )

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        env_file: Path | str | None = None,
    ) -> Settings:
        """Build validated Settings from environment variables and an optional .env file.

        Real environment variables take precedence over values read from env_file.
        """
        merged: dict[str, str] = {}
        if env_file is not None:
            merged.update(load_env_file(Path(env_file)))
        source = os.environ if environ is None else environ
        merged.update(source)

        app_env = merged.get("APP_ENV", "production").strip().lower()
        if app_env not in VALID_ENVS:
            raise ConfigError(f"APP_ENV must be one of {sorted(VALID_ENVS)}, got {app_env!r}.")

        secret_key = _validate_secret_key(merged.get("SECRET_KEY", "").strip())

        cookie_secure = _parse_bool(
            merged.get("SESSION_COOKIE_SECURE", "true"),
            "SESSION_COOKIE_SECURE",
        )
        if app_env == "production" and not cookie_secure:
            raise ConfigError(
                "SESSION_COOKIE_SECURE cannot be false when APP_ENV=production. "
                "Set APP_ENV=development only for local plain-HTTP testing."
            )

        database_url = merged.get("DATABASE_URL", "sqlite:///./data/webguard.db").strip()
        if not database_url.startswith("sqlite:///"):
            raise ConfigError("DATABASE_URL must be a sqlite:/// URL.")

        allowed_targets = _validate_allowlist_entries(
            merged.get("ALLOWED_TARGETS", "http://dvwa:80,http://juice-shop:3000")
        )

        nvd_api_key = merged.get("NVD_API_KEY", "").strip() or None
        nvd_api_base_url = _validate_nvd_url(
            merged.get("NVD_API_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        )

        http_timeout = _parse_int(
            merged.get("HTTP_TIMEOUT_SECONDS", "10"),
            "HTTP_TIMEOUT_SECONDS",
            minimum=1,
            maximum=60,
        )
        nmap_timeout = _parse_int(
            merged.get("NMAP_TIMEOUT_SECONDS", "60"),
            "NMAP_TIMEOUT_SECONDS",
            minimum=5,
            maximum=300,
        )
        max_bytes = _parse_int(
            merged.get("SCAN_MAX_RESPONSE_BYTES", "1048576"),
            "SCAN_MAX_RESPONSE_BYTES",
            minimum=1024,
            maximum=10_485_760,
        )
        scan_rate = _parse_int(
            merged.get("SCAN_RATE_LIMIT_PER_MINUTE", "5"),
            "SCAN_RATE_LIMIT_PER_MINUTE",
            minimum=1,
            maximum=1000,
        )
        login_rate = _parse_int(
            merged.get("LOGIN_RATE_LIMIT_PER_MINUTE", "10"),
            "LOGIN_RATE_LIMIT_PER_MINUTE",
            minimum=1,
            maximum=1000,
        )
        enable_reflection = _parse_bool(
            merged.get("ENABLE_REFLECTION_CHECK", "true"),
            "ENABLE_REFLECTION_CHECK",
        )
        audit_log_raw = merged.get("AUDIT_LOG_PATH", "./logs/audit.jsonl").strip()
        if not audit_log_raw:
            raise ConfigError("AUDIT_LOG_PATH cannot be empty.")

        return cls(
            app_env=app_env,
            secret_key=secret_key,
            session_cookie_secure=cookie_secure,
            database_url=database_url,
            allowed_targets=allowed_targets,
            nvd_api_key=nvd_api_key,
            nvd_api_base_url=nvd_api_base_url,
            http_timeout_seconds=http_timeout,
            nmap_timeout_seconds=nmap_timeout,
            scan_max_response_bytes=max_bytes,
            scan_rate_limit_per_minute=scan_rate,
            login_rate_limit_per_minute=login_rate,
            enable_reflection_check=enable_reflection,
            audit_log_path=Path(audit_log_raw),
        )
