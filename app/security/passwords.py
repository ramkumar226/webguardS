"""Argon2id password hashing, policy validation, and timing-safe dummy verification."""

from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# OWASP-aligned Argon2id defaults (64 MiB memory, 3 iterations, 4 lanes).
_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Pre-computed dummy hash so login checks for unknown usernames still perform Argon2id work.
_DUMMY_HASH = _HASHER.hash("WebGuard!DummyPlaceholderNeverAccepted#987")

_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "password12345",
        "123456789012",
        "qwertyuiop12",
        "admin1234567",
        "letmein12345",
        "welcome12345",
    }
)


class PasswordPolicyError(ValueError):
    """Raised when a password fails minimum strength or length constraints."""


def validate_password_strength(password: str) -> None:
    """Enforce basic length and sanity rules without blocking legitimate passphrases."""
    if not isinstance(password, str):
        raise PasswordPolicyError("Password must be a string.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    if not password.strip():
        raise PasswordPolicyError("Password cannot be blank or whitespace only.")
    if password.lower() in _COMMON_PASSWORDS:
        raise PasswordPolicyError("Password is too common; choose a stronger passphrase.")


def hash_password(password: str, *, enforce_policy: bool = True) -> str:
    """Hash a password with Argon2id and return its PHC-formatted hash string."""
    if enforce_policy:
        validate_password_strength(password)
    elif len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    return _HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a candidate password against an Argon2id hash safely.

    Returns False on mismatch, malformed hash, or oversized input (mitigates DoS).
    """
    if not password_hash or not isinstance(password, str):
        return False
    if len(password) > MAX_PASSWORD_LENGTH:
        return False
    try:
        return _HASHER.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if a stored hash should be upgraded to current Argon2id parameters."""
    try:
        return _HASHER.check_needs_rehash(password_hash)
    except (InvalidHashError, ValueError):
        return True


def dummy_verify(password: str) -> None:
    """Perform a decoy Argon2id verification to reduce user-enumeration timing signals."""
    verify_password(_DUMMY_HASH, password if len(password) <= MAX_PASSWORD_LENGTH else "")
