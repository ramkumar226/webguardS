"""Thread-safe sliding-window rate limiters for login and scan operations."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a single rate-limit check."""

    allowed: bool
    remaining: int
    retry_after_seconds: float


class ConcurrencyLimitError(RuntimeError):
    """Raised when a user or the server exceeds its active scan concurrency limit."""


class SlidingWindowRateLimiter:
    """Bounded, thread-safe in-memory sliding-window rate limiter.

    Note: In-memory limits are per-process (suitable for the single-worker SQLite
    deployment used by WebGuard).
    """

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if max_keys <= 0:
            raise ValueError("max_keys must be positive.")

        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._max_keys = max_keys
        self._clock = clock
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict_if_full(self, now: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        # Remove empty/expired buckets first.
        stale: list[str] = []
        for key, bucket in self._buckets.items():
            self._prune(bucket, now)
            if not bucket:
                stale.append(key)
        for key in stale:
            del self._buckets[key]
        # If still at capacity, evict the oldest-seen bucket to bound memory.
        if len(self._buckets) >= self._max_keys:
            oldest_key = min(self._buckets, key=lambda k: self._buckets[k][-1])
            del self._buckets[oldest_key]

    def check(self, key: str, *, consume: bool = True) -> RateLimitResult:
        """Check whether key is within its quota; records an attempt if allowed and consume=True."""
        now = self._clock()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                self._evict_if_full(now)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._prune(bucket, now)

            if len(bucket) >= self._max_requests:
                retry_after = max(0.0, (bucket[0] + self._window_seconds) - now)
                return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)

            if consume:
                bucket.append(now)
            remaining = max(0, self._max_requests - len(bucket))
            return RateLimitResult(allowed=True, remaining=remaining, retry_after_seconds=0.0)

    def reset(self, key: str) -> None:
        """Clear recorded attempts for a single key."""
        with self._lock:
            self._buckets.pop(key, None)


class LoginRateLimiter:
    """Dual rate limiter guarding both client IP and normalized username."""

    def __init__(
        self,
        per_ip_limit: int = 10,
        per_username_limit: int = 10,
        window_seconds: float = 60.0,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._by_ip = SlidingWindowRateLimiter(per_ip_limit, window_seconds, clock=clock)
        self._by_user = SlidingWindowRateLimiter(per_username_limit, window_seconds, clock=clock)

    def check(self, client_ip: str, username: str) -> RateLimitResult:
        """Reject if either the IP bucket or the normalized username bucket is exhausted."""
        norm_ip = (client_ip or "unknown").strip().lower()
        norm_user = (username or "").strip().lower()

        ip_status = self._by_ip.check(f"ip:{norm_ip}", consume=False)
        user_status = self._by_user.check(f"user:{norm_user}", consume=False)

        if not ip_status.allowed or not user_status.allowed:
            retry_after = max(ip_status.retry_after_seconds, user_status.retry_after_seconds)
            return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)

        ip_res = self._by_ip.check(f"ip:{norm_ip}", consume=True)
        user_res = self._by_user.check(f"user:{norm_user}", consume=True)
        return RateLimitResult(
            allowed=True,
            remaining=min(ip_res.remaining, user_res.remaining),
            retry_after_seconds=0.0,
        )

    def reset_username(self, username: str) -> None:
        """Reset failed-login bucket after a successful login."""
        self._by_user.reset(f"user:{(username or '').strip().lower()}")


class ScanRateLimiter:
    """Per-user scan rate limit plus per-user and global concurrency caps."""

    def __init__(
        self,
        per_minute: int = 5,
        *,
        max_concurrent_per_user: int = 1,
        max_concurrent_global: int = 4,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_concurrent_per_user <= 0 or max_concurrent_global <= 0:
            raise ValueError("Concurrency limits must be positive.")
        self._rate = SlidingWindowRateLimiter(per_minute, 60.0, clock=clock)
        self._max_per_user = max_concurrent_per_user
        self._max_global = max_concurrent_global
        self._active_per_user: dict[int, int] = {}
        self._active_global = 0
        self._lock = threading.Lock()

    def check_rate(self, user_id: int) -> RateLimitResult:
        """Consume one scan quota slot for user_id if allowed."""
        return self._rate.check(f"scan:{user_id}", consume=True)

    @contextmanager
    def reserve_slot(self, user_id: int) -> Iterator[None]:
        """Acquire a per-user and global concurrency slot; always release on exit."""
        with self._lock:
            current_user = self._active_per_user.get(user_id, 0)
            if current_user >= self._max_per_user:
                raise ConcurrencyLimitError("You already have a scan running.")
            if self._active_global >= self._max_global:
                raise ConcurrencyLimitError("Scanner is busy; please try again shortly.")
            self._active_per_user[user_id] = current_user + 1
            self._active_global += 1

        try:
            yield
        finally:
            with self._lock:
                remaining = self._active_per_user.get(user_id, 1) - 1
                if remaining <= 0:
                    self._active_per_user.pop(user_id, None)
                else:
                    self._active_per_user[user_id] = remaining
                self._active_global = max(0, self._active_global - 1)
