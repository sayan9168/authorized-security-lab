from __future__ import annotations

import hashlib
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ApiKeyRecord:
    key_id: str
    # NOTE: stores the SHA-256 hash of the token, never the plaintext token.
    # The plaintext is returned exactly once from ApiKeyStore.create().
    token: str
    role: str
    created_at: datetime
    enabled: bool = True

    @property
    def token_hash(self) -> str:
        return self.token


class ApiKeyStore:
    """In-memory API-key registry storing only hashed tokens."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, ApiKeyRecord] = {}

    def create(self, role: str) -> tuple[str, ApiKeyRecord]:
        key_id = secrets.token_hex(8)
        token = secrets.token_urlsafe(32)
        record = ApiKeyRecord(key_id, _hash_token(token), role, datetime.now(timezone.utc))
        with self._lock:
            self._keys[key_id] = record
        return token, record

    def authenticate(self, token: str) -> ApiKeyRecord | None:
        if not token:
            return None
        digest = _hash_token(token)
        with self._lock:
            for record in self._keys.values():
                if record.enabled and secrets.compare_digest(record.token, digest):
                    return record
        return None

    def revoke(self, key_id: str) -> bool:
        with self._lock:
            record = self._keys.get(key_id)
            if record is None:
                return False
            self._keys[key_id] = ApiKeyRecord(record.key_id, record.token, record.role, record.created_at, False)
            return True

    def get(self, key_id: str) -> ApiKeyRecord | None:
        with self._lock:
            return self._keys.get(key_id)

    def list_keys(self) -> list[ApiKeyRecord]:
        with self._lock:
            return list(self._keys.values())


class RateLimiter:
    """Simple per-key fixed-window limiter for local API use."""

    def __init__(self, limit: int = 60, window_seconds: int = 60) -> None:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        self.limit = limit
        self.window_seconds = window_seconds
        self._lock = threading.RLock()
        self._windows: dict[str, tuple[int, int]] = {}

    def allow(self, identity: str, now: int) -> bool:
        with self._lock:
            start, count = self._windows.get(identity, (now, 0))
            if now - start >= self.window_seconds:
                start, count = now, 0
            if count >= self.limit:
                self._windows[identity] = (start, count)
                return False
            self._windows[identity] = (start, count + 1)
            return True

    def remaining(self, identity: str, now: int) -> int:
        with self._lock:
            start, count = self._windows.get(identity, (now, 0))
            if now - start >= self.window_seconds:
                return self.limit
            return max(0, self.limit - count)

    def reset(self, identity: str | None = None) -> None:
        with self._lock:
            if identity is None:
                self._windows.clear()
            else:
                self._windows.pop(identity, None)


@dataclass(frozen=True, slots=True)
class Route:
    method: str
    path: str
    handler: Callable[..., object]
    permission: str


class ApiRouter:
    def __init__(self) -> None:
        self._routes: dict[tuple[str, str], Route] = {}

    def add(self, method: str, path: str, handler: Callable[..., object], permission: str = "read") -> None:
        self._routes[(method.upper(), path)] = Route(method.upper(), path, handler, permission)

    def resolve(self, method: str, path: str) -> Route | None:
        return self._routes.get((method.upper(), path))

    def routes(self) -> list[Route]:
        return list(self._routes.values())
