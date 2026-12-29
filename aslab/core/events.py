from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Callable
from uuid import uuid4


@dataclass(frozen=True)
class Event:
    type: str
    data: dict[str, Any]
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class EventBus:
    """In-process pub/sub with wildcard patterns and bounded history.

    Patterns ending in ``.*`` match by prefix, e.g. ``job.*`` receives
    ``job.started`` and ``job.completed``. History is kept in a ring
    buffer so long-running lab sessions do not grow without bound.
    """

    def __init__(self, history_size: int = 1000) -> None:
        self._lock = RLock()
        self._subscribers: dict[str, list[Callable[[Event], None]]] = {}
        self._wildcards: list[Callable[[Event], None]] = []
        self._history: deque[Event] = deque(maxlen=max(0, history_size))

    def subscribe(self, event_type: str, callback: Callable[[Event], None]) -> None:
        with self._lock:
            self._subscribers.setdefault(event_type, []).append(callback)

    def subscribe_all(self, callback: Callable[[Event], None]) -> None:
        with self._lock:
            self._wildcards.append(callback)

    def unsubscribe(self, event_type: str, callback: Callable[[Event], None]) -> bool:
        with self._lock:
            callbacks = self._subscribers.get(event_type, [])
            if callback in callbacks:
                callbacks.remove(callback)
                return True
            return False

    def publish(self, event_type: str, **data: Any) -> Event:
        event = Event(event_type, data)
        with self._lock:
            self._history.append(event)
            callbacks: list[Callable[[Event], None]] = []
            callbacks.extend(self._subscribers.get(event_type, ()))
            for pattern, subs in self._subscribers.items():
                if pattern.endswith(".*") and event_type.startswith(pattern[:-1]):
                    callbacks.extend(subs)
            callbacks.extend(self._wildcards)
        for callback in callbacks:
            try:
                callback(event)
            except Exception:
                continue
        return event

    def history(self, event_type: str | None = None, limit: int | None = None) -> list[Event]:
        with self._lock:
            items = [e for e in self._history if event_type is None or e.type == event_type]
        return items[-limit:] if limit else items

    def clear_history(self) -> None:
        with self._lock:
            self._history.clear()
