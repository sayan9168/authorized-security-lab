from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Callable
from uuid import uuid4

from aslab.core.events import EventBus


@dataclass
class Job:
    job_id: str
    name: str
    status: str = "queued"
    result: Any = None
    error: str | None = None
    created_at: str = ""
    finished_at: str = ""


class AssessmentJobManager:
    def __init__(self, workers: int = 4, events: EventBus | None = None) -> None:
        if workers < 1 or workers > 32:
            raise ValueError("workers must be between 1 and 32")
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="assessment")
        self._events = events or EventBus()
        self._jobs: dict[str, Job] = {}
        self._futures: dict[str, Future[Any]] = {}
        self._lock = RLock()

    def submit(self, name: str, task: Callable[[], Any]) -> str:
        job_id = str(uuid4())
        job = Job(job_id, name, created_at=datetime.now(timezone.utc).isoformat())
        with self._lock:
            self._jobs[job_id] = job
            future = self._executor.submit(self._execute, job_id, task)
            self._futures[job_id] = future
        self._events.publish("job.queued", job_id=job_id, name=name)
        return job_id

    def _execute(self, job_id: str, task: Callable[[], Any]) -> None:
        with self._lock:
            job = self._jobs[job_id]
            if job.status == "cancelled":
                return
            job.status = "running"
        self._events.publish("job.started", job_id=job_id)
        try:
            result = task()
            with self._lock:
                job.result, job.status = result, "completed"
                job.finished_at = datetime.now(timezone.utc).isoformat()
            self._events.publish("job.completed", job_id=job_id)
        except Exception as exc:
            with self._lock:
                job.error, job.status = str(exc), "failed"
                job.finished_at = datetime.now(timezone.utc).isoformat()
            self._events.publish("job.failed", job_id=job_id, error=str(exc))

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> list[Job]:
        with self._lock:
            return list(self._jobs.values())

    def cancel(self, job_id: str) -> bool:
        """Cancel a still-queued job. Running jobs cannot be force-stopped."""
        with self._lock:
            job = self._jobs.get(job_id)
            future = self._futures.get(job_id)
            if job is None or future is None or job.status != "queued":
                return False
            cancelled = future.cancel()
            if cancelled:
                job.status = "cancelled"
                job.finished_at = datetime.now(timezone.utc).isoformat()
        if cancelled:
            self._events.publish("job.cancelled", job_id=job_id)
        return cancelled

    def wait(self, job_id: str, timeout: float | None = None) -> Job | None:
        """Block until *job_id* finishes (or *timeout* seconds elapse)."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            job = self.get(job_id)
            if job is None or job.status in {"completed", "failed", "cancelled"}:
                return job
            if deadline is not None and time.monotonic() >= deadline:
                return job
            time.sleep(0.02)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=True)
