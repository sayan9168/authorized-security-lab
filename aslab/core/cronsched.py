from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from aslab.core.persistence import JsonStore


def _parse_field(spec: str, lo: int, hi: int, *, sunday_seven: bool = False) -> frozenset[int]:
    values: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty item in cron field {spec!r}")
        step = 1
        base = part
        if "/" in part:
            base, step_text = part.split("/", 1)
            try:
                step = int(step_text)
            except ValueError:
                raise ValueError(f"invalid step in cron field {spec!r}") from None
            if step < 1:
                raise ValueError(f"cron step must be >= 1 in {spec!r}")
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            left, right = base.split("-", 1)
            try:
                start, end = int(left), int(right)
            except ValueError:
                raise ValueError(f"invalid range in cron field {spec!r}") from None
            if start > end:
                raise ValueError(f"cron range start exceeds end in {spec!r}")
        elif base == "":
            raise ValueError(f"invalid cron field {spec!r}")
        else:
            try:
                start = end = int(base)
            except ValueError:
                raise ValueError(f"invalid value in cron field {spec!r}") from None
        if start < lo or end > hi:
            raise ValueError(f"cron value out of range {lo}-{hi} in {spec!r}")
        for value in range(start, end + 1, step):
            values.add(0 if sunday_seven and value == 7 else value)
    if not values:
        raise ValueError(f"cron field {spec!r} selects no values")
    return frozenset(values)


def _cron_weekday(day: date) -> int:
    """Python weekday (Mon=0..Sun=6) -> cron weekday (Sun=0, Mon=1..Sat=6)."""
    return (day.weekday() + 1) % 7


@dataclass(frozen=True, slots=True)
class CronExpression:
    """A parsed 5-field cron expression: ``minute hour day month weekday``.

    Supports ``*``, comma lists, ranges (``1-5``) and steps (``*/15``,
    ``1-30/2``). Weekday accepts 0-7 where both 0 and 7 mean Sunday.
    Day-of-month / day-of-week follow the classic cron rule: when both
    are restricted, a day matches if *either* matches.
    """

    minute: frozenset[int]
    hour: frozenset[int]
    day_of_month: frozenset[int]
    month: frozenset[int]
    day_of_week: frozenset[int]
    dom_star: bool = True
    dow_star: bool = True
    raw: str = ""

    @classmethod
    def parse(cls, text: str) -> CronExpression:
        parts = text.strip().split()
        if len(parts) != 5:
            raise ValueError(f"cron expression needs 5 fields, got {len(parts)}: {text!r}")
        return cls(
            minute=_parse_field(parts[0], 0, 59),
            hour=_parse_field(parts[1], 0, 23),
            day_of_month=_parse_field(parts[2], 1, 31),
            month=_parse_field(parts[3], 1, 12),
            day_of_week=_parse_field(parts[4], 0, 7, sunday_seven=True),
            dom_star=parts[2] == "*",
            dow_star=parts[4] == "*",
            raw=text.strip(),
        )

    def _day_matches(self, day: date) -> bool:
        if day.month not in self.month:
            return False
        dom_ok = day.day in self.day_of_month
        dow_ok = _cron_weekday(day) in self.day_of_week
        if self.dom_star and self.dow_star:
            return True
        if self.dom_star:
            return dow_ok
        if self.dow_star:
            return dom_ok
        return dom_ok or dow_ok

    def matches(self, moment: datetime) -> bool:
        return moment.minute in self.minute and moment.hour in self.hour and self._day_matches(moment.date())

    def next_after(self, moment: datetime) -> datetime | None:
        """First minute strictly after *moment* matching this expression (searches ~5 years)."""
        start = moment.replace(second=0, microsecond=0) + timedelta(minutes=1)
        hours = sorted(self.hour)
        minutes = sorted(self.minute)
        day = start.date()
        for _ in range(366 * 5 + 2):
            if self._day_matches(day):
                for hour in hours:
                    for minute in minutes:
                        candidate = datetime(
                            day.year, day.month, day.day, hour, minute, tzinfo=moment.tzinfo
                        )
                        if candidate >= start:
                            return candidate
            day += timedelta(days=1)
        return None


@dataclass(slots=True)
class ScheduledTask:
    """One cron-scheduled module run, e.g. nightly port audit."""

    name: str
    cron: str
    module: str
    options: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    last_run: str = ""
    last_status: str = ""

    def expression(self) -> CronExpression:
        return CronExpression.parse(self.cron)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "cron": self.cron,
            "module": self.module,
            "options": dict(self.options),
            "enabled": self.enabled,
            "last_run": self.last_run,
            "last_status": self.last_status,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ScheduledTask:
        raw_options = data.get("options")
        options = {str(k): str(v) for k, v in raw_options.items()} if isinstance(raw_options, dict) else {}
        return cls(
            name=str(data.get("name", "")),
            cron=str(data.get("cron", "")),
            module=str(data.get("module", "")),
            options=options,
            enabled=bool(data.get("enabled", True)),
            last_run=str(data.get("last_run", "")),
            last_status=str(data.get("last_status", "")),
        )


# An executor turns a ScheduledTask into a run (typically: load module, set
# options, run it, return the Result). It may raise; that is recorded.
Executor = Callable[[ScheduledTask], object]


class ScheduleManager:
    """In-memory cron registry with once-per-minute due semantics."""

    def __init__(self, tasks: Iterable[ScheduledTask] | None = None) -> None:
        self._tasks: dict[str, ScheduledTask] = {}
        self._ran_at: dict[str, str] = {}
        for task in tasks or []:
            if task.name:
                self._tasks[task.name] = task

    def add(self, task: ScheduledTask) -> ScheduledTask:
        if not task.name:
            raise ValueError("schedule name is required")
        task.expression()  # validate the cron expression early
        if task.name in self._tasks:
            raise ValueError(f"schedule already exists: {task.name}")
        self._tasks[task.name] = task
        return task

    def remove(self, name: str) -> bool:
        self._ran_at.pop(name, None)
        return self._tasks.pop(name, None) is not None

    def get(self, name: str) -> ScheduledTask | None:
        return self._tasks.get(name)

    def list(self) -> list[ScheduledTask]:
        return [self._tasks[name] for name in sorted(self._tasks)]

    def __len__(self) -> int:
        return len(self._tasks)

    def next_run(self, task: ScheduledTask, now: datetime | None = None) -> datetime | None:
        moment = now or datetime.now(timezone.utc)
        return task.expression().next_after(moment)

    @staticmethod
    def _minute_key(moment: datetime) -> str:
        return moment.strftime("%Y-%m-%dT%H:%M")

    def due(self, now: datetime | None = None) -> list[ScheduledTask]:
        moment = now or datetime.now(timezone.utc)
        key = self._minute_key(moment)
        return [
            task
            for task in self._tasks.values()
            if task.enabled
            and self._ran_at.get(task.name) != key
            and task.expression().matches(moment)
        ]

    def _run_one(self, task: ScheduledTask, executor: Executor, moment: datetime) -> str:
        task.last_run = moment.isoformat()
        try:
            result = executor(task)
        except Exception as exc:  # a failing schedule must not kill the loop
            task.last_status = f"error: {exc}"
            return task.last_status
        task.last_status = str(getattr(result, "status", "ok"))
        return task.last_status

    def run_due(
        self, executor: Executor, now: datetime | None = None
    ) -> list[tuple[ScheduledTask, str]]:
        moment = now or datetime.now(timezone.utc)
        key = self._minute_key(moment)
        outcomes: list[tuple[ScheduledTask, str]] = []
        for task in self.due(moment):
            self._ran_at[task.name] = key
            outcomes.append((task, self._run_one(task, executor, moment)))
        return outcomes

    def run_all(
        self, executor: Executor, now: datetime | None = None
    ) -> list[tuple[ScheduledTask, str]]:
        moment = now or datetime.now(timezone.utc)
        key = self._minute_key(moment)
        outcomes: list[tuple[ScheduledTask, str]] = []
        for task in list(self._tasks.values()):
            if not task.enabled:
                continue
            self._ran_at[task.name] = key
            outcomes.append((task, self._run_one(task, executor, moment)))
        return outcomes


def load_tasks(path: str | Path) -> list[ScheduledTask]:
    rows = JsonStore(path).read().get("tasks", [])
    tasks: list[ScheduledTask] = []
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and row.get("name"):
                tasks.append(ScheduledTask.from_dict(row))
    return tasks


def save_tasks(path: str | Path, tasks: Iterable[ScheduledTask]) -> None:
    JsonStore(path).write({"tasks": [task.to_dict() for task in tasks]})
