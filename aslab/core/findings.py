from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable
from uuid import uuid4

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


@dataclass(slots=True)
class Finding:
    title: str
    severity: str
    asset: str
    description: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finding_id: str = field(default_factory=lambda: uuid4().hex[:12])

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")

    @property
    def id(self) -> str:
        return self.finding_id

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def dedup_key(self) -> tuple[str, str, str]:
        return (self.title.strip().lower(), self.asset.strip().lower(), self.severity)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            title=str(data.get("title", "Untitled finding")),
            severity=str(data.get("severity", "info")),
            asset=str(data.get("asset", data.get("target", "unknown"))),
            description=str(data.get("description", "")),
            evidence=dict(data.get("evidence", {})) if isinstance(data.get("evidence"), dict) else {},
            remediation=str(data.get("remediation", "")),
            timestamp=str(data.get("timestamp", datetime.now(timezone.utc).isoformat())),
            finding_id=str(data.get("finding_id", data.get("id", uuid4().hex[:12]))),
        )


class FindingStore:
    """Thread-safe in-memory finding store with dedup / filter helpers."""

    def __init__(self, findings: Iterable[Finding] | None = None) -> None:
        self._lock = threading.RLock()
        self._items: list[Finding] = list(findings or [])
        self._keys: set[tuple[str, str, str]] = {item.dedup_key() for item in self._items}

    def add(self, finding: Finding) -> Finding:
        with self._lock:
            self._items.append(finding)
            self._keys.add(finding.dedup_key())
            return finding

    def add_unique(self, finding: Finding) -> bool:
        """Add only if an identical (title, asset, severity) was not seen."""
        with self._lock:
            if finding.dedup_key() in self._keys:
                return False
            self._items.append(finding)
            self._keys.add(finding.dedup_key())
            return True

    def add_dict(self, data: dict[str, Any], *, unique: bool = False) -> Finding | None:
        finding = Finding.from_dict(data)
        if unique and not self.add_unique(finding):
            return None
        if not unique:
            self.add(finding)
        return finding

    def all(self) -> list[Finding]:
        with self._lock:
            return list(self._items)

    def by_severity(self, severity: str) -> list[Finding]:
        severity = severity.lower()
        with self._lock:
            return [item for item in self._items if item.severity == severity]

    def filter(
        self,
        *,
        severity: str | None = None,
        min_severity: str | None = None,
        asset_contains: str | None = None,
    ) -> list[Finding]:
        with self._lock:
            items = list(self._items)
        if severity:
            items = [i for i in items if i.severity == severity.lower()]
        if min_severity:
            floor = SEVERITY_RANK[min_severity.lower()]
            items = [i for i in items if i.rank >= floor]
        if asset_contains:
            needle = asset_contains.lower()
            items = [i for i in items if needle in i.asset.lower()]
        return items

    def sorted(self, *, newest_first: bool = False) -> list[Finding]:
        items = self.all()
        items.sort(key=lambda f: (f.rank, f.timestamp), reverse=True)
        if newest_first:
            items.reverse()
        return items

    def summary(self) -> dict[str, int]:
        result = {severity: 0 for severity in SEVERITIES}
        with self._lock:
            for item in self._items:
                result[item.severity] += 1
        return result

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self._keys.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def to_list(self) -> list[dict[str, Any]]:
        return [finding.to_dict() for finding in self.all()]
