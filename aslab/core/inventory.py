from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass(slots=True)
class Asset:
    asset_id: str
    address: str
    hostname: str = ""
    tags: set[str] = field(default_factory=set)
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def touch(self) -> None:
        self.last_seen = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        data = asdict(self)
        data["tags"] = sorted(self.tags)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Asset":
        return cls(
            asset_id=str(data.get("asset_id", "")),
            address=str(data.get("address", "")),
            hostname=str(data.get("hostname", "")),
            tags={str(t) for t in data.get("tags", [])},
            first_seen=str(data.get("first_seen", datetime.now(timezone.utc).isoformat())),
            last_seen=str(data.get("last_seen", datetime.now(timezone.utc).isoformat())),
        )


class AssetInventory:
    """Thread-safe asset inventory with tag / address search."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._assets: dict[str, Asset] = {}

    def upsert(self, asset: Asset) -> Asset:
        with self._lock:
            existing = self._assets.get(asset.asset_id)
            if existing is None:
                self._assets[asset.asset_id] = asset
                return asset
            existing.address = asset.address
            existing.hostname = asset.hostname or existing.hostname
            existing.tags.update(asset.tags)
            existing.touch()
            return existing

    def add(self, asset_id: str, address: str, hostname: str = "", tags: set[str] | None = None) -> Asset:
        return self.upsert(Asset(asset_id, address, hostname, set(tags or set())))

    def get(self, asset_id: str) -> Asset | None:
        with self._lock:
            return self._assets.get(asset_id)

    def remove(self, asset_id: str) -> bool:
        with self._lock:
            return self._assets.pop(asset_id, None) is not None

    def all(self) -> list[Asset]:
        with self._lock:
            return list(self._assets.values())

    def tagged(self, tag: str) -> list[Asset]:
        with self._lock:
            return [asset for asset in self._assets.values() if tag in asset.tags]

    def find_by_address(self, address: str) -> list[Asset]:
        with self._lock:
            return [asset for asset in self._assets.values() if asset.address == address]

    def search(self, text: str) -> list[Asset]:
        needle = text.lower()
        with self._lock:
            return [
                asset
                for asset in self._assets.values()
                if needle in asset.asset_id.lower()
                or needle in asset.address.lower()
                or needle in asset.hostname.lower()
                or any(needle in tag.lower() for tag in asset.tags)
            ]

    def __len__(self) -> int:
        with self._lock:
            return len(self._assets)

    def to_list(self) -> list[dict]:
        return [asset.to_dict() for asset in self.all()]

    @classmethod
    def from_list(cls, rows: list[dict]) -> "AssetInventory":
        inventory = cls()
        for row in rows:
            if isinstance(row, dict) and row.get("asset_id"):
                inventory.upsert(Asset.from_dict(row))
        return inventory
