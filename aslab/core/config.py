from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:  # Python 3.11+ stdlib
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_CONFIG_NAMES = ("aslab.toml", ".aslab/config.toml")


def default_config_candidates() -> list[Path]:
    candidates: list[Path] = []
    env = os.environ.get("ASLAB_CONFIG")
    if env:
        candidates.append(Path(env).expanduser())
    candidates.append(Path.cwd() / "aslab.toml")
    candidates.append(Path.cwd() / ".aslab" / "config.toml")
    candidates.append(Path.home() / ".config" / "aslab" / "aslab.toml")
    return candidates


@dataclass
class LabConfig:
    """Local lab configuration, optionally loaded from ``aslab.toml``.

    Example::

        [listener]
        host = "127.0.0.1"
        port = 8765

        [scan]
        workers = 32
        timeout = 0.75

        [lab]
        name = "Authorized Security Lab"
        state_dir = ".aslab"
    """

    lab_name: str = "Authorized Security Lab"
    state_dir: str = ".aslab"
    listener_host: str = "127.0.0.1"
    listener_port: int = 8765
    default_workers: int = 32
    default_timeout: float = 0.75
    log_level: str = "INFO"
    extra: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict) -> "LabConfig":
        cfg = cls()
        lab = data.get("lab", {}) if isinstance(data.get("lab"), dict) else {}
        listener = data.get("listener", {}) if isinstance(data.get("listener"), dict) else {}
        scan = data.get("scan", {}) if isinstance(data.get("scan"), dict) else {}
        logging_cfg = data.get("logging", {}) if isinstance(data.get("logging"), dict) else {}

        if isinstance(lab.get("name"), str) and lab["name"]:
            cfg.lab_name = lab["name"]
        if isinstance(lab.get("state_dir"), str) and lab["state_dir"]:
            cfg.state_dir = lab["state_dir"]
        if isinstance(listener.get("host"), str) and listener["host"]:
            cfg.listener_host = listener["host"]
        if _is_int(listener.get("port")) and 1 <= int(listener["port"]) <= 65535:
            cfg.listener_port = int(listener["port"])
        if _is_int(scan.get("workers")) and 1 <= int(scan["workers"]) <= 128:
            cfg.default_workers = int(scan["workers"])
        if _is_number(scan.get("timeout")) and 0.05 <= float(scan["timeout"]) <= 10:
            cfg.default_timeout = float(scan["timeout"])
        if isinstance(logging_cfg.get("level"), str) and logging_cfg["level"]:
            cfg.log_level = logging_cfg["level"].upper()
        # Flat keys are accepted too (handy for tests / quick edits).
        cfg.lab_name = str(data.get("lab_name", cfg.lab_name))
        cfg.state_dir = str(data.get("state_dir", cfg.state_dir))
        cfg.listener_host = str(data.get("listener_host", cfg.listener_host))
        if _is_int(data.get("listener_port")):
            cfg.listener_port = int(data["listener_port"])  # type: ignore[arg-type]
        return cfg

    @classmethod
    def load(cls, path: str | Path | None = None) -> "LabConfig":
        """Load config from *path*, or the first existing candidate file.

        Never raises for a missing / malformed file: lab tooling should keep
        working with safe defaults and let ``doctor`` report the problem.
        """
        target: Path | None = Path(path).expanduser() if path else None
        if target is None:
            for candidate in default_config_candidates():
                if candidate.is_file():
                    target = candidate
                    break
        if target is None or tomllib is None or not target.is_file():
            return cls._apply_env(cls())
        try:
            with target.open("rb") as stream:
                data = tomllib.load(stream)
        except Exception:
            return cls._apply_env(cls())
        return cls._apply_env(cls.from_dict(data if isinstance(data, dict) else {}))

    @classmethod
    def _apply_env(cls, cfg: "LabConfig") -> "LabConfig":
        if os.environ.get("ASLAB_STATE_DIR"):
            cfg.state_dir = os.environ["ASLAB_STATE_DIR"]
        if os.environ.get("ASLAB_LISTENER_HOST"):
            cfg.listener_host = os.environ["ASLAB_LISTENER_HOST"]
        port = os.environ.get("ASLAB_LISTENER_PORT")
        if port and port.isdigit() and 1 <= int(port) <= 65535:
            cfg.listener_port = int(port)
        if os.environ.get("ASLAB_LOG_LEVEL"):
            cfg.log_level = os.environ["ASLAB_LOG_LEVEL"].upper()
        return cfg

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir).expanduser()

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self, path: str | Path = "aslab.toml") -> Path:
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        text = (
            "# Authorized Security Lab configuration\n"
            "# Only assess assets you own or have explicit permission to test.\n\n"
            "[lab]\n"
            f'name = "{self.lab_name}"\n'
            f'state_dir = "{self.state_dir}"\n\n'
            "[listener]\n"
            f'host = "{self.listener_host}"\n'
            f"port = {self.listener_port}\n\n"
            "[scan]\n"
            f"workers = {self.default_workers}\n"
            f"timeout = {self.default_timeout}\n\n"
            "[logging]\n"
            f'level = "{self.log_level}"\n'
        )
        target.write_text(text, encoding="utf-8")
        return target


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)
