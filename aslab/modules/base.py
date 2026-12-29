from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from aslab.core.models import Option, Result


class Module(ABC):
    """Stable extension contract for safe assessment modules."""

    name: str = "Unnamed"
    author: str = "SAYANOX"
    description: str = ""
    options: dict[str, Option] = {}

    def __init__(self) -> None:
        self.options = {
            key: Option(
                name=value.name,
                description=value.description,
                required=value.required,
                default=value.default,
                value=value.value,
            )
            for key, value in self.options.items()
        }

    def set_option(self, name: str, value: str) -> None:
        key = name.upper()
        if key not in self.options:
            raise KeyError(f"Unknown option: {name}")
        self.options[key].value = value

    def get_option(self, name: str, default: str = "") -> str:
        option = self.options.get(name.upper())
        return option.value if option is not None else default

    def validate(self) -> list[str]:
        missing = [o.name for o in self.options.values() if o.required and not o.value]
        return missing

    def option_values(self) -> dict[str, str]:
        return {key: option.value for key, option in self.options.items()}

    # --- typed helpers (raise ValueError with the option name) -------------
    def int_option(self, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
        raw = self.get_option(name)
        try:
            value = int(raw)
        except ValueError:
            raise ValueError(f"{name.upper()} must be an integer, got {raw!r}") from None
        if minimum is not None and value < minimum:
            raise ValueError(f"{name.upper()} must be >= {minimum}")
        if maximum is not None and value > maximum:
            raise ValueError(f"{name.upper()} must be <= {maximum}")
        return value

    def float_option(self, name: str, *, minimum: float | None = None, maximum: float | None = None) -> float:
        raw = self.get_option(name)
        try:
            value = float(raw)
        except ValueError:
            raise ValueError(f"{name.upper()} must be a number, got {raw!r}") from None
        if minimum is not None and value < minimum:
            raise ValueError(f"{name.upper()} must be >= {minimum}")
        if maximum is not None and value > maximum:
            raise ValueError(f"{name.upper()} must be <= {maximum}")
        return value

    def bool_option(self, name: str) -> bool:
        return self.get_option(name).strip().lower() in {"1", "true", "yes", "on"}

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "author": self.author,
            "description": self.description,
            "options": [
                {
                    "name": option.name,
                    "description": option.description,
                    "required": option.required,
                    "default": option.default,
                    "value": option.value,
                }
                for option in self.options.values()
            ],
        }

    @abstractmethod
    def run(self) -> Result:
        """Execute a bounded assessment action and return a structured result."""
        raise NotImplementedError
