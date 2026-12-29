from __future__ import annotations

import importlib
import pkgutil
import threading
from types import ModuleType
from typing import Type

from aslab.modules.base import Module


class ModuleLoader:
    """Thread-safe module discovery with reload support.

    A broken third-party / newly-added module no longer prevents the
    rest of the lab from starting: failures are collected in
    :attr:`errors` and discovery continues with the healthy modules.
    """

    def __init__(self, package: str = "aslab.modules") -> None:
        self.package = package
        self._lock = threading.RLock()
        self._modules: dict[str, Type[Module]] = {}
        self._loaded: dict[str, ModuleType] = {}
        self.errors: list[str] = []

    def discover(self) -> list[str]:
        with self._lock:
            self.errors = []
            package = importlib.import_module(self.package)
            prefix = package.__name__ + "."
            for info in pkgutil.walk_packages(package.__path__, prefix):
                if info.name.endswith(".base") or info.name.endswith(".__init__"):
                    continue
                try:
                    self._load_module(info.name, reload_existing=False)
                except Exception as exc:  # one bad module must not kill the lab
                    self.errors.append(f"{info.name}: {exc}")
            return sorted(self._modules)

    def _load_module(self, module_name: str, reload_existing: bool) -> None:
        try:
            module = importlib.import_module(module_name)
            if reload_existing:
                module = importlib.reload(module)
            found: list[Type[Module]] = []
            for value in vars(module).values():
                if (
                    isinstance(value, type)
                    and issubclass(value, Module)
                    and value is not Module
                    and value.__module__ == module_name
                ):
                    found.append(value)
            for cls in found:
                self._modules[cls.name] = cls
            self._loaded[module_name] = module
        except (ImportError, AttributeError, TypeError) as exc:
            raise RuntimeError(f"Could not load module {module_name}: {exc}") from exc

    def reload(self, name: str) -> None:
        with self._lock:
            module_name = next(
                (
                    module_name
                    for module_name, module in self._loaded.items()
                    if any(getattr(value, "name", None) == name for value in vars(module).values())
                ),
                None,
            )
            if module_name is None:
                raise KeyError(name)
            self._modules = {
                key: value for key, value in self._modules.items() if value.__module__ != module_name
            }
            self._load_module(module_name, reload_existing=True)

    def create(self, name: str) -> Module:
        with self._lock:
            if name not in self._modules:
                self.discover()
            if name not in self._modules:
                raise KeyError(f"Module not found: {name}")
            return self._modules[name]()

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._modules)

    def info(self, name: str) -> dict[str, str]:
        with self._lock:
            cls = self._modules.get(name)
            if cls is None:
                raise KeyError(f"Module not found: {name}")
            return {
                "name": cls.name,
                "author": getattr(cls, "author", ""),
                "description": getattr(cls, "description", ""),
                "python_module": cls.__module__,
            }

    def describe_all(self) -> list[dict[str, str]]:
        return [self.info(name) for name in self.names()]
