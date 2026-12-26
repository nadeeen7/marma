from __future__ import annotations

import importlib
import inspect
import pkgutil
from types import ModuleType

import engine.checks as default_checks_pkg
from engine.base import BaseCheck


def discover_checks(package: ModuleType = default_checks_pkg) -> dict[str, BaseCheck]:
    """Auto-discover and instantiate all concrete ``BaseCheck`` subclasses in ``package``."""
    discovered: dict[str, BaseCheck] = {}

    package_paths = getattr(package, "__path__", None)
    if package_paths is None:
        return discovered

    for module_info in sorted(pkgutil.iter_modules(package_paths), key=lambda m: m.name):
        if module_info.name.startswith("_"):
            continue
        module_name = f"{package.__name__}.{module_info.name}"
        module = importlib.import_module(module_name)

        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj is BaseCheck or not issubclass(obj, BaseCheck):
                continue
            if inspect.isabstract(obj):
                continue
            if obj.__module__ != module.__name__:
                continue
            check_id = getattr(obj, "id", "").strip()
            if not check_id:
                continue
            if check_id in discovered:
                raise ValueError(
                    f"Duplicate check id '{check_id}' found in {module.__name__} ({obj.__name__})."
                )
            discovered[check_id] = obj()

    return dict(sorted(discovered.items()))


def list_checks(package: ModuleType = default_checks_pkg) -> list[BaseCheck]:
    """Return all discovered checks sorted by id."""
    return list(discover_checks(package).values())


def get_check(check_id: str, package: ModuleType = default_checks_pkg) -> BaseCheck | None:
    """Return the check instance matching ``check_id``, or ``None`` if not found."""
    return discover_checks(package).get(check_id)
