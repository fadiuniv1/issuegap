"""Probe interface and the in-memory module loader the probes share."""

from __future__ import annotations

import ast
import io
import sys
import types
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from unittest.mock import patch

from issuegap.models import Finding


@dataclass(frozen=True)
class SourceBundle:
    """Source files for one target, keyed by repository-relative path."""

    files: dict[str, str] = field(default_factory=dict)

    def get(self, path: str) -> str | None:
        if path in self.files:
            return self.files[path]
        suffix = "/" + path
        for key, value in self.files.items():
            if key.endswith(suffix):
                return value
        return None


class Probe(ABC):
    name = "probe"
    description = ""

    @abstractmethod
    def run(self, bundle: SourceBundle) -> list[Finding]:
        """Return findings that this probe can prove."""


def _module_files(bundle: SourceBundle, package: str) -> dict[str, str]:
    result: dict[str, str] = {}
    marker = f"/{package}/"
    for path, text in bundle.files.items():
        normalized = "/" + path.replace("\\", "/")
        if marker not in normalized and not normalized.startswith(f"/{package}/"):
            continue
        tail = normalized.split(marker, 1)[-1] if marker in normalized else normalized.split(f"/{package}/", 1)[-1]
        if not tail.endswith(".py"):
            continue
        module = tail[:-3].replace("/", ".")
        if module.endswith(".__init__"):
            module = module[: -len(".__init__")]
        if module == "__init__":
            module = package
        elif module != package:
            module = f"{package}.{module}"
        result[module] = text
    return result


def _dependencies(source: str, package: str) -> set[str]:
    deps: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return deps
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.module == package:
                for alias in node.names:
                    # `from pkg import __version__` imports an attribute, not a module.
                    if alias.name != "*" and not alias.name.startswith("__"):
                        deps.add(f"{package}.{alias.name}")
            elif node.module.startswith(package + "."):
                deps.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == package or alias.name.startswith(package + "."):
                    deps.add(alias.name)
    return deps


def verify_sealed_text(chain_module: types.ModuleType, text: str) -> bool:
    """Verify sealed text, using verify_file when the target supports anchors."""
    with patch("builtins.open", lambda *a, **k: io.StringIO(text)):
        verify_file = getattr(chain_module, "verify_file", None)
        if verify_file is not None:
            return bool(verify_file("dummy").ok)
        return bool(chain_module.verify(chain_module.load_sealed("dummy")).ok)


def load_package(bundle: SourceBundle, package: str) -> types.ModuleType:
    """Execute a package from source text without touching the filesystem."""
    modules = _module_files(bundle, package)
    if not modules:
        raise ValueError(f"no Python package named {package!r} in this bundle")

    for name in [key for key in sys.modules if key == package or key.startswith(package + ".")]:
        sys.modules.pop(name, None)

    pkg = types.ModuleType(package)
    pkg.__path__ = []  # type: ignore[attr-defined]
    sys.modules[package] = pkg

    init_source = modules.pop(package, None)
    if init_source is not None:
        exec(compile(init_source, f"{package}/__init__.py", "exec"), pkg.__dict__)

    deps = {name: _dependencies(source, package) for name, source in modules.items()}
    remaining = dict(modules)
    while remaining:
        ready = [name for name in remaining if deps[name] <= set(sys.modules)]
        batch = ready or list(remaining)
        for name in batch:
            source = remaining.pop(name)
            mod = types.ModuleType(name)
            mod.__package__ = name.rpartition(".")[0] or package
            sys.modules[name] = mod
            exec(compile(source, name.replace(".", "/") + ".py", "exec"), mod.__dict__)
            parent_name, _, short = name.rpartition(".")
            parent = sys.modules.get(parent_name, pkg)
            setattr(parent, short, mod)
    return pkg
