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


def _dependencies(
    source: str, package: str, module_name: str, is_package: bool
) -> set[str]:
    deps: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return deps
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                # Resolve `from . import x` / `from ..sub import y` against the
                # module that contains the import.
                base_parts = module_name.split(".")
                if not is_package:
                    base_parts = base_parts[:-1]
                drop = node.level - 1
                if drop:
                    base_parts = base_parts[:-drop] if drop < len(base_parts) else []
                base = ".".join(base_parts)
                if node.module:
                    base = f"{base}.{node.module}" if base else node.module
            else:
                base = node.module or ""
            if not base:
                continue
            if base == package:
                for alias in node.names:
                    # `from pkg import __version__` imports an attribute, not a module.
                    if alias.name != "*" and not alias.name.startswith("__"):
                        deps.add(f"{package}.{alias.name}")
            elif base.startswith(package + "."):
                deps.add(base)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == package or alias.name.startswith(package + "."):
                    deps.add(alias.name)
    return deps


def node_snippet(source: str, node: ast.AST, limit: int = 80) -> str:
    """Return a single-line source excerpt that is stable across line moves."""
    try:
        segment = ast.get_source_segment(source, node) or ""
    except Exception:
        segment = ""
    snippet = " ".join(segment.split())
    return snippet[:limit]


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
    pkg.__package__ = package
    sys.modules[package] = pkg

    init_source = modules.pop(package, None)
    package_names = {
        name
        for name in modules
        if any(other != name and other.startswith(name + ".") for other in modules)
    }

    # Register every module before executing any of them so relative imports
    # resolve; __init__.py runs last, after the modules it usually re-exports.
    for name in modules:
        mod = types.ModuleType(name)
        mod.__package__ = name.rpartition(".")[0] or package
        if name in package_names:
            mod.__path__ = []  # type: ignore[attr-defined]
        sys.modules[name] = mod
        parent_name, _, short = name.rpartition(".")
        parent = sys.modules.get(parent_name, pkg)
        setattr(parent, short, mod)

    deps = {
        name: _dependencies(source, package, name, name in package_names)
        for name, source in modules.items()
    }
    executed = {package}
    remaining = dict(modules)
    init_done = False
    last_error: Exception | None = None

    def run_init() -> bool:
        nonlocal init_done, last_error
        if init_source is None or init_done:
            return True
        try:
            exec(compile(init_source, f"{package}/__init__.py", "exec"), pkg.__dict__)
        except Exception as exc:  # re-export may need a submodule that is not ready yet
            last_error = exc
            return False
        init_done = True
        return True

    while remaining:
        # Run __init__ as soon as it can succeed so package-level constants such
        # as __version__ are available to submodules that import them.
        run_init()
        progressed = False
        for name in list(remaining):
            if not deps[name] <= executed:
                continue
            source = remaining[name]
            mod = sys.modules[name]
            mod.__package__ = name.rpartition(".")[0] or package
            try:
                exec(compile(source, name.replace(".", "/") + ".py", "exec"), mod.__dict__)
            except Exception as exc:
                last_error = exc
                continue
            remaining.pop(name)
            executed.add(name)
            progressed = True
        if not remaining:
            break
        if progressed:
            continue
        # A dependency cycle or a transient import error: run one module so the
        # next pass can make progress. A real error still surfaces to the probe.
        name = next(iter(remaining))
        source = remaining.pop(name)
        mod = sys.modules[name]
        try:
            exec(compile(source, name.replace(".", "/") + ".py", "exec"), mod.__dict__)
        except Exception as exc:
            last_error = exc
            raise
        executed.add(name)

    if not run_init() and last_error is not None:
        raise last_error
    return pkg
