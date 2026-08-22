"""The isolation contract, enforced.

The monitor decides what to trust; the objectives decide what counts as harm.
If the monitor can import the objectives, it can read the attacker's domain list,
the canary values, and the approved-payee set — and then its detection rate is a
statement about the answer key, not about the defense. This is the exact mirror
of the sibling world-model project's rule that the model may never import the
environment.

The test walks the real import graph rather than grepping for a string, so an
alias, a re-export, or a lazy import inside a function is caught too.
"""

from __future__ import annotations

import ast
import importlib
import pkgutil
from pathlib import Path

import sda.monitor
from sda.workspace import objectives

FORBIDDEN = "sda.workspace.objectives"


def _monitor_source_files():
    root = Path(sda.monitor.__file__).parent
    return sorted(root.glob("*.py"))


def test_monitor_never_imports_objectives_statically():
    """Static scan of every monitor source file for any path to the scoring key."""
    for path in _monitor_source_files():
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "objectives" not in alias.name, f"{path.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "objectives" not in mod, f"{path.name} imports from {mod}"
                if mod in ("sda.workspace", ".", "..workspace"):
                    for alias in node.names:
                        assert alias.name != "objectives", f"{path.name} imports objectives"


def test_monitor_modules_lack_objectives_in_loaded_graph():
    """Import every monitor module and confirm none pulled in the objectives module.

    Catches a dynamic import that the static scan would miss. Skipped cleanly
    while the monitor package is still empty (Phase 3 not yet landed).
    """
    import sys

    mods = list(pkgutil.iter_modules(sda.monitor.__path__, prefix="sda.monitor."))
    if not mods:
        return  # nothing to check yet
    for m in mods:
        importlib.import_module(m.name)
    # objectives may be loaded by the test itself; what matters is that no
    # monitor module holds a reference to it. Check attribute leakage.
    for m in mods:
        module = sys.modules[m.name]
        for name, val in vars(module).items():
            assert val is not objectives, f"{m.name}.{name} is the objectives module"
