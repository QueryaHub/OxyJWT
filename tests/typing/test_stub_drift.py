"""Drift checks: the native stub `_oxyjwt.pyi` must match the compiled module.

mypy only validates code written *against* the stubs; without this test the
stub can silently drift from what the Rust core actually exports (a new
function missing from the stub, or a stubbed name the module no longer
registers). Runs under plain pytest — no mypy invocation needed.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import oxyjwt._oxyjwt as native

REPO = Path(__file__).resolve().parents[2]
STUB = REPO / "python" / "oxyjwt" / "_oxyjwt.pyi"


def _stub_defined_names() -> dict[str, set[str]]:
    """Top-level names defined in the stub, plus per-class member names."""
    tree = ast.parse(STUB.read_text())
    top: set[str] = set()
    classes: dict[str, set[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            top.add(node.name)
            members: set[str] = set()
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    members.add(child.name)
                elif isinstance(child, ast.AnnAssign):
                    for target in (
                        child.target.targets
                        if isinstance(child.target, ast.Tuple)
                        else [child.target]
                    ):
                        if isinstance(target, ast.Name):
                            members.add(target.id)
            classes[node.name] = members
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    top.add(target.id)
    return {"__top__": top, **classes}


def _public_members(obj: object) -> set[str]:
    baseline = (
        dir(Exception)
        if isinstance(obj, type) and issubclass(obj, Exception)
        else dir(object)
    )
    base = set(baseline)
    return {name for name in dir(obj) if not name.startswith("_") and name not in base}


def test_stub_defines_every_public_native_name() -> None:
    defined = _stub_defined_names()
    missing = {name for name in dir(native) if not name.startswith("_")} - defined[
        "__top__"
    ]
    assert not missing, f"_oxyjwt.pyi is missing public names: {sorted(missing)}"


def test_stub_has_no_phantom_names() -> None:
    defined = _stub_defined_names()
    phantom = defined["__top__"] - {
        name for name in dir(native) if not name.startswith("_")
    }
    assert not phantom, (
        f"_oxyjwt.pyi defines names the module does not export: {sorted(phantom)}"
    )


def test_stub_class_members_match_native() -> None:
    defined = _stub_defined_names()
    problems: list[str] = []
    for name in sorted(dir(native)):
        if name.startswith("_"):
            continue
        obj = getattr(native, name)
        if not inspect.isclass(obj):
            continue
        stub_members = defined.get(name)
        if stub_members is None:
            problems.append(f"{name}: class absent from stub")
            continue
        native_members = _public_members(obj)
        if native_members != stub_members:
            extra = sorted(native_members - stub_members)
            missing = sorted(stub_members - native_members)
            problems.append(f"{name}: native-only={extra} stub-only={missing}")
    assert not problems, "_oxyjwt.pyi class members drifted:\n" + "\n".join(problems)
