#!/usr/bin/env python3
"""Version-consistency gate (RELEASING.md step 1, automated).

Asserts that every declared version literal agrees and that CHANGELOG.md
covers the release. Run from CI on every push/PR (typing job) and by the
release workflow with ``--tag`` so a mismatched tag fails the release
before any wheel is built.

Deliberately regex-based instead of importing oxyjwt: the script must run
before the native extension is built, and on any Python >= 3.10 (no
tomllib on 3.10).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _declared_version(relative_path: str, pattern: str) -> str:
    text = (REPO / relative_path).read_text(encoding="utf-8")
    match = re.search(pattern, text, re.MULTILINE)
    if match is None:
        sys.exit(f"check_versions: {relative_path}: no version matches {pattern!r}")
    return match.group(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tag",
        help="git tag being released (e.g. v0.9.0); must match the version",
    )
    args = parser.parse_args()

    # pyproject.toml may declare `version` statically or take it from
    # Cargo.toml via `dynamic = ["version"]` (maturin fills it in).
    pyproject_text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject_text, re.MULTILINE)
    pyproject = match.group(1) if match else None
    cargo = _declared_version("rust/Cargo.toml", r'^version = "([^"]+)"')
    package = _declared_version(
        "python/oxyjwt/__init__.py", r'^__version__ = "([^"]+)"'
    )

    version = pyproject or cargo
    errors: list[str] = []
    declared = {
        "rust/Cargo.toml": cargo,
        "python/oxyjwt/__init__.py": package,
    }
    if pyproject is not None:
        declared["pyproject.toml"] = pyproject
    if len(set(declared.values())) > 1:
        pairs = ", ".join(f"{name}={value}" for name, value in declared.items())
        errors.append(f"version mismatch: {pairs}")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    if not re.search(rf"^## \[?{re.escape(version)}\]?", changelog, re.MULTILINE):
        errors.append(f"CHANGELOG.md has no section for version {version}")
    if args.tag is not None:
        tag_version = args.tag.removeprefix("v")
        if tag_version != version:
            errors.append(f"release tag {args.tag} does not match version {version}")

    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"versions consistent: {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
