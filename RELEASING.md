# Releasing OxyJWT

This checklist is for maintainers publishing **0.8.x** (and later) to PyPI via the GitHub Actions [Release workflow](.github/workflows/release.yml).

## Before tagging

1. **Version alignment** — enforced by `scripts/check_versions.py` (CI
   typing job + the release workflow's `version-check` job, which also
   verifies the tag matches). The version lives in:
   - `rust/Cargo.toml` → `[package].version` (source of truth; `pyproject.toml`
     declares `dynamic = ["version"]` and maturin fills it from Cargo)
   - `python/oxyjwt/__init__.py` → `__version__`
   - `CHANGELOG.md` must have a section for the release
2. **Changelog** — update [`CHANGELOG.md`](CHANGELOG.md) and [`docs-site/docs/changelog.md`](docs-site/docs/changelog.md) (section for the release; add release date when publishing).
3. **Tests** (from repo root):

   ```bash
   cargo fmt --manifest-path rust/Cargo.toml --check
   cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
   cargo test --manifest-path rust/Cargo.toml
   maturin develop --release --pip-path "$(command -v pip3)"
   python -m pytest
   mkdocs build --strict -f docs-site/mkdocs.yml
   ```

   Optional extended benchmark (slower, not required for every PR):

   ```bash
   OXYJWT_BENCHMARK=1 python -m pytest -m benchmark tests/test_benchmark_jwt_libraries.py
   ```

4. **Smoke import** (after `maturin develop`):

   ```bash
   python -c "import oxyjwt; print(oxyjwt.__version__)"
   ```

5. **Optional wheel check**:

   ```bash
   maturin build --release --out dist
   ```

## Publish

1. Commit all release-prep changes on `main`.
2. Merge `dev` → `main`, then create and push an annotated tag (example for **0.8.0**):

   ```bash
   git tag -a v0.8.0 -m "Release 0.8.0"
   git push origin v0.8.0
   ```

3. The **Release** workflow runs full [CI](.github/workflows/ci.yml) via `workflow_call`, then builds wheels (Linux x86_64/aarch64, macOS, Windows) + sdist and publishes to PyPI only if CI passes (requires the `pypi` environment and [Trusted Publishing](https://docs.pypi.org/trusted-publishers/)).

4. On GitHub, create a **Release** from the tag. Use [`.github/RELEASE_NOTES_v0.8.0.md`](.github/RELEASE_NOTES_v0.8.0.md) or the **0.8.0** section in `CHANGELOG.md` as the release notes body.

## After release

- Confirm the new version on [PyPI](https://pypi.org/project/oxyjwt/).
- Verify `pip install oxyjwt==<version>` on a clean venv.
- Update supported-version wording in [`SECURITY.md`](SECURITY.md) if a new line is current.

## Notes

- **Linux aarch64** wheels use the `rust_crypto` feature (see `release.yml`); x86_64 uses default `aws_lc_rs`.
- Benchmark artifacts are optional; see [`docs-site/docs/benchmarks.md`](docs-site/docs/benchmarks.md).
