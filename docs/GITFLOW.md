# Git flow (OxyJWT 0.4.0)

Integration branch: **`dev`**. Production releases merge `dev` → `main` and tag `v*`.

## Branches

| Branch | Purpose |
|--------|---------|
| `main` | Stable; PyPI releases from tags on `main` only |
| `dev` | Integration for 0.4.0 work; all feature PRs target here |
| `issue/<number>-<short-slug>` | One issue, one branch, from latest `dev` |

## Stay in sync with remote (always)

Run **before** every checkout, branch, push, or PR — and again **after** a PR is merged into `dev`:

```bash
git fetch --all --prune
git checkout dev
git pull --ff-only origin dev
```

Optional one-liner (from repo root):

```bash
git fetch --all --prune && git checkout dev && git pull --ff-only origin dev
```

Before `git push`, fetch again so you do not push on a stale base:

```bash
git fetch origin
git pull --rebase origin "$(git branch --show-current)"   # feature branch tracking remote
# or: git merge origin/<branch> if you prefer merge commits
```

**Full local verification** (before opening a PR):

```bash
cargo fmt --manifest-path rust/Cargo.toml --check
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml
pytest
```

## Workflow per issue

1. Pick the highest-priority **open** issue (labels `p0` → `p1` → `p2`, then `security` before `performance`). Confirm it has milestone **0.4.0** and the right labels (see [GitHub metadata](#github-metadata-labels--milestones)).
2. Sync `dev` (commands above).
3. Create a branch:
   ```bash
   git checkout -b issue/42-jwks-refresh-on-miss
   ```
4. Implement the issue scope only. Prefer **atomic commits** (one logical change per commit; split by file when sensible):
   ```bash
   git add python/oxyjwt/jwks_client.py
   git commit -m "feat(jwks): refresh JWKS once when kid is missing"
   git add tests/test_jwks_client.py
   git commit -m "test(jwks): cover key rotation refresh on unknown kid"
   ```
5. Push and open a PR **into `dev`** (not `main`):
   ```bash
   git push -u origin issue/42-jwks-refresh-on-miss
   gh pr create --base dev --title "feat(jwks): refresh JWKS on unknown kid (#42)" --body "Closes #42"
   ```
6. After review and green CI, squash-merge or merge commit into `dev`.
   Direct pushes to `dev` also run [CI](.github/workflows/ci.yml) (same jobs as PRs).
7. Sync again, then delete the local feature branch. The remote copy is
   auto-deleted when the PR merges (repo setting: *Automatically delete head
   branches*), so a post-merge `git push origin --delete` only fails with
   "remote ref does not exist" — needed just for branches never merged:
   ```bash
   git fetch --all --prune
   git checkout dev && git pull --ff-only origin dev
   git branch -d issue/42-jwks-refresh-on-miss
   ```
8. Ensure the issue is **closed** (auto via `Closes #N` in PR body, or `gh issue close N`).

## Commits

- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `perf`, `docs`, `test`, `ci`, `chore`.
- Scope examples: `jwks`, `api`, `rust`, `docs`, `bench`.
- One PR should not mix unrelated issues.

## Release 0.4.0

1. ~~Finalize changelog and version bump on `dev`.~~ (done on `dev`)
2. PR `dev` → `main` (release PR).
3. Tag `v0.4.0` on `main` → [Release workflow](.github/workflows/release.yml) publishes to PyPI.
4. Merge `main` back into `dev` if needed.

## Issue labels

| Label | Meaning |
|-------|---------|
| `p0` | Must ship in 0.4.0 |
| `p1` | Should ship in 0.4.0 |
| `p2` | Nice to have / post-1.0 |
| `security` | Security hardening |
| `performance` | Throughput / latency |
| `enhancement` | Feature or parity |
| `documentation` | Docs only |
| `testing` | Tests / CI |

Milestone: **[0.4.0](https://github.com/QueryaHub/OxyJWT/milestone/1)** (27 issues).

## GitHub metadata (labels & milestones)

Agents and maintainers should keep issues and PRs labeled consistently. Use [`gh`](https://cli.github.com/) (already authenticated).

### New or updated issues

```bash
# Create with labels + milestone
gh issue create \
  --title "fix(api): example" \
  --body "..." \
  --label "p0,security" \
  --milestone "0.4.0"

# Fix metadata on existing issue
gh issue edit 3 --add-label "p0,security" --milestone "0.4.0"
gh issue edit 3 --remove-label "p2"
```

### Pull requests

```bash
gh pr create --base dev \
  --title "fix(api): issuer list (#3)" \
  --body "Closes #3" \
  --label "p0,security" \
  --milestone "0.4.0"

# After PR exists
gh pr edit 28 --add-label "p0,security" --milestone "0.4.0"
```

### When starting / finishing work

| Step | Action |
|------|--------|
| Start issue | `gh issue view N` — verify `p0`/`p1`/`p2`, type label, milestone `0.4.0` |
| Open PR | Same labels on PR; body must include `Closes #N` |
| Merged | `git fetch` + `git pull` on `dev`; `gh issue view N` → state `CLOSED` |

List open 0.4.0 work:

```bash
gh issue list --milestone "0.4.0" --state open --label "p0"
```

## Recommended work order (by priority)

Take the next open issue from the top; branch name pattern: `issue/<num>-<short-slug>`.

### P0 — do first

| # | Title |
|---|--------|
| ~~[#1](https://github.com/QueryaHub/OxyJWT/issues/1)~~ | ~~JWKS refresh on unknown `kid`~~ (done, PR #28) |
| [#3](https://github.com/QueryaHub/OxyJWT/issues/3) | Issuer list validation fix |
| [#2](https://github.com/QueryaHub/OxyJWT/issues/2) | Warnings for `verify_signature=False` |
| [#4](https://github.com/QueryaHub/OxyJWT/issues/4) | Encode: single JSON path |
| [#5](https://github.com/QueryaHub/OxyJWT/issues/5) | Decode: single-parse `decode_complete` |
| [#6](https://github.com/QueryaHub/OxyJWT/issues/6) | Drop claims orjson round-trips |

### P1 — security & JWKS

| # | Title |
|---|--------|
| [#7](https://github.com/QueryaHub/OxyJWT/issues/7)–[#12](https://github.com/QueryaHub/OxyJWT/issues/12) | JWKS limits, alg check, validation unify, leeway, JWK set/enc |
| [#15](https://github.com/QueryaHub/OxyJWT/issues/15)–[#18](https://github.com/QueryaHub/OxyJWT/issues/18) | `ssl_context`, `headers`, `lifespan`, `strict_aud`, `cache_keys` |
| [#13](https://github.com/QueryaHub/OxyJWT/issues/13)–[#14](https://github.com/QueryaHub/OxyJWT/issues/14) | JWKS perf index, GIL release |
| [#19](https://github.com/QueryaHub/OxyJWT/issues/19)–[#22](https://github.com/QueryaHub/OxyJWT/issues/22) | Security tests, bench CI, docs, `.pyi` |

### P2 — stretch / post-1.0

[#23](https://github.com/QueryaHub/OxyJWT/issues/23)–[#27](https://github.com/QueryaHub/OxyJWT/issues/27)

## CLI shortcuts

```bash
# Sync dev
git fetch --all --prune && git checkout dev && git pull --ff-only origin dev

# New issue branch
ISSUE=3
SLUG=issuer-list-validation
git checkout -b "issue/${ISSUE}-${SLUG}"

# PR to dev (labels + milestone + auto-close issue)
gh pr create --base dev \
  --title "fix(api): issuer list (#${ISSUE})" \
  --body "Closes #${ISSUE}" \
  --label "p0,security" \
  --milestone "0.4.0"
```
