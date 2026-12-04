# Releasing

Releases are managed by `uvr`, with the repository's `/release` skill as the workflow guide.

## Flow

1. **Prepare.** Use a non-main branch based on main. Run `uv run uvr status` to inspect changed packages and their baseline tags.
2. **Version.** Select feature/minor versions and dependency updates with `uv run uvr version`. Strip development suffixes from release targets with `--bump stable`, update the changelog, then commit and push.
3. **Preview.** Run `uv run uvr release --dry-run`. The worktree must be clean and local HEAD must match the remote branch.
4. **Dispatch.** Run `uv run uvr release`, supplying approved notes with `--release-notes PACKAGE @FILE`. The CLI generates the required workflow `plan` input.
5. **Verify and merge.** Monitor every build, license, release, PyPI publish, and next-development-version job. Verify published artifacts and installation, then fetch and merge the remote release branch tip back to main, including the CI-generated development-version commit.

The release workflow runs unit checks, but its VM integration job is currently
disabled. Run relevant VM checks separately before publishing.

## Versioning

| Bump | When |
|------|------|
| **Patch** (automatic) | Bug fixes, CI fixes, doc updates, refactors |
| **Minor** (manual) | New features, new public API, breaking changes, new packages |

Patch versions are set automatically by the previous release's dev bump.

## Per-package releases

Each package gets its own GitHub release (`quicksand-core/v0.13.0`, `quicksand-qemu/v0.5.12`, etc.). Unchanged packages keep their existing releases. `uvr` detects committed file changes; version commands update internal dependency ranges when required.

## Runners, PyPI wheels, and GHCR OCI images

Runner assignments live in `[tool.uvr.runners]` in `pyproject.toml`. All QEMU
wheels, pure-Python packages, `quicksand-kernel`, and PyPI image packages build
on GitHub-hosted runners (`ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`,
`windows-2025`, and `windows-11-arm`) because all images build purely via Docker
without requiring hardware virtualization.

All published Python packages (`quicksand-alpine` ~8 MB, `quicksand-ubuntu` ~48 MB,
`quicksand-kernel` ~15 MB, `quicksand-qemu`, and pure-Python packages) stay under
PyPI's 100 MB limit and publish directly to PyPI. `uvr_hooks.py` logs built wheel
sizes and fails the build before release publication if any wheel reaches PyPI's
100 MiB limit.

Larger (>100 MB) environments (`alpine-desktop`, `ubuntu-desktop`, `agent`, and
`cua`) live under `images/` and are published as multi-arch (`linux/amd64`,
`linux/arm64`) OCI images to `ghcr.io/microsoft/quicksand/<name>` by the
`plan-oci`, `build-oci`, and `publish-oci` jobs in `.github/workflows/release.yml`
via `scripts/ci/build_oci_image.py`. `uvr_hooks.py` automatically skips
`publish-oci` unless `quick-sandbox` is in the release plan or files under
`images/` (or the OCI build/trust scripts) changed since the last reachable
`oci-images/sha-*` marker tag. To publish image-only changes without releasing
any Python package, dispatch `.github/workflows/oci-images.yml` (`gh workflow
run oci-images.yml`). Both workflows verify anonymous pull access before
recording the `oci-images/sha-*` marker tag; on first publication of a new GHCR
package, ensure its visibility is set to Public in GitHub Package Settings.

Build jobs use uv 0.13.4 and install `quick-sandbox`, its extras, and the explicit
`dev` group containing the release CLI. Azure runner-management dependencies are
not needed to build wheels and are intentionally excluded from this bootstrap
environment.

Each build job uses an isolated `UV_CACHE_DIR` for that run and attempt.
uv treats filenames in `--find-links` directories as immutable, so a persistent
cache can silently install an earlier wheel when an unreleased version is rebuilt.
GitHub-hosted runners start clean on each job attempt, so neither uv nor Docker
caches carry over across release attempts.

Agent and CUA Docker builds inherit the host's `PIP_INDEX_URL`,
`PIP_EXTRA_INDEX_URL`, `UV_DEFAULT_INDEX`, `UV_INDEX_URL`, and
`UV_EXTRA_INDEX_URL` via a BuildKit secret (`id=python_indexes`) forwarded by
`scripts/ci/build_oci_image.py`. The secret is mounted only during the `RUN`
step and is not persisted in the image filesystem. This lets release builds use
the configured package mirror without changing users' runtime package-index
defaults.

## Fixing CI failures

Fix on the release branch, push, re-dispatch:

```bash
# fix the issue
git push
uv run uvr release --release-notes PACKAGE @FILE
```

For a late failure, `uvr release` supports `--reuse-run`, `--reuse-releases`,
`--skip`, and `--skip-to`. Reuse artifacts only when all required earlier builds
and checks succeeded for the intended source and versions. An early build
failure normally requires a fresh dispatch.

## Changelog

Update `CHANGELOG.md` on the release branch before dispatch. Categories: Added, Changed, Deprecated, Removed, Fixed, Security.

The root README's GitHub release badge links to the changelog and updates its
version automatically after publication.
The `sync-readme` pre-commit hook copies the root README to
`packages/quicksand/README.md` for the package description.
