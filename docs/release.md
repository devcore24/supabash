# Packaging & Release Guide

This guide explains how to package **Supabash** and cut a release after the [bounded release checklist](../TODO.md) is satisfied. Pushing changes to `main` is not, by itself, a production-readiness claim or a published release.

## Prerequisites

- Python `3.10+`
- A clean working tree (recommended)
- Tests passing:
  - `venv/bin/python -m pytest -q`

## Versioning

Supabash uses the version in `pyproject.toml`:

- Update `version = "x.y.z"` in `pyproject.toml`
- Prefer SemVer (e.g., `0.1.1`, `0.2.0`)

## Build a wheel + sdist

Install build tooling:

```bash
python -m pip install --upgrade pip
python -m pip install build
```

Build artifacts:

```bash
python -m build
```

Outputs are written to `dist/`:

- `dist/supabash-<version>-py3-none-any.whl`
- `dist/supabash-<version>.tar.gz`

Current builds emit setuptools deprecation warnings for the legacy license-metadata format in `pyproject.toml`. These are not build failures, but the metadata needs migration before future build-tool compatibility is assumed; the project's AGPL license is unchanged.

## Test the built artifact locally

Create a fresh venv and install from the wheel:

```bash
python3 -m venv /tmp/supabash-test-venv
source /tmp/supabash-test-venv/bin/activate
pip install dist/supabash-*.whl
supabash --help
supabash doctor
```

## Publish to PyPI (optional)

1) Install `twine`:

```bash
python -m pip install twine
```

2) Upload:

```bash
twine upload dist/*
```

Notes:
- Use a scoped API token (recommended).
- Keep tokens out of tracked files and release artifacts. An ignored private `config.yaml` may hold local runtime keys, but it must never be packaged or uploaded.

## Git tag + GitHub Release (recommended)

After merging the verified changes into `main`, replace `x.y.z` below with the new version from `pyproject.toml`. Check that the tag does not already exist; do not move or overwrite an existing release tag.

```bash
VERSION=x.y.z
git tag -a "v$VERSION" -m "Supabash v$VERSION"
git push origin "v$VERSION"
```

Then create a GitHub Release for the tag and attach the `dist/*` artifacts if desired.

## Standalone binaries

The supported packaging target for this release is a Python wheel/source distribution. A bundled standalone executable is deferred; it would need separate dependency, asset, scanner-discovery, and clean-machine validation.

## Release checklist

- Version bumped in `pyproject.toml`
- `README.md`, `TODO.md`, and [known limitations](release-scope.md) match the validated scope
- Technical conclusions and framework-version references reviewed; failed/skipped checks remain visible
- Offline tests passing locally and in CI; live integration results reported separately
- A built wheel installs in a fresh environment, and the selected audit/report workflow runs on the documented Linux/WSL setup
- Vulnerable, protected, and tool-error lab results are reproducible; publish the commit, tool versions, model/backend settings if used, and exact commands
- Sanitized sample reports/evidence are included without private targets, credentials, or configuration
- Codex validation, when advertised, is recorded from a standalone terminal; a mocked test or startup probe is not a live agent run
