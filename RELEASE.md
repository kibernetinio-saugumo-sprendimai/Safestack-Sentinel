# Release Checklist

Target release candidate: **`v1.0.0-rc.1`** (package version `1.0.0rc1`).

## Pre-Release Verification

1. Run the full test suite and bytecode check in a clean environment:
   ```bash
   python3 -m unittest discover -v
   python3 -m compileall -q sentinel tests
   ```
2. Run static analysis, dependency audit, and source checksum verification:
   ```bash
   bandit -q -r sentinel
   pip-audit
   shasum -a 256 -c SHA256SUMS
   ```
3. Confirm `pyproject.toml`, `sentinel/__init__.py`, and `docs/CHANGELOG.md` match the target version.

## Tagging & GitHub Release

Create and push the release candidate tag:

```bash
git tag -s v1.0.0-rc.1 -m "SafeStack Sentinel v1.0.0-rc.1"
git push origin v1.0.0-rc.1
```

The `.github/workflows/release.yml` workflow builds source/wheel distributions, a source `.zip`, a CycloneDX SBOM, and `SHA256SUMS.release`.

## Offline Ed25519 Signing & Verification

Keep Ed25519 private keys outside GitHub. Sign `SHA256SUMS.release` offline and attach the signature (`SHA256SUMS.release.sig`) to the GitHub Release:

```bash
python3 -m sentinel sign SHA256SUMS.release SHA256SUMS.release.sig /path/to/release-private.pem
```

Verify downloaded release artifacts using the published public key (from `safestack-project-public-keys`):

```bash
shasum -a 256 -c SHA256SUMS.release
python3 -m sentinel verify-signature SHA256SUMS.release SHA256SUMS.release.sig /path/to/release-public.pem
```

## Platform Verification Scope

- **Local verification:** macOS host checks, CLI commands, unit tests, `bandit`, `pip-audit`, and package build.
- **Target Linux / Raspberry Pi checks:** UFW, `ss`, `apt`, and `systemd` timer/service behavior require Linux CI (`ubuntu-24.04`) or target Pi hardware verification before promoting `v1.0.0-rc.1` to `v1.0.0`.
