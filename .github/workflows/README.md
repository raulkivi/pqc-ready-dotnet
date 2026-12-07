# Workflows

**Last changed:** 2026-12-07 · **Source:** https://github.com/raulkivi/pqc-ready-dotnet

- `build.yml`: push to main, pull request, manual. Builds and tests on Linux, Windows and macOS, packs both NuGet packages, generates the repo's own CycloneDX SBOM, and scans `samples/Legacy` with the tool (SARIF goes to code scanning).
- `codeql.yml`: push to main, pull request, weekly. CodeQL for C#, manual build mode.
- `gitleaks.yml`: push, pull request. Secret scan over the full history.
- `scorecard.yml`: push to main, weekly, manual. OpenSSF Scorecard, SARIF to code scanning.
- `release.yml`: tag `v*`, manual. Builds, tests, packs with the tag version, attests provenance, creates a GitHub release, pushes to NuGet. A manual run takes a `dry-run` input (default true); a dry run skips the GitHub release and the push and lists the packages. A manual run on a branch is always a dry run, so only a tag publishes.
- `spelling.yml`: push to main, pull request. codespell over added lines and the last commit message.

## Release setup

- nuget.org Trusted Publishing, no stored API key: a policy on the `raulkivi` account allows `PqcReady.*` pushes from this repo's `release.yml` in the `nuget` environment. `NuGet/login` exchanges the job's OIDC token for a key that expires after an hour.
- Environment `nuget`: `raulkivi` is a required reviewer and only `v*` tags may deploy to it, so a push waits for approval. Dry runs run outside it and need no approval.
- A tag containing a hyphen (`v1.0.0-beta.1`) yields a prerelease package and a prerelease GitHub release.

## Pinned dependencies

- NuGet: every project has a `packages.lock.json`; CI restores in locked mode and fails when a lock file is out of date. After changing a package version, run `dotnet restore` and commit the lock files. Floating versions (`18.*`) stay at the locked release until `dotnet restore --force-evaluate`.
- `codespell`: `.github/requirements/codespell.txt` pins the release by hash.

## Scorecard

`publish_results: true` requires a public repository.
