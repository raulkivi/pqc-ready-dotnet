# Changelog

Last changed: 2026-12-03 · Source: https://github.com/raulkivi/pqc-ready-dotnet

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- PQC001 and PQC002 record the key size or curve when it is constant; the CBOM merges only occurrences at the same location.
- Test projects run on xunit.v3 with Microsoft.Testing.Platform (`dotnet test --solution PqcReady.sln`); the tool hosts Roslyn 5.12 while the analyzer stays on 4.8.

### Added
- SARIF output validated against the SARIF 2.1.0 schema.
- PqcReady.Tool (`pqc-ready scan`): MSBuildWorkspace scan with the PQC analyzers, certificate and key file scan, CycloneDX 1.7 CBOM (`--cbom-version 1.6`), Markdown summary, SARIF, `--fail-on` exit codes.
- Severity profiles `quantum-vulnerable` (default) and `cnsa2-strict`, selected with the `PqcReadyProfile` MSBuild property.
- PqcReady.Core: algorithm catalog with NIST IR 8547 final dates and CNSA 1.0/2.0 parameter rules, and a classifier shared by the analyzer and the tool.
- PQC001–PQC004: quantum-vulnerable asymmetric algorithms (BCL and Bouncy Castle), certificate requests with quantum-vulnerable keys, EdDSA (NSec, Bouncy Castle, Chaos.NaCl), legacy TLS protocol versions.
- PQC010–PQC013: RSA below 3072, hash below SHA-384, curves other than P-384/P-521, AES below 256 (CNSA 1.0 and 2.0 parameter rules with constant propagation).
- PQC020–PQC021: post-quantum algorithm inventory and parameter sets below ML-KEM-1024 / ML-DSA-87.
- Diagnostics carry structured properties (algorithm, parameters, classification, citation, dates) that the tool and SARIF consumers can read.
