# Plan: pqc-ready-dotnet

Last changed: 2026-12-04 · Source: https://github.com/raulkivi/pqc-ready-dotnet

## Goal
A Roslyn analyzer any .NET team adds with one `PackageReference` that flags quantum-vulnerable and non-CNSA-2.0 cryptography in C#, in the IDE and in CI, plus a `dotnet` tool that inventories a solution into a CycloneDX CBOM. NSA action 1 ("inventory where cryptography is currently used", "record algorithms not approved in CNSA 2.0") for .NET code.

Reader: a .NET developer or AppSec engineer who installs the package, sees the diagnostics in 2 minutes, and reads the README to decide what they mean.

## Why now
- NSA advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, 2026-12-02): action 1 inventory cryptography including code signing and identity credentials, recording algorithms "not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups)"; action 2 TLS 1.3; action 4 certificates, PKI and code signing.
- Anthropic lattice papers (2026-11-30): a quantum quasi-polynomial algorithm against module-lattice problems under ML-KEM and ML-DSA. Not practical (CIRG, Cloudflare: deployed PQC unaffected), but CIRG recommends the highest parameter set an application supports. That is CNSA 2.0 anyway (ML-KEM-1024, ML-DSA-87), so PQC021 defaults to warning.
- Reading of the advisory by Filippo Valsorda and others: the inventory list names 256-bit curves and EdDSA but not RSA, read as a hint at a classical weakness in 256-bit ECC. Unconfirmed by NSA. Consequence here: PQC012 (curves other than P-384/P-521) defaults to warning, not hidden; the README states P-384 and RSA-3072 as the interim.
- Joint statement by Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle (2026-12-03) backing the advisory: adopt PQC "as soon as possible". Expect .NET teams to be asked for an inventory this quarter.
- EO 14412 (signed 2026-06-22, FR 2026-06-25) and OMB M-26-15 (2026-06-24): new national security systems support quantum-resistant algorithms by 2027; key establishment on high-value systems PQC by 2030-12-31; agencies build toward a central CBOM. EO §5(d): CISA with NIST publishes minimum CBOM elements within 270 days (about 2027-03-19); nothing published as of 2026-12-03. The CBOM writer must take a profile so that document can be mapped in without redesign.
- NIST IR 8547 final (2026-10-27): every quantum-vulnerable public-key algorithm, including RSA-3072, P-384 and Ed25519, is deprecated after 2030 and disallowed after 2035. The draft deprecated only 112-bit parameter sets in 2030. Diagnostic text cites the final.
- One .NET tool exists: `dotnet-cbom` (`PostQuantum.CryptographicBillOfMaterials`, MIT, v1.2.0 2026-08-26, last commit 2026-10-11, about 1.1k CLI and 450 analyzer downloads on NuGet). It mixes classical weaknesses (ECB, JWT, RNG, KDF, KMS) with quantum risk into a 0–100 score, cites NIST IR 8547 as draft, emits CycloneDX 1.6 without registry fields, and applies CNSA 2.0 only under one profile. Generic inventory tools (cbomkit, cdxgen) don't cover C#. See "Positioning".

## Positioning against `dotnet-cbom`
- Scope: only the NSA action 1 question (where is cryptography, which of it is not CNSA 2.0 or CNSA 1.0, when does NIST disallow it). No classical-weakness rules, no score. One rule per classification row; the catalog cites the policy table.
- Sources: CNSS Policy 15 tables via the NSA appendix and the final NIST IR 8547. `dotnet-cbom` still cites the draft.
- Output: CycloneDX 1.7 (ECMA-424 2nd edition) with the `algorithmFamily` and `ellipticCurve` registry enums, so consumers see lattice vs hash-based and P-256 vs P-384 without parsing names. `--cbom-version 1.6` for cbomkit.
- Analyzer-first: diagnostics in the IDE with the standard severity mechanism; the tool reuses the same rules. Certificate and key files in the repo are scanned too.
- Decision at T0: if `dotnet-cbom` adopts the final IR 8547 and CycloneDX 1.7 first, or its maintainer welcomes a CNSA profile, contribute instead of shipping a second tool. Record the outcome in this plan.

## Components

| # | Component | Package | Does |
|---|---|---|---|
| 1 | `PqcReady.Core` | library | Algorithm catalog and classification (quantum-vulnerable; CNSA 2.0 approved; CNSA 1.0 interim), rule engine shared by 2 and 3. Data-driven: one table maps .NET API → algorithm → parameters → classification. |
| 2 | `PqcReady.Analyzers` | NuGet analyzer package | Roslyn diagnostics `PQC001`–`PQC0xx` in IDE and `dotnet build`; SARIF via the compiler (`-p:ErrorLog=pqc.sarif`) for GitHub code scanning. Two profiles via shipped `.globalconfig` files: `quantum-vulnerable` (default) and `cnsa2-strict`. |
| 3 | `PqcReady.Tool` | `dotnet tool` (`pqc-ready`) | `pqc-ready scan <sln>`: runs the same rules over a solution with `MSBuildWorkspace`, scans certificate and key files in the repo (PEM, DER, PFX, CER: algorithm, key size, curve, validity), writes a CycloneDX 1.7 CBOM (`--cbom-version 1.6` for cbomkit), a Markdown summary and optional SARIF. Exit code for CI gates (`--fail-on quantum-vulnerable`). `pqc-ready catalog` prints the catalog row, policy citation and findings for an algorithm and parameter, as text or JSON. |
| 4 | Samples | two projects | `samples/Legacy` (every rule fires once) and `samples/Cnsa2` (CNSA 1.0 interim and CNSA 2.0 only: PQC001 on RSA-3072 and P-384, nothing else). Used by the integration tests and the README GIF. |
| 5 | CI | GitHub Actions | build, tests, pack, CodeQL, gitleaks, Scorecard, SBOM, attestation; NuGet publish on tag. |

### Rules (initial set, C#, `System.Security.Cryptography` plus Bouncy Castle and NSec where cheap)

| Id | Finding | Classification | Default severity |
|---|---|---|---|
| PQC001 | Quantum-vulnerable asymmetric algorithm: `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman`, `RSACryptoServiceProvider`, `DSACryptoServiceProvider`, Bouncy Castle RSA/EC generators | quantum-vulnerable | warning |
| PQC002 | Certificate issued with a quantum-vulnerable key: `CertificateRequest(..., RSA\|ECDsa, ...)`, `CreateSelfSigned` | quantum-vulnerable | warning |
| PQC003 | EdDSA (Ed25519/Ed448 via NSec, Bouncy Castle, `Chaos.NaCl`): quantum-vulnerable and not in CNSA 1.0 or 2.0 | quantum-vulnerable | warning |
| PQC004 | Explicit legacy TLS: `SslProtocols.Tls`, `Tls11`, `Tls12`, `Ssl3` set on `SslStream`, `HttpClientHandler`, Kestrel | legacy TLS (NSA action 2) | warning |
| PQC010 | RSA modulus below 3072: `RSA.Create(2048)`, `KeySize = 2048` | not CNSA 1.0 | info; strict: warning |
| PQC011 | Hash below SHA-384: `SHA256`, `SHA1`, `MD5`, `HashAlgorithmName.SHA256` in signatures and certificate requests | not CNSA 2.0 | hidden; strict: warning |
| PQC012 | ECC curve other than P-384/P-521: `ECCurve.NamedCurves.nistP256`, brainpool, secp256k1 | not CNSA 1.0 (named in NSA action 1) | warning |
| PQC013 | AES key below 256 bits: `Aes` with `KeySize = 128`, `AesGcm`/`AesCcm` with a 16-byte key constant | not CNSA 2.0 | hidden; strict: warning |
| PQC020 | PQC algorithm present: `MLDsa`, `MLKem`, `SlhDsa`, `CompositeMLDsa` (positive inventory entry) | inventory | hidden (shown by the tool) |
| PQC021 | PQC algorithm below the CNSA 2.0 parameter set: ML-DSA-44/65, ML-KEM-512/768 | not CNSA 2.0 (CIRG 2026-12: use the highest set) | warning |

- Classification source: CNSS Policy 15 Table I and II as reproduced in the NSA advisory appendix; NIST IR 8547 final (2026-10-27) for the dates: deprecated after 2030, disallowed after 2035, for every quantum-vulnerable algorithm regardless of key size. Each diagnostic message names the classification and the date and links to the rule page.
- Default profile is the NSA action 1 inventory list verbatim: everything the appendix names as not approved fires as a warning (PQC001–PQC004, PQC012, PQC021). PQC010, PQC011 and PQC013 stay info or hidden by default because the advisory lists them only under CNSA 2.0 targets, not under the inventory action.
- Severities use the standard Roslyn mechanism (`.editorconfig`, `.globalconfig`), so teams tune them without forking.
- Limits, stated in the README: static analysis sees code, not deployed certificates, runtime configuration or native libraries; it finds what the code constructs, which is what the team can change. The tool's certificate-file scan covers the other common case. A code-level inventory and CI gate that feeds CBOM consumers, not a full inventory.

### CBOM
- CycloneDX 1.7 JSON (ECMA-424 2nd edition, 2025-12), `components[].type = "cryptographic-asset"`, `cryptoProperties.assetType` = `algorithm`, `certificate` or `related-crypto-material` (key files), `algorithmProperties` (`primitive`, `algorithmFamily` and `ellipticCurve` from the 1.7 registry enums, `parameterSetIdentifier`, `curve`, `nistQuantumSecurityLevel`), `certificateProperties` (`subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `fingerprint`, `signatureAlgorithmRef`, `subjectPublicKeyRef`), `evidence.occurrences[]` with `location` and `line`.
- `--cbom-version 1.6` drops the 1.7-only fields for cbomkit, which still emits and reads 1.6. Dependency-Track 4.14.4 (2026-09-14) parses 1.7 but has no `cryptographic-asset` classifier, so it rejects any CBOM (checked 2026-12-04, `docs/t8-cbom-import.md`).
- Writer takes a profile so the CISA/NIST minimum CBOM elements (EO 14412 §5(d), due about 2027-03-19) can be added as one more profile.
- Validated against the CycloneDX 1.7 and 1.6 schemas in tests. Import checked 2026-12-04: cbomkit 2.3.0 stores both versions; Dependency-Track 4.14.4 rejects them.
- T0b result (2026-12-03, `spikes/cbom/FINDINGS.md`): `CycloneDX.Core` 12.1.2 serializes spec 1.7 but its `AlgorithmProperties` lacks `algorithmFamily` and `ellipticCurve`, and its security-level ints cannot be omitted. The writer uses `System.Text.Json` records and validates against the vendored 1.7 and 1.6 schemas (`spikes/cbom/schema/`, specification commit `5fee6af`). Registry values are `<registry>/<name>` (`nist/P-256`); RSA has no bare family, use `RSASSA-PKCS1` or `RSASSA-PSS` by padding; `curve` is deprecated in 1.7; `fingerprint` on certificates is 1.7-only.

### README
1. 20-second GIF: install the package, diagnostics appear, `pqc-ready scan` prints the table and writes the CBOM.
2. Why now: NSA advisory, EO 14412, NIST IR 8547 dates, CNSA 2.0 table. One paragraph on Ed25519 not being CNSA-approved.
3. Rule reference: one section per rule with the classification, why, and the fix (which .NET 10 API replaces it; where no PQC replacement exists yet, the CNSA 1.0 interim).
4. Profiles and tuning, SARIF upload to GitHub code scanning, CBOM consumers.
5. Limits and non-goals.
6. Diagrams (draw.io): component view; sequence of a scan.

## Out of scope
Other languages, runtime or network scanning, binary scanning, automatic code rewriting (maybe later as code fixes for simple cases), VB.NET and F#, Windows CNG/CAPI P/Invoke.

## Rules for this repo
- US English in all text. `.codespellrc` and the spelling workflow check commit messages and added lines.
- TDD with `Microsoft.CodeAnalysis.CSharp.Analyzer.Testing`; one rule per class; the catalog is data, not code. SOLID and CUPID.
- Analyzer package targets `netstandard2.0`; tool and samples target .NET 10.
- `CHANGELOG.md` `[Unreleased]` gets a line for every user-visible change in the same commit.

## Tasks

| # | Task | Complexity | By |
|---|---|---|---|
| T0 | Spike: analyzer project with one rule (PQC001 on `RSA.Create`), analyzer test project, sample consumer showing the diagnostic and SARIF from `dotnet build -p:ErrorLog`; CycloneDX 1.7 schema validation of a hand-written CBOM with registry enums; `CycloneDX.Core` 1.7 support check; run `dotnet-cbom` 1.2.0 on `samples/Legacy` and record what it misses or misclassifies against the NSA appendix. Go/no-go per "Positioning". **Done 2026-12-03**: PQC001 analyzer, 5 tests, SARIF 2.1 via `-p:ErrorLog=pqc.sarif%2Cversion=2.1` (the CLI splits `-p:` on a bare comma); CycloneDX 1.7 fixture validates, 1.6 rejects 1.7 fields; `dotnet-cbom` 1.2.0 on `samples/Legacy` misses PQC004, PQC010, PQC011, PQC012 (curve), PQC021 (parameter set), emits 1.6 without curve or family, labels IR 8547 draft, repo has 0 issues, 0 forks, no PRs (`docs/t0-dotnet-cbom-comparison.md`). Decision 2026-12-03: go, build. | Medium | 4 Dec |
| T1 | Repo skeleton: solution, `Directory.Build.props`, `.editorconfig`, CI stubs, `SECURITY.md`, `CHANGELOG.md` | Low | 4 Dec | Done 2026-12-03 |
| T2 | `PqcReady.Core`: algorithm catalog as data plus loader and classifier, tests for every row | Low | 6 Dec | Done 2026-12-03; CNSA row citations by document and table title until the PDFs are in `docs/sources/` |
| T3 | Rules PQC001–PQC004 with tests | Medium | 7 Dec | Done 2026-12-03 |
| T4 | Rules PQC010–PQC013 with tests; constant propagation for key sizes | Medium | 9 Dec | Done 2026-12-03 |
| T5 | Rules PQC020–PQC021 with tests | Low | 9 Dec | Done 2026-12-03 |
| T6 | Profiles: two shipped `.globalconfig` files, package layout, `AnalyzerReleases` files, help links | Low | 10 Dec | Done 2026-12-03 |
| T7 | `PqcReady.Tool`: `MSBuildWorkspace` scan, certificate and key file scan, CBOM writer, Markdown summary, SARIF, exit codes | High | 12 Dec | Done 2026-12-03; analyzers do not yet attach structured properties, so CBOM refs lack parameters until T7b |
| T8 | Samples `Legacy` and `Cnsa2`, integration tests, CBOM schema validation (1.7 and 1.6), Dependency-Track 4.14.4 import check | Medium | 13 Dec | Done 2026-12-04; import run: cbomkit 2.3.0 stores both versions, Dependency-Track 4.14.4 rejects `cryptographic-asset` |
| T9 | CI complete: build and test, pack, CodeQL, gitleaks, Scorecard, SBOM, attestation, NuGet publish on tag (dry run) | Medium | 14 Dec | Done 2026-12-04; Build, Spelling and Gitleaks run green; CodeQL and Scorecard wait for the public repository |
| T10 | README with rule reference, two draw.io diagrams, GIF | Medium | 15 Dec | Done 2026-12-04; GIF rendered from a real scan by `docs/gif/render.py` |
| T11 | Review: rules and classifications against the NSA appendix, README claims, package metadata. Review 2026-12-03 in docs/t11-review.md: blockers, should-fix, Later and Design lists done 2026-12-04; left: catalog row check against the NSA CSA and CNSA 2.0 FAQ PDFs once they are in `docs/sources/` | – | 17–19 Dec |
| T7b | Analyzers attach structured diagnostic properties (algorithm, parameters, citation); tool drops the message fallback | Low | 5 Dec | Done 2026-12-03 |
| T7c | Test projects to xunit.v3; tool on Roslyn 5.12 via VersionOverride, dropping the Microsoft.Build.Framework pin | Low | 5 Dec | Done 2026-12-03 |
| T12 | Publish: repo public, NuGet publish, Scorecard badge | Low | 20 Dec | Started 2026-12-04: packages pack clean, badge in the README; waits for the repository to go public, a `nuget` environment with `NUGET_API_KEY`, and the `v0.1.0` tag |
| T13 | Map the CISA/NIST minimum CBOM elements to a writer profile when published (EO 14412 §5(d), expected by 2027-03-19) | Low | after publication |
| T14 | `pqc-ready catalog` subcommand (algorithm, parameter options, text and JSON) and the Agent Skill `skills/pqc-ready/SKILL.md` with a test that checks it against the rule and classification ids; MCP deferred until a hosted-agent integration is a concrete target | Low | Done 2026-12-04 |

Checkpoint 9 Dec: T0–T4 done, else re-plan dates.

## Sources
- [NSA: Advises Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) (2026-12-02); [CSA: Immediate Actions to Push Toward Post-Quantum (PDF)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956)
- [EO 14412](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks) (signed 2026-06-22, published 2026-06-25); OMB M-26-15 (2026-06-24); [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) (October 2026 update)
- [NIST IR 8547 final: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) (2026-10-27)
- [CIRG: Initial Assessment of Anthropic's Findings on Lattice Cryptography](https://cirg.org/statements/1/) (2026-12); [Cloudflare: Post-quantum cryptography is still safe](https://blog.cloudflare.com/pq-is-still-safe/) (2026-12-01); [Filippo Valsorda on the NSA advisory](https://words.filippo.io/nsa-advisory/) (2026-12-02); [Nature: Anthropic releases quantum code-breaking algorithm](https://www.nature.com/articles/d41586-026-03913-3)
- [Joint industry statement coverage, SecurityWeek](https://www.securityweek.com/governments-tech-giants-urge-faster-transition-to-post-quantum-cryptography/) (2026-12-03)
- [`dotnet-cbom`: PostQuantum.CryptographicBillOfMaterials](https://github.com/systemslibrarian/PostQuantum.CryptographicBillOfMaterials) (v1.2.0, 2026-08-26)
- [CISA, NSA, NIST: Strategy for Migrating to Automated PQC Discovery and Inventory Tools](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography) (2023)
- [CycloneDX 1.7 release](https://cyclonedx.org/news/cyclonedx-v1.7-released); [CBOM guide](https://cyclonedx.org/capabilities/cbom/); [bom-1.7 schema](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.7.schema.json); [Dependency-Track 4.14.4](https://docs.dependencytrack.org/2026/09/14/v4.14.4/); [cbomkit](https://github.com/cbomkit/cbomkit); [cdxgen](https://github.com/cdxgen/cdxgen)
- [Roslyn analyzer tutorial](https://learn.microsoft.com/dotnet/csharp/roslyn-sdk/tutorials/how-to-write-csharp-analyzer-code-fix); [Microsoft.CodeAnalysis.Testing](https://github.com/dotnet/roslyn-sdk)
- [.NET 10 PQC APIs](https://learn.microsoft.com/dotnet/api/system.security.cryptography.mldsa): `MLKem.GenerateKey` and `MLDsa.GenerateKey` compile without SYSLIB5006 on SDK 10.0.115; some members remain `[Experimental]`
