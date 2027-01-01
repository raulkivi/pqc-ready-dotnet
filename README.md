# pqc-ready-dotnet

Last changed: 2027-01-01 · Source: https://github.com/raulkivi/pqc-ready-dotnet

[![Build](https://github.com/raulkivi/pqc-ready-dotnet/actions/workflows/build.yml/badge.svg)](https://github.com/raulkivi/pqc-ready-dotnet/actions/workflows/build.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/raulkivi/pqc-ready-dotnet/badge)](https://scorecard.dev/viewer/?uri=github.com/raulkivi/pqc-ready-dotnet) [![NuGet PqcReady.Analyzers](https://img.shields.io/nuget/vpre/PqcReady.Analyzers?label=PqcReady.Analyzers)](https://www.nuget.org/packages/PqcReady.Analyzers) [![NuGet PqcReady.Tool](https://img.shields.io/nuget/vpre/PqcReady.Tool?label=PqcReady.Tool)](https://www.nuget.org/packages/PqcReady.Tool)

Post-quantum readiness for .NET code. `PqcReady.Analyzers` is a Roslyn analyzer package that flags quantum-vulnerable and non-CNSA-2.0 cryptography in C# and VB.NET in the IDE and in `dotnet build`. `PqcReady.Tool` (`pqc-ready`) runs the same rules over a solution, scans certificate, key and config files, and writes a CycloneDX CBOM. It answers one question from the NSA advisory PP-26-4956, action 1: where is cryptography used, and which of it is not approved in CNSA 2.0 or CNSA 1.0.

## Quick start

The current release is a prerelease (`0.1.0-alpha.5`), so `--prerelease` is required until 0.1.0. The `pqc-ready` tool needs the .NET 10 SDK; the analyzer package works in any SDK-style or .NET Framework project built with MSBuild 15 or later. Run `dotnet restore` on the solution before a scan.

```sh
dotnet add package PqcReady.Analyzers --prerelease   # 1. analyzer: diagnostics PQC001-PQC022
dotnet build                                         # 2. warnings appear in the build and the IDE
dotnet tool install -g PqcReady.Tool --prerelease    # 3. inventory tool
pqc-ready scan MySolution.sln --sarif                # .slnx, .csproj and .vbproj work too
```

Output of `pqc-ready scan samples/Legacy/Legacy.csproj --include-hidden --fail-on none --output scan`:

```text
pqc-ready: Legacy

Quantum-vulnerable
  Rule    Algorithm  Parameter     Count  First location
  PQC001  ECDSA      P-256         1      samples/Legacy/Program.cs:17
  PQC001  RSA        2048-bit key  1      samples/Legacy/Program.cs:12
  PQC002  RSA        2048-bit key  1      samples/Legacy/Program.cs:13

Legacy TLS
  Rule    Algorithm  Parameter  Count  First location
  PQC004  TLS        1.2        1      samples/Legacy/Program.cs:15

Not CNSA 1.0
  Rule    Algorithm  Parameter       Count  First location
  PQC010  RSA        2048-bit key    1      samples/Legacy/Program.cs:12
  PQC011  SHA-2      256-bit output  2      samples/Legacy/Program.cs:13
  PQC012  ECDSA      P-256           1      samples/Legacy/Program.cs:17
  PQC013  AES        128-bit key     1      samples/Legacy/Program.cs:18

Post-quantum, below the CNSA 2.0 parameter set
  Rule    Algorithm  Parameter   Count  First location
  PQC021  ML-KEM     ML-KEM-512  1      samples/Legacy/Program.cs:20

Post-quantum inventory
  Rule    Algorithm  Parameter   Count  First location
  PQC020  ML-DSA     ML-DSA-87   1      samples/Legacy/Program.cs:19
  PQC020  ML-KEM     ML-KEM-512  1      samples/Legacy/Program.cs:20

Certificates
  None found.

Key files
  None found.

Coverage: 1 project analyzed, 0 failed, 0 skipped, 0 unresolved references

Wrote scan/pqc-ready.cbom.json
Wrote scan/pqc-ready.md
```

![Add the analyzer package, build with PQC warnings, install the tool, scan the Legacy sample](https://raw.githubusercontent.com/raulkivi/pqc-ready-dotnet/main/docs/pqc-ready.gif)

`pqc-ready scan <path>` options:

| Option | Default | Effect |
|---|---|---|
| `-o, --output <dir>` | current directory | Directory for `pqc-ready.cbom.json`, `pqc-ready.md` and `pqc-ready.sarif`. |
| `--files-root <dir>` | directory of the scanned file, or the scanned directory | Scan the certificate, key and config files under this directory; `bin/`, `obj/`, `.git/` and `node_modules/` are skipped. Output paths stay relative to the git root. |
| `--signatures [<path>]` | off | Read Authenticode and NuGet package signatures: the file at `<path>`, every `.dll`, `.exe` and `.nupkg` under a directory, or without a path the own assembly and packages under `bin/` of each project under the files root. See [Signatures](#signatures). |
| `--cbom-version <1.6\|1.7>` | `1.7` | CycloneDX version; `1.6` drops the 1.7-only fields. |
| `--catalog <file>` | none | A user catalog that names the crypto wrappers of your own libraries; repeatable. See [Your own wrappers](#your-own-wrappers). |
| `--write-baseline <file>` | none | Record the current findings in this file, then exit 0 unless the scan is incomplete. See [Baseline](#baseline). |
| `--baseline <file>` | none | Leave the recorded findings out of the console, SARIF and the exit code, so only new ones fail. |
| `--sarif` | off | Also write `pqc-ready.sarif` (SARIF 2.1.0). |
| `--fail-on <class>` | `quantum-vulnerable` | Exit 1 at or above `quantum-vulnerable`, `legacy-tls`, `not-cnsa1` or `not-cnsa2`; `none` never fails. Hidden-severity findings count toward `--fail-on` only with `--include-hidden`; findings suppressed in source never count, and with `--include-hidden` they appear on the console and in SARIF marked as suppressed. |
| `--include-hidden` | off | Also show hidden-severity findings (PQC011, PQC013, PQC014, PQC020 and PQC022 by default) and suppressed findings on the console and in SARIF. Hidden-severity findings count toward `--fail-on` only with `--include-hidden`; findings suppressed in source never count, and with `--include-hidden` they appear on the console and in SARIF marked as suppressed. The CBOM and Markdown always include every finding. |
| `--fail-on-partial` | off | Exit 2 when coverage is partial: a project failed to load or was skipped, or references did not resolve. |
| `--verbose` | off | Print the stack trace of an internal error. |
| `--from-sources` | off | Treat `<path>` as a directory and compile its `*.cs` and `*.vb` files without MSBuild; see [.NET Framework](#net-framework). |
| `--framework <tfm>` | `net48` | With `--from-sources`: compile against `net462`, `net472`, `net48` or `net481`. |
| `--reference <dll-or-dir>` | none | With `--from-sources`: reference a `.dll`, or every `.dll` directly in a directory. Repeatable. |

The file scan also reads `web.config`, `app.config`, `*.exe.config` and `*.dll.config` (any case), because legacy .NET Framework applications configure cryptography in XML. Findings use the same rule ids as code findings and carry the file and the line of the element:

| Construct | Finding |
|---|---|
| `<machineKey validation="...">` | `SHA1`, `MD5` and `HMACSHA256` give PQC011; `HMACSHA384` and `HMACSHA512` are listed as PQC022. `3DES` gives PQC014. |
| `<machineKey>` without `validation`, or `<authentication mode="Forms">` without a `<machineKey>` | The ASP.NET default gives PQC011: SHA-256 when `<compilation>` or `<httpRuntime>` has a `targetFramework`, SHA-1 otherwise. |
| `<membership hashAlgorithmType="...">`, `<credentials passwordFormat="...">` | `SHA1`, `MD5` and `SHA256`, and their `HMAC` names, give PQC011. `<credentials>` with users and no `passwordFormat` gives SHA-1. |
| `<machineKey decryption="...">` | `DES` and `3DES` give PQC014. |
| WCF `<message algorithmSuite="...">` under `<security>` | An RSA key-transport use (PQC001), a SHA-1 or SHA-256 digest (PQC011) and, for `Basic128`, `Basic192` and `Basic256` suites, an AES use (PQC013 below 256 bits, PQC022 at 256), or a Triple DES use (PQC014) for `TripleDes` suites. |
| `<AppContextSwitchOverrides>` under `<runtime>` | `DontEnableSchUseStrongCrypto=true` or `DontEnableSystemDefaultTlsVersions=true` gives TLS 1.0 (PQC004). |
| `<httpRuntime targetFramework="4.x">` | Below 4.7 gives TLS 1.0 (PQC004). |

Not seen: AES in the `machineKey` `decryption` attribute (it states no key size), config transforms such as `web.Release.config`, and values registered elsewhere, such as in code or machine-level config. A config file that is not well-formed XML is reported as a warning on stderr.

`pqc-ready scan` accepts a `.sln`, `.slnx`, `.csproj` or `.vbproj`, or a directory with `--from-sources`. Exit codes:

| Code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on`. |
| 1 | Findings at or above `--fail-on`. |
| 2 | The scan is incomplete: a project failed to load or the `--from-sources` reference assemblies are not available, or `--fail-on-partial` is set and coverage is partial. |
| 3 | Usage error, such as a missing file or directory, or an unknown option value. |
| 4 | Internal error; one line `pqc-ready: internal error: <message>` on stderr. |

A project that fails to load, is skipped or compiles with unresolved references produces no findings, so a clean inventory can hide gaps. Every output states the coverage:

- `pqc-ready.md` has a `## Coverage` section before `## Limits`, with the table `Project | Status | Source files | Unresolved references | Note`. Status is `analyzed`, `failed` or `skipped`; a skipped project has the note `language not supported: <language>` (C# and Visual Basic are analyzed) or `project type not supported: <extension>` (`.dcproj`, `.sqlproj`, `.vcxproj` and other project types MSBuildWorkspace has no language for), and a failed one carries the load failure.
- Unresolved references are the distinct compiler errors CS0246, CS0234, CS0012, CS0400 and CS0103 in C#, and BC30002, BC30451, BC30456 and BC30652 in Visual Basic (type, namespace or assembly not found), plus metadata references whose file does not exist. Run `dotnet restore` first when they show up.
- The console prints `Coverage: N projects analyzed, M failed, K skipped, U unresolved references` (`1 project analyzed` and `1 unresolved reference` for exactly one), and `Scan is partial` when any project failed or was skipped or any reference is unresolved. stderr gets one warning per skipped project and per project with unresolved references.
- The CBOM has `metadata.properties` entries `pqc-ready:coverage:projectsAnalyzed`, `pqc-ready:coverage:projectsFailed`, `pqc-ready:coverage:projectsSkipped`, `pqc-ready:coverage:sourceFiles`, `pqc-ready:coverage:unresolvedReferences` and `pqc-ready:coverage:partial` (`true` or `false`).

Paths outside the repository root appear as `<external>/<file name>` in every output. The repository root is the nearest directory above the scanned one that holds a `.git` directory or file; without one, paths are relative to the scanned directory and stderr gets a `warning:` line. A source file the scan cannot read is left out of a `--from-sources` scan with the warning `<path>: unreadable source file, skipped`; coverage does not count that as partial. The file and source scans do not follow symbolic links or junctions. When they skip any, stderr gets one line, `Skipped N linked entries.` (`1 linked entry` for exactly one); a link seen by both scans counts once. A cloud placeholder (OneDrive and similar) is not a link and is scanned like a regular file.

### Baseline

An existing application can start with hundreds of findings. Record them once, commit the file, and let the build fail only on what is added:

```sh
pqc-ready scan MySolution.sln --write-baseline pqc-ready.baseline.json
pqc-ready scan MySolution.sln --baseline pqc-ready.baseline.json
```

- The file counts findings by rule, algorithm and file. It has no line numbers, so an edit above a finding does not make it new.
- When a file has more of a finding than recorded, all of that finding's places in the file are shown, because the count does not tell which one is new. Replacing one use with another of the same rule and algorithm in the same file is not noticed.
- A renamed or moved file counts as new.
- The CBOM and the Markdown report still list every finding.
- Hidden-severity findings are recorded too. Inventory entries (PQC020, PQC022) and findings suppressed in source are not.
- The console prints how many known findings are not shown and, when coverage is complete, how many are no longer found. Write the file again to drop those.
- An incomplete scan does not write the file and exits 2.
- Paths are relative to the git root. Use the same scan target, `--files-root`, `--signatures` and `--catalog` for both commands.

### Signatures

`--signatures` is opt-in. It reads the Authenticode signature of a `.dll` or `.exe` (PE certificate table) and the `.signature.p7s` of a `.nupkg`. The signer and chain certificates embedded in each signature are reported like certificate files (PQC002, PQC010, PQC012, PQC011), and the signature's own digest gets PQC011 unless it is SHA-384 or SHA-512. Unsigned files are ignored; an unreadable signature is a warning on stderr.

```sh
pqc-ready scan src/App/App.csproj --signatures artifacts/signed
```

Without a path, the scan finds each `.csproj` and `.vbproj` under the files root (see `--files-root`) and reads its own `<AssemblyName>.dll` or `.exe` and the `.nupkg` files under its `bin/`. Third-party DLLs copied to `bin/` are not read. A bare `--signatures` takes the next non-option argument as its path, so put it after the scan target.

### Catalog lookup

`pqc-ready catalog` shows whether an algorithm or parameter is approved under CNSA 1.0 or CNSA 2.0, and when NIST IR 8547 disallows it, without a scan.

```sh
pqc-ready catalog [<algorithm>] [options]
```

| Option | Applies to | Effect |
|---|---|---|
| `--key-size <bits>` | RSA, DH, AES | Key size in bits. |
| `--curve <name>` | ECDSA, ECDH | Curve name, such as `P-256`. |
| `--hash-bits <bits>` | SHA-2, SHA-3 | Hash output size in bits. |
| `--parameter-set <name>` | ML-KEM, ML-DSA, SLH-DSA | Parameter set, such as `ML-DSA-87`. |
| `--tls <version>` | TLS | Protocol version, such as `1.2`. |
| `--format text\|json` | All | Output format; default `text`. |

```sh
pqc-ready catalog
pqc-ready catalog RSA --key-size 2048 --format json
pqc-ready catalog RSA --key-size 3072
```

Exit code 0 means the lookup found the algorithm; 3 means an unknown algorithm or a usage error, such as a parameter option without an algorithm; 4 means an internal error.

![Components: consumer project, analyzers, user catalog, core catalog, tool, scanners, baseline and outputs](https://raw.githubusercontent.com/raulkivi/pqc-ready-dotnet/main/docs/diagrams/components.drawio.svg)

![Sequence of a pqc-ready scan](https://raw.githubusercontent.com/raulkivi/pqc-ready-dotnet/main/docs/diagrams/scan-sequence.drawio.svg)

## Why now

- NSA advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, PDF dated 2026-12-01; press release 2026-12-02), action 1: inventory cryptography, including code signing and identity credentials, and record algorithms "not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)". Action 2 is TLS 1.3; action 4 is certificates, PKI and code signing.
- Joint statement of 2026-12-03 by Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backing the advisory: adopt post-quantum cryptography "as soon as possible".
- US Government [follow-up joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) of 2026-12-30 by ODNI, ONCD, NSA, CISA and NIST (`docs/sources/USG_Follow-Up_Joint_Statement_PQC_2026-12-30.txt`): migrate on an accelerated timeline from DSA, deprecated Diffie-Hellman groups "such as IKE groups 22, 23 and 24", elliptic curve pairing-based cryptography and prime field elliptic curves other than P-384 or P-521 "such as EC DH P-256, EC DSA P-256, or Ed25519". DSA, the deprecated Diffie-Hellman groups and pairing-based cryptography "are the most vulnerable and should be mitigated immediately"; elliptic curve cryptography "should be quickly transitioned". The statement sets no dates.
- Chrome Root Program [post of 2026-12-04](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o): Chrome plans to block TLS server certificates whose chain contains a CA certificate with an ECDSA P-256 key, from 2027-03-15. Leaf keys are not affected. This is a deployment deadline, not a classification; see [PQC012](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC012.md).
- EO 14412 (signed 2026-06-22) and OMB M-26-15 (2026-06-24): new national security systems support quantum-resistant algorithms by 2027; key establishment on high-value systems is post-quantum by 2030-12-31; agencies build toward a central CBOM. EO section 5(d) has CISA and NIST publish minimum CBOM elements within 270 days (about 2027-03-19); none are published yet.
- NIST IR 8547 final (2026-10-27): every quantum-vulnerable public-key algorithm, including RSA-3072, P-384 and Ed25519, is deprecated after 2030 and disallowed after 2035 (Table 2, signatures; Table 4, key establishment; `docs/sources/nist-ir-8547.txt`).
- CNSA 2.0 in brief: AES-256, ML-KEM-1024, ML-DSA-87, LMS and XMSS for firmware and software signing, SHA-384 or SHA-512. SHA3-384 and SHA3-512 are allowed only for internal hardware integrity checks such as secure boot. Source: NSA CNSA 2.0 FAQ v2.2 (`docs/sources/CSI_CNSA_2.0_FAQ_v2.2.txt`).

Ed25519, X25519 and P-256 are not CNSA-approved, and the advisory's inventory list names EdDSA and curves other than P-384 and P-521. PQC003, PQC006 and PQC012 therefore warn by default. X25519 and X448 have no NIST IR 8547 date: Table 4 covers SP 800-56A schemes, and SP 800-56A does not approve Curve25519 or Curve448. The interim is P-384 and RSA-3072, both still deprecated after 2030. The deprecated Diffie-Hellman groups are in the "mitigated immediately" tier of the follow-up joint statement, so PQC015 is an error by default. Pairing-based cryptography is in the same tier, so PQC008 is an error too.

Anthropic published [lattice papers](https://github.com/anthropics/formal-math/tree/main/lattices) on 2026-11-30 describing a quasi-polynomial-time quantum algorithm for certain module-lattice problems. The [CIRG assessment](https://cirg.org/statements/1/) of 2026-11-30 and [Cloudflare](https://blog.cloudflare.com/pq-is-still-safe/) find that the attack does not compromise ML-KEM or ML-DSA. CIRG recommends "the highest security level each application can support", which is the CNSA 2.0 set (PQC021).

The [Anthropic and OpenAI joint statement](https://www.anthropic.com/news/joint-statement-cryptography) of 2026-12-05 says both companies found weaknesses in some widely used cryptography, reported them to the US government and are not publishing the methods. It names no algorithm, says the findings do not affect NIST's post-quantum standards and says they are unrelated to the lattice papers. No catalog row changes on that basis: classifications here come only from CNSS Policy 15 (CNSA 1.0 and 2.0), NIST IR 8547 final, the NSA advisory PP-26-4956, the NSA CNSA 2.0 FAQ and the US Government follow-up joint statement of 2026-12-30. Each catalog entry cites its source.

## Rules

| Id | Finding | Classification | Default | `cnsa2-strict` |
|---|---|---|---|---|
| [PQC001](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC001.md) | Quantum-vulnerable asymmetric algorithm | quantum-vulnerable | warning | warning |
| [PQC002](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC002.md) | Certificate request uses a quantum-vulnerable key | quantum-vulnerable | warning | warning |
| [PQC003](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC003.md) | EdDSA is quantum-vulnerable and not in CNSA 1.0 or 2.0 | quantum-vulnerable | warning | warning |
| [PQC004](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC004.md) | Legacy TLS protocol version | legacy TLS | warning | warning |
| [PQC005](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC005.md) | Algorithm chosen by name at run time | none (inventory note) | info | warning |
| [PQC006](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC006.md) | X25519 and X448 key agreement is quantum-vulnerable and not in CNSA 1.0 or 2.0 | quantum-vulnerable | warning | warning |
| [PQC007](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC007.md) | DSA is quantum-vulnerable and should be mitigated immediately | quantum-vulnerable | error | error |
| [PQC008](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC008.md) | Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately | quantum-vulnerable | error | error |
| [PQC010](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC010.md) | RSA modulus below 3072 bits | not CNSA 1.0 | info | warning |
| [PQC011](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC011.md) | Hash below SHA-384 | not CNSA 1.0 | hidden | warning |
| [PQC012](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC012.md) | ECC curve other than P-384 or P-521 | not CNSA 1.0 | warning | warning |
| [PQC013](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md) | AES key below 256 bits | not CNSA 1.0 | hidden | warning |
| [PQC014](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC014.md) | DES, Triple DES and RC2 are not in CNSA 1.0 or 2.0 | not CNSA 1.0 | hidden | warning |
| [PQC015](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC015.md) | Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24) | quantum-vulnerable | error | error |
| [PQC020](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC020.md) | Post-quantum algorithm present | PQC inventory | hidden | hidden |
| [PQC021](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC021.md) | PQC parameter set below CNSA 2.0 | not CNSA 2.0 | info | warning |
| [PQC022](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC022.md) | CNSA-approved algorithm present | CNSA-approved inventory | hidden | hidden |
| [PQC900](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC900.md) | User catalog entry cannot be used | none (configuration) | warning | warning |

Each rule page gives the classification, why it matters and the fix.

### Your own wrappers

A library of your own can hide an algorithm from the rules. List its members in `pqc-ready.catalog.xml` and they are reported like the built-in APIs:

```xml
<pqcReadyCatalog version="1">
  <api type="Acme.Crypto.Keys" method="NewRsaKey" algorithm="RSA" keyBits="bits" defaultKeyBits="2048" />
</pqcReadyCatalog>
```

Add the file as `AdditionalFiles` for the IDE and the build, or pass it to a scan with `--catalog`. An entry adds findings; it cannot change a classification. See [Report your own crypto wrappers](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/custom-catalog.md).

### Profiles

The default profile, `quantum-vulnerable`, follows the NSA action 1 inventory list. Select `cnsa2-strict` with the `PqcReadyProfile` property:

```xml
<PropertyGroup>
  <PqcReadyProfile>cnsa2-strict</PqcReadyProfile>
</PropertyGroup>
```

The profile ships as a `.globalconfig` at level 50, so your `.editorconfig` overrides it:

```ini
[*.cs]
dotnet_diagnostic.PQC010.severity = none
dotnet_diagnostic.PQC013.severity = error
```

`pqc-ready scan` reads the same settings: the profile when the project references `PqcReady.Analyzers`, and `.editorconfig` severities always. A rule set to `none` or `silent`, listed in `NoWarn` or disabled with `#pragma` stays in the CBOM and the Markdown summary and leaves the console, SARIF and the exit code unless `--include-hidden` is set. Hidden-severity findings count toward `--fail-on` only with `--include-hidden`; findings suppressed in source never count, and with `--include-hidden` they appear on the console and in SARIF marked as suppressed.

## SARIF to GitHub code scanning

The compiler writes SARIF. Encode the comma as `%2C`; the CLI splits `-p:` values on a bare comma.

```sh
dotnet build -p:ErrorLog=pqc.sarif%2Cversion=2.1
```

```yaml
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: pqc.sarif
    category: pqc-ready
```

The tool writes the same format with `pqc-ready scan --sarif`. Result URIs are relative to `%SRCROOT%`, the root of the git work tree.

## CBOM consumers

- Default output is CycloneDX 1.7 (ECMA-424, 2nd edition) with the `algorithmFamily` and `ellipticCurve` registry enums. RSA keys have no `algorithmFamily`, because the code and key files do not show the padding; certificate signatures name it in their OID.
- Certificates and keys link their algorithms with `relatedCryptographicAssets`. `--cbom-version 1.6` drops the 1.7-only fields for cbomkit and uses `signatureAlgorithmRef`, `subjectPublicKeyRef` and `algorithmRef` instead, which 1.7 deprecates.
- cbomkit 2.3.0 stores the 1.6 and the 1.7 output with every component intact. Dependency-Track 4.14.4 parses CycloneDX 1.7 but rejects a BOM with `cryptographic-asset` components (`Classifier.CRYPTOGRAPHIC_ASSET` is missing), so it cannot take a CBOM yet; see [docs/cbom-import-check.md](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/cbom-import-check.md).
- Every cryptographic asset carries one `properties[]` group per finding, numbered from 1 in rule-id order: `pqc:finding.<n>.ruleId`, `pqc:finding.<n>.classification`, `pqc:finding.<n>.citation`. `pqc:finding.<n>.deprecatedAfter` and `pqc:finding.<n>.disallowedAfter` are present when the catalog row of that finding's algorithm has dates.
- Findings carry `evidence.occurrences[]` with file and line.

## Use with an AI agent

The CBOM and SARIF are machine-readable, so agents and CI can act on them without parsing the Markdown summary. `pqc-ready catalog` answers policy questions without a scan, from the same catalog the analyzers use. The Agent Skill `skills/pqc-ready` packages the guidance: when to run the tool, how to read the `pqc:*` properties and SARIF rule ids, and the fix for each rule.

To install the skill, copy or symlink the folder `skills/pqc-ready` from a clone of this repository into:

- `.claude/skills/` of a repository, for a Claude Code project skill;
- `~/.claude/skills/`, for a personal Claude Code skill;
- `.github/skills/` of a repository, for GitHub Copilot.

There is no MCP server; the CLI is the integration surface.

## .NET Framework

The analyzer targets `netstandard2.0` and runs in any Roslyn compiler from MSBuild 15 (Visual Studio 2017) onward, so a .NET Framework 4.x project gets the same diagnostics as a .NET 10 project. The catalog names the Framework-era types: `RSACryptoServiceProvider` (1024-bit default), `DSACryptoServiceProvider`, the `*Cng` and `*Managed` classes and `ServicePointManager.SecurityProtocol`. `samples/NetFramework` is a `net48` project that builds on every CI platform and reports PQC001, PQC004, PQC010 and PQC011.

The `pqc-ready` tool loads projects with the .NET SDK's MSBuild, so it scans SDK-style projects of any target framework, `net48` included. Old-style projects with `packages.config` do not load that way. Scan their sources instead:

```sh
pqc-ready scan src/LegacyApp --from-sources --framework net472 --reference packages/Acme.Crypto.2.1.0/lib/net45
```

- `--from-sources` compiles every `*.cs` and `*.vb` file under the directory, without MSBuild or the project files. C# and Visual Basic files form one project each, listed in the coverage as `<directory> (C#, <tfm>)` and `<directory> (Visual Basic, <tfm>)`.
- It skips `bin/`, `obj/`, `.git/`, `.vs/`, `node_modules/` and `packages/` at any depth.
- Generated files (`.g.cs`, `.g.vb`, `.designer.cs`, `.Designer.vb` or an `<auto-generated` header) are compiled so the hand-written code that uses their types binds. They are not counted as source files, and no rule reports in them.
- The compilation defines `DEBUG` and `TRACE`. Visual Basic gets the project-level imports of the Visual Studio templates (`Microsoft.VisualBasic`, `System`, `System.Collections`, `System.Collections.Generic`, `System.Data`, `System.Diagnostics`, `System.Linq`, `System.Xml.Linq`, `System.Threading.Tasks`).
- `--framework` picks the reference assemblies: `net462`, `net472`, `net48` (default) or `net481`. They come from the NuGet package `Microsoft.NETFramework.ReferenceAssemblies.<tfm>` 1.0.3. The tool looks in the NuGet global packages folder (`NUGET_PACKAGES`, else `~/.nuget/packages`), then in the installed .NET Framework targeting pack on Windows, then in its own cache. If none has the package, it downloads it from nuget.org into the cache: `~/.local/share/pqc-ready/reference-assemblies/` on Linux (`$XDG_DATA_HOME` when set), `~/Library/Application Support/pqc-ready/reference-assemblies/` on macOS, `%LOCALAPPDATA%\pqc-ready\reference-assemblies\` on Windows. The download must match the package's SHA-512 pinned in the tool and be at most 64 MiB. Without a per-user data folder, the tool does not download. Without network access, restore an SDK-style project that targets the framework first, or unpack the package into `<cache>/<id-lowercase>/1.0.3/`. If the package is not available, the scan exits with 2.
- Third-party libraries from a `packages/` folder are not referenced automatically. Pass each library with `--reference`, as a `.dll` or as the directory that holds it, such as `packages/<id>.<version>/lib/net45`. Without it, code that uses a library type is an unresolved reference, so the scan is partial and findings in that code may be missing. Unresolved references are counted from the compiler errors listed above.

## Security

- `pqc-ready scan` loads projects with MSBuild, which runs the build logic of the scanned solution: `Directory.Build.props` and `Directory.Build.targets`, custom targets, and the build files of its packages.
- Scan only code you would build, or run the scan in a sandbox.
- `--from-sources` does not run MSBuild.
- Output files replace an existing file of the same name and do not follow symbolic links.
- Downloaded reference assemblies are verified against pinned SHA-512 hashes.

## Limits and non-goals

- Static analysis sees what the code constructs, which is what the team can change. It does not see deployed certificates, runtime configuration or native libraries. The tool's certificate, key and config file scan covers the other common case: files in the repository, and the config constructs listed above.
- This is a code-level inventory and CI gate that feeds CBOM consumers, not a full inventory.
- `--signatures` reads the first signer of each signature. It does not read nested (dual) signatures, RFC 3161 timestamp countersignatures or their certificates, certificates in a signature that are not on the signer's chain, strong-name signatures, firmware images or restored NuGet dependencies (unless given as an explicit path). It uses no certificate store, network or trust validation.
- C# and VB.NET are covered; F# is not.
- No classical-weakness rules and no score.
- Out of scope: other languages, runtime or network scanning, binary scanning beyond reading signatures (`--signatures`), automatic code rewriting, F#, Windows CNG and CAPI P/Invoke.
- Known gaps:
  - Bouncy Castle AES is reported only when the engine or cipher name and the key are built in the same method. Bouncy Castle password-based cipher names (`"PBEWITHSHAAND3-KEYTRIPLEDES-CBC"`) and MAC names (`"DESEDEMAC"`) are not read.
  - Ed25519 key files are not parsed; runtime configuration is not seen beyond the config constructs listed above.
  - Generated code (an `<auto-generated/>` header or a `.g.cs` file) is skipped by every rule.
  - The tool scans the Debug configuration only, so code under `#if !DEBUG` is not seen.
  - `new CertificateRequest(..., PublicKey, ...)` is not flagged.
  - Bouncy Castle digest classes (`new Sha256Digest()`) and ML-KEM are not flagged; Bouncy Castle algorithms chosen by name (`SignerUtilities.GetSigner("SHA256withRSA")`) are.
  - A parameter set held in a local (`var a = MLKemAlgorithm.MLKem512; MLKem.GenerateKey(a)`) skips PQC021.
  - WCF `customBinding` security elements (`defaultAlgorithmSuite`) are not read; only `<message algorithmSuite>` on the standard bindings is. A binding that sets no suite in code or config uses a default suite and is not reported.
  - Whether the host OS can run the .NET post-quantum APIs (`MLKem`, `MLDsa`) is not checked; the findings say what the code uses, not what the deployment can replace it with.

## How it compares

[`dotnet-cbom`](https://github.com/systemslibrarian/PostQuantum.CryptographicBillOfMaterials) 1.2.0 is the closest alternative built only for .NET. It mixes classical weaknesses with quantum risk into a 0-100 score, cites NIST IR 8547 as a draft, and emits CycloneDX 1.6 without `algorithmFamily` or curve fields. On `samples/Legacy` it did not report legacy TLS, RSA below 3072, hashes below SHA-384, the P-256 curve or the ML-KEM-512 parameter set; details in [docs/dotnet-cbom-comparison.md](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/dotnet-cbom-comparison.md).

Two multi-language products also read C#. Neither was tested against this tool. The [`sonar-cryptography`](https://github.com/cbomkit/sonar-cryptography) plugin (CBOMkit) needs a SonarQube server and publishes its coverage of `System.Security.Cryptography`. SonarQube 2026.6 has a CBOM and a post-quantum readiness view in beta for C# and VB.NET, as part of SonarQube Advanced Security ([release notes](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/release-notes)).

## Development

- TDD: write the failing analyzer test first (`Microsoft.CodeAnalysis.CSharp.Analyzer.Testing`). One rule per class; the algorithm catalog is data.
- Run the tests: `dotnet test --solution PqcReady.sln` (xunit.v3 on Microsoft.Testing.Platform, selected in `global.json`).
- Contributing: [CONTRIBUTING.md](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/CONTRIBUTING.md). Security reports: [SECURITY.md](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/SECURITY.md).
- License: MIT ([LICENSE](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/LICENSE)).
