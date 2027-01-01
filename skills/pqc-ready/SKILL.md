---
name: pqc-ready
description: Inventories cryptography in .NET code, writes a CycloneDX cryptographic bill of materials (CBOM) and checks algorithms against CNSA 2.0, CNSA 1.0 and NIST IR 8547 with the pqc-ready tool and its PQC001-PQC021 diagnostics. Use it when asked whether a .NET solution is post-quantum (PQC) ready, to find quantum-vulnerable cryptography, to produce a CBOM, to fix a PQC0xx warning, for a .NET cryptography inventory, whether an RSA or ECDSA/ECDH key size or curve, hash, AES key or ML-KEM/ML-DSA parameter set is approved under CNSA 1.0 or CNSA 2.0, or about legacy TLS versus TLS 1.3.
---

# pqc-ready

## When to use

- Asked whether a .NET solution is PQC-ready.
- Asked to inventory the cryptography a .NET solution uses.
- Asked to produce a CBOM (cryptographic bill of materials).
- Asked to fix a PQC0xx diagnostic.
- Asked whether an algorithm, key size or curve is approved under CNSA 1.0 or CNSA 2.0.

## Install

```sh
dotnet tool install -g PqcReady.Tool --prerelease
```

Requires the .NET 10 SDK. `--prerelease` is needed until version 0.1.0. The Roslyn analyzer package `PqcReady.Analyzers` gives the same rules inside `dotnet build`.

## Scan

```sh
pqc-ready scan <path.sln|.slnx|.csproj|.vbproj> --output <dir> --sarif --include-hidden --fail-on none
```

- Outputs in `<dir>`: `pqc-ready.cbom.json` (CycloneDX 1.7; `--cbom-version 1.6` drops the 1.7-only fields), `pqc-ready.md`, and `pqc-ready.sarif` with `--sarif`.
- The scan loads the projects with MSBuild, so the solution must restore and build. For an old-style .NET Framework project that the SDK cannot load, scan the directory instead: `pqc-ready scan <dir> --from-sources --framework net48 [--reference <packages/.../lib/net45>]`.
- `--fail-on none` never fails; use it when you only want the inventory. The default fails on `quantum-vulnerable`.
- `--fail-on` also accepts `legacy-tls`, `not-cnsa1` and `not-cnsa2`.
- `--catalog <file>` (repeatable) names the crypto wrappers of the user's own libraries, which the rules cannot see through: `<pqcReadyCatalog version="1"><api type="Acme.Keys" method="NewRsa" algorithm="RSA" keyBits="bits" /></pqcReadyCatalog>` in a file named `pqc-ready.catalog.xml`. Format: https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/custom-catalog.md.
- `--write-baseline <file>` records the current findings; `--baseline <file>` then leaves them out of the console, SARIF and the exit code, so CI fails only on new ones. The CBOM and Markdown keep them. Entries count by rule, algorithm and file, not by line.
- `--signatures [<path>]` (off by default) reads Authenticode and NuGet package signatures: the file or directory at `<path>`, or without a path each project's own assembly and `bin/` packages.
- `--include-hidden` shows the hidden-severity findings (PQC011, PQC013, PQC014, PQC020, PQC022) and suppressed findings on the console and in SARIF. Hidden-severity findings count toward `--fail-on` only with `--include-hidden`; findings suppressed in source never count, and with `--include-hidden` they appear on the console and in SARIF marked as suppressed. The CBOM and Markdown always include every finding.
- `--fail-on-partial` exits 2 when a project was skipped or references did not resolve; `pqc-ready.md` has a `## Coverage` section.
- Paths outside the repository root appear as `<external>/<file name>`.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on`. |
| 1 | Findings at or above `--fail-on`. |
| 2 | The scan is incomplete: a project failed to load, the `--from-sources` reference assemblies are not available, or `--fail-on-partial` is set and coverage is partial. |
| 3 | Usage error, such as a missing file or an unknown option value. |
| 4 | Internal error; one line `pqc-ready: internal error: <message>` on stderr. |

## Read the results

- CBOM: components of type `cryptographic-asset`. Their `properties` carry one group per finding, numbered from 1 in rule-id order: `pqc:finding.<n>.ruleId`, `pqc:finding.<n>.classification`, `pqc:finding.<n>.citation`, and `pqc:finding.<n>.deprecatedAfter` and `pqc:finding.<n>.disallowedAfter` when the algorithm has dates. `pqc:finding.<n>.source` is `user-catalog` when an occurrence comes from a user catalog. Pair values by `<n>`. `pqc:status` appears only when the asset could not be classified: an unreadable or password-protected certificate or key file, or a diagnostic without structured properties. `evidence.occurrences[]` gives file and line.
- SARIF: `ruleId` is the PQC0xx id; `rules[].shortDescription` is the rule title. URIs are relative to `%SRCROOT%`, the git root.
- For a human report, prefer `pqc-ready.md`.

Classification ids:

| Id | Meaning |
|---|---|
| `quantum-vulnerable` | Quantum-vulnerable asymmetric algorithm, certificate key, EdDSA, DSA, X25519, X448, deprecated Diffie-Hellman group or pairing-based cryptography. |
| `legacy-tls` | Legacy TLS protocol version. |
| `not-cnsa1` | Not CNSA 1.0. |
| `not-cnsa2` | Not CNSA 2.0. |
| `pqc-below-cnsa2` | Post-quantum, below the CNSA 2.0 parameter set. |
| `pqc-inventory` | Post-quantum algorithm present; an inventory entry, not a problem. |
| `cnsa-approved` | AES-256, SHA-384 or SHA-512 present; an inventory entry, not a problem. |

## Look up the policy without a scan

```sh
pqc-ready catalog
pqc-ready catalog <algorithm> [--key-size N] [--curve NAME] [--hash-bits N] [--parameter-set NAME] [--tls VERSION] --format json
```

- `pqc-ready catalog` lists every catalog row.
- Algorithm names are the catalog names: RSA, ECDSA, EdDSA, DSA, DH, Pairing, DH-Group-22, DH-Group-23, DH-Group-24, ECDH, X25519, X448, RSA-KeyTransport, AES, DES, 3DES, RC2, SHA-2, SHA-3, SHA-1, MD5, ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, TLS.
- An unknown algorithm exits 3.

Examples:

```sh
pqc-ready catalog RSA --key-size 2048 --format json   # returns PQC001 and PQC010 findings
pqc-ready catalog ECDSA --curve P-256
pqc-ready catalog ML-KEM --parameter-set ML-KEM-768
```

JSON shape; absent values are omitted:

```json
{"tool":{"name":"","version":""},"query":{},
 "entries":[{"algorithm":"","family":"","primitive":"","classification":"","citation":"",
  "deprecatedAfter":2030,"disallowedAfter":2035,
  "parameterRule":{"requirement":"","whenViolated":"","citation":""},
  "findings":[{"ruleId":"","classification":"","message":"","citation":""}]}]}
```

## Remediation

Each rule page has the full finding, classification and limits.

| Rule | Flags | Classification | Fix | Page |
|---|---|---|---|---|
| PQC001 | Quantum-vulnerable asymmetric algorithm (RSA, ECDsa, ECDiffieHellman, Bouncy Castle RSA and EC generators). | `quantum-vulnerable` | Signatures: `MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)`. Key establishment: `MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)`. Where PQC is impractical today, use the CNSA 1.0 interim: RSA 3072 bits or more, P-384, SHA-384. The interim is still deprecated after 2030. | [PQC001](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC001.md) |
| PQC002 | Certificate request over an RSA or ECDSA key. | `quantum-vulnerable` | Pass an `MLDsa` key: `new CertificateRequest("CN=service", key)`. If the CA does not issue ML-DSA certificates, use RSA 3072 bits or more, or P-384, signed with SHA-384; still deprecated after 2030. | [PQC002](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC002.md) |
| PQC003 | EdDSA (Ed25519, Ed448) through NSec, Bouncy Castle or `Chaos.NaCl`. | `quantum-vulnerable` | Use ML-DSA (`MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)`). There is no CNSA 1.0 EdDSA interim; where ML-DSA is impractical today, use ECDSA with P-384 and SHA-384 and plan the ML-DSA migration before 2030. | [PQC003](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC003.md) |
| PQC004 | Explicit legacy `SslProtocols` (`Tls`, `Tls11`, `Tls12`, `Ssl3`, `Default`). | `legacy-tls` | Remove the explicit setting, or require `SslProtocols.Tls13`. `SslProtocols.None` lets the operating system choose. | [PQC004](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC004.md) |
| PQC005 | Algorithm picked by a name that is not a compile-time constant (`CryptoConfig.CreateFromName(name)`, `AsymmetricAlgorithm.Create(name)`, `SymmetricAlgorithm.Create(name)`, `HashAlgorithm.Create(name)`, `new HashAlgorithmName(name)` in a signature call, Bouncy Castle `SignerUtilities.GetSigner(name)` and the other `Org.BouncyCastle.Security` name factories). Constant names are classified by PQC001, PQC003, PQC011 and PQC014. | none (not a CBOM component) | Use a constant name or the typed API so the other rules can classify it; check a configured name against an allow-list. | [PQC005](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC005.md) |
| PQC006 | X25519 and X448 key agreement through NSec, Bouncy Castle or `Chaos.NaCl`. No NIST IR 8547 transition date applies. | `quantum-vulnerable` | Use ML-KEM (`MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)`). Where ML-KEM is impractical today, use ECDH on P-384 (`ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384)`), the CNSA 1.0 interim, deprecated after 2030. | [PQC006](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC006.md) |
| PQC007 | DSA: `DSA.Create`, the DSA providers, Bouncy Castle DSA, XML `dsa-sha1` and DSA certificate keys. Severity error by default; mitigate immediately (USG joint statement of 2026-12-30). | `quantum-vulnerable` | Use ML-DSA (`MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)`). Where ML-DSA is impractical today, use ECDSA with P-384 and SHA-384, deprecated after 2030. | [PQC007](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC007.md) |
| PQC008 | Pairing-based cryptography (BLS, BBS, KZG, Groth16, identity-based encryption) through third-party .NET libraries such as `Ckzg.Bindings`, `Nethermind.Crypto.Bls` and `Neo.Cryptography.BLS12_381`. An error by default: the US Government joint statement of 2026-12-30 says to mitigate it immediately. | `quantum-vulnerable` | No drop-in post-quantum replacement. Plain signatures: ML-DSA (`MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)`). Aggregation, BBS, KZG, Groth16 and identity-based encryption need a redesign. | [PQC008](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC008.md) |
| PQC010 | RSA key size below 3072 bits. | `not-cnsa1` | `RSA.Create(3072)`. 3072-bit RSA is the CNSA 1.0 interim only, deprecated after 2030; the destination is ML-DSA or ML-KEM. | [PQC010](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC010.md) |
| PQC011 | Hash below SHA-384, in code (including HMAC and password-based key derivation), `web.config` or a certificate signature (SHA-1, MD5, SHA-2 below 384 bits are `not-cnsa1`; every SHA-3 use is `not-cnsa2`). | `not-cnsa1` or `not-cnsa2` | `SHA384.HashData(data)`; pass `HashAlgorithmName.SHA384` to signatures and certificate requests. | [PQC011](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC011.md) |
| PQC012 | ECC curve other than P-384 or P-521 (ECDSA and ECDH). | `not-cnsa1` | `ECDsa.Create(ECCurve.NamedCurves.nistP384)`. P-384 is the CNSA 1.0 interim, deprecated after 2030; migrate to ML-DSA or ML-KEM. | [PQC012](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC012.md) |
| PQC013 | AES key below 256 bits, through .NET or Bouncy Castle. | `not-cnsa1` | `aes.KeySize = 256`; for `AesGcm` and `AesCcm` use a 32-byte key (`RandomNumberGenerator.GetBytes(32)`). | [PQC013](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md) |
| PQC014 | DES, Triple DES or RC2, in code or in `web.config` (`machineKey`, WCF `algorithmSuite`). | `not-cnsa1` | `Aes.Create()` with `aes.KeySize = 256`; existing data must be decrypted and encrypted again. | [PQC014](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC014.md) |
| PQC015 | The RFC 5114 Diffie-Hellman groups (IKE groups 22, 23 and 24): Bouncy Castle `DHStandardGroups.rfc5114_*`, `new DHParameters` with one of their primes as a constant, or PEM DH parameters and keys. An error by default: the US Government joint statement of 2026-12-30 says to mitigate them immediately. | `quantum-vulnerable` | Use ML-KEM (`MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)`). Where ML-KEM is impractical today, use ECDH on P-384, or a finite-field group of 3072 bits or more such as `ffdhe3072` (RFC 7919). | [PQC015](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC015.md) |
| PQC020 | Post-quantum algorithm present (`MLDsa`, `MLKem`, `SlhDsa`, `CompositeMLDsa`). | `pqc-inventory` | No fix; this is an inventory entry. The CBOM lists it regardless of severity. | [PQC020](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC020.md) |
| PQC021 | ML-DSA or ML-KEM parameter set below the CNSA 2.0 set (`MLDsa44`, `MLDsa65`, `MLKem512`, `MLKem768`), and every SLH-DSA parameter set. | `pqc-below-cnsa2` or `not-cnsa2` | `MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)` and `MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)`. | [PQC021](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC021.md) |
| PQC022 | CNSA-approved algorithm present (AES-256, SHA-384, SHA-512). | `cnsa-approved` | No fix; this is an inventory entry. The CBOM lists it regardless of severity. | [PQC022](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC022.md) |
| PQC900 | A line of a user catalog (`pqc-ready.catalog.xml`) that cannot match: invalid XML, an unknown algorithm, or a member that the type does not have. | none | Correct the entry. The tool prints it as a warning, not as a finding. | [PQC900](https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC900.md) |

To tune or suppress a rule, set `dotnet_diagnostic.PQCxxx.severity` in `.editorconfig`, or use `#pragma warning disable PQCxxx` at one site. A rule turned off this way stays in the CBOM and `pqc-ready.md` as a hidden finding.

## Limits

- Static analysis sees what the code constructs. It does not see deployed certificates, runtime configuration, negotiation or native libraries; the tool scans certificate and key files under the project directory, or under `--files-root <dir>`. With `--signatures`, it also reads the Authenticode and NuGet package signatures of the scanned assemblies and packages, but not nested signatures, timestamp countersignatures, strong-name signatures or restored dependencies.
- It is a code-level inventory and CI gate that feeds CBOM consumers, not a full inventory.
