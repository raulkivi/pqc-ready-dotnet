# Changelog

Last changed: 2027-01-01 · Source: https://github.com/raulkivi/pqc-ready-dotnet

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0-alpha.5] - 2027-01-01

### Added
- PQC007: DSA is quantum-vulnerable and should be mitigated immediately. Severity error by default and in both profiles. The catalog row `DSA` cites the US Government follow-up joint statement of 2026-12-30.
- PQC008: pairing-based cryptography is quantum-vulnerable and should be mitigated immediately. Severity error by default and in both profiles, so a build that uses a pairing library now fails; lower `dotnet_diagnostic.PQC008.severity` to keep it running. Reported where a type of a known pairing, BLS, BBS, KZG, Groth16 or identity-based encryption library is constructed or called; `docs/rules/PQC008.md` lists the packages. The catalog row `Pairing` cites the US Government follow-up joint statement of 2026-12-30 and carries no NIST IR 8547 dates; the CBOM writes it with primitive `other`.
- PQC015: the deprecated Diffie-Hellman groups of RFC 5114 (IKE groups 22, 23 and 24) are an error in both profiles, because the US Government follow-up joint statement of 2026-12-30 says to mitigate them immediately. Reported from the Bouncy Castle `DHStandardGroups.rfc5114_*` fields and from `new DHParameters` with one of the three primes as a constant. The tool also reports PEM `DH PARAMETERS`, `X9.42 DH PARAMETERS` and Diffie-Hellman keys with one of the primes. The catalog rows `DH-Group-22`, `DH-Group-23` and `DH-Group-24` cite the statement and carry no NIST IR 8547 dates. A build that uses one of these groups now fails; lower `dotnet_diagnostic.PQC015.severity` to keep it running.

### Changed
- **Breaking:** DSA moved from PQC001 (warning) to PQC007 (error), so builds that use DSA now fail by default. Suppressions and severity settings for PQC001 no longer cover DSA, and a baseline that recorded DSA under PQC001 shows it as new. The tool reports a DSA certificate key as PQC007 instead of PQC002.
- The US Government follow-up joint statement on post-quantum cryptography of 2026-12-30 (ODNI, ONCD, NSA, CISA, NIST) is a fifth document that classifications may cite. Its text is in `docs/sources/`, and the README summarizes its algorithm list and its two urgency tiers. The `DSA`, `Pairing`, `DH-Group-22`, `DH-Group-23` and `DH-Group-24` rows cite it; no existing classification changed.
- Docs: the README names all four documents that classifications come from: CNSS Policy 15, NIST IR 8547, the NSA advisory PP-26-4956 and the NSA CNSA 2.0 FAQ. The catalog already cited them; no classification changed. The component and scan sequence diagrams show the user catalog and the baseline.

## [0.1.0-alpha.4] - 2026-12-22

### Added
- PQC022: CNSA-approved algorithms are listed as inventory: AES-256, SHA-384 and SHA-512, from code (including XML, JWT and Bouncy Castle names), `web.config` and signatures. The CBOM and the Markdown report include them under the new classification `cnsa-approved`. They are hidden on the console, in SARIF and in the IDE, and never fail a scan.
- `pqc-ready scan --write-baseline <file>` records the current findings, and `--baseline <file>` leaves them out of the console, SARIF and the exit code, so a build fails only on new ones. The CBOM and the Markdown report still list everything. See "Baseline" in the README.
- User catalog: `pqc-ready.catalog.xml` names the crypto wrappers of your own libraries, and their calls are reported like the built-in APIs. The analyzers read it from `AdditionalFiles`, the tool also from `--catalog <file>`. The Markdown report and the CBOM mark these findings. See `docs/custom-catalog.md`.
- PQC900: a user catalog entry that cannot be used, such as an unknown algorithm or a member that the type does not have.
- PQC010 and PQC013 report a constant key size passed to a helper: `NewKey(1024)` where `NewKey(int bits)` calls `RSA.Create(bits)` or sets `KeySize`. The helper may be in another type or file of the project. A helper that tests or changes the size, or creates the key only in a branch, is not followed. The finding appears in builds and in the tool, not live in the IDE.
- PQC014: DES, Triple DES and RC2 are not in CNSA 1.0 or 2.0. Reported from `DES`, `TripleDES` and `RC2` and their providers, the names `"RC2"`, `"DES"`, `"3DES"` and `"TripleDES"` in `SymmetricAlgorithm.Create` and `CryptoConfig.CreateFromName`, and the Bouncy Castle DES, Triple DES and RC2 engines, key generators, names and OIDs. The tool also reports them from `machineKey` `validation` and `decryption` and from WCF `TripleDes` suites. The catalog rows `DES`, `3DES` and `RC2` cite the CNSA 1.0 AES-256 requirement and carry no NIST IR 8547 dates. Hidden by default, warning under `cnsa2-strict`.
- PQC013 reports Bouncy Castle AES keys below 256 bits: a `KeyParameter` passed to `Init` of an AES engine, mode or named cipher, `ParameterUtilities.CreateKeyParameter("AES", key)`, AES-128 and AES-192 names and OIDs, and the 192-bit default of `GeneratorUtilities.GetKeyGenerator("AES")`. Bouncy Castle 1.x and 2.x are covered.
- PQC011 reports the hash that `Rfc2898DeriveBytes`, `Rfc2898DeriveBytes.Pbkdf2` and `PasswordDeriveBytes` use, including the SHA-1 of overloads that name no hash.
- The tool reports the ASP.NET default hash as PQC011 when `web.config` has a `machineKey` without `validation`, or forms authentication without a `machineKey`.
- PQC011 reports HMAC types by their hash: `HMACSHA1`, `HMACMD5`, `HMACSHA256` and the SHA-3 HMACs, and their names in `HMAC.Create` and `KeyedHashAlgorithm.Create`. PQC014 reports `MACTripleDES`, and PQC005 a run-time name in the two factories.
- The tool reports `membership` `hashAlgorithmType` and forms `credentials` `passwordFormat` in `web.config` as PQC011.
- XML Signature and XML Encryption algorithms are reported by URI, from the `SignedXml` and `EncryptedXml` constants and from strings passed to `EncryptionMethod`, `SignedInfo.SignatureMethod` and `Reference.DigestMethod`: RSA, DSA and ECDSA as PQC001, digests as PQC011, AES-128 and AES-192 as PQC013, DES and Triple DES as PQC014.
- `SecurityAlgorithms` constants of `System.IdentityModel.Tokens` and `Microsoft.IdentityModel.Tokens` are reported, and the same names and URIs as strings in `SigningCredentials`, `EncryptingCredentials` and their `X509` variants: public-key algorithms as PQC001, digests as PQC011, `ES256` as PQC012, AES-128 and AES-192 as PQC013, DES and Triple DES as PQC014.
- `X509SigningCredentials`, `X509EncryptingCredentials` and `EncryptedKeyEncryptingCredentials` created without an algorithm name are reported with the library default: RSA as PQC001, SHA-256 as PQC011 and, for `Microsoft.IdentityModel.Tokens`, AES-128 as PQC013.
- WCF algorithm suites selected in code through the static properties of `SecurityAlgorithmSuite` are reported, as the tool does for `algorithmSuite` in `web.config`: RSA key transport as PQC001, the digest as PQC011, AES-128 and AES-192 as PQC013, Triple DES as PQC014.
- PQC011 reports the hash passed to `IncrementalHash.CreateHash` and `CreateHMAC`; a run-time name there is a PQC005 finding.
- A factory passed as a delegate (`Func<HashAlgorithm> f = MD5.Create`) is reported like the call.
- PQC005 reports `GeneratorUtilities.GetKeyGenerator` and `WrapperUtilities.GetWrapper` with a name that is not a constant.
- PQC005 reports `SymmetricAlgorithm.Create(name)` with a name that is not a constant.
- PQC011 reports `FormsAuthentication.HashPasswordForStoringInConfigFile` with the format `"MD5"`, `"SHA1"` or `"SHA256"`; a format that is not a constant is a PQC005 finding.
- Bouncy Castle algorithms chosen by name are reported: a constant name in `SignerUtilities.GetSigner` or `InitSigner`, `DigestUtilities.GetDigest` or `CalculateDigest`, `CipherUtilities.GetCipher`, `GeneratorUtilities.GetKeyPairGenerator` or `AgreementUtilities.GetBasicAgreement` gets the PQC001, PQC003 or PQC011 the typed API gives, and a signer name such as `"SHA256withRSA"` gets both PQC001 and PQC011; a name that is not a compile-time constant gets PQC005.
- PQC001 reports Bouncy Castle `ECMqvBasicAgreement` as ECDH, as it does `ECDHBasicAgreement` and `ECDHCBasicAgreement`.
- PQC006: X25519 and X448 key agreement (NSec `KeyAgreementAlgorithm.X25519` and `X25519`, Bouncy Castle `X25519Agreement`, `X448Agreement`, `X25519KeyPairGenerator`, `X448KeyPairGenerator`, `Chaos.NaCl` `MontgomeryCurve25519`) is quantum-vulnerable and not in CNSA 1.0 or 2.0. The catalog rows `X25519` and `X448` cite the CNSA 1.0 ECDH P-384 requirement and carry no NIST IR 8547 dates; PQC001 and PQC012 do not report them.

### Fixed
- PQC013 reports `RijndaelManaged` and `Rijndael` with a key below 256 bits as AES, as it does for `Aes`: through `KeySize`, `Key`, `CreateEncryptor`, `CreateDecryptor` and `SetKey`.
- PQC013 reports a 16- or 24-byte AES key passed to `CreateEncryptor`, `CreateDecryptor` or `SetKey`, as it does for the `Key` setter.
- PQC011 reports a hash named by a constant string in the `RSACryptoServiceProvider` and `DSACryptoServiceProvider` overloads `SignData`, `VerifyData`, `SignHash` and `VerifyHash` (`rsa.SignData(data, "SHA1")`), and through `CryptoConfig.MapNameToOID("SHA1")`. A name that is not a constant there is a PQC005 finding.
- PQC010 reports a size-less `RSA.Create()` on .NET Framework with its real default of 1024 bits instead of 2048, in the message and in `pqc.keySizeBits` of the CBOM; on .NET Core and later it stays 2048.
- The file and source scans skip only real links (symlinks and junctions), not every reparse point, so a repository in a OneDrive or other cloud-synced folder is scanned. A scan that skipped links prints one line on stderr, `Skipped N linked entries.`; stdout and the reports are unchanged.

## [0.1.0-alpha.3] - 2026-12-07

### Changed
- First release published to nuget.org. The packages match 0.1.0-alpha.2; only the release workflow changed: Trusted Publishing instead of an API key, and only a `v*` tag publishes.

## [0.1.0-alpha.2] - 2026-12-07

### Fixed
- A config file over 8 MiB, the cap certificate and key files already have, is not parsed: it is a `config file larger than 8 MiB, skipped` warning on stderr and gives no findings.
- The coverage line on the console and in stderr warnings says `1 project analyzed` and `1 unresolved reference` for a count of one, not `1 projects` or `1 references`.
- PQC012 no longer reports P-192 or P-224 for a key size of 192 or 224; the EC constructors and `KeySize` setters accept only 256, 384 and 521.
- PQC012 no longer reports a `KeySize` assignment on a local that a later `GenerateKey`, `ImportParameters` or `KeySize` assignment on the same local replaces.

## [0.1.0-alpha.1] - 2026-12-07

### Added
- `--signatures [<path>]` on `scan` reads Authenticode signatures of `.dll` and `.exe` files and the signatures of `.nupkg` files. The signer and chain certificates get PQC002, PQC010, PQC012 and PQC011 as certificate files do, and the signature digest gets PQC011. Without a path it reads each project's own assembly and packages under `bin/`. Nested signatures, timestamp countersignatures, strong-name signatures and restored dependencies are not read.
- Config file scan: `web.config`, `app.config`, `*.exe.config` and `*.dll.config` are read for `machineKey validation` (PQC011), WCF `algorithmSuite` (PQC001, PQC011, PQC013), `AppContextSwitchOverrides` TLS switches and `httpRuntime targetFramework` below 4.7 (PQC004). Findings carry the file and element line in every output, and a malformed file is a warning on stderr.
- VB.NET support: every rule analyzes Visual Basic, `pqc-ready scan` accepts `.vbproj` and analyzes Visual Basic projects in a solution, and the analyzer package ships under `analyzers/dotnet` so Visual Basic projects load it.
- Scan coverage in every output: a `## Coverage` table in `pqc-ready.md`, a `Coverage:` line and a `Scan is partial` notice on the console, and `pqc-ready:coverage:*` entries in the CBOM `metadata.properties`. Projects in an unsupported language are listed as skipped instead of silently dropped, and projects with unresolved references (CS0246, CS0234, CS0012, CS0400 and CS0103 in C#, BC30002, BC30451, BC30456 and BC30652 in Visual Basic, or a missing metadata reference file) are counted. stderr warns about each skipped project and each project with unresolved references.
- `--fail-on-partial` exits with 2 when coverage is partial. Exit code 2 now reads "the scan is incomplete".
- A constant algorithm name now gives the finding the typed API gives: `CryptoConfig.CreateFromName("RSA")`, `AsymmetricAlgorithm.Create("RSA")`, `HashAlgorithm.Create("SHA1")` and `new HashAlgorithmName("SHA256")` in a signature or `CertificateRequest` call. Names, type full names and OIDs of RSA, DSA, ECDSA, ECDH, MD5, SHA-1 and SHA-2 resolve to PQC001 or PQC011 with the same message.
- PQC005 (info; warning in `cnsa2-strict`) flags those factories when the name is not a compile-time constant. The scan lists it in SARIF and in the Markdown section "Algorithms chosen at run time"; it is not a CBOM component.
- `pqc-ready scan <directory> --from-sources` scans old-style .NET Framework projects that the SDK's MSBuild cannot load. It compiles the directory's `*.cs` and `*.vb` files against the `Microsoft.NETFramework.ReferenceAssemblies` package of `--framework` (`net462`, `net472`, `net48` or `net481`; default `net48`). The package comes from the NuGet global packages folder, else the installed .NET Framework targeting pack on Windows, else the tool's cache, else a download from nuget.org. `--reference` adds a `.dll` or a directory of them for third-party libraries. When the reference assemblies are not available, the scan exits with 2.
- `pqc-ready scan --files-root <dir>` sets the directory whose certificate and key files are scanned.
- The file scan reports PQC011 for certificates signed with a digest below SHA-384, such as `SHA256withECDSA`.
- SARIF declares `originalUriBaseIds` `%SRCROOT%` (the git root), and result locations use `uriBaseId: "%SRCROOT%"`.
- `pqc-ready catalog [<algorithm>]` prints the catalog row, policy citation and findings for an algorithm and its parameters (`--key-size`, `--curve`, `--hash-bits`, `--parameter-set`, `--tls`); `--format json` for scripts and AI agents.
- Agent Skill `skills/pqc-ready`: when and how to run the tool, how to read CBOM and SARIF output, and the fix per rule. Install by copying or symlinking the folder into `.claude/skills/` or `~/.claude/skills/` (Claude Code) or `.github/skills/` (GitHub Copilot).
- SARIF output validated against the SARIF 2.1.0 schema.
- PqcReady.Tool (`pqc-ready scan`): MSBuildWorkspace scan with the PQC analyzers, certificate and key file scan, CycloneDX 1.7 CBOM (`--cbom-version 1.6`), Markdown summary, SARIF, `--fail-on` exit codes.
- Severity profiles `quantum-vulnerable` (default) and `cnsa2-strict`, selected with the `PqcReadyProfile` MSBuild property.
- PqcReady.Core: algorithm catalog with NIST IR 8547 final dates and CNSA 1.0/2.0 parameter rules, and a classifier shared by the analyzer and the tool.
- PQC001–PQC004: quantum-vulnerable asymmetric algorithms (BCL and Bouncy Castle), certificate requests with quantum-vulnerable keys, EdDSA (NSec, Bouncy Castle, Chaos.NaCl), legacy TLS protocol versions.
- PQC010–PQC013: RSA below 3072, hash below SHA-384, curves other than P-384/P-521, AES below 256 (CNSA 1.0 and 2.0 parameter rules with constant propagation).
- PQC020–PQC021: post-quantum algorithm inventory and parameter sets below ML-KEM-1024 / ML-DSA-87.
- Diagnostics carry structured properties (algorithm, parameters, classification, citation, dates) that the tool and SARIF consumers can read.

### Changed
- Catalog citations name the NSA advisory's numbered action headings ("Action 1: Inventory where cryptography is currently used", "Action 2: Move TLS services to TLS 1.3 with approved crypto profiles") instead of "Action 1 inventory list" and "Immediate actions". The SLH-DSA PQC021 citation is the CNSA 2.0 FAQ answer that names SLH-DSA. `docs/rules/PQC004.md` describes the advisory's TLS 1.2 fallback. Messages and severities are unchanged.
- Docs: the NSA advisory PP-26-4956 and the CNSA 2.0 FAQ v2.2 are in `docs/sources/` with extracted text, and the catalog rows that cite them are checked against the PDFs. `docs/rules/PQC011.md` and the README say CNSA 2.0 allows SHA3-384 and SHA3-512 only for internal hardware integrity checks, and the advisory's inventory list is quoted in full. The catalog and severities are unchanged.
- Docs: the README covers the Anthropic and OpenAI joint statement of 2026-12-05, which names no algorithm, and links the Anthropic lattice papers. The CIRG statement is dated 2026-11-30 in the README and `docs/rules/PQC021.md`, and the parameter-set recommendation is attributed to CIRG only.
- Docs: `docs/rules/PQC012.md` and the README describe Chrome's planned block of TLS certificate chains with ECDSA P-256 CA keys from 2027-03-15. The catalog and severities are unchanged.
- Composite ML-DSA keys (`CompositeMLDsaAlgorithm`) are inventoried (PQC020) with both parts in the parameter set, for example `ML-DSA-65+RSA4096-PSS`. The ML-DSA part gets PQC021 below ML-DSA-87, and the RSA, ECDSA or EdDSA part gets PQC001, PQC003, PQC010 or PQC012 at the argument.
- PQC012 reports an `ECParameters` curve at the `Create` or `ImportParameters` call that consumes it, with that call's algorithm. An `ECParameters` that no call in the method consumes is no longer reported.
- CBOM: `nistQuantumSecurityLevel` for AES, SHA-1, SHA-2 and SHA-3, and `classicalSecurityLevel` for the ML-KEM, ML-DSA and SLH-DSA parameter sets (NIST IR 8547 Tables 3, 5, 6 and 8) and for DH and DSA moduli.
- The key and certificate file scan names every brainpool curve (P160 to P512, r1 and t1), and the CBOM gives each its CycloneDX registry name.
- CBOM `properties[]` uses one indexed group per finding (`pqc:finding.<n>.ruleId`, `.classification`, `.citation`, `.deprecatedAfter`, `.disallowedAfter`), numbered from 1 in rule-id order, instead of repeated `pqc:ruleId`, `pqc:classification` and `pqc:citation` names paired by position.
- The certificate and key file scan covers the directory of the scanned solution or project instead of the whole git work tree.
- The CycloneDX 1.7 CBOM no longer emits the deprecated `signatureAlgorithmRef`, `subjectPublicKeyRef` and `algorithmRef`; `relatedCryptographicAssets` links the algorithms. `--cbom-version 1.6` keeps them.
- `Deterministic` and `ContinuousIntegrationBuild` (on GitHub Actions) apply to every project, including the `pqc-ready` tool package.
- PQC001 and PQC002 record the key size or curve when it is constant; the CBOM merges only occurrences at the same location.
- Test projects run on xunit.v3 with Microsoft.Testing.Platform (`dotnet test --solution PqcReady.sln`); the tool hosts Roslyn 5.12 while the analyzer stays on 4.8.

### Fixed
- A solution with a project type MSBuildWorkspace has no language for (`.dcproj`, `.sqlproj`, `.shproj`, `.vcxproj`, `.esproj`) lists that project as skipped (`project type not supported: <extension>`) instead of failing the scan with exit 2; `--fail-on-partial` still exits 2.
- A timed-out reference assembly download no longer escapes as an unhandled exception with exit 1: `--from-sources` exits 2 (reference assemblies not available), and any other timeout is an internal error with exit 4. Only a cancellation the caller requested is passed through.
- A finding suppressed in source (`#pragma warning disable`, `[SuppressMessage]`) never counts toward the exit code with `--include-hidden`, and its SARIF result carries `suppressions: [{ "kind": "inSource" }]` so GitHub code scanning opens no alert.
- SARIF `artifactLocation.uri` percent-encodes each path segment (`C#`, spaces, `%`, non-ASCII), and a path outside the repository has no `uriBaseId`.
- The repository root is found by walking up to a `.git` directory or file instead of running `git`, which fails with `dubious ownership` in container CI. Without a repository, `scan` warns on stderr that paths are relative to the scanned directory.
- An unreadable source file (mode 000, locked) no longer aborts a `--from-sources` scan with exit 4: the file is skipped with a `warning: <path>: unreadable source file, skipped`.
- `pqc-ready scan` replaces an existing `pqc-ready.md`, `pqc-ready.cbom.json` or `pqc-ready.sarif` instead of writing through it, so a symbolic link with that name in the output folder no longer gets its target overwritten.
- A `.signature.p7s` entry over 1 MiB in a `.nupkg` read by `--signatures` is reported as unreadable instead of being decompressed into memory.
- `--from-sources` checks a downloaded reference-assembly package against its pinned nuget.org SHA-512 and stops reading it at 64 MiB; a package that fails either check is not available and the scan exits with 2.
- `--from-sources` no longer caches downloaded reference assemblies in the shared temp directory when there is no per-user data folder; the download is skipped and the scan exits with 2.
- Text from the scanned repository (file names, certificate subjects, coverage notes, load failures) no longer breaks a row of `pqc-ready.md` or sends control characters to the terminal, stderr included: control characters, Unicode line separators and bidirectional controls become spaces, and Markdown escapes `\`, `|`, backticks, `<`, `[` and `]`.
- `--signatures` discovery reads a project file without processing its DTD, so an entity cannot set the assembly name or expand into a large document.
- A `.pfx` or `.p12` file that is not PKCS#12, is truncated, or holds a certificate that cannot be decoded is reported as unreadable instead of password-protected.
- A certificate or key file over 8 MiB is reported as `unreadable: larger than 8 MiB` instead of being read into memory.
- `pqc-ready scan` keeps a rule that the project turned off (`severity = none` in `.editorconfig` or a `.globalconfig`, or `NoWarn`) as a hidden finding, so its assets stay in the CBOM and the Markdown summary.
- The `PqcReady.Tool` package carries its author and the README.
- The certificate, key and config file scan skips a directory deleted while it runs instead of ending with an internal error.
- The Markdown certificate table lists, per certificate, only the rules of its own key and signature hash; a PEM bundle or signed file with several certificates no longer shows every certificate's rules on each row.
- CBOM certificate and key components carry only findings of their own origin, so a key or signature digest at the same file and algorithm no longer adds its rules to a certificate component.
- PQC013 reads the `AesGcm` and `AesCcm` key by parameter name, so `new AesGcm(tagSizeInBytes: 16, key: new byte[16])` is reported.
- PQC013 reports `aes.Key = new byte[16]` and `stackalloc byte[16]` keys.
- `ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256 })` no longer reports PQC012 'ECDSA' or adds a phantom ECDSA-P-256 asset to the CBOM.
- A certificate key held in a local that `??=`, a deconstruction or an `out`/`ref` argument overwrites no longer gets its first key size in PQC002.
- RSA algorithm components no longer claim `algorithmFamily: RSASSA-PKCS1`, which mislabeled OAEP and PSS use; PKCS#1 v1.5 certificate signatures keep it.
- SARIF `rules[].shortDescription` is the rule title instead of the classification, so PQC001 and PQC002 are distinguishable.
- PQC004 no longer reports a protocol version that the code removes (`&= ~SecurityProtocolType.Tls`, `And Not`) or tests on a negotiated protocol with `&` or `HasFlag`.
- A local initialized with itself (`byte[] key = key;`, `Dim key As Byte() = key`) or two locals initialized with each other no longer overflow the stack, which ended the compiler or IDE process.
- Visual Basic locals are followed as C# locals are: `Dim rsa As New RSACryptoServiceProvider()` gets the PQC010 type default, a key or `ECParameters` held in a local gets PQC013 or PQC012, and PQC002 records the key size of a local key.
- PQC013 reads the Visual Basic array `New Byte(15) {}` as 16 bytes (a 128-bit key) instead of 0 bytes.
- PQC012 follows a curve held in a local (`var curve = ECCurve.NamedCurves.nistP256; ECDsa.Create(curve)`), unless the local is assigned again.
- PQC012 reports the P-256 key of `new ECDsaCng(256)`, `new ECDsaOpenSsl(256)`, `new ECDiffieHellmanCng(256)`, `new ECDiffieHellmanOpenSsl(256)` and of `KeySize = 256` on an `ECDsa` or `ECDiffieHellman`; PQC001 records the curve of those constructors.
- `CompositeMLDsa.IsAlgorithmSupported(...)` creates no key, so it no longer reports PQC020 on the call or PQC001, PQC003, PQC010, PQC012 or PQC021 on its argument.
- PQC011 covers `TrySignData` and `TrySignHash` with a `HashAlgorithmName`, as it covers `SignData` and `SignHash`.
- PQC011 and PQC013 have the category `PqcReady.NotCnsa1`, matching their not CNSA 1.0 classification, so `dotnet_analyzer_diagnostic.category-PqcReady.NotCnsa1.severity` reaches them. `docs/rules/README.md` lists the rules of each category.
- Docs: the PQC001 page quotes the real DSA message, the PQC002 and PQC003 titles match the diagnostics, and the PQC010 page says that `RSA.Create()` on .NET Framework may create a key smaller than the 2048-bit type default shown.
- PQC011 reports SHA-1 and MD5 (catalog MD5 row; both below the CNSA 1.0 SHA-384 minimum).
- DSA no longer quotes NIST IR 8547 dates; PQC001 and PQC003 messages take the dates from the catalog row.
- PQC011 reports every SHA-3 output as not CNSA 2.0, which approves only the FIPS 180-4 SHA-384 and SHA-512 as general-purpose hashes.
- AES below 256 bits and SHA-2 below 384 bits are classified not CNSA 1.0, citing CNSS Policy 15.
- PQC012 message names the NSA advisory's P-384/P-521 list and that CNSA 1.0 names P-384 only.
- `SslProtocols.Default` is reported as SSL 3.0 and TLS 1.0, not TLS 1.2.
- PQC004 skips comparisons, `is` patterns and `switch` labels on a protocol value.
- PQC011 documentation states that every direct hash use is flagged.
- PQC021 is a suggestion in the default profile; the ML-KEM message notes the NIST IR 8547 ML-KEM-768 default.
- SLH-DSA parameter sets use FIPS 205 names and PQC021 reports SLH-DSA as not listed in CNSA 2.0.
- PQC012 sees `GenerateKey(ECCurve)` on an `ECDsa` or `ECDiffieHellman` instance.
- PQC010 reports the documented default key size of `RSA.Create()`, `RSACng()`, `RSAOpenSsl()` (2048) and `RSACryptoServiceProvider()` (1024).
- PQC002 reports a certificate request once, at its constructor.
- The NSA advisory keeps its PDF date (2026-12-01); the sources list gives the press release date (2026-12-02).

[Unreleased]: https://github.com/raulkivi/pqc-ready-dotnet/compare/v0.1.0-alpha.5...HEAD
[0.1.0-alpha.5]: https://github.com/raulkivi/pqc-ready-dotnet/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/raulkivi/pqc-ready-dotnet/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/raulkivi/pqc-ready-dotnet/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/raulkivi/pqc-ready-dotnet/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/raulkivi/pqc-ready-dotnet/releases/tag/v0.1.0-alpha.1
