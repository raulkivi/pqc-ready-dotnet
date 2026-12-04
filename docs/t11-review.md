# T11a review

Last changed: 2026-12-04 · Source: https://github.com/raulkivi/pqc-ready-dotnet

Scope: analyzers and catalog, tool outputs, README and rule docs, public-repo hygiene, design. Evidence comes from a throwaway consumer project with every PQC rule raised to warning (`dotnet build`, SDK 10.0.115, BouncyCastle.Cryptography 2.7.0) and from `pqc-ready scan` runs on `samples/Legacy`, `samples/Cnsa2`, the probe project, a repo whose path contains spaces, and a project with a broken reference.

## Status 2026-12-04

- Blockers and "Should fix before publish": done 2026-12-03, except item 18 (catalog rows against the NSA CSA and the CNSA 2.0 FAQ PDFs), which waits for the two files in `docs/sources/`; `media.defense.gov` refuses automated downloads.
- "Later" and "Design": done 2026-12-04. The CBOM `properties[]` are indexed per finding, 1.7 output drops the deprecated refs, RSA keys carry no `algorithmFamily`, SARIF uses rule titles and `%SRCROOT%`, certificate signatures get PQC011, the file scan is scoped to the project directory with `--files-root`, every project builds deterministically; the analyzers share one API data catalog, one per-compilation type lookup, one local-value helper and one argument helper, curve and security-level data live in `PqcReady.Core`, rule ids are a catalog column, and the PQC012, PQC013 and composite ML-DSA gaps are closed. `AnalyzerReleases.Shipped.md` is empty until 0.1.0.

## Blockers

1. **SHA-1 and MD5 are never reported, while SHA-256 is.** `src/PqcReady.Core/CatalogData.cs:17` gives SHA-1 a row with no classification and no parameter rule, and MD5 has no row. `ConstantValues.cs:40-41` maps both, but `FindingLookup.For(..., "PQC011")` returns null. Observed: `rsa.SignData(d, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)`, `HashAlgorithmName.MD5` in `SignData`, `SHA1.Create()`, `new SHA1Managed()` and `MD5.HashData(...)` produce no diagnostic and no CBOM entry, even with `--include-hidden`. `rsa.SignData(d, HashAlgorithmName.SHA256, ...)` does warn. `docs/rules/PQC011.md:7` says `SHA1` and `MD5` are flagged. Why it matters: a rule titled "Hash below SHA-384" that passes the weakest hashes is the first false negative a user finds, and it makes the CBOM look cleaner than the code. Fix: add a `MinimumHash(384, NotCnsa2, ...)` rule for SHA-1 and an MD5 row with the same rule, so the finding depends on output bits and not on the row.

2. **DSA is attributed to NIST IR 8547 dates that the IR does not give.** `CatalogData.cs:10` gives DSA `2030, 2035` and cites the NSA CSA. Every PQC001 message (`Messages.cs:8`) says "NIST IR 8547: deprecated after 2030, disallowed after 2035". Observed: `DSA.Create(1024)` warns `'DSA' is quantum-vulnerable (...; NIST IR 8547: deprecated after 2030, disallowed after 2035)`. `docs/sources/nist-ir-8547.txt` Table 2 lists only ECDSA, EdDSA and RSA. DSA signature generation is already outside FIPS 186-5. Why it matters: it is a misstated source, in the message every user sees. Fix: set DSA's dates to null (or to the FIPS 186-5 status, with that citation), and build the message's dates from the row instead of hard-coding them in `Messages.QuantumVulnerableFormat`.

3. **SHA3-384 and SHA3-512 pass as CNSA 2.0.** `CatalogData.cs:34` gives SHA-3 `MinimumHash(384)` and cites "CNSA 2.0 algorithms, SHA-384 / SHA-512". CNSA 2.0 names SHA-384 and SHA-512 from FIPS 180-4, which is SHA-2 only. Observed: `SHA3_256.HashData` warns PQC011, and a SHA3-384 signature would pass. Why it matters: the row lets an algorithm pass that its own citation does not list. Fix: classify every SHA-3 output as not CNSA 2.0 (for example `AllowedParameterSets` with an empty set) until the FAQ PDF is in `docs/sources/` and says otherwise.

4. **AES-128 and SHA-256 are classified "not CNSA 2.0" only, but CNSA 1.0 already excludes them.** `CatalogData.cs:33-35` classify them as `NotCnsa2` and cite the CNSA 2.0 FAQ. CNSS Policy 15 CNSA 1.0 requires AES-256 and SHA-384. Observed: `aes.KeySize = 128` and `SHA256.HashData(...)` appear under "Not CNSA 2.0" in the console, Markdown and CBOM (`pqc:classification = not-cnsa2`). `--fail-on not-cnsa1` exits 0 on code that uses only AES-128 and SHA-256, because `ExitCodes.Rank` puts NotCnsa2 below NotCnsa1. README line 5 promises to say which crypto is "not approved in CNSA 2.0 or CNSA 1.0". Why it matters: the classification misstates CNSA 1.0, and the CI gate the README sells gets it wrong. Fix: classify AES below 256 and SHA-2 below 384 as `NotCnsa1` with a CNSS Policy 15 citation; profile severities can stay hidden if the profile logic needs that.

## Should fix before publish

1. **ECC message credits P-521 to CNSA 1.0.** `CatalogData.cs:31-32` and `Messages.cs:22` print `'ECDSA' with curve P-256 is below the CNSA 1.0 interim (allowed curves: P-384, P-521)`. CNSS Policy 15 CNSA 1.0 names P-384 only, and the "P-384 or P-521" wording comes from the CSA (not in `docs/sources/`). README line 86 says "the interim is P-384". Why it matters: users quote diagnostic text in compliance tickets. Fix: word the message as the advisory's inventory list ("curve other than P-384 or P-521, NSA PP-26-4956 action 1"), not as CNSA 1.0.

2. **`SslProtocols.Default` is reported as TLS 1.2 and as "the OS picks the version".** `LegacyTlsProtocolAnalyzer.cs:15,29`. Observed: `var p = SslProtocols.Default;` warns `TLS 1.2 is below TLS 1.3 ... [SslProtocols.Default: the OS picks the version, which can include TLS 1.2]`. `(int)SslProtocols.Default` is 240, which is `Ssl3 | Tls`. `SslProtocols.None` is the OS default. Why it matters: the text is false, understates the problem (it is SSL 3.0 and TLS 1.0), and the CBOM records `TLS-1.2`. Fix: map `Default` to the "SSL 3.0" and "TLS 1.0" rows and drop the note.

3. **PQC004 fires on reads and comparisons, not only on configuration.** `LegacyTlsProtocolAnalyzer.cs:51` registers every `FieldReference`. Observed: `if (stream.SslProtocol == SslProtocols.Tls12) Console.WriteLine("old");` warns PQC004. `docs/rules/PQC004.md:7` says the rule flags a protocol "set on `SslStream`, `HttpClientHandler` or Kestrel". Why it matters: logging and telemetry code that inspects the negotiated version gets a warning by default, so teams learn to suppress the rule. Fix: skip a field reference whose parent is a binary comparison, an `is` pattern or a `switch` arm, or report only assignments, argument passing and `|` expressions.

4. **PQC011 flags every direct hash use, against its own doc.** `HashStrengthAnalyzer.cs:37-50` reports any static call or constructor on `SHA256`/`SHA3_256`. Observed: `SHA256.HashData(stream)` used as a file checksum warns PQC011 under `cnsa2-strict`. `docs/rules/PQC011.md:7` limits the rule to "signatures and certificate requests", and its fix example is a plain `SHA384.HashData`. Judgment: CNSA 2.0 sets the hash for security functions in NSS. A non-security checksum (ETag, cache key, dedup) is noise under `cnsa2-strict`, while integrity checks on downloads are in scope, and the analyzer cannot tell the two apart. Fix: move direct hash construction to its own hidden inventory rule, and keep PQC011 for signatures, certificate requests and HMAC or KDF in protocols; otherwise change the doc to say every direct use is flagged.

5. **PQC020 entries are left out of the CBOM by default.** `src/PqcReady.Tool/ScanRunner.cs:28` drops hidden findings from every output unless `--include-hidden` is given. Observed: `pqc-ready scan samples/Cnsa2/Cnsa2.csproj` writes a CBOM with only `RSA-3072` and `ECDSA-P-384`, and no ML-KEM-1024 or ML-DSA-87. `docs/rules/PQC020.md:25` says "the `pqc-ready` tool lists these entries in the CBOM regardless of severity". The same filter drops PQC011 and PQC013 from the default CBOM. Why it matters: the CBOM is sold as the inventory, and the default one hides the PQC that is already deployed. Fix: apply the severity filter to the console, SARIF and exit code only, and always write every finding to the CBOM and Markdown.

6. **`.slnx` is rejected.** `Commands/ScanCommand.cs:66` and `Analysis/SolutionAnalyzer.cs:70` accept only `.sln` and `.csproj`. Observed: `pqc-ready scan "My Sln.slnx"` prints `Expected a .sln or .csproj file` and exits 3. On SDK 10.0.115, `dotnet new sln` creates `.slnx`. Why it matters: a new .NET 10 solution cannot be scanned at all. Fix: accept `.slnx` and open it with `OpenSolutionAsync`, which Workspaces.MSBuild 5.x supports.

7. **Paths outside the repository leak into all three outputs.** `Model/RepositoryPaths.cs:6` returns `Path.GetRelativePath` unchanged, and `Analysis/DiagnosticFindingFactory.cs:81` uses it for every source file. Observed: a `<Compile Include="…/Linked.cs" Link="Linked.cs"/>` outside the repository appears as `../Linked.cs` in the CBOM, SARIF and Markdown. A deeper link yields `../../../home/<user>/…`, and on Windows across drives `GetRelativePath` returns the absolute `C:\Users\<user>\…`. Why it matters: these CBOMs are written to be shared, and that leaks user names. Fix: when the relative path starts with `..` or is rooted, emit only the file name with a marker such as `<external>/Linked.cs`.

8. **The Markdown report prints absolute paths for projects that fail to load.** `Reports/MarkdownSummary.cs:30-33`. Observed: `- Project file not found: '/tmp/…/broken/missing/x.csproj'` in `pqc-ready.md`. Why it matters: same privacy problem as item 7, in a file meant to be committed or attached. Fix: make the paths repository-relative before storing them in `LoadFailures`.

9. **A crash exits 1, the "findings" code.** `Program.cs:22`: the System.CommandLine default exception handler returns 1. Observed: `scan … -o /proc/nope --fail-on none` prints a stack trace and exits 1. Why it matters: a CI gate cannot tell "found quantum-vulnerable crypto" from "tool crashed", and `--fail-on none` still fails. Fix: catch unhandled exceptions in the scan action and return a dedicated code (for example 4), documented with the rest.

10. **Exit codes 2 and 3 are undocumented.** README line 71 documents only exit 1. Observed: a load failure gives 2 (`ExitCodes.ProjectLoadFailed`) and a bad argument or a missing file gives 3. Why it matters: CI authors need the full table. Fix: add an exit-code table (0, 1, 2, 3 and the crash code) to the README and to `--help`.

11. **README sample output is stale.** `README.md:25-27` shows a blank Parameter column for PQC001 and PQC002. Observed: since commit `dc0b430`, the same command prints `P-256`, `2048-bit key` and `2048-bit key`. `README.md:58-59` shows `Wrote pqc-ready.cbom.json`; the tool prints the absolute path. Fix: regenerate the block from a real run, with a relative `-o`.

12. **README claims every asset carries the date properties.** `README.md:147` says every asset carries `pqc:deprecatedAfter` and `pqc:disallowedAfter`. Observed: AES-128, SHA-256, ML-KEM-512, ML-DSA-87 and TLS-1.2 carry neither. Fix: say "when the catalog row has a date".

13. **The default profile warns on ML-KEM-768 but hides AES-128 and SHA-256.** `profiles/quantum-vulnerable.globalconfig` sets PQC021 to warning and PQC011 and PQC013 to silent. Observed: `MLKem.GenerateKey(MLKemAlgorithm.MLKem768)` warns `'ML-KEM-768' is below the CNSA 2.0 parameter set (ML-KEM-1024)`. The message is accurate for CNSA 2.0. NIST IR 8547 (Table 5 text) recommends ML-KEM-768 as the default parameter set, and the default profile is described as following the NSA action 1 list, which (per README line 80) does not cover PQC parameter sets. Why it matters: a non-NSS team that follows NIST gets a default warning for doing the recommended thing, while AES-128 stays silent, which is inconsistent. Fix: make PQC021 a suggestion in the default profile, and add "(NIST IR 8547 recommends ML-KEM-768 as the general default)" to the message.

14. **SLH-DSA is reported only as inventory, with a malformed name.** `Catalog/PqcParameterSets.cs:15` uses an empty prefix, and `CatalogData.cs:20` has no rule for SLH-DSA. Observed: `SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s)` gives only PQC020, with parameter `SLH-DSA-SlhDsaSha2_128s` in the console and CBOM. CNSA 2.0 does not list SLH-DSA, so `cnsa2-strict` stays silent about it. Fix: map the property names to FIPS 205 names (`SLH-DSA-SHA2-128s`), and add a not-CNSA-2.0 rule for SLH-DSA.

15. **PQC012 misses `ecdsa.GenerateKey(curve)`.** `EccCurveAnalyzer.cs:58` matches on `target.ContainingType`, and `GenerateKey(ECCurve)` is declared on `ECAlgorithm`. Observed: `e.GenerateKey(ECCurve.NamedCurves.brainpoolP256r1)` on an `ECDsa` produces nothing. Why it matters: this is the documented way to re-key an existing instance. Fix: use `invocation.Instance?.Type` for instance calls when classifying ECDSA or ECDH.

16. **PQC010 misses the default key sizes.** `KeyParameters.cs:18` and `RsaKeySizeAnalyzer.cs:45` need a constant argument or assignment. Observed: `RSA.Create()` (2048 bits on every .NET platform) and `new RSACryptoServiceProvider()` (1024 bits) give PQC001 with no PQC010, and the CBOM shows plain `RSA` without a size. Why it matters: the default call is the most common RSA code in the wild. Fix: when no size is set in the method, record the documented default (2048, or 1024 for the CSP type) and report PQC010 on it.

17. **PQC002 reports the same certificate twice.** `QuantumVulnerableCertificateKeyAnalyzer.cs:38-39,52-68`. Observed: `var req = new CertificateRequest("CN=x", rsa, ...); req.CreateSelfSigned(...)` gives two PQC002 warnings (columns 86 and 188), and the tool counts 2. Fix: report at the constructor only, and use `CreateSelfSigned` only when the request comes from a parameter or field.

18. **Catalog sources break the repo's own rule.** `AGENTS.md:12` says classifications come from CNSS Policy 15 and NIST IR 8547 only. `CatalogData.cs` cites the NSA CSA (DSA, ECC curves, TLS) and the CNSA 2.0 FAQ (SHA, AES, ML-KEM, ML-DSA, LMS, XMSS). Neither PDF is in `docs/sources/` (`docs/sources/README.md` marks both missing). `docs/plan.md:21` claims "CNSS Policy 15 tables via the NSA appendix". Why it matters: half the rows are unverifiable from the repo at publish time. Fix: download both PDFs in a browser, verify each row, and either add the two documents to the AGENTS rule or re-cite the rows to CNSS Policy 15.

19. **Date mismatch for the advisory.** `README.md:80` dates PP-26-4956 to 2026-12-02. `Sources.cs:6` and `docs/sources/README.md` give 2026-12-01. Fix: use the PDF's date everywhere and give the press release its own date.

20. **README known gaps are incomplete.** `README.md:156`. These gaps were observed and are not listed: generated code (`<auto-generated/>` header and `.g.cs`) is skipped by every rule; the tool scans the Debug configuration only, so `#if !DEBUG` code is unseen; `CertificateRequest(…, PublicKey, …)` is not flagged; Bouncy Castle `GeneratorUtilities.GetKeyPairGenerator("RSA")`, BC digests and BC ML-KEM are not flagged; `CryptoConfig.CreateFromName("RSA")` is not flagged; a parameter set held in a local (`var a = MLKemAlgorithm.MLKem512; MLKem.GenerateKey(a)`) skips PQC021. Fix: list them.

## Later

- `AesKeySizeAnalyzer.cs:58` reads `Arguments[0]`, which follows source order. `new AesGcm(tagSizeInBytes: 16, key: new byte[16])` is missed. Select the argument by `Parameter.Name == "key"`.
- PQC013 misses `aes.Key = new byte[16]` and `stackalloc byte[16]` keys. Extend `ByteLengthOf` and handle `Key` assignments on `Aes`.
- `EccCurveAnalyzer.cs:85` labels every `ECParameters.Curve` assignment as ECDSA. `ECDiffieHellman.Create(new ECParameters { Curve = nistP256 })` gives `PQC012 'ECDSA'`, which adds a phantom ECDSA-P-256 asset to the CBOM. Report at the consuming `Create` call with that call's algorithm.
- `CompositeMLDsa.GenerateKey(MLDsa65WithRSA4096Pss)` is recorded as ML-DSA with no parameter set. The RSA component gets no PQC001 and MLDsa65 gets no PQC021. Map the composite algorithm names.
- The CBOM has no `nistQuantumSecurityLevel` for AES-128 (1, Table 6) or SHA-256 (2, Table 8), and no `classicalSecurityLevel` for ML-KEM-512 (128) or ML-DSA-87 (256). The numbers that are present are correct. Fill them from IR 8547 Tables 3, 5, 6 and 8.
- CBOM `properties[]` is a flat list of repeated `pqc:ruleId`, `pqc:classification` and `pqc:citation` names, paired by position, and the dates are not tied to a rule. Consumers cannot pair them reliably. Emit one indexed group per rule, or a single `pqc:findings` JSON value.
- Every RSA key is `algorithmFamily: RSASSA-PKCS1`, including OAEP or PSS use. Derive the family from the padding argument when it is visible, or leave the family out.
- The 1.7 CBOM still emits the deprecated `signatureAlgorithmRef`, `subjectPublicKeyRef` and `algorithmRef` (`spikes/cbom/FINDINGS.md` notes the deprecation). Drop them in 1.7 output.
- SARIF `rules[].shortDescription` is the classification ("Quantum-vulnerable" for both PQC001 and PQC002), not the rule title. There is no `originalUriBaseIds`. Use the descriptor title and add `%SRCROOT%`.
- Certificates signed with SHA-256 get no PQC011 in the file scan. `certs/ec.crt` (`SHA256withECDSA`) shows only PQC002 and PQC012.
- The file scan walks the whole git work tree, so scanning one project in a monorepo pulls in other projects' test keys. Scope it to the solution directory, or add `--files-root`.
- `scan --help` shows `[default: /home/<user>/…]`, the cwd, after text that already says "Default: the current directory". Leave `DefaultValueFactory` unset and resolve the default in `Bind`.
- `AnalyzerReleases.Shipped.md` lists all ten rules before any release. They belong in `Unshipped.md` until 0.1.0 ships.
- `docs/plan.md:112` links to `github.com/dotnet/roslyn-sdk/tree/main/src/Microsoft.CodeAnalysis.Testing`, which returns 404.
- `docs/plan.md:24` ("Record the outcome in the session log") and `docs/sources/README.md` ("T11 verifies …") refer to internal process. Rephrase them for outside readers.
- `PqcReady.Tool.csproj` has no `ContinuousIntegrationBuild` or `Deterministic` (only the analyzer csproj sets them). Local packs embed absolute source paths in the PDB and stack traces, as in the crash trace above. Move both properties to `Directory.Build.props`.

### Design

- **API knowledge is spread across eight tables in code, not data.** `AlgorithmApiMap` (three entry points with merge rules), `LegacyTlsProtocolAnalyzer.Fields` (including the "1.0" stand-in for SSL), `HashStrengthAnalyzer.SignatureMethods`, `AesKeySizeAnalyzer.AeadTypes`, `EccCurveAnalyzer.BouncyCastleLookups`, `QuantumVulnerableCertificateKeyAnalyzer.KeyTypes`, `ConstantValues` (curves and hashes) and `PqcParameterSets`. A new rule touches several of them. Fix: move them into one catalog of API rows (type, member, access kind, algorithm, parameter source), so `AlgorithmApiMap` is the only lookup.
- **Curve names are mapped twice, with different coverage.** `ConstantValues.CurveByName`/`CurveByOid` cover all brainpool r1 sizes; `Tool/Files/CurveNames.cs` covers only 256 and 384. Security levels sit in a third table (`Tool/Cbom/AlgorithmVocabulary.cs:21,34`). Fix: put curve and level data in `PqcReady.Core`.
- **The "never-reassigned local" logic exists three times, with different semantics.** `ConstantValues.ByteLengthOfLocal` checks every `IAssignmentOperation`; `KeyParameters.InitializerOf` checks only `ISimpleAssignmentOperation`; `QuantumVulnerableCertificateKeyAnalyzer.RequestCreationOf` checks no reassignment at all and goes through syntax. `Unwrap` and `Root` are duplicated too. Fix: one `LocalValues` helper.
- **The `Arguments`-of-operation switch is copied four times.** `KeyParameters.ArgumentsOf`, `EccCurveAnalyzer`, `RsaKeySizeAnalyzer` and `PqcAlgorithmInventoryAnalyzer` each have one. "First int argument is the key size" exists in both `KeyParameters` and `RsaKeySizeAnalyzer`. Fix: one helper in `OperationMethods`.
- **`KeySizeAssignment.DerivesFrom` has become a general type helper.** `EccCurveAnalyzer` and `HashStrengthAnalyzer` use it, and it compares `ToDisplayString()`, while `AlgorithmApiMap` compares symbols from `GetTypeByMetadataName`. Two matching strategies will drift. Fix: a single `KnownTypes` resolved once per compilation in `RegisterCompilationStartAction`.
- **Performance.** `AlgorithmApiMap.IsMatch` calls `GetTypeByMetadataName` for each of about 40 entries, on every invocation, object creation and property reference, in three analyzers. `KeyParameters` and `ConstantValues` walk the whole method body (`Root().DescendantsAndSelf()`) per creation, which is quadratic in large methods. Fix: resolve the symbols once at compilation start, and walk only the enclosing block.
- **Rule mapping and message dates are code, not data.** `RuleIds.For` has `when algorithm == "EdDSA"`, and `Messages.QuantumVulnerableFormat` hard-codes "2030/2035". Each new algorithm-specific rule or date edits code. Fix: add a rule-id column and use the row dates.
- **`RsaKeySizeAnalyzer.cs:70` handles DSA, but no DSA parameter rule exists**, so the branch can never report. Remove it, or add the rule.

## Verified OK

- `RSA.Create()` followed by `rsa.KeySize = 2048` gives PQC001 on `Create` and PQC010 on the assignment.
- `rsa.ImportFromPem(pem)` on an injected `RSA` is not flagged; the creating `RSA.Create()` is, which matches "what the code constructs".
- `cert.GetRSAPublicKey()` and `GetRSAPrivateKey()` are not flagged. This is correct: they would fire on every TLS client, and the file scan covers certificates.
- `RSA.Create(RSAParameters)` gives PQC001.
- `ECDsa.Create(new ECParameters { Curve = nistP256 })` gives PQC001 and PQC012 P-256.
- `using static System.Security.Cryptography.RSA; Create()` gives PQC001.
- `Other.RSA.Create()` (a user type named RSA) gives nothing.
- `RSA.SignData(…, SHA256, …)`, `ECDsa.VerifyData(…, SHA256)`, `SignHash` with named arguments, and `CertificateRequest(…, SHA256, …)` give PQC011.
- `IncrementalHash.CreateHMAC(SHA256)`, `Rfc2898DeriveBytes.Pbkdf2(…, SHA256, …)`, `new Rfc2898DeriveBytes(…, SHA256)`, `new HMACSHA256`, `IncrementalHash.CreateHash(SHA256)` and `SHA384.HashData` give nothing.
- `Aes.Create()` with the default 256 bits gives nothing.
- `new AesGcm(RandomNumberGenerator.GetBytes(32), 16)` gives nothing; with `GetBytes(16)`, inline or through a local, it gives PQC013 128-bit. `new AesCcm(new byte[16])` gives PQC013.
- `SslProtocols.None` and `SslProtocols.Tls13` give nothing.
- `SslProtocols.Tls13 | SslProtocols.Tls12` gives PQC004 on `Tls12`.
- `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12` gives PQC004.
- `MLKem.GenerateKey(MLKem768)` and `MLDsa.GenerateKey(MLDsa65)` give PQC020 and PQC021; the 1024 and 87 sets give PQC020 only; `MLKem.IsSupported` gives nothing.
- `[SuppressMessage("PqcReady.QuantumVulnerable", "PQC001")]` and `#pragma warning disable PQC001` suppress the warning, and the tool shows the finding only with `--include-hidden`.
- Code under `#if DEBUG` is analyzed in Debug builds and by the tool.
- Bouncy Castle: `new RsaKeyPairGenerator()` gives PQC001, `RsaKeyGenerationParameters(…, 2048, …)` gives PQC010, `ECNamedCurveTable.GetByName("secp256r1")` gives PQC012, and `Ed25519KeyPairGenerator` and `Ed25519Signer` give PQC003.
- `.NET 10` `new CertificateRequest("CN=service", mlDsaKey)` from `docs/rules/PQC002.md` compiles.
- `dotnet build -p:ErrorLog=pqc.sarif%2Cversion=2.1` from the README writes SARIF 2.1.0.
- `CatalogData` RSA, ECDSA and EdDSA rows match IR 8547 Table 2 (deprecated after 2030, disallowed after 2035, at or above 112 bits, 128 bits for EdDSA).
- `CatalogData` DH, ECDH and RSA key-transport rows match Table 4.
- The AES row matches Table 6. The SHA-1 date (disallowed after 2030 in FIPS modules) matches Table 8 footnote 4. The SLH-DSA row matches Table 3.
- `CatalogData` values for RSA 3072, DH 3072, ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 (for SHA-2) and the LMS and XMSS rows match public CNSA 1.0 and 2.0.
- CBOM `serialNumber` is a valid `urn:uuid` (v4), `metadata.timestamp` is UTC ISO 8601 (`2026-12-03T20:38:51Z`), and `evidence.occurrences[].location` is repository-relative for in-repo files.
- `classicalSecurityLevel`: RSA-2048 is 112 and P-256 is 128. `nistQuantumSecurityLevel`: RSA and ECDSA are 0, ML-KEM-512 is 1 and ML-DSA-87 is 5.
- `--cbom-version 1.6` writes `specVersion 1.6` with no `algorithmFamily` or `ellipticCurve`.
- Outputs of the Legacy and space-path scans contain no absolute paths and no user names, apart from items 7 and 8 above.
- A path with spaces (`space repo/My App/My App.csproj`) scans correctly.
- RSA-2048 and EC P-256 private keys (PEM, `.pem` and `.key`) in the repo are classified, and no line of their base64 appears in the CBOM, Markdown or SARIF.
- Exit codes: 1 with the default `--fail-on` on both samples, 0 with `none`, 1 with `not-cnsa2`, 2 on a load failure, 3 on a bad `--fail-on` or a missing file.
- `--help` text matches the options table in the README.
- Profiles ship at `global_level = 50`, and `build/` and `buildTransitive/` resolve `../profiles`; README and rule pages match the descriptor defaults and both `.globalconfig` files.
- Links return 200, except: `media.defense.gov` (403 to curl, expected), `nsa.gov` press release (403, bot block), `csrc.nist.gov/pubs/ir/8547/final` (503, transient), `github.com/raulkivi/pqc-ready-dotnet` and the help links (404 until the repo is public), and the roslyn-sdk link listed under Later. The NIST PDF returns 404 to HEAD and 200 to GET.
- Hygiene: no absolute home paths, host name, internal project names or emails in tracked files (the only email is `pqc-transition@nist.gov` in the NIST text). `spikes/` and `docs/sources/README.md` hold nothing that should not ship.
- `git log` shows one author (the repo owner, 18 commits) and one `Co-Authored-By` trailer per commit (Claude Fable 5.1).
