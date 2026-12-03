# T0: `dotnet-cbom` 1.2.0 against `samples/Legacy`

Last changed: 2026-12-03 · Source: https://github.com/raulkivi/pqc-ready-dotnet

## Setup

- Tool: `dotnet-cbom` 1.2.0 (`--version`: "CycloneDX 1.6, profile 1.0"), knowledge base 1.0, rule list per its `docs/RULES.md` (last reviewed 2026-06-28).
- Target: `samples/Legacy/Legacy.csproj` (net10.0, one file, `Program.cs`, one construct per plan rule row, lines 13-21). `dotnet build samples/Legacy` succeeds with one warning (PQC001 on line 13); our analyzer has only PQC001 so far.
- Project load worked without `--restore` or `--allow-partial`. Coverage: "Analyzed 1 of 1 projects".
- Commands (run from the repo root; output outside the repo):

```sh
dotnet-cbom scan samples/Legacy/Legacy.csproj --profile cnsa2   --format cyclonedx,sarif,markdown,summary --fail-on none -o <scratchpad>/dotnet-cbom-out
dotnet-cbom scan samples/Legacy/Legacy.csproj --profile general --format cyclonedx,sarif,markdown,summary --fail-on none -o <scratchpad>/dotnet-cbom-out-general
```

| Run | Exit code | Findings | Severity split | Readiness score |
|---|---|---|---|---|
| `cnsa2` | 0 | 8 | High 4, Info 4 | 58/100 |
| `general` | 0 | 8 | High 1, Medium 2, Low 1, Info 4 | 58/100 |

- `cnsa2` console diagnostic: "policy[cnsa2]: 3 finding(s) elevated by profile floor." The three elevated findings are CBOM0042 (Medium to High), CBOM0002 on ECDSA (Medium to High) and CBOM0003 AES-128 (Low/Info to High). In SARIF the same three go from `warning`/`note` to `error`.
- The CBOM components are identical across profiles except the `cbom:policy:profile` and `cbom:risk:level` properties.

## Comparison table

Line numbers refer to `samples/Legacy/Program.cs`. "Severity" is `cnsa2` / `general` (SARIF level in brackets).

| Our rule | Construct (line) | dotnet-cbom rule | Severity | Verdict text | Matches our reading? |
|---|---|---|---|---|---|
| PQC001 | `RSA.Create(2048)` (13) | CBOM0002 "RSA-2048" | High [error] / High [error] | "Quantum-vulnerable public-key algorithm"; Shor / harvest-now-decrypt-later; basis cites NIST IR 8547 DRAFT | Flagged as quantum-vulnerable: yes. CNSA framing: it names the 112-bit-equivalent deprecation from the draft, not that RSA-2048 is below CNSA 1.0 (RSA 3072+). |
| PQC010 | same line (13) | CBOM0002 (same finding) | same | Option list mentions "ensure RSA >= 3072" as the wait-and-see step; no separate "below 3072" finding | Not reported as a separate classification. Size is in the asset name and `parameterSetIdentifier` "2048". |
| PQC002 | `new CertificateRequest("CN=legacy", rsa, SHA256, Pkcs1)` (14) | CBOM0042 "X.509 certificate request (RSA)" | High [error] / Medium [warning] | "Certificate signed with a Shor-vulnerable public-key algorithm"; "Track this certificate for PQC migration" | Yes for quantum-vulnerable. No CNSA 1.0 / 2.0 certificate statement. |
| PQC003 | none in sample | none | n/a | n/a | Not tested (no built-in .NET type; needs NSec or Bouncy Castle). Its RULES.md lists Bouncy Castle by primitive (CBOM0080) but no EdDSA/Ed25519 row. |
| PQC004 | `new HttpClientHandler { SslProtocols = SslProtocols.Tls12 }` (16) | none | n/a | CBOM0040 targets "deprecated SSL/TLS protocol versions" (`SslProtocols.Ssl3` is its example) | Not reported. Basis is SP 800-52r2 and RFC 8996, under which TLS 1.2 is not deprecated. NSA action 2 (TLS 1.3) is not modeled. |
| PQC011 | `SHA256.HashData(...)` (17); `HashAlgorithmName.SHA256` (14) | CBOM0010 "SHA-256" | Info [note] / Info [note] | "Hash algorithm usage"; "No action required"; `quantum:vulnerable=false`; basis "Grover ... remains adequate" | No. Treated as not vulnerable; the CNSA 2.0 SHA-384 minimum is not applied under `cnsa2`. The `HashAlgorithmName.SHA256` in line 14 produced no separate finding. |
| PQC012 | `ECDsa.Create(ECCurve.NamedCurves.nistP256)` (18) | CBOM0002 "ECDSA" | High [error] / Medium [warning] | "Quantum-vulnerable public-key algorithm"; "Migrate signatures to ML-DSA" | Flagged as quantum-vulnerable. The curve is not captured: no `curve` field, no "P-256" in name, no statement that curves other than P-384/P-521 are outside CNSA. |
| PQC013 | `Aes.Create(); aes.KeySize = 128` (19) | CBOM0003 "AES-128" (plus CBOM0001 "AES") | High [error] / Info [note] | "Reduced-margin symmetric key size"; `quantum:vulnerable=reduced-margin`; "CNSA 2.0 selects AES-256" | Yes under `cnsa2` (High). Under `general` it is Info. |
| PQC020 | `MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)` (20) | CBOM0090 "ML-DSA" | Info / Info | "Post-quantum algorithm in use"; `quantum:vulnerable=post-quantum` | Yes as positive inventory. Parameter set (87) not captured. |
| PQC021 | `MLKem.GenerateKey(MLKemAlgorithm.MLKem512)` (21) | CBOM0090 "ML-KEM" | Info / Info | "Post-quantum algorithm in use"; "No action required" | No. ML-KEM-512 is reported identically to any ML-KEM; no "below the CNSA 2.0 parameter set" finding. Parameter set (512) not captured. |

Summary of the ten rows against the NSA action 1 / CNSA 2.0 reading in the plan:
- Reported with a matching classification: PQC001, PQC002, PQC013 (`cnsa2` only), PQC020.
- Reported as quantum-vulnerable but without the CNSA-specific distinction (size, curve): PQC010, PQC012.
- Not reported or classified differently: PQC004, PQC011, PQC021.
- Not exercised: PQC003.

## Out-of-scope findings it reported

- CBOM0001 "AES" (Info, line 19): symmetric cipher inventory, "No action required". Not a classical weakness; an inventory entry for `Aes.Create()`.
- CBOM0010 "SHA-256" (Info, line 17): hash inventory.
- No classical-weakness rule (ECB, JWT, RNG, KDF, hard-coded key, disabled certificate validation) fired; the sample contains none of those constructs.
- Readiness score 58/100 for the project, same under both profiles. The formula (`cbom:readiness:formulaVersion` 1.0) mixes all findings into one number.

## CBOM shape

- `specVersion` 1.6, `bomFormat` CycloneDX, top-level keys `bomFormat`, `specVersion`, `serialNumber`, `version`, `metadata`, `components`. No `dependencies` or `services`.
- Components use `type: cryptographic-asset`. Assets seen: `algorithm` (RSA-2048, ECDSA, SHA-256, AES, AES-128, ML-DSA, ML-KEM) and `certificate` (the certificate request). The certificate asset has no `certificateProperties`.
- `cryptoProperties.algorithmProperties` fields used: `primitive` (`pke`, `signature`, `hash`, `block-cipher`, `kem`), `parameterSetIdentifier` (RSA-2048: "2048"; AES: "256"), `classicalSecurityLevel`, `nistQuantumSecurityLevel` (SHA-256: 2; AES: 5). Not emitted: `algorithmFamily`, `curve`/`ellipticCurve`, `mode`, `cryptoFunctions`.
- `oid` is set for RSA, ECDSA, SHA-256, AES, ML-DSA, ML-KEM (family arcs, e.g. ML-DSA `2.16.840.1.101.3.4.3`).
- Policy and risk data sit in custom `cbom:*` properties, not in registry fields: `cbom:risk:level`, `cbom:risk:score`, `cbom:risk:basis` (the citation, free text), `cbom:quantum:vulnerable`, `cbom:quantum:threat`, `cbom:rule:id`, `cbom:policy:profile`, `cbom:recommendation:*`, `cbom:migration:playbooks`.
- Cites: no structured field. The source (for example "NIST IR 8547 (Initial Public Draft, Nov 2024 - DRAFT)") is inside the `cbom:risk:basis` string. Every quantum-vulnerable asset in this scan cites the draft.
- IR 8547 is labeled draft in the CBOM, in `RULES.md` ("DRAFT (IPD, Nov 2024)") and in report reference links (`csrc.nist.gov/pubs/ir/8547/ipd`).
- `evidence.occurrences[]` carries `location` (file name only, no path) and `line`; `evidence.identity[]` carries a name-match confidence.
- `AES.Create()` with a later `KeySize = 128` produced two assets: "AES" with `parameterSetIdentifier` "256" and `nistQuantumSecurityLevel` 5, and "AES-128" at the same line.

Trimmed component (cnsa2 run; `properties` shortened):

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/rsa-2048/fa1e241243e4",
  "name": "RSA-2048",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "pke", "parameterSetIdentifier": "2048" },
    "oid": "1.2.840.113549.1.1.1"
  },
  "evidence": {
    "occurrences": [ { "location": "Program.cs", "line": 13 } ],
    "identity": [ { "field": "name", "confidence": 0.97 } ]
  },
  "properties": [
    { "name": "cbom:risk:level", "value": "High" },
    { "name": "cbom:risk:basis", "value": "Shor's algorithm breaks RSA on a cryptographically relevant quantum computer. NIST IR 8547 (Initial Public Draft, Nov 2024 - DRAFT) plans deprecation of ~112-bit-equivalent (RSA-2048) by 2030 and disallowance by 2035." },
    { "name": "cbom:quantum:vulnerable", "value": "true" },
    { "name": "cbom:quantum:threat", "value": "HarvestNowDecryptLater" },
    { "name": "cbom:rule:id", "value": "CBOM0002" },
    { "name": "cbom:policy:profile", "value": "cnsa2" }
  ]
}
```

## Gaps relative to the NSA appendix list

Compared with the inventory list quoted in `docs/plan.md` ("DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups") and the plan's rule table:

- Curve: `ECDsa.Create(nistP256)` is reported as "ECDSA" with no curve; P-256 and P-384 are indistinguishable in the CBOM and the SARIF message.
- Curve-based classification: no rule separates curves other than P-384/P-521.
- EdDSA: no row in `RULES.md`; not tested in the sample (needs a third-party package). Whether Bouncy Castle `Ed25519*` types map under CBOM0080 was not verified.
- DSA and finite-field Diffie-Hellman groups: not tested; `RULES.md` lists "RSA / ECDSA / ECDH / DSA" under CBOM0002 but no DH group check.
- RSA below 3072 versus CNSA 1.0: not a separate classification; flagged only as quantum-vulnerable.
- Hash below SHA-384: SHA-256 is Info / not vulnerable under both profiles.
- ML-KEM-512/768 and ML-DSA-44/65 below the CNSA 2.0 sets: parameter set not captured and no warning, under both profiles.
- TLS 1.2 explicit setting: not flagged; TLS 1.3 requirement (action 2) not modeled.
- IR 8547: cites the draft; the final (2026-10-27) is not referenced.
- CycloneDX: 1.6 only; no `algorithmFamily` or `ellipticCurve` registry fields, no 1.7 option listed in `--version` output.
- Certificates: only `new CertificateRequest` was exercised; no `certificateProperties` were emitted for it. Certificate and key files were not part of this scan.
- Under `cnsa2`, only three findings are elevated by a "profile floor"; none of the CNSA 2.0 parameter-size items above are among them.

## Open questions

- Does `dotnet-cbom` flag `SslProtocols.Tls`/`Tls11` and `SslProtocols.None`/`SystemDefault` as CBOM0040? Only `Tls12` was tested.
- Does CBOM0080 classify Bouncy Castle Ed25519/Ed448 and brainpool curves, and does it capture the curve there?
- Does `dotnet-cbom` read parameter sets from non-literal arguments (constants, variables)? Only literal arguments were tested.
- Its basis text says `MLKem`/`MLDsa` are "stable (no longer [Experimental])" on .NET 10; this sample needed `SYSLIB5006` suppression per the T0c brief. Which is correct for the SDK in use was not checked here.
- Maintainer position on a CNSA profile, the IR 8547 final and CycloneDX 1.7 (the plan's T0 go/no-go input): not checked in this task; check open issues and release notes.
- Why does `Aes.Create()` yield an "AES" asset with `parameterSetIdentifier` 256 and quantum level 5 when the code sets 128? Likely a default for the unparameterized case; unconfirmed.
