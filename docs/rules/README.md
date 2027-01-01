Last changed: 2027-01-01 · Source: https://github.com/raulkivi/pqc-ready-dotnet

# Rule reference

| Id | Title | Classification | Default profile | `cnsa2-strict` |
|---|---|---|---|---|
| [PQC001](PQC001.md) | Quantum-vulnerable asymmetric algorithm | quantum-vulnerable | warning | warning |
| [PQC002](PQC002.md) | Certificate request uses a quantum-vulnerable key | quantum-vulnerable | warning | warning |
| [PQC003](PQC003.md) | EdDSA is quantum-vulnerable and not in CNSA 1.0 or 2.0 | quantum-vulnerable | warning | warning |
| [PQC004](PQC004.md) | Legacy TLS protocol version | legacy TLS | warning | warning |
| [PQC005](PQC005.md) | Algorithm chosen by name at run time | none (inventory note) | info | warning |
| [PQC006](PQC006.md) | X25519 and X448 key agreement is quantum-vulnerable and not in CNSA 1.0 or 2.0 | quantum-vulnerable | warning | warning |
| [PQC007](PQC007.md) | DSA is quantum-vulnerable and should be mitigated immediately | quantum-vulnerable | error | error |
| [PQC008](PQC008.md) | Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately | quantum-vulnerable | error | error |
| [PQC010](PQC010.md) | RSA modulus below 3072 bits | not CNSA 1.0 | info | warning |
| [PQC011](PQC011.md) | Hash below SHA-384 | not CNSA 1.0 (SHA-1, MD5, SHA-2); not CNSA 2.0 (SHA-3) | hidden | warning |
| [PQC012](PQC012.md) | ECC curve other than P-384 or P-521 | not CNSA 1.0 | warning | warning |
| [PQC013](PQC013.md) | AES key below 256 bits | not CNSA 1.0 | hidden | warning |
| [PQC014](PQC014.md) | DES, Triple DES and RC2 are not in CNSA 1.0 or 2.0 | not CNSA 1.0 | hidden | warning |
| [PQC015](PQC015.md) | Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24) | quantum-vulnerable | error | error |
| [PQC020](PQC020.md) | Post-quantum algorithm present | PQC inventory | hidden | hidden |
| [PQC021](PQC021.md) | PQC parameter set below CNSA 2.0, or SLH-DSA | not CNSA 2.0 | info | warning |
| [PQC022](PQC022.md) | CNSA-approved algorithm present | CNSA-approved inventory | hidden | hidden |
| [PQC900](PQC900.md) | User catalog entry cannot be used | none (configuration) | warning | warning |

## Categories

Each rule has one diagnostic category, so `dotnet_analyzer_diagnostic.category-<category>.severity` in `.editorconfig` sets the severity of all its rules:

- `PqcReady.QuantumVulnerable`: PQC001, PQC002, PQC003, PQC006, PQC007, PQC008, PQC015.
- `PqcReady.LegacyTls`: PQC004.
- `PqcReady.Inventory`: PQC005, PQC020, PQC022.
- `PqcReady.NotCnsa1`: PQC010, PQC011, PQC012, PQC013, PQC014. PQC011 reports SHA-3 as not CNSA 2.0 under this category too.
- `PqcReady.NotCnsa2`: PQC021.
- `PqcReady.Configuration`: PQC900.

## Profiles

Select a profile with the `PqcReadyProfile` MSBuild property in the consuming project:

```xml
<PropertyGroup>
  <PqcReadyProfile>cnsa2-strict</PqcReadyProfile>
</PropertyGroup>
```

- `quantum-vulnerable` (default): the "Default profile" column above.
- `cnsa2-strict`: the `cnsa2-strict` column above.

The profile ships as a `.globalconfig` at level 50. A consumer's own `.editorconfig` or `.globalconfig` (level 100 by default) overrides it.
