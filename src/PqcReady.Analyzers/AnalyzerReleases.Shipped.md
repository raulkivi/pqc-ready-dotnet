; Shipped analyzer releases
; https://github.com/dotnet/roslyn-analyzers/blob/main/src/Microsoft.CodeAnalysis.Analyzers/ReleaseTrackingAnalyzers.Help.md

; RS2007 requires a parseable version here, so all 0.1.0 prereleases share this table; CHANGELOG.md says which one added a rule.
## Release 0.1.0

### New Rules

Rule ID | Category | Severity | Notes
--------|----------|----------|-------
PQC001 | PqcReady.QuantumVulnerable | Warning | Quantum-vulnerable asymmetric algorithm
PQC002 | PqcReady.QuantumVulnerable | Warning | Certificate request uses a quantum-vulnerable key
PQC003 | PqcReady.QuantumVulnerable | Warning | EdDSA is quantum-vulnerable and not in CNSA 1.0 or 2.0
PQC004 | PqcReady.LegacyTls | Warning | Legacy TLS protocol version
PQC005 | PqcReady.Inventory | Info | Algorithm name is not a compile-time constant
PQC006 | PqcReady.QuantumVulnerable | Warning | X25519 and X448 key agreement is quantum-vulnerable and not in CNSA 1.0 or 2.0
PQC007 | PqcReady.QuantumVulnerable | Error | DSA is quantum-vulnerable and should be mitigated immediately
PQC008 | PqcReady.QuantumVulnerable | Error | Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately
PQC010 | PqcReady.NotCnsa1 | Info | RSA modulus below 3072 bits
PQC011 | PqcReady.NotCnsa1 | Hidden | Hash below SHA-384
PQC012 | PqcReady.NotCnsa1 | Warning | ECC curve other than P-384 or P-521
PQC013 | PqcReady.NotCnsa1 | Hidden | AES key below 256 bits
PQC014 | PqcReady.NotCnsa1 | Hidden | DES, Triple DES and RC2 are not in CNSA 1.0 or 2.0
PQC015 | PqcReady.QuantumVulnerable | Error | Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24)
PQC020 | PqcReady.Inventory | Hidden | Post-quantum algorithm present
PQC021 | PqcReady.NotCnsa2 | Info | Post-quantum parameter set below CNSA 2.0
PQC022 | PqcReady.Inventory | Hidden | CNSA-approved algorithm present
PQC900 | PqcReady.Configuration | Warning | User catalog entry cannot be used
