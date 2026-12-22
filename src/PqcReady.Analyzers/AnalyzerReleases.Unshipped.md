; Unshipped analyzer release
; https://github.com/dotnet/roslyn-analyzers/blob/main/src/Microsoft.CodeAnalysis.Analyzers/ReleaseTrackingAnalyzers.Help.md

### New Rules

Rule ID | Category | Severity | Notes
--------|----------|----------|-------
PQC006 | PqcReady.QuantumVulnerable | Warning | X25519 and X448 key agreement is quantum-vulnerable and not in CNSA 1.0 or 2.0
PQC014 | PqcReady.NotCnsa1 | Hidden | DES, Triple DES and RC2 are not in CNSA 1.0 or 2.0
PQC022 | PqcReady.Inventory | Hidden | CNSA-approved algorithm present
PQC900 | PqcReady.Configuration | Warning | User catalog entry cannot be used
