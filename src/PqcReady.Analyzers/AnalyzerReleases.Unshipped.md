; Unshipped analyzer release
; https://github.com/dotnet/roslyn-analyzers/blob/main/src/Microsoft.CodeAnalysis.Analyzers/ReleaseTrackingAnalyzers.Help.md

### New Rules

Rule ID | Category | Severity | Notes
--------|----------|----------|-------
PQC007 | PqcReady.QuantumVulnerable | Error | DSA is quantum-vulnerable and should be mitigated immediately
PQC008 | PqcReady.QuantumVulnerable | Error | Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately
PQC015 | PqcReady.QuantumVulnerable | Error | Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24)
