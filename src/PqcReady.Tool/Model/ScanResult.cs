namespace PqcReady.Tool.Model;

public sealed record ScanResult(
    string TargetName,
    IReadOnlyList<LocatedFinding> Findings,
    IReadOnlyList<CertificateRecord> Certificates,
    IReadOnlyList<KeyRecord> Keys,
    IReadOnlyList<string> LoadFailures,
    ScanCoverage Coverage);
