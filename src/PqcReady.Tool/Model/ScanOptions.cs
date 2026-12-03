namespace PqcReady.Tool.Model;

public sealed record ScanOptions(
    string TargetPath,
    string OutputDirectory,
    CbomVersion CbomVersion = CbomVersion.V1_7,
    bool Sarif = false,
    FailOn FailOn = FailOn.QuantumVulnerable,
    bool IncludeHidden = false,
    bool Verbose = false);
