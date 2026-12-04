namespace PqcReady.Tool.Model;

/// <summary><paramref name="FilesRoot"/> is where the certificate and key file scan starts; null means the target's directory.</summary>
public sealed record ScanOptions(
    string TargetPath,
    string OutputDirectory,
    CbomVersion CbomVersion = CbomVersion.V1_7,
    bool Sarif = false,
    FailOn FailOn = FailOn.QuantumVulnerable,
    bool IncludeHidden = false,
    bool Verbose = false,
    string? FilesRoot = null,
    bool FailOnPartial = false)
{
    // The project's own directory by default, so one project in a monorepo does not pick up other projects' test keys.
    public string FilesDirectory => FilesRoot ?? Path.GetDirectoryName(TargetPath)!;
}
