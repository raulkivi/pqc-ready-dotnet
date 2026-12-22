namespace PqcReady.Tool.Model;

/// <summary>
/// <paramref name="FilesRoot"/> is where the certificate and key file scan starts; null means the target's directory.
/// <paramref name="Sources"/> set means <paramref name="TargetPath"/> is a directory compiled from its sources, not a solution or project.
/// <paramref name="Catalogs"/> are the user catalogs named on the command line, checked before the scan; null means none.
/// <paramref name="Baseline"/> is the file of known findings to leave out, checked before the scan; <paramref name="WriteBaseline"/> is the file to write them to.
/// <paramref name="Signatures"/> set means the Authenticode and package signatures are read too; null means off.
/// </summary>
public sealed record ScanOptions(
    string TargetPath,
    string OutputDirectory,
    CbomVersion CbomVersion = CbomVersion.V1_7,
    bool Sarif = false,
    FailOn FailOn = FailOn.QuantumVulnerable,
    bool IncludeHidden = false,
    bool Verbose = false,
    string? FilesRoot = null,
    bool FailOnPartial = false,
    SourcesOptions? Sources = null,
    SignatureOptions? Signatures = null,
    IReadOnlyList<string>? Catalogs = null,
    string? Baseline = null,
    string? WriteBaseline = null)
{
    /// <summary>The scanned directory, or the directory of the scanned solution or project.</summary>
    public string TargetDirectory => Sources is null ? Path.GetDirectoryName(TargetPath)! : TargetPath;

    // A directory name can contain dots, so only a file loses its extension.
    public string TargetName => Sources is null ? Path.GetFileNameWithoutExtension(TargetPath) : Path.GetFileName(TargetPath);

    // The project's own directory by default, so one project in a monorepo does not pick up other projects' test keys.
    public string FilesDirectory => FilesRoot ?? TargetDirectory;
}
