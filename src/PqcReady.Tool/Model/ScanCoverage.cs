namespace PqcReady.Tool.Model;

/// <summary>
/// What the scan could see. A project that failed, was skipped or compiled with unresolved references produces no findings,
/// so a clean inventory is only meaningful when <see cref="IsPartial"/> is false.
/// </summary>
public sealed record ScanCoverage(IReadOnlyList<ProjectCoverage> Projects)
{
    public static ScanCoverage Empty { get; } = new([]);

    public int Analyzed => Count(CoverageStatus.Analyzed);

    public int Failed => Count(CoverageStatus.Failed);

    public int Skipped => Count(CoverageStatus.Skipped);

    public int SourceFiles => Projects.Sum(p => p.SourceFiles);

    public int UnresolvedReferences => Projects.Sum(p => p.UnresolvedReferences);

    public bool IsPartial => Failed > 0 || Skipped > 0 || UnresolvedReferences > 0;

    private int Count(CoverageStatus status) => Projects.Count(p => p.Status == status);
}
