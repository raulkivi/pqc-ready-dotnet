namespace PqcReady.Tool.Model;

public enum CoverageStatus
{
    Analyzed,
    Failed,
    Skipped,
}

/// <summary>What the scan did with one project. <paramref name="Path"/> is repository-relative.</summary>
public sealed record ProjectCoverage(
    string Name,
    string Path,
    string Language,
    CoverageStatus Status,
    int SourceFiles,
    int UnresolvedReferences,
    string? Note);
