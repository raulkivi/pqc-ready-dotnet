namespace PqcReady.Tool.Model;

/// <summary>Path is relative to the repository root with forward slashes, so outputs match across machines.</summary>
public sealed record FindingLocation(string Path, int? Line = null, int? Column = null)
{
    public override string ToString() => Line is { } line ? $"{Path}:{line}" : Path;
}
