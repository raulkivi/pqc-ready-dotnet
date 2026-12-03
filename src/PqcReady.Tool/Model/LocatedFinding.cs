using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>A classification (Core's <see cref="Core.Finding"/>) at a place in the repository.</summary>
public sealed record LocatedFinding(
    Finding Finding,
    AlgorithmUse Use,
    FindingSeverity Severity,
    FindingLocation Location,
    FindingOrigin Origin = FindingOrigin.Code,
    bool IsSuppressed = false)
{
    public string RuleId => Finding.RuleId;

    public Classification Classification => Finding.Classification;
}
