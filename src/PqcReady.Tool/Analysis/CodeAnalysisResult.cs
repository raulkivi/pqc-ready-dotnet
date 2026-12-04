using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary><see cref="LoadFailures"/> name projects that were not analyzed; <see cref="Warnings"/> are worth printing but do not fail the scan.</summary>
public sealed record CodeAnalysisResult(
    IReadOnlyList<LocatedFinding> Findings,
    IReadOnlyList<string> LoadFailures,
    IReadOnlyList<string> Warnings,
    ScanCoverage Coverage);
