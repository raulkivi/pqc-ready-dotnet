using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Baselines;

/// <summary>How often a file had a finding. No line number: an edit above a finding moves it, and it is still the same finding.</summary>
public sealed record BaselineEntry(string Rule, string Algorithm, string Path, int Count);

/// <summary><paramref name="Remaining"/> are the findings the baseline does not cover; <paramref name="Resolved"/> counts the recorded ones that are gone.</summary>
public sealed record BaselineComparison(IReadOnlyList<LocatedFinding> Remaining, int Resolved);

/// <summary>The findings a team already knows, so a build fails only on what was added since.</summary>
public sealed class Baseline(IReadOnlyList<BaselineEntry> entries)
{
    public IReadOnlyList<BaselineEntry> Entries { get; } = entries;

    public static Baseline From(IEnumerable<LocatedFinding> findings) =>
        new([.. findings
            .Where(IsRecorded)
            .GroupBy(KeyOf)
            .Select(g => new BaselineEntry(g.Key.Rule, g.Key.Algorithm, g.Key.Path, g.Count()))
            .OrderBy(e => e.Path, StringComparer.Ordinal)
            .ThenBy(e => e.Rule, StringComparer.Ordinal)
            .ThenBy(e => e.Algorithm, StringComparer.Ordinal)]);

    /// <summary>
    /// When a file has more of a finding than recorded, all of them remain: without line numbers, hiding some would be a guess
    /// at which one is new.
    /// </summary>
    public BaselineComparison Compare(IReadOnlyList<LocatedFinding> findings)
    {
        var recorded = Entries.GroupBy(e => (e.Rule, e.Algorithm, e.Path)).ToDictionary(g => g.Key, g => g.Sum(e => e.Count));
        var found = findings.Where(IsRecorded).GroupBy(KeyOf).ToDictionary(g => g.Key, g => g.Count());
        return new BaselineComparison(
            [.. findings.Where(f => !IsRecorded(f) || found[KeyOf(f)] > recorded.GetValueOrDefault(KeyOf(f)))],
            recorded.Sum(entry => Math.Max(0, entry.Value - found.GetValueOrDefault(entry.Key))));
    }

    // Inventory entries never fail a scan. A finding suppressed in source is already accepted there, and is new when that is removed.
    private static bool IsRecorded(LocatedFinding finding) =>
        !finding.IsSuppressed && finding.Classification is not (Classification.PqcInventory or Classification.CnsaApproved);

    private static (string Rule, string Algorithm, string Path) KeyOf(LocatedFinding finding) =>
        (finding.RuleId, AlgorithmNames.Name(finding.Use), finding.Location.Path);
}
