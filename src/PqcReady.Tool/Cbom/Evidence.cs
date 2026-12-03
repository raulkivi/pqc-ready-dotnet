using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

public static class Evidence
{
    /// <summary>Distinct occurrences in path and line order; null when there are none, so no empty object is written.</summary>
    public static CbomEvidence? From(IEnumerable<FindingLocation> locations)
    {
        var occurrences = locations
            .Where(l => l.Path.Length > 0)
            .Select(l => new CbomOccurrence(l.Path, l.Line))
            .Distinct()
            .OrderBy(o => o.Location, StringComparer.Ordinal)
            .ThenBy(o => o.Line)
            .ToList();
        return occurrences.Count == 0 ? null : new CbomEvidence(occurrences);
    }
}
