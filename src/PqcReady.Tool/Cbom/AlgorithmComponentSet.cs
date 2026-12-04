using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Cbom;

/// <summary>
/// Collects every algorithm occurrence of a scan and builds one component per algorithm name.
/// A parameter-less occurrence (<c>RSA</c> from PQC001) joins the sized component (<c>RSA-2048</c> from PQC010) that
/// names the same algorithm at the same file and line, so one construct is one component.
/// </summary>
public static class AlgorithmComponentSet
{
    private sealed record Occurrence(AlgorithmAsset Asset, FindingLocation Location, LocatedFinding? Finding);

    public static IReadOnlyList<CbomComponent> From(ScanResult result)
    {
        var occurrences = Collect(result).ToList();
        var sized = occurrences.Where(o => !IsParameterless(o.Asset)).ToList();

        var assets = new Dictionary<string, AlgorithmAsset>(StringComparer.Ordinal);
        var locations = new Dictionary<string, List<FindingLocation>>(StringComparer.Ordinal);
        var findings = new Dictionary<string, List<LocatedFinding>>(StringComparer.Ordinal);
        foreach (var occurrence in occurrences)
        {
            var target = IsParameterless(occurrence.Asset) ? SizedSibling(occurrence, sized) ?? occurrence.Asset : occurrence.Asset;
            assets.TryAdd(target.Name, target);
            Of(locations, target.Name).Add(occurrence.Location);
            if (occurrence.Finding is { } finding)
            {
                Of(findings, target.Name).Add(finding);
            }
        }

        return assets.Values
            .Select(asset => AlgorithmComponents.Build(asset, findings.GetValueOrDefault(asset.Name) ?? [], locations[asset.Name]))
            .ToList();
    }

    private static bool IsParameterless(AlgorithmAsset asset) => string.Equals(asset.Name, asset.Use.Algorithm, StringComparison.Ordinal);

    /// <summary>
    /// The sized asset of the same algorithm at the same file and line. A same-file fallback would mislabel
    /// <c>RSA.Create()</c> next to <c>RSA.Create(2048)</c>; analyzers now attach parameters, so no guessing is needed.
    /// </summary>
    private static AlgorithmAsset? SizedSibling(Occurrence occurrence, List<Occurrence> sized) =>
        occurrence.Location.Line is null
            ? null
            : sized
                .Where(s => s.Asset.Use.Algorithm == occurrence.Asset.Use.Algorithm
                    && s.Location.Path == occurrence.Location.Path
                    && s.Location.Line == occurrence.Location.Line)
                .Select(s => s.Asset)
                .OrderBy(a => a.Name, StringComparer.Ordinal)
                .FirstOrDefault();

    private static List<T> Of<T>(Dictionary<string, List<T>> map, string name) =>
        map.TryGetValue(name, out var list) ? list : map[name] = [];

    private static IEnumerable<Occurrence> Collect(ScanResult result)
    {
        // A run-time name has no algorithm, so it is not a component; the Markdown and SARIF reports carry it.
        foreach (var finding in result.Findings.Where(f => !SummaryTables.IsRuntimeName(f)))
        {
            yield return new(AlgorithmAsset.From(finding.Use), finding.Location, finding);
        }

        foreach (var certificate in result.Certificates)
        {
            if (certificate.PublicKey is { } key)
            {
                yield return new(AlgorithmAsset.From(key), certificate.Location, null);
            }

            if (certificate.Signature is { } signature)
            {
                yield return new(AlgorithmAsset.From(signature), certificate.Location, null);
            }
        }

        foreach (var key in result.Keys)
        {
            if (key.Use is { } use)
            {
                yield return new(AlgorithmAsset.From(use), key.Location, null);
            }
        }
    }
}
