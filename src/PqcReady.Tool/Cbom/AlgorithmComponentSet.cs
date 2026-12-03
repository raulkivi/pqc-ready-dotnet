using PqcReady.Tool.Model;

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
    /// The sized asset of the same algorithm at the same line; failing that, the only sized asset of that algorithm in the file
    /// (a later statement uses the key created above it). Several candidates stay apart: no guessing.
    /// </summary>
    private static AlgorithmAsset? SizedSibling(Occurrence occurrence, List<Occurrence> sized)
    {
        var sameAlgorithm = sized
            .Where(s => s.Asset.Use.Algorithm == occurrence.Asset.Use.Algorithm && s.Location.Path == occurrence.Location.Path)
            .ToList();
        if (occurrence.Location.Line is not null)
        {
            var sameLine = sameAlgorithm.Where(s => s.Location.Line == occurrence.Location.Line).Select(s => s.Asset)
                .OrderBy(a => a.Name, StringComparer.Ordinal).FirstOrDefault();
            if (sameLine is not null)
            {
                return sameLine;
            }
        }

        var names = sameAlgorithm.Select(s => s.Asset.Name).Distinct(StringComparer.Ordinal).ToList();
        return names.Count == 1 ? sameAlgorithm[0].Asset : null;
    }

    private static List<T> Of<T>(Dictionary<string, List<T>> map, string name) =>
        map.TryGetValue(name, out var list) ? list : map[name] = [];

    private static IEnumerable<Occurrence> Collect(ScanResult result)
    {
        foreach (var finding in result.Findings)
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
