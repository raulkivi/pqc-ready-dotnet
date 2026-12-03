namespace PqcReady.Core;

public static class Catalog
{
    private static readonly Dictionary<string, AlgorithmRow> ByName =
        CatalogData.Algorithms.ToDictionary(r => r.Algorithm, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<AlgorithmRow> Algorithms { get; } = CatalogData.Algorithms;

    /// <summary>Keyed by algorithm name.</summary>
    public static IReadOnlyDictionary<string, ParameterRule> ParameterRules { get; } = CatalogData.ParameterRules;

    public static AlgorithmRow? Find(string algorithm) => ByName.TryGetValue(algorithm, out var row) ? row : null;
}
