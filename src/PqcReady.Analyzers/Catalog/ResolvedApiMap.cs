using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// <see cref="AlgorithmApiMap"/> rows keyed by their resolved type. Built once per compilation so each operation
/// costs one dictionary lookup instead of a <c>GetTypeByMetadataName</c> call per row.
/// </summary>
internal sealed class ResolvedApiMap
{
    private readonly Dictionary<INamedTypeSymbol, List<AlgorithmApiMap.Entry>> entriesByType =
        new(SymbolEqualityComparer.Default);

    internal ResolvedApiMap(Compilation compilation, IEnumerable<AlgorithmApiMap.Entry> entries)
    {
        foreach (var entry in entries)
        {
            if (compilation.GetTypeByMetadataName(entry.MetadataName) is not { } type)
            {
                continue;
            }

            if (!entriesByType.TryGetValue(type, out var list))
            {
                entriesByType[type] = list = new List<AlgorithmApiMap.Entry>();
            }

            list.Add(entry);
        }
    }

    /// <summary>The algorithm name when <paramref name="target"/> is a mapped API; otherwise null.</summary>
    internal string? Match(ISymbol target)
    {
        if (target.ContainingType is not { } type || !entriesByType.TryGetValue(type, out var entries))
        {
            return null;
        }

        foreach (var entry in entries)
        {
            if (AlgorithmApiMap.IsAccessMatch(entry, target))
            {
                return entry.Algorithm;
            }
        }

        return null;
    }
}
