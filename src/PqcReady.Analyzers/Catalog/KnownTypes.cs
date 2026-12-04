using System.Runtime.CompilerServices;
using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The <see cref="ApiCatalog"/> types resolved for one compilation, keyed by symbol. Built once per compilation and
/// shared by every rule, so matching is a dictionary lookup with <see cref="SymbolEqualityComparer"/>, never a
/// <c>GetTypeByMetadataName</c> call or a display-string comparison per operation.
/// </summary>
internal sealed class KnownTypes
{
    private static readonly ConditionalWeakTable<Compilation, KnownTypes> Cache = new();

    private readonly Dictionary<INamedTypeSymbol, ApiRow[]> rowsByType = new(SymbolEqualityComparer.Default);

    private KnownTypes(Compilation compilation)
    {
        foreach (var group in ApiCatalog.Rows.GroupBy(row => row.Type))
        {
            // A type from a package the project does not reference is simply absent.
            if (compilation.GetTypeByMetadataName(group.Key) is { } type)
            {
                rowsByType[type] = group.ToArray();
            }
        }
    }

    internal static KnownTypes For(Compilation compilation) =>
        Cache.GetValue(compilation, created => new KnownTypes(created));

    internal IReadOnlyList<ApiRow> RowsOf(ITypeSymbol? type) =>
        type is INamedTypeSymbol named && rowsByType.TryGetValue(named.OriginalDefinition, out var rows) ? rows : Array.Empty<ApiRow>();

    /// <summary>The type and its base types, most derived first.</summary>
    internal static IEnumerable<ITypeSymbol> SelfAndBases(ITypeSymbol? type)
    {
        for (; type is not null; type = type.BaseType)
        {
            yield return type;
        }
    }
}
