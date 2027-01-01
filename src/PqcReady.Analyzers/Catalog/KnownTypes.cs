using System.Collections.Concurrent;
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

    private static readonly ILookup<string, ApiRow> LibraryRows =
        ApiCatalog.Rows.Where(row => row.Access == ApiAccess.Library).ToLookup(row => row.Type, StringComparer.Ordinal);

    private readonly ConcurrentDictionary<INamedTypeSymbol, ApiRow[]> libraryRowsByType = new(SymbolEqualityComparer.Default);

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

    /// <summary>The <see cref="ApiAccess.Library"/> rows that name the type, a type around it or a namespace around it.</summary>
    internal IReadOnlyList<ApiRow> LibraryRowsOf(INamedTypeSymbol type) => libraryRowsByType.GetOrAdd(type.OriginalDefinition, MatchLibraryRows);

    private static ApiRow[] MatchLibraryRows(INamedTypeSymbol type)
    {
        // Creating or inspecting a library's exception does no cryptography.
        if (SelfAndBases(type).Any(IsException))
        {
            return Array.Empty<ApiRow>();
        }

        var rows = new List<ApiRow>();
        for (ISymbol scope = type; scope is not INamespaceSymbol { IsGlobalNamespace: true }; scope = scope.ContainingSymbol)
        {
            rows.AddRange(LibraryRows[scope.ToDisplayString(SymbolDisplayFormat.CSharpErrorMessageFormat)]);
        }

        return rows.ToArray();
    }

    private static bool IsException(ITypeSymbol type) =>
        type is { Name: "Exception", ContainingNamespace: { Name: "System", ContainingNamespace.IsGlobalNamespace: true } };

    /// <summary>The type and its base types, most derived first.</summary>
    internal static IEnumerable<ITypeSymbol> SelfAndBases(ITypeSymbol? type)
    {
        for (; type is not null; type = type.BaseType)
        {
            yield return type;
        }
    }
}
