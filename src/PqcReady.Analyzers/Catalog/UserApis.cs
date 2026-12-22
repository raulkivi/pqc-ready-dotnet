using System.Runtime.CompilerServices;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>The user catalog entries whose type exists in one compilation, matched to the members an operation reaches.</summary>
internal sealed class UserApis
{
    // The IDE makes a compilation per edit but keeps the text of an unchanged file, so each version of the file is parsed once.
    private static readonly ConditionalWeakTable<SourceText, UserCatalog> Parsed = new();

    private readonly Dictionary<INamedTypeSymbol, UserApi[]> apisByType = new(SymbolEqualityComparer.Default);

    private UserApis(Compilation compilation, IEnumerable<UserApi> apis)
    {
        foreach (var group in apis.Distinct().GroupBy(api => api.Type))
        {
            if (compilation.GetTypeByMetadataName(group.Key) is { } type)
            {
                apisByType[type] = group.ToArray();
            }
        }
    }

    internal bool IsEmpty => apisByType.Count == 0;

    internal static UserApis For(Compilation compilation, AnalyzerOptions options, CancellationToken cancellationToken) =>
        new(compilation, Files(options, cancellationToken).SelectMany(file => file.Catalog.Entries).Select(entry => entry.Api));

    /// <summary>The user catalogs among the additional files.</summary>
    internal static IEnumerable<(AdditionalText File, SourceText Text, UserCatalog Catalog)> Files(AnalyzerOptions options, CancellationToken cancellationToken)
    {
        foreach (var file in options.AdditionalFiles.Where(file => UserCatalog.IsCatalogFile(file.Path)))
        {
            if (file.GetText(cancellationToken) is { } text)
            {
                yield return (file, text, Parsed.GetValue(text, created => UserCatalog.Parse(created.ToString())));
            }
        }
    }

    internal IEnumerable<UserApi> Of(IOperation operation)
    {
        var member = OperationMethods.TargetOf(operation);
        if (member is null)
        {
            return Array.Empty<UserApi>();
        }

        // Visual Basic binds "data.Digest()" to a reduced method that is not static.
        member = (member as IMethodSymbol)?.ReducedFrom ?? member;
        return TypesOf(operation, member).SelectMany(ApisOf).Where(api => IsMatch(api, member));
    }

    private static IEnumerable<ITypeSymbol> TypesOf(IOperation operation, ISymbol member)
    {
        if (member.IsStatic || member is IMethodSymbol { MethodKind: MethodKind.Constructor })
        {
            return new[] { member.ContainingType };
        }

        var receiver = (operation as IInvocationOperation)?.Instance ?? (operation as IMemberReferenceOperation)?.Instance;

        // An interface has no base type, so a member it inherits is found on the interface that declares it.
        return KnownTypes.SelfAndBases(receiver?.Type)
            .Concat(new[] { member.ContainingType })
            .Distinct<ITypeSymbol>(SymbolEqualityComparer.Default);
    }

    private UserApi[] ApisOf(ITypeSymbol type) =>
        type is INamedTypeSymbol named && apisByType.TryGetValue(named.OriginalDefinition, out var apis) ? apis : Array.Empty<UserApi>();

    private static bool IsMatch(UserApi api, ISymbol member) => api.Kind switch
    {
        UserApiMember.Constructor => member is IMethodSymbol { MethodKind: MethodKind.Constructor },
        UserApiMember.Method => member is IMethodSymbol && member.Name == api.Member,
        _ => member is IPropertySymbol && member.Name == api.Member,
    };
}
