using Microsoft.CodeAnalysis;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// What is wrong with a user catalog: the parse errors, and entries whose type exists in the compilation but has no such member or
/// parameter. A type that is absent is no problem, because one file serves all projects of a solution.
/// </summary>
internal static class UserCatalogProblems
{
    internal static IEnumerable<UserCatalogError> In(UserCatalog catalog, Compilation compilation)
    {
        foreach (var error in catalog.Errors)
        {
            yield return error;
        }

        foreach (var entry in catalog.Entries)
        {
            if (compilation.GetTypeByMetadataName(entry.Api.Type) is { } type && Of(entry.Api, type) is { } message)
            {
                yield return new UserCatalogError(entry.Line, message);
            }
        }
    }

    private static string? Of(UserApi api, INamedTypeSymbol type)
    {
        if (api.Kind == UserApiMember.Property)
        {
            return MembersOf<IPropertySymbol>(api, type).Any() ? null : $"{api.Type} has no property \"{api.Member}\"";
        }

        var methods = api.Kind == UserApiMember.Constructor ? type.InstanceConstructors.ToList() : MembersOf<IMethodSymbol>(api, type).ToList();
        if (methods.Count == 0)
        {
            return api.Kind == UserApiMember.Constructor ? $"{api.Type} has no constructor" : $"{api.Type} has no method \"{api.Member}\"";
        }

        var parameters = methods.SelectMany(method => method.Parameters).ToList();
        if (api.KeyBits is { } bits && !parameters.Any(p => p.Name == bits && p.Type.SpecialType == SpecialType.System_Int32))
        {
            return $"no overload has an int parameter \"{bits}\"";
        }

        return api.KeyBytes is { } bytes && !parameters.Any(p => p.Name == bytes && HoldsBytes(p.Type))
            ? $"no overload has a byte parameter \"{bytes}\""
            : null;
    }

    // A static member is called on the type that declares it, so an entry must name that type; an instance member may be inherited.
    private static IEnumerable<TSymbol> MembersOf<TSymbol>(UserApi api, INamedTypeSymbol type)
        where TSymbol : ISymbol =>
        KnownTypes.SelfAndBases(type)
            .Concat(type.AllInterfaces.Where(_ => type.TypeKind == TypeKind.Interface))
            .SelectMany(owner => owner.GetMembers(api.Member!))
            .OfType<TSymbol>()
            .Where(member => !member.IsStatic || SymbolEqualityComparer.Default.Equals(member.ContainingType, type));

    // byte[], Span<byte>, ReadOnlySpan<byte> and the like.
    private static bool HoldsBytes(ITypeSymbol type) => type switch
    {
        IArrayTypeSymbol array => array.ElementType.SpecialType == SpecialType.System_Byte,
        INamedTypeSymbol { TypeArguments.Length: 1 } named => named.TypeArguments[0].SpecialType == SpecialType.System_Byte,
        _ => false,
    };
}
