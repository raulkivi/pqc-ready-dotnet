using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The only lookup from code to <see cref="ApiCatalog"/> rows. Create one per compilation in
/// <c>RegisterCompilationStartAction</c>; static members and constructors match their own type, instance members
/// match the receiver type and its base types.
/// </summary>
internal sealed class AlgorithmApiMap
{
    private readonly KnownTypes known;

    private AlgorithmApiMap(KnownTypes known) => this.known = known;

    internal static AlgorithmApiMap For(Compilation compilation) => new(KnownTypes.For(compilation));

    /// <summary>Rows for the method, constructor, property or field an operation reaches.</summary>
    internal IEnumerable<ApiRow> RowsFor(IOperation? operation) => OperationMethods.Unwrap(operation) switch
    {
        IInvocationOperation invocation => RowsFor(invocation.TargetMethod, invocation.Instance?.Type),
        IObjectCreationOperation { Constructor: { } constructor } => RowsFor(constructor, null),
        // A factory passed as a delegate ("MD5.Create") creates the same algorithm when it runs.
        IMethodReferenceOperation group => RowsFor(group.Method, group.Instance?.Type),
        IPropertyReferenceOperation reference => RowsFor(reference.Property, reference.Instance?.Type),
        IFieldReferenceOperation reference => RowsFor(reference.Field, reference.Instance?.Type),
        _ => Array.Empty<ApiRow>(),
    };

    /// <summary>The first row with <paramref name="role"/> for the member an operation reaches.</summary>
    internal ApiRow? Find(IOperation? operation, ApiRole role) => RowsFor(operation).FirstOrDefault(row => row.Role == role);

    /// <summary>The <see cref="ApiAccess.Type"/> row with <paramref name="role"/> for the type or its nearest base type.</summary>
    internal ApiRow? FindType(ITypeSymbol? type, ApiRole role) =>
        KnownTypes.SelfAndBases(type)
            .SelectMany(known.RowsOf)
            .FirstOrDefault(row => row.Access == ApiAccess.Type && row.Role == role);

    private IEnumerable<ApiRow> RowsFor(ISymbol member, ITypeSymbol? receiver)
    {
        var types = member.IsStatic || member is IMethodSymbol { MethodKind: MethodKind.Constructor }
            ? new ITypeSymbol[] { member.ContainingType }
            : KnownTypes.SelfAndBases(receiver ?? member.ContainingType);
        return types.SelectMany(known.RowsOf).Where(row => IsAccessMatch(row, member)).Concat(LibraryRowsFor(member));
    }

    // Only the declaring type counts: a method that a derived class adds to a library type is not the library's.
    private IEnumerable<ApiRow> LibraryRowsFor(ISymbol member) =>
        member is IMethodSymbol { MethodKind: MethodKind.Constructor or MethodKind.Ordinary or MethodKind.ReducedExtension, ContainingType: { } type }
            ? known.LibraryRowsOf(type).Where(row => !row.Except.Contains(member.Name))
            : Array.Empty<ApiRow>();

    private static bool IsAccessMatch(ApiRow row, ISymbol member) => !row.Except.Contains(member.Name) && row.Access switch
    {
        ApiAccess.Constructor => member is IMethodSymbol { MethodKind: MethodKind.Constructor },
        ApiAccess.StaticMethod => member is IMethodSymbol { IsStatic: true, MethodKind: MethodKind.Ordinary } && IsNamed(row, member),
        ApiAccess.Factory => member is IMethodSymbol { MethodKind: MethodKind.Constructor } or IMethodSymbol { IsStatic: true, MethodKind: MethodKind.Ordinary },
        ApiAccess.StaticProperty => member is IPropertySymbol { IsStatic: true } && IsNamed(row, member),
        ApiAccess.InstanceMethod => member is IMethodSymbol { IsStatic: false, MethodKind: MethodKind.Ordinary } && IsNamed(row, member),
        ApiAccess.InstanceProperty => member is IPropertySymbol { IsStatic: false } && IsNamed(row, member),
        ApiAccess.Field => member is IFieldSymbol && IsNamed(row, member),
        _ => false,
    };

    private static bool IsNamed(ApiRow row, ISymbol member) => row.Member is null || row.Member == member.Name;
}
