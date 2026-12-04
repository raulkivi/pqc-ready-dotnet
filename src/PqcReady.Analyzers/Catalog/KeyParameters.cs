using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reads the key size or curve that a key-creating call fixes, so PQC001 and PQC002 can report them.
/// Anything not provable from the same method is left null: an unknown parameter must not name a sized component.
/// </summary>
internal static class KeyParameters
{
    /// <summary>
    /// The use for a creation such as <c>RSA.Create(3072)</c> or <c>ECDsa.Create(curve)</c>, including a later <c>local.KeySize = n</c>.
    /// A parameterless creation that the method never resizes or imports into gets its type's documented default.
    /// </summary>
    internal static AlgorithmUse OfCreation(string algorithm, IOperation operation)
    {
        var curve = FirstCurveArgument(operation);
        var bits = IsSizedByInt(algorithm) ? OperationMethods.KeySizeArgument(operation)?.Bits ?? AssignedKeySize(operation) : null;
        if (bits is null && IsSizedByInt(algorithm) && DefaultKeySize(operation) is { } fallback)
        {
            return new AlgorithmUse(algorithm, KeySizeBits: fallback, Curve: curve, KeySizeSource: AlgorithmUse.TypeDefault);
        }

        return new AlgorithmUse(algorithm, KeySizeBits: bits, Curve: curve);
    }

    /// <summary>The use for a key expression: a creation, or a local that is initialized once with one.</summary>
    internal static AlgorithmUse OfKey(string algorithm, IOperation? key)
    {
        key = OperationMethods.Unwrap(key);
        if (key is ILocalReferenceOperation reference)
        {
            key = LocalValues.InitializerOf(reference);
        }

        return key is IInvocationOperation or IObjectCreationOperation ? OfCreation(algorithm, key) : new AlgorithmUse(algorithm);
    }

    // Only RSA and DSA take a size in bits; an int on an EC constructor is a different quantity.
    private static bool IsSizedByInt(string algorithm) => algorithm is "RSA" or "DSA";

    private static string? FirstCurveArgument(IOperation operation) =>
        OperationMethods.ArgumentsOf(operation).Select(a => ConstantValues.CurveNameOf(a.Value)).FirstOrDefault(curve => curve is not null);

    private static int? AssignedKeySize(IOperation creation)
    {
        if (LocalValues.LocalHolding(creation) is not { } local)
        {
            return null;
        }

        var sizes = LocalValues.MemberAssignments(local, creation, "KeySize")
            .Select(OperationMethods.IntOf)
            .Where(bits => bits is not null)
            .Distinct()
            .ToList();

        // Two different sizes mean the value depends on control flow this rule does not follow.
        return sizes.Count == 1 ? sizes[0] : null;
    }

    private static int? DefaultKeySize(IOperation creation)
    {
        var (type, initializer) = creation switch
        {
            IInvocationOperation { TargetMethod: { IsStatic: true, Name: "Create" } method, Arguments.Length: 0 } => (method.ContainingType, null),
            IObjectCreationOperation { Constructor: { } constructor, Arguments.Length: 0 } created => (constructor.ContainingType, created.Initializer),
            _ => ((INamedTypeSymbol?)null, (IObjectOrCollectionInitializerOperation?)null),
        };
        if (type is null || KeySizeDefaults.Of(type.ToDisplayString()) is not { } bits || SetsKeySize(initializer))
        {
            return null;
        }

        // Only a key held in a local is followed; a field, argument or return value may be resized or imported elsewhere.
        var local = LocalValues.LocalHolding(creation);
        return local is not null && !IsResizedOrImported(creation, local) ? bits : null;
    }

    private static bool SetsKeySize(IObjectOrCollectionInitializerOperation? initializer) =>
        initializer is not null
        && initializer.Initializers.OfType<IAssignmentOperation>().Any(a => a.Target is IPropertyReferenceOperation { Property.Name: "KeySize" });

    // Any KeySize write, constant or not, or an import replaces the default key.
    private static bool IsResizedOrImported(IOperation creation, ILocalSymbol local) =>
        LocalValues.MemberAssignments(local, creation, "KeySize").Any()
        || LocalValues.ScopeOf(local, creation).DescendantsAndSelf().Any(operation =>
            operation is IInvocationOperation { Instance: ILocalReferenceOperation receiver, TargetMethod.Name: var name }
            && SymbolEqualityComparer.Default.Equals(receiver.Local, local)
            && (name.StartsWith("Import", StringComparison.Ordinal) || name == "FromXmlString"));
}
