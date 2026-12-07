using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reads the key size, curve or parameter set that a key-creating call fixes, so the rules and the CBOM can report them.
/// Anything not provable from the same method is left null: an unknown parameter must not name a sized component.
/// </summary>
internal static class KeyParameters
{
    /// <summary>
    /// The use for a <see cref="ApiRole.KeyFactory"/> call such as <c>RSA.Create(3072)</c>, <c>ECDsa.Create(curve)</c> or
    /// <c>MLKem.GenerateKey(set)</c>, including a later <c>local.KeySize = n</c>. A parameterless creation that the
    /// method never resizes or imports into gets the row's documented default.
    /// </summary>
    internal static AlgorithmUse OfCreation(ApiRow factory, IOperation operation, AlgorithmApiMap map)
    {
        var algorithm = factory.Algorithm!;
        var use = new AlgorithmUse(
            algorithm,
            Curve: ConstantValues.CurveOfCreation(operation, map),
            ParameterSet: ParameterSetOf(operation, algorithm, map));
        if (!IsSizedByInt(algorithm))
        {
            return use;
        }

        var bits = OperationMethods.KeySizeArgument(operation)?.Bits ?? AssignedKeySize(operation);
        if (bits is null && DefaultKeySize(factory, operation) is { } fallback)
        {
            return use with { KeySizeBits = fallback, KeySizeSource = AlgorithmUse.TypeDefault };
        }

        return use with { KeySizeBits = bits };
    }

    /// <summary>The use for a key expression: a creation, or a local that is initialized once with one.</summary>
    internal static AlgorithmUse OfKey(string algorithm, IOperation? key, AlgorithmApiMap map)
    {
        key = OperationMethods.Unwrap(key);
        if (key is ILocalReferenceOperation reference)
        {
            key = LocalValues.InitializerOf(reference);
        }

        return map.Find(key, ApiRole.KeyFactory) is { } factory && key is not null
            ? OfCreation(factory, key, map) with { Algorithm = algorithm }
            : new AlgorithmUse(algorithm);
    }

    /// <summary>The parameter set a factory argument names; for a composite set, the composite's name.</summary>
    internal static string? ParameterSetOf(IOperation operation, string algorithm, AlgorithmApiMap map) =>
        OperationMethods.ArgumentsOf(operation)
            .Select(argument => map.Find(argument.Value, ApiRole.ParameterSet))
            .FirstOrDefault(row => row is not null && row.Uses[0].Algorithm == algorithm)?.Label;

    // Only RSA and DSA take a size in bits; an int on an EC constructor is a different quantity.
    private static bool IsSizedByInt(string algorithm) => algorithm is "RSA" or "DSA";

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

    private static int? DefaultKeySize(ApiRow factory, IOperation creation)
    {
        var parameterless = creation switch
        {
            IInvocationOperation { Arguments.Length: 0 } => true,
            IObjectCreationOperation { Arguments.Length: 0 } created => !SetsKeySize(created.Initializer),
            _ => false,
        };
        if (factory.DefaultKeySizeIn(DefiningAssembly(creation)) is not { } bits || !parameterless)
        {
            return null;
        }

        // Only a key held in a local is followed; a field, argument or return value may be resized or imported elsewhere.
        var local = LocalValues.LocalHolding(creation);
        return local is not null && !IsResizedOrImported(creation, local) ? bits : null;
    }

    // The framework variant of a default is keyed by the assembly that defines the member the call binds to.
    private static string? DefiningAssembly(IOperation creation) => creation switch
    {
        IInvocationOperation invocation => invocation.TargetMethod.ContainingAssembly?.Name,
        IObjectCreationOperation { Constructor: { } constructor } => constructor.ContainingAssembly?.Name,
        _ => null,
    };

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
