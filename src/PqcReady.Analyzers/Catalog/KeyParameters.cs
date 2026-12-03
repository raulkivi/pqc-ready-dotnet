using System.Collections.Immutable;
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
    /// <summary>The use for a creation such as <c>RSA.Create(3072)</c> or <c>ECDsa.Create(curve)</c>, including a later <c>local.KeySize = n</c>.</summary>
    internal static AlgorithmUse OfCreation(string algorithm, IOperation operation)
    {
        var curve = FirstCurveArgument(operation);
        var bits = IsSizedByInt(algorithm) ? FirstIntArgument(operation) ?? AssignedKeySize(operation) : null;
        return new AlgorithmUse(algorithm, KeySizeBits: bits, Curve: curve);
    }

    /// <summary>The use for a key expression: a creation, or a local that is initialized once with one.</summary>
    internal static AlgorithmUse OfKey(string algorithm, IOperation? key)
    {
        key = ConstantValues.Unwrap(key);
        if (key is ILocalReferenceOperation reference)
        {
            key = InitializerOf(reference);
        }

        return key is IInvocationOperation or IObjectCreationOperation ? OfCreation(algorithm, key) : new AlgorithmUse(algorithm);
    }

    // Only RSA and DSA take a size in bits; an int on an EC constructor is a different quantity.
    private static bool IsSizedByInt(string algorithm) => algorithm is "RSA" or "DSA";

    private static int? FirstIntArgument(IOperation operation) =>
        ArgumentsOf(operation)
            .Where(a => a.Parameter?.Type.SpecialType == SpecialType.System_Int32)
            .Select(a => ConstantValues.IntOf(a.Value))
            .FirstOrDefault(bits => bits is not null);

    private static string? FirstCurveArgument(IOperation operation) =>
        ArgumentsOf(operation).Select(a => ConstantValues.CurveNameOf(a.Value)).FirstOrDefault(curve => curve is not null);

    private static ImmutableArray<IArgumentOperation> ArgumentsOf(IOperation operation) => operation switch
    {
        IInvocationOperation invocation => invocation.Arguments,
        IObjectCreationOperation creation => creation.Arguments,
        _ => ImmutableArray<IArgumentOperation>.Empty,
    };

    private static int? AssignedKeySize(IOperation creation)
    {
        var local = LocalInitializedBy(creation);
        if (local is null)
        {
            return null;
        }

        var sizes = Root(creation).DescendantsAndSelf().OfType<IAssignmentOperation>()
            .Select(a => KeySizeAssignment.Read(a) is { } read && a.Target is IPropertyReferenceOperation { Instance: ILocalReferenceOperation target }
                && SymbolEqualityComparer.Default.Equals(target.Local, local)
                    ? read.Bits
                    : (int?)null)
            .Where(bits => bits is not null)
            .Distinct()
            .ToList();

        // Two different sizes mean the value depends on control flow this rule does not follow.
        return sizes.Count == 1 ? sizes[0] : null;
    }

    private static ILocalSymbol? LocalInitializedBy(IOperation creation)
    {
        var parent = creation.Parent;
        while (parent is IConversionOperation)
        {
            parent = parent.Parent;
        }

        return parent switch
        {
            IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator } => declarator.Symbol,
            ISimpleAssignmentOperation { Target: ILocalReferenceOperation target } => target.Local,
            _ => null,
        };
    }

    private static IOperation? InitializerOf(ILocalReferenceOperation reference)
    {
        var root = Root(reference);

        // A reassigned local may hold a different key at the use.
        var reassigned = root.DescendantsAndSelf().OfType<ISimpleAssignmentOperation>()
            .Any(a => a.Target is ILocalReferenceOperation target && SymbolEqualityComparer.Default.Equals(target.Local, reference.Local));
        if (reassigned)
        {
            return null;
        }

        var initializer = root.DescendantsAndSelf().OfType<IVariableDeclaratorOperation>()
            .FirstOrDefault(d => SymbolEqualityComparer.Default.Equals(d.Symbol, reference.Local))?.Initializer?.Value;
        return ConstantValues.Unwrap(initializer);
    }

    private static IOperation Root(IOperation operation)
    {
        while (operation.Parent is not null)
        {
            operation = operation.Parent;
        }

        return operation;
    }
}
