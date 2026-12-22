using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Where one <c>int</c> parameter of a helper goes: straight into a key size, or on to parameters of other helpers.
/// Every reference to the parameter must be understood. A comparison, an assignment or a call to unknown code may be a
/// guard that rejects or raises a weak size, so one such reference makes the parameter unusable.
/// </summary>
internal sealed class KeySizeParameter
{
    private readonly List<IParameterSymbol> forwards = new();
    private readonly List<IOperation> assignments = new();

    private KeySizeParameter()
    {
    }

    /// <summary>True when every call of the helper uses the parameter as a key size, here or in a helper it calls.</summary>
    internal bool IsAlwaysUsed { get; private set; }

    /// <summary>The parameters of other helpers that receive the value; each must be a key size parameter too.</summary>
    internal IReadOnlyList<IParameterSymbol> Forwards => forwards;

    /// <summary>The flow of <paramref name="parameter"/>; null when it reaches no key size or goes anywhere it may be tested or changed.</summary>
    internal static KeySizeParameter? Of(
        IParameterSymbol parameter, IReadOnlyCollection<IOperation> body, IReadOnlyList<IOperation> references, AlgorithmApiMap map, string algorithm)
    {
        var flow = new KeySizeParameter();
        var holders = new List<ISymbol> { parameter };
        for (var i = 0; i < holders.Count; i++)
        {
            var holder = holders[i];
            foreach (var reference in references.Where(reference => SymbolEqualityComparer.Default.Equals(SymbolOf(reference), holder)))
            {
                if (LocalInitializedWith(reference) is { } local)
                {
                    // A later write to the local is a reference that Accept refuses.
                    holders.Add(local);
                }
                else if (!flow.Accept(reference, body, map, algorithm))
                {
                    return null;
                }
            }
        }

        return flow.IsAlwaysUsed && !flow.ReadsOrReplacesKeySize(body, map, algorithm) ? flow : null;
    }

    /// <summary>The parameter or local an operation refers to; null for other operations.</summary>
    internal static ISymbol? SymbolOf(IOperation operation) => operation switch
    {
        IParameterReferenceOperation reference => reference.Parameter,
        ILocalReferenceOperation reference => reference.Local,
        _ => null,
    };

    private bool Accept(IOperation reference, IReadOnlyCollection<IOperation> body, AlgorithmApiMap map, string algorithm)
    {
        var consumer = ConsumerOf(reference);
        switch (consumer)
        {
            // Printing the size or naming the parameter neither tests nor changes it.
            case INameOfOperation or IInterpolationOperation:
                return true;
            case ISimpleAssignmentOperation assignment when IsKeySize(assignment.Target, map, algorithm):
                assignments.Add(assignment);
                break;
            case IArgumentOperation argument when IsKeySizeArgument(argument, map, algorithm):
                break;
            case IArgumentOperation { Parameter: { } parameter } when HelperParameters.DefinitionOf(parameter) is { } definition:
                forwards.Add(definition);
                break;
            default:
                return false;
        }

        IsAlwaysUsed |= Execution.IsUnconditional(consumer, body);
        return true;
    }

    // Conversions other than int to int may change the value: "(byte)bits" or a user-defined operator.
    private static IOperation? ConsumerOf(IOperation reference)
    {
        var parent = reference.Parent;
        while (parent is IParenthesizedOperation or IConversionOperation { Type.SpecialType: SpecialType.System_Int32, OperatorMethod: null })
        {
            parent = parent.Parent;
        }

        return parent;
    }

    private static ILocalSymbol? LocalInitializedWith(IOperation reference) =>
        ConsumerOf(reference) is IVariableInitializerOperation
        && LocalValues.LocalHolding(reference) is { RefKind: RefKind.None, Type.SpecialType: SpecialType.System_Int32 } local
            ? local
            : null;

    private static bool IsKeySizeArgument(IArgumentOperation argument, AlgorithmApiMap map, string algorithm)
    {
        if (argument is not { Parent: { } call, Parameter: { RefKind: RefKind.None, Type.SpecialType: SpecialType.System_Int32 } parameter }
            || map.RowsFor(call).FirstOrDefault(row => row.Role is ApiRole.KeyFactory or ApiRole.KeyBits && row.Algorithm == algorithm) is not { } row)
        {
            return false;
        }

        return row.Parameter is { } name
            ? parameter.Name == name
            : OperationMethods.ArgumentsOf(call).First(other => other.Parameter?.Type.SpecialType == SpecialType.System_Int32) == argument;
    }

    private static bool IsKeySize(IOperation target, AlgorithmApiMap map, string algorithm) =>
        target is IPropertyReferenceOperation && map.Find(target, ApiRole.KeyBits)?.Algorithm == algorithm;

    // "if (rsa.KeySize < 3072)" tests the size through the key, and "rsa.KeySize = 3072" replaces it.
    private bool ReadsOrReplacesKeySize(IEnumerable<IOperation> body, AlgorithmApiMap map, string algorithm) =>
        body.SelectMany(root => root.DescendantsAndSelf()).Any(operation =>
            IsKeySize(operation, map, algorithm) && !assignments.Contains(operation.Parent!));
}
