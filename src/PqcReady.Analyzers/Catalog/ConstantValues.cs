using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reads curves and key lengths the analyzer can prove from the code. Roslyn already folds <c>const</c> fields, locals
/// and expressions into <see cref="IOperation.ConstantValue"/>, so a null result means "unknown" and never reports.
/// Which APIs name a curve or size a byte array is <see cref="ApiCatalog"/> data.
/// </summary>
internal static class ConstantValues
{
    /// <summary>Catalog curve name of an <c>ECCurve</c> expression; null when the curve is not a readable constant.</summary>
    internal static string? CurveOf(IOperation? value, AlgorithmApiMap map)
    {
        value = OperationMethods.Unwrap(value);
        if (map.Find(value, ApiRole.CurveName) is not { } row)
        {
            return null;
        }

        // A NamedCurves property is named after its curve; a factory method takes the name or OID as an argument.
        var name = row.Parameter is null
            ? (value as IPropertyReferenceOperation)?.Property.Name
            : OperationMethods.StringOf(OperationMethods.ArgumentNamed(value!, row.Parameter)?.Value);
        return CurveNamed(name);
    }

    /// <summary>Catalog name for a curve name or OID as Bouncy Castle and the BCL spell it; null when unknown.</summary>
    internal static string? CurveNamed(string? nameOrOid) => nameOrOid is null ? null : Curves.Find(nameOrOid)?.Name;

    /// <summary>
    /// Length in bytes of a byte array of constant length: <c>new byte[16]</c>, a literal, a sized factory such as
    /// <c>RandomNumberGenerator.GetBytes(16)</c>, or a local that is never written again and holds one.
    /// </summary>
    internal static int? ByteLengthOf(IOperation? operation, AlgorithmApiMap map)
    {
        switch (OperationMethods.Unwrap(operation))
        {
            case IArrayCreationOperation { Initializer: { } initializer }:
                return initializer.ElementValues.Length;

            case IArrayCreationOperation { DimensionSizes.Length: 1 } array:
                return OperationMethods.IntOf(array.DimensionSizes[0]);

            case ILocalReferenceOperation reference:
                return ByteLengthOf(LocalValues.InitializerOf(reference), map);

            case IInvocationOperation call when map.Find(call, ApiRole.SizedBytes) is { Parameter: { } parameter }:
                return OperationMethods.IntOf(OperationMethods.ArgumentNamed(call, parameter)?.Value);

            case { } other:
                return StackAllocLength(other);

            default:
                return null;
        }
    }

    // IOperation has no stackalloc node (it is OperationKind.None), so the length comes from the syntax.
    private static int? StackAllocLength(IOperation operation) => operation.Syntax switch
    {
        StackAllocArrayCreationExpressionSyntax { Initializer: { } initializer } => initializer.Expressions.Count,
        StackAllocArrayCreationExpressionSyntax { Type: ArrayTypeSyntax { RankSpecifiers.Count: 1 } array } when array.RankSpecifiers[0].Sizes.Count == 1 =>
            operation.SemanticModel?.GetConstantValue(array.RankSpecifiers[0].Sizes[0]) is { HasValue: true, Value: int length } ? length : null,
        ImplicitStackAllocArrayCreationExpressionSyntax implicitLength => implicitLength.Initializer.Expressions.Count,
        _ => null,
    };
}
