using Microsoft.CodeAnalysis;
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
    /// <summary>
    /// Catalog curve name of an <c>ECCurve</c> expression, or of a curve carrier such as <c>ECParameters</c> built in the
    /// same method; null when the curve is not a readable constant.
    /// </summary>
    internal static string? CurveOf(IOperation? value, AlgorithmApiMap map)
    {
        value = OperationMethods.Unwrap(value);
        if (map.Find(value, ApiRole.CurveName) is { } row)
        {
            // A NamedCurves property is named after its curve; a factory method takes the name or OID as an argument.
            var name = row.Parameter is null
                ? (value as IPropertyReferenceOperation)?.Property.Name
                : OperationMethods.StringOf(OperationMethods.ArgumentNamed(value!, row.Parameter)?.Value);
            return CurveNamed(name);
        }

        return map.FindType(value?.Type, ApiRole.CurveCarrier) is { Member: { } member } ? CarriedCurve(value!, member, map) : null;
    }

    // The values written to the carrier's member: in its object initializer, or, for a local, in its initializer and later
    // member assignments. One readable curve is the answer; an unreadable or second curve makes it unknown.
    private static string? CarriedCurve(IOperation carrier, string member, AlgorithmApiMap map)
    {
        var written = carrier switch
        {
            IObjectCreationOperation creation => InitializedMember(creation, member),
            ILocalReferenceOperation reference when !LocalValues.IsWritten(reference) => InitializedMember(LocalValues.InitializerOf(reference) as IObjectCreationOperation, member)
                .Concat(LocalValues.MemberAssignments(reference.Local, reference, member)),
            _ => Enumerable.Empty<IOperation>(),
        };
        var curves = written.Select(value => CurveOf(value, map)).Distinct().ToList();
        return curves.Count == 1 ? curves[0] : null;
    }

    private static IEnumerable<IOperation> InitializedMember(IObjectCreationOperation? creation, string member) =>
        creation?.Initializer?.Initializers.OfType<IAssignmentOperation>()
            .Where(assignment => assignment.Target switch
            {
                IFieldReferenceOperation field => field.Field.Name == member,
                IPropertyReferenceOperation property => property.Property.Name == member,
                _ => false,
            })
            .Select(assignment => assignment.Value)
        ?? Enumerable.Empty<IOperation>();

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

    // IOperation has no stackalloc node (it is OperationKind.None), so the length comes from the syntax. The analyzer must not
    // reference Microsoft.CodeAnalysis.CSharp (RS1038: it also serves Visual Basic), so the C# nodes are recognized by their
    // text shape: an initializer starts with "{" and a size sits in the bracket pair.
    private static int? StackAllocLength(IOperation operation)
    {
        var syntax = operation.Syntax;
        if (operation.Language != LanguageNames.CSharp || !syntax.ToString().StartsWith("stackalloc", StringComparison.Ordinal))
        {
            return null;
        }

        var nodes = syntax.DescendantNodes().ToList();
        if (nodes.FirstOrDefault(node => node.ToString().StartsWith("{", StringComparison.Ordinal)) is { } initializer)
        {
            return initializer.ChildNodes().Count();
        }

        var sizes = nodes.FirstOrDefault(node => node.ToString().StartsWith("[", StringComparison.Ordinal))?.ChildNodes().ToList();
        return sizes is { Count: 1 } && operation.SemanticModel?.GetConstantValue(sizes[0]) is { HasValue: true, Value: int length } ? length : null;
    }
}
