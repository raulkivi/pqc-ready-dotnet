using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// An algorithm picked by a name string, as <c>CryptoConfig.CreateFromName("RSA")</c> and Bouncy Castle's
/// <c>SignerUtilities.GetSigner("SHA256withRSA")</c> do. <see cref="IsConstant"/> is false when
/// the name is read at run time, which no rule can classify.
/// </summary>
internal sealed class NamedAlgorithm
{
    private NamedAlgorithm(bool isConstant, IReadOnlyList<AlgorithmUse> uses)
    {
        IsConstant = isConstant;
        Uses = uses;
    }

    internal bool IsConstant { get; }

    /// <summary>
    /// The classified algorithms the constant name selects, such as RSA and SHA-256 for "SHA256withRSA"; empty for a run-time
    /// name or an unclassified one.
    /// </summary>
    internal IReadOnlyList<AlgorithmUse> Uses { get; }

    /// <summary>The name-taking API an operation calls, or null when it is not one or the name is out of scope.</summary>
    internal static NamedAlgorithm? Find(IOperation operation, AlgorithmApiMap map)
    {
        var row = map.RowsFor(operation).FirstOrDefault(r => r.Role is ApiRole.AlgorithmNameFactory or ApiRole.HashNameWrapper or ApiRole.HashNameParameter);
        if (row?.Parameter is not { } parameter || OperationMethods.ArgumentNamed(operation, parameter) is not { } argument)
        {
            return null;
        }

        // A hash name alone is not a use; only the signature and request APIs that take it make it one.
        if (row.Role == ApiRole.HashNameWrapper && map.Find(ConsumerOf(operation), ApiRole.HashConsumer) is null)
        {
            return null;
        }

        var name = OperationMethods.Unwrap(argument.Value);

        // An object parameter also takes a hash instance or a Type, which are not names. A wrapper reports the name it wraps.
        if (row.Role == ApiRole.HashNameParameter
            && (name?.Type?.SpecialType != SpecialType.System_String || map.Find(name, ApiRole.HashNameWrapper) is not null))
        {
            return null;
        }

        // Roslyn folds const fields and concatenations into the constant value, so no extra resolving is needed here.
        var value = name?.ConstantValue;
        return value is { HasValue: true }
            ? new NamedAlgorithm(true, value.Value.Value is string text ? (row.Names ?? AlgorithmNameTable.Instance).Find(text) : Array.Empty<AlgorithmUse>())
            : new NamedAlgorithm(false, Array.Empty<AlgorithmUse>());
    }

    /// <summary>The call that takes an operation as an argument, through the conversion an <c>object</c> parameter adds.</summary>
    private static IOperation? ConsumerOf(IOperation operation)
    {
        var parent = operation.Parent;
        while (parent is IConversionOperation or IParenthesizedOperation)
        {
            parent = parent.Parent;
        }

        return parent is IArgumentOperation argument ? argument.Parent : null;
    }
}
