using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// An algorithm picked by a name string, as <c>CryptoConfig.CreateFromName("RSA")</c> does. <see cref="IsConstant"/> is false when
/// the name is read at run time, which no rule can classify.
/// </summary>
internal sealed class NamedAlgorithm
{
    private NamedAlgorithm(bool isConstant, AlgorithmUse? use)
    {
        IsConstant = isConstant;
        Use = use;
    }

    internal bool IsConstant { get; }

    /// <summary>The classified algorithm the constant name selects; null for a run-time name or an unclassified one.</summary>
    internal AlgorithmUse? Use { get; }

    /// <summary>The name-taking API an operation calls, or null when it is not one or the name is out of scope.</summary>
    internal static NamedAlgorithm? Find(IOperation operation, AlgorithmApiMap map)
    {
        var row = map.RowsFor(operation).FirstOrDefault(r => r.Role is ApiRole.AlgorithmNameFactory or ApiRole.HashNameConstructor);
        if (row?.Parameter is not { } parameter || OperationMethods.ArgumentNamed(operation, parameter) is not { } argument)
        {
            return null;
        }

        // A hash name alone is not a use; only the signature and request APIs that take it make it one.
        if (row.Role == ApiRole.HashNameConstructor
            && !(operation.Parent is IArgumentOperation { Parent: { } consumer } && map.Find(consumer, ApiRole.HashConsumer) is not null))
        {
            return null;
        }

        // Roslyn folds const fields and concatenations into the constant value, so no extra resolving is needed here.
        var value = OperationMethods.Unwrap(argument.Value)?.ConstantValue;
        return value is { HasValue: true }
            ? new NamedAlgorithm(true, value.Value.Value is string name ? AlgorithmNameTable.Find(name) : null)
            : new NamedAlgorithm(false, null);
    }
}
