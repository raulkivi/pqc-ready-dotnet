using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reports the members named in a user catalog under the rule the classifier gives them. Every rule that classifies an algorithm
/// registers it, and without a user catalog it costs nothing per operation.
/// </summary>
internal static class UserApiUses
{
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var apis = UserApis.For(start.Compilation, start.Options, start.CancellationToken);
        if (!apis.IsEmpty)
        {
            start.RegisterOperationAction(operation => Analyze(operation, apis, map, rule), OperationMethods.ApiUseKinds);
        }
    }

    private static void Analyze(OperationAnalysisContext context, UserApis apis, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var operation = context.Operation;

        // A user catalog adds APIs. It never replaces what the built-in catalog says about one.
        if (IsNotRead(operation) || map.RowsFor(operation).Any())
        {
            return;
        }

        // Two entries can name the size parameters of two overloads; the one that knows the size speaks for the call.
        var uses = apis.Of(operation)
            .Select(api => UseOf(api, operation, map))
            .GroupBy(use => (use.Algorithm, use.HashOutputBits))
            .Select(group => group.OrderBy(use => use.KeySizeBits is null ? 2 : use.KeySizeSource is null ? 0 : 1).First());
        foreach (var use in uses)
        {
            DiagnosticFactory.ReportUserApi(context, rule, use, operation.Syntax);
        }
    }

    private static bool IsNotRead(IOperation operation) =>
        operation.Parent is INameOfOperation
        || (operation.Parent is ISimpleAssignmentOperation assignment && assignment.Target == operation);

    private static AlgorithmUse UseOf(UserApi api, IOperation operation, AlgorithmApiMap map)
    {
        var use = new AlgorithmUse(api.Algorithm, HashOutputBits: api.HashBits);
        if ((api.KeyBits ?? api.KeyBytes) is { } parameter && OperationMethods.HasParameter(operation, parameter))
        {
            return use with { KeySizeBits = SizeOf(api, parameter, operation, map) };
        }

        return api.DefaultKeyBits is { } bits ? use with { KeySizeBits = bits, KeySizeSource = AlgorithmUse.TypeDefault } : use;
    }

    /// <summary>Null when the size is not a constant, or when AES would refuse it at run time.</summary>
    private static int? SizeOf(UserApi api, string parameter, IOperation operation, AlgorithmApiMap map)
    {
        var bits = api.KeyBits is not null
            ? OperationMethods.KeySizeArgument(operation, parameter)?.Bits
            : ConstantValues.ByteLengthOf(OperationMethods.ArgumentNamed(operation, parameter)?.Value, map) * 8;
        return api.Algorithm == "AES" && bits is not (128 or 192 or 256) ? null : bits;
    }
}
