using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Hashes that code creates, names or passes on, and every algorithm chosen by a constant name. Shared by PQC011 and PQC022:
/// the classifier decides which of the two a hash gets.
/// </summary>
internal static class HashUses
{
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        start.RegisterOperationAction(operation => AnalyzeDirectUse(operation, map, rule), OperationKind.Invocation, OperationKind.ObjectCreation, OperationKind.MethodReference);
        start.RegisterOperationAction(operation => AnalyzeHashName(operation, map, rule), OperationKind.PropertyReference);
    }

    private static void AnalyzeDirectUse(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.HashFactory) is { } hash)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, hash.Uses[0], context.Operation.Syntax);
        }
        else if (map.Find(context.Operation, ApiRole.DefaultHash) is { } fallback && !OperationMethods.HasParameter(context.Operation, fallback.Parameter))
        {
            DiagnosticFactory.ReportIfClassified(context, rule, fallback.Uses[0], context.Operation.Syntax);
        }
        else if (NamedAlgorithm.Find(context.Operation, map) is { } named)
        {
            foreach (var use in named.Uses)
            {
                DiagnosticFactory.ReportIfClassified(context, rule, use, context.Operation.Syntax);
            }
        }
    }

    private static void AnalyzeHashName(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var reference = (IPropertyReferenceOperation)context.Operation;
        if (map.Find(reference, ApiRole.HashName) is { } hash
            && reference.Parent is IArgumentOperation { Parent: { } consumer }
            && map.Find(consumer, ApiRole.HashConsumer) is not null)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, hash.Uses[0], reference.Syntax);
        }
    }
}
