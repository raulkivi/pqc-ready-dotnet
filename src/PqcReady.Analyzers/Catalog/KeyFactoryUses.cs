using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Shared by PQC001, PQC003, PQC006, PQC007, PQC014 and PQC020: each reports the <see cref="ApiRole.KeyFactory"/> calls, the parameter-set
/// components and the XML algorithm URIs whose algorithm the classifier gives its rule, so the rules never overlap.
/// </summary>
internal static class KeyFactoryUses
{
    internal static void Register(AnalysisContext context, DiagnosticDescriptor rule, params OperationKind[] kinds) =>
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => Analyze(operation, map, rule), kinds);
            AlgorithmConstantUses.Register(start, map, rule);
            UserApiUses.Register(start, map, rule);
        });

    private static void Analyze(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        // Parameters ride along as properties; the classifier's finding for the factory does not depend on them.
        if (map.Find(context.Operation, ApiRole.KeyFactory) is { } factory)
        {
            var use = KeyParameters.OfCreation(factory, context.Operation, map);
            DiagnosticFactory.ReportIfClassified(context, rule, use, context.Operation.Syntax);
        }
        else if (NamedAlgorithm.Find(context.Operation, map) is { Uses.Count: > 0 } named)
        {
            // The classifier gives a hash, including the digest of a signer name, to PQC011, so only the key or cipher use reports here.
            foreach (var use in named.Uses)
            {
                DiagnosticFactory.ReportIfClassified(context, rule, use, context.Operation.Syntax);
            }
        }
        else
        {
            // A composite parameter set embeds a classical key, reported at the set.
            ParameterSetUses.Report(context, map, rule);
        }
    }
}
