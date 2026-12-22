using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Algorithms that a library picks because the constructor overload names none, such as <c>new X509SigningCredentials(cert)</c>.
/// No name appears in the code, so the construction itself is the use.
/// </summary>
internal static class DefaultAlgorithmUses
{
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule) =>
        start.RegisterOperationAction(operation => Analyze(operation, map, rule), OperationKind.ObjectCreation);

    private static void Analyze(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var defaults = map.RowsFor(context.Operation)
            .Where(row => row.Role == ApiRole.DefaultAlgorithm && !OperationMethods.HasParameter(context.Operation, row.Parameter));
        foreach (var use in defaults.SelectMany(row => row.Uses))
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, context.Operation.Syntax);
        }
    }
}
