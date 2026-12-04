using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class EccCurveAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC012,
        title: "ECC curve other than P-384 or P-521",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC012.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeCall(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation);
            start.RegisterOperationAction(operation => AnalyzeCurveAssignment(operation, map), OperationKind.SimpleAssignment);
        });
    }

    private static void AnalyzeCall(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var row = map.RowsFor(context.Operation).FirstOrDefault(r => r.Role is ApiRole.KeyFactory or ApiRole.CurveConsumer);
        if (row?.Algorithm is not { } algorithm)
        {
            return;
        }

        foreach (var argument in OperationMethods.ArgumentsOf(context.Operation))
        {
            // A consumer with a named parameter takes the curve name as a string (Bouncy Castle); others take an ECCurve.
            var curve = row.Parameter is null
                ? ConstantValues.CurveOf(argument.Value, map)
                : argument.Parameter?.Name == row.Parameter ? ConstantValues.CurveNamed(OperationMethods.StringOf(argument.Value)) : null;
            if (curve is not null)
            {
                DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, Curve: curve), argument.Value.Syntax);
                return;
            }
        }
    }

    private static void AnalyzeCurveAssignment(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (map.Find(assignment.Target, ApiRole.CurveConsumer) is { Algorithm: { } algorithm }
            && ConstantValues.CurveOf(assignment.Value, map) is { } curve)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, Curve: curve), assignment.Value.Syntax);
        }
    }
}
