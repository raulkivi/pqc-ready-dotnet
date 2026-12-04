using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class RuntimeAlgorithmNameAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC005,
        title: "Algorithm chosen by name at run time",
        messageFormat: "Algorithm name is not a compile-time constant; the algorithm cannot be classified",
        category: "PqcReady.Inventory",
        defaultSeverity: DiagnosticSeverity.Info,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC005.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(
                operation =>
                {
                    if (NamedAlgorithm.Find(operation.Operation, map) is { IsConstant: false })
                    {
                        operation.ReportDiagnostic(DiagnosticFactory.CreateUnclassified(Rule, operation.Operation.Syntax.GetLocation()));
                    }
                },
                OperationKind.Invocation,
                OperationKind.ObjectCreation);
        });
    }
}
