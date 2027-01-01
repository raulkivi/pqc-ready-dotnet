using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class PairingAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC008,
        title: "Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately",
        messageFormat: "{0}",
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Error,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC008.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(
                operation => Analyze(operation, map),
                OperationKind.Invocation,
                OperationKind.ObjectCreation,
                OperationKind.MethodReference);
            UserApiUses.Register(start, map, Rule);
        });
    }

    private static void Analyze(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        // A method named by nameof is not called.
        if (context.Operation.Parent is not INameOfOperation
            && map.Find(context.Operation, ApiRole.LibraryUse) is { Algorithm: { } algorithm })
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm), context.Operation.Syntax);
        }
    }
}
