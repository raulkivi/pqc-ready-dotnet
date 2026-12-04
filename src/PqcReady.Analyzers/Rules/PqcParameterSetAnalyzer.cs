using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class PqcParameterSetAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC021,
        title: "Post-quantum parameter set below CNSA 2.0",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa2",
        // Info, not warning: NIST IR 8547 recommends ML-KEM-768, and the default profile follows the NSA action 1 list, which has no PQC parameter sets.
        defaultSeverity: DiagnosticSeverity.Info,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC021.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => Analyze(operation, map), OperationKind.PropertyReference);
        });
    }

    private static void Analyze(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        // Only parameter sets handed to a key factory; a bare reference says nothing about use.
        var reference = (IPropertyReferenceOperation)context.Operation;
        if (map.Find(reference, ApiRole.ParameterSet) is not { } set
            || reference.Parent is not IArgumentOperation { Parent: { } consumer }
            || map.Find(consumer, ApiRole.KeyFactory) is null)
        {
            return;
        }

        foreach (var use in set.Uses)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, use, reference.Syntax);
        }
    }
}
