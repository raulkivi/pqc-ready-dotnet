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
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC021.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(Analyze, OperationKind.PropertyReference);
    }

    private static void Analyze(OperationAnalysisContext context)
    {
        var reference = (IPropertyReferenceOperation)context.Operation;
        if (reference.Parent is not IArgumentOperation { Parent: { } consumer }
            || PqcParameterSets.Of(reference.Property) is not var (algorithm, set))
        {
            return;
        }

        // Only parameter sets handed to the PQC020 factories; a bare reference says nothing about use.
        var target = OperationMethods.TargetOf(consumer);
        if (target is null || AlgorithmApiMap.MatchPqc(context.Compilation, target) is null)
        {
            return;
        }

        var use = new AlgorithmUse(algorithm, ParameterSet: set);
        var finding = FindingLookup.For(use, Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, reference.Syntax.GetLocation(), finding, use, finding.Message));
        }
    }
}
