using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class EdDsaAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC003,
        title: "EdDSA is quantum-vulnerable and not in CNSA 1.0 or 2.0",
        messageFormat: "{0}",
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC003.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.Classical(start.Compilation);
            start.RegisterOperationAction(operation => Analyze(operation, map), OperationMethods.ApiUseKinds);
        });
    }

    private static void Analyze(OperationAnalysisContext context, ResolvedApiMap map)
    {
        var target = OperationMethods.TargetOf(context.Operation);
        var algorithm = target is null ? null : map.Match(target);
        if (algorithm is null)
        {
            return;
        }

        // The classifier decides which rule owns the algorithm, so PQC001 and PQC003 never both fire.
        var use = new AlgorithmUse(algorithm);
        var finding = Classifier.Classify(use).FirstOrDefault(f => f.RuleId == Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, context.Operation.Syntax.GetLocation(), finding, use, finding.Message));
        }
    }
}
