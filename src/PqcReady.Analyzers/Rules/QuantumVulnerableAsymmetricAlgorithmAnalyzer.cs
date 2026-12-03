using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class QuantumVulnerableAsymmetricAlgorithmAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC001,
        title: "Quantum-vulnerable asymmetric algorithm",
        messageFormat: "{0}",
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC001.md");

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
        if (target is null)
        {
            return;
        }

        var algorithm = map.Match(target);
        if (algorithm is null)
        {
            return;
        }

        // The classifier decides whether this is a finding; the descriptor only formats the text.
        // Parameters ride along as properties only; the classifier's PQC001 finding does not depend on them.
        var use = KeyParameters.OfCreation(algorithm, context.Operation);
        var finding = Classifier.Classify(use).FirstOrDefault(f => f.RuleId == Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, context.Operation.Syntax.GetLocation(), finding, use, finding.Message));
        }
    }
}
