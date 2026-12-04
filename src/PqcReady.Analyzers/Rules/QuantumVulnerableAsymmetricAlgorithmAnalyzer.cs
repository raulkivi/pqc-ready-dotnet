using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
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
        KeyFactoryUses.Register(context, Rule, OperationMethods.ApiUseKinds);
    }
}
