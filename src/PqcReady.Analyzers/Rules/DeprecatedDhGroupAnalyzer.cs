using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class DeprecatedDhGroupAnalyzer : DiagnosticAnalyzer
{
    // An error, unlike the other quantum-vulnerable rules: the joint statement says to mitigate these groups immediately.
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC015,
        title: "Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24)",
        messageFormat: "{0}",
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Error,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC015.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            DhGroupUses.Register(start, map, Rule);
            UserApiUses.Register(start, map, Rule);
        });
    }
}
