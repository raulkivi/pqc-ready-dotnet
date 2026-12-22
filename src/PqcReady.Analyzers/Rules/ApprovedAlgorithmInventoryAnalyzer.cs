using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

/// <summary>Lists the uses that PQC011 and PQC013 accept, so an application with only approved algorithms still has an inventory.</summary>
[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class ApprovedAlgorithmInventoryAnalyzer : DiagnosticAnalyzer
{
    private const string Title = "CNSA-approved algorithm present";
    private const string Category = "PqcReady.Inventory";
    private const string HelpLink = "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC022.md";

    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC022,
        title: Title,
        messageFormat: "{0}",
        category: Category,
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: HelpLink);

    // The same rule for a size passed to a helper; see AesKeySizeAnalyzer.HelperRule.
    internal static readonly DiagnosticDescriptor HelperRule = new(
        RuleIds.PQC022,
        title: Title,
        messageFormat: "{0}",
        category: Category,
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: HelpLink,
        customTags: WellKnownDiagnosticTags.CompilationEnd);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule, HelperRule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            HashUses.Register(start, map, Rule);
            AesKeyUses.Register(start, map, Rule, HelperRule);
            AlgorithmConstantUses.Register(start, map, Rule);
            UserApiUses.Register(start, map, Rule);
        });
    }
}
