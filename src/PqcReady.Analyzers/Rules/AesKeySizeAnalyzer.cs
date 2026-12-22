using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class AesKeySizeAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC013,
        title: "AES key below 256 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md");

    // The same rule for a size passed to a helper. The compilation-end tag tells the IDE that a finding appears only in a
    // build, so it must not cover the findings that Rule gives live.
    internal static readonly DiagnosticDescriptor HelperRule = new(
        RuleIds.PQC013,
        title: "AES key below 256 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md",
        customTags: WellKnownDiagnosticTags.CompilationEnd);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule, HelperRule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            AesKeyUses.Register(start, map, Rule, HelperRule);
            start.RegisterOperationAction(operation => AnalyzeName(operation, map), OperationKind.Invocation);
            AlgorithmConstantUses.Register(start, map, Rule);
            UserApiUses.Register(start, map, Rule);
        });
    }

    // A name such as "AES128" or an AES-128 OID states the size.
    private static void AnalyzeName(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        foreach (var named in NamedAlgorithm.Find(context.Operation, map)?.Uses ?? Array.Empty<AlgorithmUse>())
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, named, context.Operation.Syntax);
        }
    }
}
