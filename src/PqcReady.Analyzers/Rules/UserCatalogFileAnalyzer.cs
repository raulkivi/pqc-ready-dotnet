using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

/// <summary>Says when a user catalog entry cannot match, so that a typing error never passes for a clean result.</summary>
[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class UserCatalogFileAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC900,
        title: "User catalog entry cannot be used",
        messageFormat: "{0}",
        category: "PqcReady.Configuration",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC900.md",
        customTags: WellKnownDiagnosticTags.CompilationEnd);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationAction(compilation =>
        {
            foreach (var (file, text, catalog) in UserApis.Files(compilation.Options, compilation.CancellationToken))
            {
                foreach (var problem in UserCatalogProblems.In(catalog, compilation.Compilation))
                {
                    compilation.ReportDiagnostic(Diagnostic.Create(Rule, LocationOf(file, text, problem.Line), problem.Message));
                }
            }
        });
    }

    private static Location LocationOf(AdditionalText file, SourceText text, int line)
    {
        var span = text.Lines[Math.Min(line, text.Lines.Count) - 1].Span;
        return Location.Create(file.Path, span, text.Lines.GetLinePositionSpan(span));
    }
}
