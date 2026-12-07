using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Keeps a rule that the project turned off (<c>severity = none</c>, <c>NoWarn</c>) running at hidden severity:
/// the CBOM and Markdown are the full inventory, and a disabled rule would drop its assets from them.
/// </summary>
public static class InventorySeverities
{
    public static Compilation Apply(Compilation compilation, ImmutableArray<DiagnosticAnalyzer> analyzers)
    {
        var ruleIds = analyzers.SelectMany(a => a.SupportedDiagnostics).Select(d => d.Id).ToImmutableHashSet();
        var options = compilation.Options;
        var specific = options.SpecificDiagnosticOptions;
        foreach (var id in ruleIds.Where(id => specific.TryGetValue(id, out var report) && report == ReportDiagnostic.Suppress))
        {
            specific = specific.SetItem(id, ReportDiagnostic.Hidden);
        }

        options = options.WithSpecificDiagnosticOptions(specific);
        if (options.SyntaxTreeOptionsProvider is { } provider)
        {
            options = options.WithSyntaxTreeOptionsProvider(new HiddenInsteadOfSuppressed(provider, ruleIds));
        }

        return compilation.WithOptions(options);
    }

    private sealed class HiddenInsteadOfSuppressed(SyntaxTreeOptionsProvider inner, ImmutableHashSet<string> ruleIds) : SyntaxTreeOptionsProvider
    {
        public override GeneratedKind IsGenerated(SyntaxTree tree, CancellationToken cancellationToken) =>
            inner.IsGenerated(tree, cancellationToken);

        public override bool TryGetDiagnosticValue(SyntaxTree tree, string diagnosticId, CancellationToken cancellationToken, out ReportDiagnostic severity)
        {
            var found = inner.TryGetDiagnosticValue(tree, diagnosticId, cancellationToken, out severity);
            severity = Unsuppressed(diagnosticId, severity);
            return found;
        }

        public override bool TryGetGlobalDiagnosticValue(string diagnosticId, CancellationToken cancellationToken, out ReportDiagnostic severity)
        {
            var found = inner.TryGetGlobalDiagnosticValue(diagnosticId, cancellationToken, out severity);
            severity = Unsuppressed(diagnosticId, severity);
            return found;
        }

        private ReportDiagnostic Unsuppressed(string diagnosticId, ReportDiagnostic severity) =>
            severity == ReportDiagnostic.Suppress && ruleIds.Contains(diagnosticId) ? ReportDiagnostic.Hidden : severity;
    }
}
