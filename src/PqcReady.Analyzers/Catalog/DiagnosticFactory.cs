using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Creates diagnostics that carry <see cref="DiagnosticProperties"/>, so consumers never parse message text.</summary>
internal static class DiagnosticFactory
{
    internal static Diagnostic Create(
        DiagnosticDescriptor descriptor,
        Location location,
        Finding finding,
        AlgorithmUse use,
        params object[] messageArgs) =>
        Diagnostic.Create(
            descriptor,
            location,
            DiagnosticProperties.From(finding, use).ToImmutableDictionary(),
            messageArgs);

    /// <summary>
    /// Reports <paramref name="rule"/> at <paramref name="location"/> when the classifier gives the use that rule.
    /// The classifier, not the analyzer, decides which rule owns an algorithm or parameter.
    /// </summary>
    internal static void ReportIfClassified(OperationAnalysisContext context, DiagnosticDescriptor rule, AlgorithmUse use, SyntaxNode location)
    {
        if (FindingLookup.For(use, rule.Id) is { } finding)
        {
            context.ReportDiagnostic(Create(rule, location.GetLocation(), finding, use, finding.Message));
        }
    }
}
