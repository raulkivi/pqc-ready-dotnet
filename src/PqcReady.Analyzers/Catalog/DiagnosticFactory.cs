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

    /// <summary>A diagnostic for something the analyzer saw but cannot classify: only the classification is attached, never an algorithm.</summary>
    internal static Diagnostic CreateUnclassified(DiagnosticDescriptor descriptor, Location location) =>
        Diagnostic.Create(
            descriptor,
            location,
            ImmutableDictionary<string, string?>.Empty.Add(DiagnosticProperties.Classification, nameof(Classification.Unknown)));

    /// <summary>
    /// Reports <paramref name="rule"/> at <paramref name="location"/> when the classifier gives the use that rule.
    /// The classifier, not the analyzer, decides which rule owns an algorithm or parameter.
    /// </summary>
    internal static void ReportIfClassified(OperationAnalysisContext context, DiagnosticDescriptor rule, AlgorithmUse use, SyntaxNode location)
    {
        if (CreateIfClassified(rule, use, location) is { } diagnostic)
        {
            context.ReportDiagnostic(diagnostic);
        }
    }

    /// <summary>As <c>ReportIfClassified</c>, marked as coming from the user's own catalog.</summary>
    internal static void ReportUserApi(OperationAnalysisContext context, DiagnosticDescriptor rule, AlgorithmUse use, SyntaxNode location)
    {
        if (FindingLookup.For(use, rule.Id) is { } finding)
        {
            var properties = DiagnosticProperties.From(finding, use).ToImmutableDictionary()
                .Add(DiagnosticProperties.Source, UserCatalog.Source);
            context.ReportDiagnostic(Diagnostic.Create(rule, location.GetLocation(), properties, finding.Message));
        }
    }

    /// <inheritdoc cref="ReportIfClassified(OperationAnalysisContext, DiagnosticDescriptor, AlgorithmUse, SyntaxNode)"/>
    internal static void ReportIfClassified(CompilationAnalysisContext context, DiagnosticDescriptor rule, AlgorithmUse use, SyntaxNode location)
    {
        if (CreateIfClassified(rule, use, location) is { } diagnostic)
        {
            context.ReportDiagnostic(diagnostic);
        }
    }

    private static Diagnostic? CreateIfClassified(DiagnosticDescriptor rule, AlgorithmUse use, SyntaxNode location) =>
        FindingLookup.For(use, rule.Id) is { } finding
            ? Create(rule, location.GetLocation(), finding, use, finding.Message)
            : null;
}
