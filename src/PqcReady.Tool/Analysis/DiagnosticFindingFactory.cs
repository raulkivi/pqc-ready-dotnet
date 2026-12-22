using System.Globalization;
using Microsoft.CodeAnalysis;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>Turns a PQC diagnostic into a located finding, from the analyzer's structured properties; message text is never parsed.</summary>
public sealed class DiagnosticFindingFactory(string repositoryRoot)
{
    public const string RulePrefix = "PQC";
    public const string UnknownAlgorithm = "unknown";

    public string RepositoryRoot => repositoryRoot;

    public LocatedFinding? Create(Diagnostic diagnostic)
    {
        if (!diagnostic.Id.StartsWith(RulePrefix, StringComparison.Ordinal))
        {
            return null;
        }

        var message = diagnostic.GetMessage(CultureInfo.InvariantCulture);
        var found = FromProperties(diagnostic, message) ?? Unstructured(diagnostic, message);

        return new LocatedFinding(
            found.Finding,
            found.Use,
            SeverityMapping.From(diagnostic.Severity),
            LocationOf(diagnostic),
            FindingOrigin.Code,
            diagnostic.IsSuppressed,
            Text(diagnostic.Properties, DiagnosticProperties.Source) == UserCatalog.Source);
    }

    /// <summary>
    /// Recorded rather than guessed from the text, so a third-party or older analyzer shows up as a gap, not as a wrong algorithm.
    /// </summary>
    private static (Finding Finding, AlgorithmUse Use) Unstructured(Diagnostic diagnostic, string message) =>
        (new Finding(diagnostic.Id, Classification.Unknown, UnknownAlgorithm, message, new Citation(string.Empty, string.Empty, string.Empty)),
            new AlgorithmUse(UnknownAlgorithm));

    private static (Finding Finding, AlgorithmUse Use)? FromProperties(Diagnostic diagnostic, string message)
    {
        var properties = diagnostic.Properties;
        if (!properties.TryGetValue(DiagnosticProperties.Algorithm, out var algorithm) || algorithm is null
            || !properties.TryGetValue(DiagnosticProperties.Classification, out var classificationName)
            || !Enum.TryParse<Classification>(classificationName, out var classification))
        {
            return null;
        }

        var use = new AlgorithmUse(
            algorithm,
            Number(properties, DiagnosticProperties.KeySizeBits),
            Text(properties, DiagnosticProperties.Curve),
            Number(properties, DiagnosticProperties.HashOutputBits),
            Text(properties, DiagnosticProperties.ParameterSet),
            Text(properties, DiagnosticProperties.ProtocolVersion));
        var citation = Text(properties, DiagnosticProperties.CitationDocument) is { } document
            ? new Citation(
                document,
                Text(properties, DiagnosticProperties.CitationTable) ?? string.Empty,
                Text(properties, DiagnosticProperties.CitationRow) ?? string.Empty)
            : CatalogLookup.CitationFor(algorithm, classification);
        return (new Finding(diagnostic.Id, classification, algorithm, message, citation), use);
    }

    private static string? Text(IReadOnlyDictionary<string, string?> properties, string key) =>
        properties.TryGetValue(key, out var value) ? value : null;

    private static int? Number(IReadOnlyDictionary<string, string?> properties, string key) =>
        int.TryParse(Text(properties, key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;

    private FindingLocation LocationOf(Diagnostic diagnostic)
    {
        var span = diagnostic.Location.GetLineSpan();
        if (!span.IsValid || string.IsNullOrEmpty(span.Path))
        {
            return new FindingLocation(string.Empty);
        }

        return new FindingLocation(
            RepositoryPaths.Relative(repositoryRoot, span.Path),
            span.StartLinePosition.Line + 1,
            span.StartLinePosition.Character + 1);
    }
}
