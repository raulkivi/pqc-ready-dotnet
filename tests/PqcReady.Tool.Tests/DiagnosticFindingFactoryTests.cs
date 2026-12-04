using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class DiagnosticFindingFactoryTests
{
    private const string Root = "/repo";

    private static Diagnostic Create(string id, string message, DiagnosticSeverity severity, ImmutableDictionary<string, string?>? properties = null)
    {
        var descriptor = new DiagnosticDescriptor(id, "title", "{0}", "test", severity, isEnabledByDefault: true);
        var location = Location.Create(
            "/repo/src/App/Program.cs",
            new TextSpan(0, 1),
            new LinePositionSpan(new LinePosition(11, 24), new LinePosition(11, 30)));
        return Diagnostic.Create(descriptor, location, properties, message);
    }

    [Fact]
    public void Prefers_structured_properties()
    {
        var use = new AlgorithmUse("RSA", KeySizeBits: 2048);
        var finding = Classifier.Classify(use).Single(f => f.RuleId == RuleIds.PQC010);
        var properties = DiagnosticProperties.From(finding, use).ToImmutableDictionary();

        var located = new DiagnosticFindingFactory(Root).Create(Create(RuleIds.PQC010, "any text", DiagnosticSeverity.Info, properties))!;

        Assert.Equal(use, located.Use);
        Assert.Equal(Classification.NotCnsa1, located.Classification);
        Assert.Equal(finding.Citation, located.Finding.Citation);
        Assert.Equal(FindingSeverity.Info, located.Severity);
        Assert.Equal(new FindingLocation("src/App/Program.cs", 12, 25), located.Location);
        Assert.Equal(FindingOrigin.Code, located.Origin);
    }

    [Fact]
    public void Records_a_diagnostic_without_properties_as_unknown_instead_of_parsing_its_text()
    {
        var located = new DiagnosticFindingFactory(Root).Create(Create(RuleIds.PQC001, "'ECDSA' is quantum-vulnerable", DiagnosticSeverity.Warning))!;

        Assert.Equal(new AlgorithmUse(DiagnosticFindingFactory.UnknownAlgorithm), located.Use);
        Assert.Equal(Classification.Unknown, located.Classification);
        Assert.Equal(RuleIds.PQC001, located.RuleId);
        Assert.Equal(FindingSeverity.Warning, located.Severity);
    }

    [Fact]
    public void Ignores_other_diagnostics() =>
        Assert.Null(new DiagnosticFindingFactory(Root).Create(Create("CS0168", "'x' is declared but never used", DiagnosticSeverity.Warning)));

    [Fact]
    public void Accepts_an_unclassified_diagnostic_that_carries_only_the_unknown_classification()
    {
        var properties = ImmutableDictionary<string, string?>.Empty.Add(DiagnosticProperties.Classification, nameof(Classification.Unknown));

        var located = new DiagnosticFindingFactory(Root).Create(Create(RuleIds.PQC005, "Algorithm name is not a compile-time constant", DiagnosticSeverity.Info, properties))!;

        Assert.Equal(RuleIds.PQC005, located.RuleId);
        Assert.Equal(Classification.Unknown, located.Classification);
        Assert.Equal(FindingSeverity.Info, located.Severity);
        Assert.Equal(new FindingLocation("src/App/Program.cs", 12, 25), located.Location);
    }
}
