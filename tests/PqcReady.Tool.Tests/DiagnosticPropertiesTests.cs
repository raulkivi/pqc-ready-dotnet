using PqcReady.Core;

namespace PqcReady.Tool.Tests;

public class DiagnosticPropertiesTests
{
    [Fact]
    public void Carries_the_finding_the_use_and_the_catalog_row()
    {
        var use = new AlgorithmUse("RSA", KeySizeBits: 2048);
        var finding = Classifier.Classify(use).Single(f => f.RuleId == RuleIds.PQC010);

        var properties = DiagnosticProperties.From(finding, use);

        Assert.Equal("RSA", properties[DiagnosticProperties.Algorithm]);
        Assert.Equal("RSASSA-PKCS1", properties[DiagnosticProperties.Family]);
        Assert.Equal("Signature", properties[DiagnosticProperties.Primitive]);
        Assert.Equal("NotCnsa1", properties[DiagnosticProperties.Classification]);
        Assert.Equal("2048", properties[DiagnosticProperties.KeySizeBits]);
        Assert.Equal(finding.Citation.Document, properties[DiagnosticProperties.CitationDocument]);
        Assert.Equal(finding.Citation.Table, properties[DiagnosticProperties.CitationTable]);
        Assert.Equal(finding.Citation.Row, properties[DiagnosticProperties.CitationRow]);
        Assert.Equal("2030", properties[DiagnosticProperties.DeprecatedAfter]);
        Assert.Equal("2035", properties[DiagnosticProperties.DisallowedAfter]);
        Assert.False(properties.ContainsKey(DiagnosticProperties.Curve));
    }

    [Fact]
    public void Keys_are_namespaced_and_distinct()
    {
        var keys = typeof(DiagnosticProperties).GetFields()
            .Where(f => f.IsLiteral)
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();

        Assert.Equal(14, keys.Count);
        Assert.Equal(keys.Count, keys.Distinct().Count());
        Assert.All(keys, k => Assert.StartsWith("pqc.", k, StringComparison.Ordinal));
    }
}
