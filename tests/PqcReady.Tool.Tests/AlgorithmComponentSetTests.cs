using PqcReady.Core;
using PqcReady.Tool.Cbom;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class AlgorithmComponentSetTests
{
    private static readonly AlgorithmUse RsaUnsized = new("RSA");

    private static IEnumerable<LocatedFinding> At(AlgorithmUse use, string path, int line, string ruleId) =>
        Classifier.Classify(use).Where(f => f.RuleId == ruleId)
            .Select(f => new LocatedFinding(f, use, FindingSeverity.Warning, new FindingLocation(path, line, 9)));

    private static IReadOnlyList<CbomComponent> Build(params IEnumerable<LocatedFinding>[] findings) =>
        AlgorithmComponentSet.From(new ScanResult("App", findings.SelectMany(f => f).ToList(), [], [], [], ScanCoverage.Empty));

    [Fact]
    public void Parameterless_occurrence_merges_into_the_sized_component_at_the_same_location()
    {
        var components = Build(
            At(RsaUnsized, "src/Program.cs", 12, RuleIds.PQC001),
            At(SampleScan.Rsa2048, "src/Program.cs", 12, RuleIds.PQC010));

        var rsa = Assert.Single(components);
        Assert.Equal("algorithm:RSA-2048", rsa.BomRef);
        var properties = rsa.Properties!.Select(p => $"{p.Name}={p.Value}").ToList();
        Assert.Contains("pqc:finding.1.ruleId=PQC001", properties);
        Assert.Contains("pqc:finding.2.ruleId=PQC010", properties);
        Assert.Contains("pqc:finding.1.classification=quantum-vulnerable", properties);
        Assert.Equal(["src/Program.cs"], rsa.Evidence!.Occurrences.Select(o => o.Location).Distinct());
    }

    [Fact]
    public void Parameterless_occurrence_stays_when_no_sized_sibling_exists()
    {
        var components = Build(At(RsaUnsized, "src/Program.cs", 12, RuleIds.PQC001));

        Assert.Equal(["algorithm:RSA"], components.Select(c => c.BomRef));
    }

    [Fact]
    public void Parameterless_occurrence_stays_apart_when_the_file_has_several_sizes_and_none_at_its_line()
    {
        var components = Build(
            At(new AlgorithmUse("RSA", KeySizeBits: 3072), "src/Program.cs", 5, RuleIds.PQC001),
            At(SampleScan.Rsa2048, "src/Program.cs", 8, RuleIds.PQC001),
            At(RsaUnsized, "src/Program.cs", 12, RuleIds.PQC001));

        Assert.Equal(["algorithm:RSA", "algorithm:RSA-2048", "algorithm:RSA-3072"], components.Select(c => c.BomRef).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Parameterless_occurrence_on_another_line_stays_separate_even_with_one_sized_component_in_the_file()
    {
        var components = Build(
            At(SampleScan.Rsa2048, "src/Program.cs", 12, RuleIds.PQC001),
            At(RsaUnsized, "src/Program.cs", 13, RuleIds.PQC001));

        Assert.Equal(["algorithm:RSA", "algorithm:RSA-2048"], components.Select(c => c.BomRef).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Parameterless_occurrence_in_another_file_stays_apart()
    {
        var components = Build(
            At(SampleScan.Rsa2048, "src/A.cs", 12, RuleIds.PQC001),
            At(RsaUnsized, "src/B.cs", 12, RuleIds.PQC001));

        Assert.Equal(["algorithm:RSA", "algorithm:RSA-2048"], components.Select(c => c.BomRef).Order(StringComparer.Ordinal));
    }
}
