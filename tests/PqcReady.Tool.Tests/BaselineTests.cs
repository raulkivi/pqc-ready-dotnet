using PqcReady.Core;
using PqcReady.Tool.Baselines;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class BaselineTests
{
    private static readonly AlgorithmUse Rsa2048 = new("RSA", KeySizeBits: 2048);
    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);
    private static readonly AlgorithmUse Aes256 = new("AES", KeySizeBits: 256);

    /// <summary>One finding per use: the last the classifier gives, so RSA-2048 is PQC010.</summary>
    private static LocatedFinding At(AlgorithmUse use, string path, int line, bool suppressed = false) =>
        new(Classifier.Classify(use)[^1], use, FindingSeverity.Warning, new FindingLocation(path, line), IsSuppressed: suppressed);

    [Fact]
    public void Counts_findings_by_rule_algorithm_and_file_in_a_stable_order()
    {
        var baseline = Baseline.From([At(Sha256, "b.cs", 9), At(Rsa2048, "b.cs", 3), At(Rsa2048, "a.cs", 7), At(Rsa2048, "b.cs", 1)]);

        Assert.Equal(
            [new("PQC010", "RSA-2048", "a.cs", 1), new("PQC010", "RSA-2048", "b.cs", 2), new("PQC011", "SHA-256", "b.cs", 1)],
            baseline.Entries);
    }

    [Fact]
    public void Inventory_entries_and_findings_suppressed_in_source_are_not_recorded() =>
        Assert.Empty(Baseline.From([At(Aes256, "a.cs", 1), At(new("ML-KEM", ParameterSet: "ML-KEM-1024"), "a.cs", 2), At(Rsa2048, "a.cs", 3, suppressed: true)]).Entries);

    [Fact]
    public void A_known_finding_on_another_line_is_still_known()
    {
        var comparison = Baseline.From([At(Rsa2048, "a.cs", 3)]).Compare([At(Rsa2048, "a.cs", 40)]);

        Assert.Empty(comparison.Remaining);
        Assert.Equal(0, comparison.Resolved);
    }

    [Fact]
    public void Another_file_algorithm_size_or_rule_is_new()
    {
        LocatedFinding[] found = [At(Rsa2048, "b.cs", 3), At(new("RSA", KeySizeBits: 1024), "a.cs", 3), At(Sha256, "a.cs", 3)];

        Assert.Equal(found, Baseline.From([At(Rsa2048, "a.cs", 3)]).Compare(found).Remaining);
    }

    // The baseline has no line numbers, so it cannot say which of the three is the new one. Hiding two would be a guess.
    [Fact]
    public void One_more_of_the_same_in_a_file_shows_all_of_them()
    {
        LocatedFinding[] found = [At(Rsa2048, "a.cs", 1), At(Rsa2048, "a.cs", 2), At(Rsa2048, "a.cs", 3)];

        Assert.Equal(found, Baseline.From([At(Rsa2048, "a.cs", 1), At(Rsa2048, "a.cs", 2)]).Compare(found).Remaining);
    }

    [Fact]
    public void Findings_that_are_gone_are_counted()
    {
        var baseline = Baseline.From([At(Rsa2048, "a.cs", 1), At(Rsa2048, "a.cs", 2), At(Sha256, "gone.cs", 1)]);

        var comparison = baseline.Compare([At(Rsa2048, "a.cs", 2)]);

        Assert.Empty(comparison.Remaining);
        Assert.Equal(2, comparison.Resolved);
    }

    [Fact]
    public void Inventory_and_suppressed_findings_pass_through()
    {
        LocatedFinding[] found = [At(Aes256, "a.cs", 1), At(Rsa2048, "a.cs", 3, suppressed: true)];

        Assert.Equal(found, Baseline.From([At(Rsa2048, "a.cs", 3)]).Compare(found).Remaining);
    }

    [Fact]
    public void A_file_reads_back_as_written_and_is_the_same_for_any_finding_order()
    {
        LocatedFinding[] found = [At(Rsa2048, "src/ä b.cs", 3), At(Sha256, "a.cs", 3)];
        var json = BaselineFile.Serialize(Baseline.From(found));

        Assert.Equal(Baseline.From(found).Entries, BaselineFile.Parse(json).Entries);
        Assert.Equal(json, BaselineFile.Serialize(Baseline.From(found.Reverse())));
        Assert.Contains("\"version\": 1", json, StringComparison.Ordinal);
        Assert.EndsWith("}\n", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", json, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{ not json")]
    [InlineData("{}")]
    [InlineData("{\"version\":2,\"findings\":[]}")]
    [InlineData("{\"version\":1}")]
    [InlineData("{\"version\":1,\"findings\":[null]}")]
    [InlineData("{\"version\":1,\"findings\":[{\"rule\":\"PQC001\",\"algorithm\":\"RSA\",\"count\":1}]}")]
    [InlineData("{\"version\":1,\"findings\":[{\"rule\":\"PQC001\",\"algorithm\":\"RSA\",\"path\":\"a.cs\",\"count\":0}]}")]
    [InlineData("{\"version\":1,\"findings\":[{\"rule\":\"PQC001\",\"algorithm\":\"RSA\",\"path\":\"a.cs\"}]}")]
    public void A_file_that_is_not_a_baseline_is_refused(string json) =>
        Assert.Throws<FormatException>(() => BaselineFile.Parse(json));

    // A merge of two branches can leave the same entry twice.
    [Fact]
    public void Repeated_entries_add_up()
    {
        const string Entry = "{\"rule\":\"PQC010\",\"algorithm\":\"RSA-2048\",\"path\":\"a.cs\",\"count\":1}";
        var baseline = BaselineFile.Parse($"{{\"version\":1,\"findings\":[{Entry},{Entry}]}}");

        Assert.Empty(baseline.Compare([At(Rsa2048, "a.cs", 1), At(Rsa2048, "a.cs", 2)]).Remaining);
    }
}
