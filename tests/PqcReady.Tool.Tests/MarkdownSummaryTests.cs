using PqcReady.Core;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public class MarkdownSummaryTests
{
    internal static ScanResult SmallScan()
    {
        var rsa = SampleScan.Rsa2048;
        LocatedFinding[] Code(string path, int line) =>
            Classifier.Classify(rsa).Select(f => new LocatedFinding(f, rsa, FindingSeverity.Warning, new FindingLocation(path, line, 5))).ToArray();
        var certificate = new CertificateRecord(
            new FindingLocation("certs/server.pem"), "PEM", "CN=server.test", "CN=server.test",
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new string('a', 64), rsa, new SignatureAlgorithm("SHA256withRSA", new AlgorithmUse("RSA", HashOutputBits: 256)));
        var certificateFindings = Classifier.Classify(rsa)
            .Select(f => f.RuleId == RuleIds.PQC001 ? f with { RuleId = RuleIds.PQC002 } : f)
            .Select(f => new LocatedFinding(f, rsa, FindingSeverity.Warning, certificate.Location, FindingOrigin.Certificate));
        return new ScanResult(
            "App",
            [.. Code("src/App/Program.cs", 12), .. Code("src/App/Other.cs", 4), .. certificateFindings],
            [certificate],
            [],
            [],
            ScanCoverage.Empty);
    }

    [Fact]
    public void Renders_the_golden_summary()
    {
        const string expected = """
            # PQC readiness: App

            Last changed: 2026-12-03

            ## Quantum-vulnerable

            | Rule | Algorithm | Parameter | Count | First location |
            |---|---|---|---|---|
            | PQC001 | RSA | 2048-bit key | 2 | src/App/Other.cs:4 |
            | PQC002 | RSA | 2048-bit key | 1 | certs/server.pem |

            ## Not CNSA 1.0

            | Rule | Algorithm | Parameter | Count | First location |
            |---|---|---|---|---|
            | PQC010 | RSA | 2048-bit key | 3 | certs/server.pem |

            ## Certificates

            | File | Subject | Key | Signature | Not after | Rules |
            |---|---|---|---|---|---|
            | certs/server.pem | CN=server.test | RSA-2048 | SHA256withRSA | 2027-01-01 | PQC002, PQC010 |

            ## Key files

            None found.

            ## Coverage

            None found.

            ## Limits

            Static analysis sees the algorithms the code constructs and the certificate and key files in the repository. It does not see runtime configuration, protocol negotiation, native libraries, or certificates deployed outside the repository.

            """;

        Assert.Equal(expected, MarkdownSummary.Render(SmallScan(), new DateOnly(2026, 12, 3)));
    }

    [Fact]
    public void Lists_projects_that_failed_to_load()
    {
        var result = new ScanResult("App", [], [], [], ["Broken.csproj: SDK not found"], ScanCoverage.Empty);
        var markdown = MarkdownSummary.Render(result, new DateOnly(2026, 12, 3));
        Assert.Contains("## Findings\n\nNone.", markdown, StringComparison.Ordinal);
        Assert.Contains("- Broken.csproj: SDK not found", markdown, StringComparison.Ordinal);
    }

    internal static ScanCoverage PartialCoverage() => new(
    [
        new ProjectCoverage("App", "src/App/App.csproj", "C#", CoverageStatus.Analyzed, 4, 2, null),
        new ProjectCoverage("Legacy", "src/Legacy/Legacy.vbproj", "Visual Basic", CoverageStatus.Skipped, 0, 0, "language not supported: Visual Basic"),
    ]);

    [Fact]
    public void Renders_the_coverage_table_before_the_limits()
    {
        var markdown = MarkdownSummary.Render(SmallScan() with { Coverage = PartialCoverage() }, new DateOnly(2026, 12, 3));

        const string expected = """
            ## Coverage

            | Project | Status | Source files | Unresolved references | Note |
            |---|---|---|---|---|
            | src/App/App.csproj | analyzed | 4 | 2 |  |
            | src/Legacy/Legacy.vbproj | skipped | 0 | 0 | language not supported: Visual Basic |

            ## Limits
            """;
        Assert.Contains(expected.ReplaceLineEndings("\n"), markdown, StringComparison.Ordinal);
    }

    [Fact]
    public void Console_prints_the_coverage_line_and_flags_a_partial_scan()
    {
        using var output = new StringWriter();
        ConsoleSummary.Write(SmallScan() with { Coverage = PartialCoverage() }, output);
        var text = output.ToString();
        Assert.Contains("Coverage: 1 projects analyzed, 0 failed, 1 skipped, 2 unresolved references", text, StringComparison.Ordinal);
        Assert.Contains("Scan is partial", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Console_does_not_flag_a_complete_scan()
    {
        var complete = new ScanCoverage([new ProjectCoverage("App", "App.csproj", "C#", CoverageStatus.Analyzed, 3, 0, null)]);
        using var output = new StringWriter();
        ConsoleSummary.Write(SmallScan() with { Coverage = complete }, output);
        var text = output.ToString();
        Assert.Contains("Coverage: 1 projects analyzed, 0 failed, 0 skipped, 0 unresolved references", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Scan is partial", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Console_prints_the_same_tables_as_plain_text()
    {
        using var output = new StringWriter();
        ConsoleSummary.Write(SmallScan(), output);
        var text = output.ToString();
        Assert.Contains("Quantum-vulnerable", text, StringComparison.Ordinal);
        Assert.Contains("  PQC001  RSA        2048-bit key  2      src/App/Other.cs:4", text, StringComparison.Ordinal);
        Assert.Contains("Key files" + Environment.NewLine + "  None found.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("|", text, StringComparison.Ordinal);
    }
}
