using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>Text from the scanned repository must not break out of a report row or reach the terminal as a control sequence.</summary>
public sealed class CellTextTests
{
    [Theory]
    [InlineData("a\nb", "a b")]
    [InlineData("a\r\nb", "a  b")]
    [InlineData("a\tb", "a b")]
    [InlineData("a\u001b[31mb", "a [31mb")]
    [InlineData("a\u0000b", "a b")]
    [InlineData("a\u007fb", "a b")]
    [InlineData("a\u0085b", "a b")]
    [InlineData("a\u2028b\u2029c", "a b c")]
    [InlineData("a\u202eb", "a b")]
    [InlineData("a\u2066b\u2069c", "a b c")]
    [InlineData("a\u200fb", "a b")]
    public void Plain_replaces_every_control_character_and_line_separator_with_a_space(string text, string expected) =>
        Assert.Equal(expected, CellText.Plain(text));

    [Theory]
    [InlineData("src/App/Program.cs:12")]
    [InlineData("CN=server.test, O=Example")]
    [InlineData("RSA-2048")]
    [InlineData("my_cert*.pem")]
    [InlineData("")]
    public void Ordinary_values_are_unchanged(string text)
    {
        Assert.Equal(text, CellText.Plain(text));
        Assert.Equal(text, CellText.Markdown(text));
    }

    [Theory]
    [InlineData("a|b", "a\\|b")]
    [InlineData("a\\b", "a\\\\b")]
    [InlineData("`code`", "\\`code\\`")]
    [InlineData("<img src=x>", "\\<img src=x>")]
    [InlineData("[link](https://example.test)", "\\[link\\](https://example.test)")]
    [InlineData("a\n| x | y |", "a \\| x \\| y \\|")]
    public void Markdown_escapes_the_characters_that_leave_a_table_cell_or_start_markup(string text, string expected) =>
        Assert.Equal(expected, CellText.Markdown(text));

    [Fact]
    public void A_certificate_subject_with_a_newline_stays_in_its_markdown_row()
    {
        var certificate = new CertificateRecord(new FindingLocation("certs/a`b.pem"), "PEM", "CN=evil\n| injected | row |\n<script>", "CN=evil");
        var result = new ScanResult("App", [], [certificate], [], [], ScanCoverage.Empty);

        var markdown = MarkdownSummary.Render(result, new DateOnly(2026, 12, 7));

        var row = Assert.Single(markdown.Split('\n'), line => line.StartsWith("| certs/", StringComparison.Ordinal));
        Assert.Equal("| certs/a\\`b.pem | CN=evil \\| injected \\| row \\| \\<script> |  |  |  |  |", row);
        Assert.DoesNotContain("\n| injected", markdown, StringComparison.Ordinal);
    }

    [Fact]
    public void Markdown_sanitizes_the_target_name_and_load_failures()
    {
        var result = new ScanResult("App\n# Injected", [], [], [], ["Broken.csproj: error\n[click](https://example.test)"], ScanCoverage.Empty);

        var markdown = MarkdownSummary.Render(result, new DateOnly(2026, 12, 7));

        Assert.StartsWith("# PQC readiness: App # Injected\n", markdown, StringComparison.Ordinal);
        Assert.Contains("- Broken.csproj: error \\[click\\](https://example.test)\n", markdown, StringComparison.Ordinal);
    }

    [Fact]
    public void Markdown_sanitizes_coverage_notes()
    {
        var coverage = new ScanCoverage([new ProjectCoverage("App", "src/App|x.csproj", "C#", CoverageStatus.Failed, 0, 0, "load failed:\n\u001b[2J")]);
        var result = new ScanResult("App", [], [], [], [], coverage);

        var markdown = MarkdownSummary.Render(result, new DateOnly(2026, 12, 7));

        Assert.Contains("| src/App\\|x.csproj | failed | 0 | 0 | load failed:  \\[2J |", markdown, StringComparison.Ordinal);
    }

    [Fact]
    public void Console_sends_no_control_characters_from_scanned_values_to_the_terminal()
    {
        var key = new KeyRecord(new FindingLocation("keys/\u001b]0;title\u0007.key"), KeyKind.PrivateKey, "PEM", null, "unsupported format");
        var certificate = new CertificateRecord(new FindingLocation("certs/a.pem"), "PEM", "CN=a\u001b[2J\r\nfake line");
        var result = new ScanResult("App\u001b[31m", [], [certificate], [key], [], ScanCoverage.Empty);
        using var output = new StringWriter { NewLine = "\n" };

        ConsoleSummary.Write(result, output);

        var text = output.ToString();
        Assert.DoesNotContain(text, c => char.IsControl(c) && c != '\n');
        Assert.Contains("CN=a [2J  fake line", text, StringComparison.Ordinal);
        Assert.Contains("keys/ ]0;title .key", text, StringComparison.Ordinal);
    }
}
