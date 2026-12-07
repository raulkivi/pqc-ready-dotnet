using System.Text;
using System.Text.Json;
using PqcReady.Tool.CatalogReports;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class CatalogRunnerTests
{
    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(CatalogOptions options)
    {
        using var output = new StringWriter { NewLine = "\n" };
        using var error = new StringWriter { NewLine = "\n" };
        var exitCode = await new CatalogRunner(output, error).RunAsync(options, TestContext.Current.CancellationToken);
        return (exitCode, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Text_without_an_algorithm_lists_every_known_algorithm()
    {
        var (exitCode, output, _) = await RunAsync(new CatalogOptions());

        Assert.Equal(0, exitCode);
        foreach (var name in CatalogReportBuilder.KnownAlgorithms)
        {
            Assert.Contains(name, output);
        }

        Assert.Contains("Algorithm", output);
        Assert.Contains("Classification", output);
        Assert.Contains("Citation", output);
    }

    [Fact]
    public async Task Text_for_a_weak_rsa_key_shows_the_findings_and_the_parameter_rule()
    {
        var (exitCode, output, _) = await RunAsync(new CatalogOptions("RSA", KeySizeBits: 2048));

        Assert.Equal(0, exitCode);
        Assert.Contains("PQC001", output);
        Assert.Contains("PQC010", output);
        Assert.Contains("minimum 3072 bits", output);
    }

    [Fact]
    public async Task Json_for_a_weak_rsa_key_carries_the_query_and_the_findings()
    {
        var (exitCode, output, _) = await RunAsync(new CatalogOptions("RSA", KeySizeBits: 2048, Format: CatalogFormat.Json));

        Assert.Equal(0, exitCode);
        using var document = JsonDocument.Parse(output);
        var root = document.RootElement;
        Assert.Equal("pqc-ready", root.GetProperty("tool").GetProperty("name").GetString());
        var query = root.GetProperty("query");
        Assert.Equal(2048, query.GetProperty("keySizeBits").GetInt32());
        Assert.False(query.TryGetProperty("curve", out _));
        var entry = Assert.Single(root.GetProperty("entries").EnumerateArray());
        var ruleIds = entry.GetProperty("findings").EnumerateArray().Select(f => f.GetProperty("ruleId").GetString()).Order();
        Assert.Equal(["PQC001", "PQC010"], ruleIds);
        Assert.Equal(2030, entry.GetProperty("deprecatedAfter").GetInt32());
    }

    [Fact]
    public async Task Json_without_an_algorithm_has_one_entry_per_known_algorithm()
    {
        var (exitCode, output, _) = await RunAsync(new CatalogOptions(Format: CatalogFormat.Json));

        Assert.Equal(0, exitCode);
        using var document = JsonDocument.Parse(output);
        Assert.Equal(CatalogReportBuilder.KnownAlgorithms.Count, document.RootElement.GetProperty("entries").GetArrayLength());
    }

    [Fact]
    public async Task An_unknown_algorithm_is_a_usage_error_that_lists_the_known_ones()
    {
        var (exitCode, output, error) = await RunAsync(new CatalogOptions("Foo"));

        Assert.Equal(3, exitCode);
        Assert.Empty(output);
        Assert.Single(error.TrimEnd('\n').Split('\n'));
        Assert.Contains("Foo", error);
        Assert.Contains("RSA", error);
        Assert.Contains("TLS", error);
    }

    [Fact]
    public async Task A_failing_output_writer_is_an_internal_error()
    {
        using var error = new StringWriter { NewLine = "\n" };

        var exitCode = await new CatalogRunner(new ThrowingWriter(), error).RunAsync(new CatalogOptions(), TestContext.Current.CancellationToken);

        Assert.Equal(4, exitCode);
        var line = Assert.Single(error.ToString().TrimEnd('\n').Split('\n'));
        Assert.StartsWith("pqc-ready: internal error:", line);
    }

    [Fact]
    public async Task A_task_canceled_exception_nobody_requested_is_an_internal_error()
    {
        using var error = new StringWriter { NewLine = "\n" };

        var exitCode = await new CatalogRunner(new ThrowingWriter(new TaskCanceledException("timeout")), error).RunAsync(new CatalogOptions(), TestContext.Current.CancellationToken);

        Assert.Equal(4, exitCode);
    }

    private sealed class ThrowingWriter(Exception? exception = null) : TextWriter
    {
        private readonly Exception failure = exception ?? new IOException("disk full");

        public override Encoding Encoding => Encoding.UTF8;

        public override void Write(char value) => throw failure;

        public override void Write(string? value) => throw failure;

        public override void WriteLine(string? value) => throw failure;

        public override void WriteLine() => throw failure;
    }
}
