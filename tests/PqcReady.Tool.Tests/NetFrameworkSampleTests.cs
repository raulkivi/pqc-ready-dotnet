using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>The analyzer must report the Framework-era crypto types in a <c>net48</c> SDK-style project.</summary>
[Collection(MsBuildCollection.Name)]
public sealed class NetFrameworkSampleTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private static string Project => Path.Combine(RepositoryRoot.Find(), "samples", "NetFramework", "NetFramework.csproj");

    [Fact]
    public async Task Net48_sample_reports_the_framework_era_constructs()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await new ScanRunner(output, error, TimeProvider.System)
            .RunAsync(new ScanOptions(Project, temp.Path, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true), TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Success, exit);
        var results = SarifWriter.Deserialize(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile))).Runs[0].Results
            .Select(r => (r.RuleId, r.Locations[0].PhysicalLocation.ArtifactLocation.Uri))
            .Distinct()
            .OrderBy(r => r.RuleId, StringComparer.Ordinal)
            .ToList();

        const string file = "samples/NetFramework/Legacy48.cs";
        Assert.Equal([("PQC001", file), ("PQC004", file), ("PQC010", file), ("PQC011", file)], results);
    }
}
