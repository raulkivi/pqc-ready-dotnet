using PqcReady.Tool.Analysis;
using PqcReady.Tool.Cbom;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool;

/// <summary>Runs one scan: code, then files, then every output, then the exit code.</summary>
public sealed class ScanRunner(TextWriter output, TextWriter error, TimeProvider time)
{
    public const string CbomFile = "pqc-ready.cbom.json";
    public const string MarkdownFile = "pqc-ready.md";
    public const string SarifFile = "pqc-ready.sarif";

    public async Task<int> RunAsync(ScanOptions options, CancellationToken cancellationToken)
    {
        var targetDirectory = Path.GetDirectoryName(options.TargetPath)!;
        var repositoryRoot = RepositoryRootLocator.Locate(targetDirectory);

        MsBuildRegistration.EnsureRegistered();
        var analyzers = AnalyzerDiscovery.FromPqcReadyAnalyzers();
        var code = await new SolutionAnalyzer(analyzers)
            .AnalyzeAsync(options.TargetPath, new DiagnosticFindingFactory(repositoryRoot), cancellationToken);
        var files = new RepositoryFileScan(new FileFindingFactory(AnalyzerDiscovery.DefaultSeverities(analyzers))).Scan(repositoryRoot);

        var findings = code.Findings.Concat(files.Findings)
            .Where(f => options.IncludeHidden || (f.Severity != FindingSeverity.Hidden && !f.IsSuppressed))
            .ToList();
        var result = new ScanResult(
            Path.GetFileNameWithoutExtension(options.TargetPath),
            findings,
            files.Certificates,
            files.Keys,
            code.LoadFailures);

        Directory.CreateDirectory(options.OutputDirectory);
        var written = WriteOutputs(result, options);

        ConsoleSummary.Write(result, output);
        output.WriteLine();
        foreach (var path in written)
        {
            output.WriteLine($"Wrote {path}");
        }

        foreach (var warning in code.Warnings)
        {
            error.WriteLine($"warning: {warning}");
        }

        foreach (var failure in code.LoadFailures)
        {
            error.WriteLine($"error: project failed to load: {failure}");
        }

        return ExitCodes.For(findings.Select(f => f.Classification), options.FailOn, code.LoadFailures.Count > 0);
    }

    private List<string> WriteOutputs(ScanResult result, ScanOptions options)
    {
        var now = time.GetUtcNow();
        var written = new List<string>();

        var cbom = CbomWriter.Build(result, new CbomRun(now, Guid.NewGuid(), ToolInfo.Name, ToolInfo.Version), options.CbomVersion);
        written.Add(Write(options.OutputDirectory, CbomFile, CbomWriter.Serialize(cbom)));
        written.Add(Write(options.OutputDirectory, MarkdownFile, MarkdownSummary.Render(result, DateOnly.FromDateTime(now.UtcDateTime))));
        if (options.Sarif)
        {
            var sarif = SarifWriter.Build(result.Findings, ToolInfo.Name, ToolInfo.Version);
            written.Add(Write(options.OutputDirectory, SarifFile, SarifWriter.Serialize(sarif)));
        }

        return written;
    }

    private static string Write(string directory, string name, string content)
    {
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, content);
        return path;
    }
}
