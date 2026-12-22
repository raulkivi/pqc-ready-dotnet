using System.Collections.Immutable;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Baselines;
using PqcReady.Tool.Cbom;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool;

/// <summary>Runs one scan: code, then files, then every output, then the exit code.</summary>
public sealed class ScanRunner(TextWriter output, TextWriter error, TimeProvider time, ICodeAnalyzer? codeAnalyzer = null)
{
    public const string CbomFile = "pqc-ready.cbom.json";
    public const string MarkdownFile = "pqc-ready.md";
    public const string SarifFile = "pqc-ready.sarif";

    /// <summary>
    /// Any unhandled exception becomes exit code 4, so a CI gate can tell a crash from findings. Only a cancellation the caller
    /// requested passes through: an HTTP timeout also surfaces as a <see cref="TaskCanceledException"/> and is a failure.
    /// </summary>
    public async Task<int> RunAsync(ScanOptions options, CancellationToken cancellationToken)
    {
        try
        {
            return await ScanAsync(options, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            error.WriteLine($"pqc-ready: internal error: {exception.Message}");
            if (options.Verbose)
            {
                error.WriteLine(exception.ToString());
            }

            return ExitCodes.InternalError;
        }
    }

    private async Task<int> ScanAsync(ScanOptions options, CancellationToken cancellationToken)
    {
        var repositoryRoot = RepositoryRootLocator.Find(options.TargetDirectory);
        if (repositoryRoot is null)
        {
            // Without the git root, SARIF URIs lose their prefix and GitHub cannot map the alerts, so say so.
            error.WriteLine($"warning: no git repository found above {DisplayPath(options.TargetDirectory)}; paths are relative to that directory");
            repositoryRoot = options.TargetDirectory;
        }

        var skipped = new SkippedLinks();
        var analyzers = AnalyzerDiscovery.FromPqcReadyAnalyzers();
        var catalogs = new UserCatalogFiles(options.Catalogs ?? []);
        var code = await (codeAnalyzer ?? CodeAnalyzerFor(options, analyzers, skipped, catalogs))
            .AnalyzeAsync(options.TargetPath, new DiagnosticFindingFactory(repositoryRoot), cancellationToken);
        var fileFindings = new FileFindingFactory(AnalyzerDiscovery.DefaultSeverities(analyzers));
        var files = new RepositoryFileScan(fileFindings, skipped).Scan(options.FilesDirectory, repositoryRoot);
        if (options.Signatures is { } signatureOptions)
        {
            var artifacts = SignatureArtifactLocator.Locate(signatureOptions, options.FilesDirectory, skipped);
            files = Merge(files, new SignatureArtifactScan(fileFindings).Scan(artifacts, repositoryRoot));
        }

        // The severity filter shapes the console, SARIF and the exit code; the CBOM and Markdown are the full inventory.
        var loadFailures = code.LoadFailures.Select(f => RepositoryPaths.Redact(repositoryRoot, f)).ToList();
        var all = new ScanResult(
            options.TargetName,
            code.Findings.Concat(files.Findings).ToList(),
            files.Certificates,
            files.Keys,
            loadFailures,
            code.Coverage);
        // The baseline is compared before the filter, because it is written from all findings whatever --include-hidden says.
        var comparison = options.Baseline is { } known ? BaselineFile.Parse(File.ReadAllText(known)).Compare(all.Findings) : null;
        var findings = (comparison?.Remaining ?? all.Findings).Where(IsVisible).ToList();
        var baseline = comparison is null ? null : new BaselineSummary(all.Findings.Count(IsVisible) - findings.Count, comparison.Resolved);
        var incomplete = ExitCodes.IsIncomplete(code.LoadFailures.Count > 0, code.Coverage, options.FailOnPartial);
        var result = all with { Findings = findings };

        Directory.CreateDirectory(options.OutputDirectory);
        var written = WriteOutputs(all, result.Findings, AnalyzerDiscovery.RuleTitles(analyzers), options);
        if (options.WriteBaseline is { } target && !incomplete)
        {
            written.Add(WriteBaseline(target, all.Findings));
        }

        ConsoleSummary.Write(result, output, baseline);
        output.WriteLine();
        foreach (var path in written)
        {
            output.WriteLine($"Wrote {DisplayPath(path)}");
        }

        // These lines carry paths and messages from the scanned repository; a control character must not reach the terminal.
        foreach (var warning in code.Warnings.Concat(catalogs.UnknownTypeWarnings()).Concat(files.Warnings))
        {
            error.WriteLine(CellText.Plain($"warning: {warning}"));
        }

        foreach (var project in code.Coverage.Projects)
        {
            if (project.Status == CoverageStatus.Skipped)
            {
                error.WriteLine(CellText.Plain($"warning: project skipped: {project.Path}: {project.Note}"));
            }
            else if (project.UnresolvedReferences > 0)
            {
                error.WriteLine(CellText.Plain($"warning: {project.Path}: {Plural.Count(project.UnresolvedReferences, "unresolved reference")}; findings may be missing"));
            }
        }

        foreach (var failure in loadFailures)
        {
            error.WriteLine(CellText.Plain($"error: project failed to load: {failure}"));
        }

        // Links are not followed, so what lies behind them was not scanned; the count tells the user it happened.
        if (skipped.Count > 0)
        {
            error.WriteLine(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Skipped {skipped.Count} linked {(skipped.Count == 1 ? "entry" : "entries")}."));
        }

        if (options.WriteBaseline is not null)
        {
            if (incomplete)
            {
                error.WriteLine("error: baseline not written: the scan is incomplete");
            }

            return incomplete ? ExitCodes.IncompleteScan : ExitCodes.Success;
        }

        // A finding suppressed in source is shown on request but is a decision the team already took, so it never fails the scan.
        return ExitCodes.For(findings.Where(f => !f.IsSuppressed).Select(f => f.Classification), options.FailOn, incomplete);

        bool IsVisible(LocatedFinding f) => options.IncludeHidden || (f.Severity != FindingSeverity.Hidden && !f.IsSuppressed);
    }

    private static string WriteBaseline(string path, IReadOnlyList<LocatedFinding> findings)
    {
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        return OutputFile.Write(directory, Path.GetFileName(path), BaselineFile.Serialize(Baseline.From(findings)));
    }

    private static FileScanResult Merge(FileScanResult files, FileScanResult signatures) =>
        new(
            [.. files.Certificates, .. signatures.Certificates],
            [.. files.Keys, .. signatures.Keys],
            [.. files.Findings, .. signatures.Findings],
            [.. files.Warnings, .. signatures.Warnings]);

    // A from-sources scan needs no MSBuild, so it works where the SDK's MSBuild cannot be located.
    private static ICodeAnalyzer CodeAnalyzerFor(ScanOptions options, ImmutableArray<DiagnosticAnalyzer> analyzers, SkippedLinks skipped, UserCatalogFiles catalogs)
    {
        if (options.Sources is { } sources)
        {
            return new SourcesAnalyzer(analyzers, sources, NuGetReferenceAssemblyResolver.CreateDefault(), skipped, catalogs);
        }

        MsBuildRegistration.EnsureRegistered();
        return new SolutionAnalyzer(analyzers, catalogs);
    }

    private List<string> WriteOutputs(ScanResult result, IReadOnlyList<LocatedFinding> visible, IReadOnlyDictionary<string, string> ruleTitles, ScanOptions options)
    {
        var now = time.GetUtcNow();
        var written = new List<string>();

        var cbom = CbomWriter.Build(result, new CbomRun(now, Guid.NewGuid(), ToolInfo.Name, ToolInfo.Version), options.CbomVersion);
        written.Add(OutputFile.Write(options.OutputDirectory, CbomFile, CbomWriter.Serialize(cbom)));
        written.Add(OutputFile.Write(options.OutputDirectory, MarkdownFile, MarkdownSummary.Render(result, DateOnly.FromDateTime(now.UtcDateTime))));
        if (options.Sarif)
        {
            var sarif = SarifWriter.Build(visible, ToolInfo.Name, ToolInfo.Version, ruleTitles);
            written.Add(OutputFile.Write(options.OutputDirectory, SarifFile, SarifWriter.Serialize(sarif)));
        }

        return written;
    }

    // Paths under the working directory print relative, so pasted output carries no home directory.
    private static string DisplayPath(string path)
    {
        var relative = Path.GetRelativePath(Directory.GetCurrentDirectory(), path);
        return relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative) ? path : relative;
    }
}
