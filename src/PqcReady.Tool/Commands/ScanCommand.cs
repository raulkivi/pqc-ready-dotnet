using System.CommandLine;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Commands;

/// <summary>Declares <c>pqc-ready scan</c> and binds its arguments; scanning is the handler's job.</summary>
public sealed class ScanCommand
{
    private static readonly Dictionary<string, FailOn> FailOnValues = new(StringComparer.Ordinal)
    {
        ["quantum-vulnerable"] = FailOn.QuantumVulnerable,
        ["legacy-tls"] = FailOn.LegacyTls,
        ["not-cnsa1"] = FailOn.NotCnsa1,
        ["not-cnsa2"] = FailOn.NotCnsa2,
        ["none"] = FailOn.None,
    };

    private static readonly Dictionary<string, CbomVersion> CbomVersions = new(StringComparer.Ordinal)
    {
        ["1.7"] = CbomVersion.V1_7,
        ["1.6"] = CbomVersion.V1_6,
    };

    private readonly Argument<FileInfo> target = new("path")
    {
        Description = "The .sln, .slnx, .csproj or .vbproj to scan.",
    };

    private readonly Option<DirectoryInfo> output = new("--output", "-o")
    {
        Description = "Directory for pqc-ready.cbom.json, pqc-ready.md and pqc-ready.sarif. Default: the current directory.",
    };

    private readonly Option<DirectoryInfo> filesRoot = new("--files-root")
    {
        Description = "Directory whose certificate and key files are scanned. Default: the directory of the scanned file.",
    };

    private readonly Option<string> cbomVersion = new("--cbom-version")
    {
        Description = "CycloneDX version of the CBOM; 1.6 drops the 1.7-only fields for older consumers.",
        DefaultValueFactory = _ => "1.7",
    };

    private readonly Option<bool> sarif = new("--sarif")
    {
        Description = "Also write pqc-ready.sarif (SARIF 2.1.0).",
    };

    private readonly Option<string> failOn = new("--fail-on")
    {
        Description = "Exit with 1 when a finding is at or above this classification: quantum-vulnerable > legacy-tls > not-cnsa1 > not-cnsa2; none never fails.",
        DefaultValueFactory = _ => "quantum-vulnerable",
    };

    private readonly Option<bool> includeHidden = new("--include-hidden")
    {
        Description = "Also show hidden-severity findings on the console and in SARIF; the CBOM and Markdown always include them.",
    };

    private readonly Option<bool> failOnPartial = new("--fail-on-partial")
    {
        Description = "Exit with 2 when coverage is partial: a project failed or was skipped, or references did not resolve.",
    };

    private readonly Option<bool> verbose = new("--verbose")
    {
        Description = "Print the stack trace of an internal error.",
    };

    public ScanCommand(Func<ScanOptions, CancellationToken, Task<int>> handler)
    {
        target.Validators.Add(result =>
        {
            var file = result.GetValueOrDefault<FileInfo>();
            if (file is null || !file.Exists)
            {
                result.AddError($"File not found: {file?.FullName}");
            }
            else if (file.Extension is not (".sln" or ".slnx" or ".csproj" or ".vbproj"))
            {
                result.AddError($"Expected a .sln, .slnx, .csproj or .vbproj file: {file.FullName}");
            }
        });
        filesRoot.AcceptExistingOnly();
        cbomVersion.AcceptOnlyFromAmong([.. CbomVersions.Keys]);
        failOn.AcceptOnlyFromAmong([.. FailOnValues.Keys]);

        Command = new Command("scan", "Scan a solution or project, and the certificate and key files in its directory (see --files-root).\n\n"
            + "Exit codes:\n"
            + "  0  nothing at or above --fail-on\n"
            + "  1  findings at or above --fail-on\n"
            + "  2  the scan is incomplete (a project failed to load, or --fail-on-partial and coverage is partial)\n"
            + "  3  usage error\n"
            + "  4  internal error")
        {
            target, output, filesRoot, cbomVersion, sarif, failOn, includeHidden, failOnPartial, verbose,
        };
        Command.SetAction((parseResult, cancellationToken) => handler(Bind(parseResult), cancellationToken));
    }

    public Command Command { get; }

    // Defaults that depend on the machine are resolved here, not in DefaultValueFactory, so help shows no local path.
    public ScanOptions Bind(ParseResult parseResult) =>
        new(
            parseResult.GetRequiredValue(target).FullName,
            (parseResult.GetValue(output) ?? new DirectoryInfo(Directory.GetCurrentDirectory())).FullName,
            CbomVersions[parseResult.GetRequiredValue(cbomVersion)],
            parseResult.GetValue(sarif),
            FailOnValues[parseResult.GetRequiredValue(failOn)],
            parseResult.GetValue(includeHidden),
            parseResult.GetValue(verbose),
            parseResult.GetValue(filesRoot)?.FullName,
            parseResult.GetValue(failOnPartial));
}
