using System.CommandLine;
using System.CommandLine.Parsing;
using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Baselines;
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

    private readonly Argument<string> target = new("path")
    {
        Description = "The .sln, .slnx, .csproj or .vbproj to scan; with --from-sources, the directory.",
    };

    private readonly Option<DirectoryInfo> output = new("--output", "-o")
    {
        Description = "Directory for pqc-ready.cbom.json, pqc-ready.md and pqc-ready.sarif. Default: the current directory.",
    };

    private readonly Option<DirectoryInfo> filesRoot = new("--files-root")
    {
        Description = "Directory whose certificate, key and config files are scanned. Default: the directory of the scanned file, or the scanned directory.",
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

    private readonly Option<bool> fromSources = new("--from-sources")
    {
        Description = "Compile the *.cs and *.vb files under the directory against .NET Framework reference assemblies, without MSBuild, "
            + "for old-style projects the .NET SDK cannot load.",
    };

    private readonly Option<string> framework = new("--framework")
    {
        Description = "With --from-sources: the .NET Framework version to compile against.",
        DefaultValueFactory = _ => NetFrameworkTarget.Default.Moniker,
    };

    private readonly Option<string[]> reference = new("--reference")
    {
        Description = "With --from-sources: a .dll, or a directory whose .dll files are referenced, such as a library folder under packages/. Repeatable.",
    };

    private readonly Option<string?> signatures = new("--signatures")
    {
        Description = "Also read the Authenticode signatures of .dll and .exe files and the signatures of .nupkg files. "
            + "With a path, read that file or the files under that directory; without one, read each project's own assemblies and packages under its bin directory.",
        Arity = ArgumentArity.ZeroOrOne,
    };

    private readonly Option<string[]> catalog = new("--catalog")
    {
        Description = $"A user catalog that names the crypto wrappers of your own libraries. The file name is {UserCatalog.FileName} or ends with .{UserCatalog.FileName}. Repeatable.",
    };

    private readonly Option<string?> baseline = new("--baseline")
    {
        Description = "Leave the findings recorded in this file out of the console, SARIF and the exit code, so only new ones fail; the CBOM and Markdown keep them.",
    };

    private readonly Option<string?> writeBaseline = new("--write-baseline")
    {
        Description = "Record the current findings in this file for --baseline, and exit with 0 unless the scan is incomplete.",
    };

    public ScanCommand(Func<ScanOptions, CancellationToken, Task<int>> handler)
    {
        filesRoot.AcceptExistingOnly();
        cbomVersion.AcceptOnlyFromAmong([.. CbomVersions.Keys]);
        failOn.AcceptOnlyFromAmong([.. FailOnValues.Keys]);
        framework.AcceptOnlyFromAmong([.. NetFrameworkTarget.All.Select(t => t.Moniker)]);
        reference.Validators.Add(ValidateReferences);
        signatures.Validators.Add(ValidateSignaturesPath);
        catalog.Validators.Add(ValidateCatalogs);
        baseline.Validators.Add(ValidateBaseline);

        Command = new Command("scan", "Scan a solution or project, and the certificate and key files in its directory (see --files-root). "
            + "With --from-sources, scan a directory of .NET Framework sources instead.\n\n"
            + "Exit codes:\n"
            + "  0  nothing at or above --fail-on\n"
            + "  1  findings at or above --fail-on\n"
            + "  2  the scan is incomplete (a project failed to load, or --fail-on-partial and coverage is partial)\n"
            + "  3  usage error\n"
            + "  4  internal error")
        {
            target, output, filesRoot, cbomVersion, sarif, failOn, includeHidden, failOnPartial, verbose, fromSources, framework, reference, signatures, catalog, baseline, writeBaseline,
        };
        Command.Validators.Add(ValidateTarget);
        Command.SetAction((parseResult, cancellationToken) => handler(Bind(parseResult), cancellationToken));
    }

    public Command Command { get; }

    // Defaults that depend on the machine are resolved here, not in DefaultValueFactory, so help shows no local path.
    public ScanOptions Bind(ParseResult parseResult) =>
        new(
            TargetPath(parseResult.GetRequiredValue(target)),
            (parseResult.GetValue(output) ?? new DirectoryInfo(Directory.GetCurrentDirectory())).FullName,
            CbomVersions[parseResult.GetRequiredValue(cbomVersion)],
            parseResult.GetValue(sarif),
            FailOnValues[parseResult.GetRequiredValue(failOn)],
            parseResult.GetValue(includeHidden),
            parseResult.GetValue(verbose),
            parseResult.GetValue(filesRoot)?.FullName,
            parseResult.GetValue(failOnPartial),
            parseResult.GetValue(fromSources)
                ? new SourcesOptions(
                    NetFrameworkTarget.Find(parseResult.GetRequiredValue(framework)),
                    [.. (parseResult.GetValue(reference) ?? []).Select(Path.GetFullPath)])
                : null,
            BindSignatures(parseResult),
            parseResult.GetValue(catalog) is { Length: > 0 } catalogs ? [.. catalogs.Select(Path.GetFullPath)] : null,
            FullPath(parseResult.GetValue(baseline)),
            FullPath(parseResult.GetValue(writeBaseline)));

    private static string? FullPath(string? path) => path is null ? null : Path.GetFullPath(path);

    private SignatureOptions? BindSignatures(ParseResult parseResult) =>
        parseResult.GetResult(signatures) is null
            ? null
            : new SignatureOptions(parseResult.GetValue(signatures) is { Length: > 0 } path ? Path.GetFullPath(path) : null);

    // A trailing separator would make the directory's name empty.
    private static string TargetPath(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    private void ValidateTarget(CommandResult result)
    {
        if (result.GetValue(target) is not { Length: > 0 } path)
        {
            return;
        }

        if (result.GetResult(baseline) is not null && result.GetResult(writeBaseline) is not null)
        {
            result.AddError("Use --baseline or --write-baseline, not both.");
        }

        var full = Path.GetFullPath(path);
        if (result.GetValue(fromSources))
        {
            if (!Directory.Exists(full))
            {
                result.AddError($"Directory not found: {full}");
            }

            return;
        }

        if (result.GetResult(framework) is { Implicit: false } || result.GetResult(reference) is not null)
        {
            result.AddError("--framework and --reference need --from-sources.");
        }

        if (Directory.Exists(full))
        {
            result.AddError($"Expected a .sln, .slnx, .csproj or .vbproj file; add --from-sources to scan a directory of sources: {full}");
        }
        else if (!File.Exists(full))
        {
            result.AddError($"File not found: {full}");
        }
        else if (Path.GetExtension(full) is not (".sln" or ".slnx" or ".csproj" or ".vbproj"))
        {
            result.AddError($"Expected a .sln, .slnx, .csproj or .vbproj file: {full}");
        }
    }

    private static void ValidateSignaturesPath(OptionResult result)
    {
        if (result.GetValueOrDefault<string?>() is { Length: > 0 } path && !File.Exists(path) && !Directory.Exists(path))
        {
            result.AddError($"Signatures path not found: {Path.GetFullPath(path)}");
        }
    }

    // A wrong catalog stops the scan: a scan without the user's entries would look clean.
    private static void ValidateCatalogs(OptionResult result)
    {
        foreach (var path in (result.GetValueOrDefault<string[]>() ?? []).Select(Path.GetFullPath))
        {
            if (!File.Exists(path))
            {
                result.AddError($"Catalog not found: {path}");
            }
            else if (!UserCatalog.IsCatalogFile(path))
            {
                // The analyzers find the file by its name, in the IDE too.
                result.AddError($"Expected a file named {UserCatalog.FileName} or *.{UserCatalog.FileName}: {path}");
            }
            else
            {
                foreach (var error in UserCatalog.Parse(File.ReadAllText(path)).Errors)
                {
                    result.AddError(UserCatalogFiles.Message(path, error));
                }
            }
        }
    }

    // A wrong baseline stops the scan here, before a long analysis.
    private static void ValidateBaseline(OptionResult result)
    {
        if (FullPath(result.GetValueOrDefault<string?>()) is not { } path)
        {
            return;
        }

        if (!File.Exists(path))
        {
            result.AddError($"Baseline not found: {path}");
            return;
        }

        try
        {
            BaselineFile.Parse(File.ReadAllText(path));
        }
        catch (FormatException exception)
        {
            result.AddError($"{path}: {exception.Message}");
        }
    }

    private static void ValidateReferences(OptionResult result)
    {
        foreach (var path in (result.GetValueOrDefault<string[]>() ?? []).Select(Path.GetFullPath))
        {
            if (Directory.Exists(path))
            {
                continue;
            }

            if (!File.Exists(path))
            {
                result.AddError($"Reference not found: {path}");
            }
            else if (!path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            {
                result.AddError($"Expected a .dll file or a directory: {path}");
            }
        }
    }
}
