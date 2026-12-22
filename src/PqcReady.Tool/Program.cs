using System.CommandLine;
using PqcReady.Tool;
using PqcReady.Tool.Commands;

var scan = new ScanCommand((options, cancellationToken) =>
    new ScanRunner(Console.Out, Console.Error, TimeProvider.System).RunAsync(options, cancellationToken));
var catalog = new CatalogCommand((options, cancellationToken) =>
    new CatalogRunner(Console.Out, Console.Error).RunAsync(options, cancellationToken));
var root = new RootCommand("PQC-readiness scanner and CBOM writer for .NET.") { scan.Command, catalog.Command };
var parseResult = root.Parse(args);

// System.CommandLine reports parse errors with exit code 1, which this tool reserves for findings.
if (parseResult.Errors.Count > 0)
{
    foreach (var parseError in parseResult.Errors)
    {
        Console.Error.WriteLine(parseError.Message);
    }

    Console.Error.WriteLine("Usage: pqc-ready scan <path-to-sln-slnx-csproj-or-vbproj> [--output <dir>] [--files-root <dir>] [--cbom-version 1.7|1.6] [--sarif] [--fail-on quantum-vulnerable|legacy-tls|not-cnsa1|not-cnsa2|none] [--include-hidden] [--fail-on-partial] [--signatures [<path>]] [--catalog <file>]... [--baseline <file> | --write-baseline <file>] [--verbose]");
    Console.Error.WriteLine("       pqc-ready scan <directory> --from-sources [--framework net462|net472|net48|net481] [--reference <dll-or-directory>]... [the options above]");
    Console.Error.WriteLine("       pqc-ready catalog [<algorithm>] [--key-size <bits>] [--curve <name>] [--hash-bits <bits>] [--parameter-set <name>] [--tls <version>] [--format text|json]");
    return ExitCodes.UsageError;
}

return await parseResult.InvokeAsync();
