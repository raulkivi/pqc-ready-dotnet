using System.CommandLine;
using PqcReady.Tool;
using PqcReady.Tool.Commands;

var scan = new ScanCommand((options, cancellationToken) =>
    new ScanRunner(Console.Out, Console.Error, TimeProvider.System).RunAsync(options, cancellationToken));
var root = new RootCommand("PQC-readiness scanner and CBOM writer for .NET.") { scan.Command };
var parseResult = root.Parse(args);

// System.CommandLine reports parse errors with exit code 1, which this tool reserves for findings.
if (parseResult.Errors.Count > 0)
{
    foreach (var parseError in parseResult.Errors)
    {
        Console.Error.WriteLine(parseError.Message);
    }

    Console.Error.WriteLine("Usage: pqc-ready scan <path-to-sln-slnx-or-csproj> [--output <dir>] [--cbom-version 1.7|1.6] [--sarif] [--fail-on quantum-vulnerable|legacy-tls|not-cnsa1|not-cnsa2|none] [--include-hidden] [--verbose]");
    return ExitCodes.UsageError;
}

return await parseResult.InvokeAsync();
