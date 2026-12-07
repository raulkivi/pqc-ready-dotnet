using PqcReady.Tool.CatalogReports;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool;

/// <summary>Answers one catalog query: the report, then the exit code.</summary>
public sealed class CatalogRunner(TextWriter output, TextWriter error)
{
    /// <summary>Any unhandled exception becomes exit code 4, the same contract as a scan.</summary>
    public Task<int> RunAsync(CatalogOptions options, CancellationToken cancellationToken)
    {
        try
        {
            return Task.FromResult(Run(options));
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            error.WriteLine($"pqc-ready: internal error: {exception.Message}");
            return Task.FromResult(ExitCodes.InternalError);
        }
    }

    private int Run(CatalogOptions options)
    {
        var query = new CatalogQuery(
            options.Algorithm,
            options.KeySizeBits,
            options.Curve,
            options.HashOutputBits,
            options.ParameterSet,
            options.ProtocolVersion);
        var report = CatalogReportBuilder.Build(query);
        if (report is null)
        {
            error.WriteLine($"Unknown algorithm '{options.Algorithm}'. Known: {string.Join(", ", CatalogReportBuilder.KnownAlgorithms)}");
            return ExitCodes.UsageError;
        }

        if (options.Format == CatalogFormat.Json)
        {
            output.WriteLine(CatalogJsonWriter.Write(report));
            return ExitCodes.Success;
        }

        ConsoleTable.Write(CatalogTables.Rows(report), output);
        if (options.Algorithm is not null && report.Entries.Count == 1)
        {
            ConsoleTable.Write(CatalogTables.Findings(report.Entries[0]), output);
        }

        return ExitCodes.Success;
    }
}
