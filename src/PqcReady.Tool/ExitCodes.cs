using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool;

public static class ExitCodes
{
    public const int Success = 0;
    public const int FindingsAtOrAboveThreshold = 1;
    public const int IncompleteScan = 2;
    public const int UsageError = 3;
    public const int InternalError = 4;

    /// <summary>A load failure always makes the scan incomplete; partial coverage does only when the caller asked for it.</summary>
    public static bool IsIncomplete(bool loadFailed, ScanCoverage coverage, bool failOnPartial) =>
        loadFailed || (failOnPartial && coverage.IsPartial);

    /// <summary>
    /// An incomplete scan outranks findings, because a clean result from it proves nothing.
    /// </summary>
    public static int For(IEnumerable<Classification> classifications, FailOn failOn, bool incomplete)
    {
        if (incomplete)
        {
            return IncompleteScan;
        }

        return failOn != FailOn.None && classifications.Any(c => Rank(c) >= Rank(failOn))
            ? FindingsAtOrAboveThreshold
            : Success;
    }

    /// <summary>quantum-vulnerable &gt; legacy-tls &gt; not-cnsa1 &gt; not-cnsa2; inventory never fails.</summary>
    public static int Rank(Classification classification) => classification switch
    {
        Classification.QuantumVulnerable => 4,
        Classification.LegacyTls => 3,
        Classification.NotCnsa1 => 2,
        Classification.NotCnsa2 or Classification.PqcBelowCnsa2 => 1,
        _ => 0,
    };

    private static int Rank(FailOn failOn) => failOn switch
    {
        FailOn.QuantumVulnerable => 4,
        FailOn.LegacyTls => 3,
        FailOn.NotCnsa1 => 2,
        FailOn.NotCnsa2 => 1,
        _ => int.MaxValue,
    };
}
