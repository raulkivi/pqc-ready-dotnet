using PqcReady.Core;

namespace PqcReady.Tool.Model;

public static class ClassificationNames
{
    /// <summary>Report order: most urgent first.</summary>
    public static IReadOnlyList<Classification> InReportOrder { get; } =
    [
        Classification.QuantumVulnerable,
        Classification.LegacyTls,
        Classification.NotCnsa1,
        Classification.NotCnsa2,
        Classification.PqcBelowCnsa2,
        Classification.PqcInventory,
        Classification.CnsaApproved,
        Classification.Unknown,
    ];

    /// <summary>The machine-readable name used in CBOM properties and on the command line.</summary>
    public static string Id(Classification classification) => classification switch
    {
        Classification.QuantumVulnerable => "quantum-vulnerable",
        Classification.LegacyTls => "legacy-tls",
        Classification.NotCnsa1 => "not-cnsa1",
        Classification.NotCnsa2 => "not-cnsa2",
        Classification.PqcBelowCnsa2 => "pqc-below-cnsa2",
        Classification.PqcInventory => "pqc-inventory",
        Classification.CnsaApproved => "cnsa-approved",
        Classification.Unknown => "unknown",
        _ => classification.ToString(),
    };

    public static string Title(Classification classification) => classification switch
    {
        Classification.QuantumVulnerable => "Quantum-vulnerable",
        Classification.LegacyTls => "Legacy TLS",
        Classification.NotCnsa1 => "Not CNSA 1.0",
        Classification.NotCnsa2 => "Not CNSA 2.0",
        Classification.PqcBelowCnsa2 => "Post-quantum, below the CNSA 2.0 parameter set",
        Classification.PqcInventory => "Post-quantum inventory",
        Classification.CnsaApproved => "CNSA-approved inventory",
        Classification.Unknown => "Unclassified (no structured properties)",
        _ => classification.ToString(),
    };
}
