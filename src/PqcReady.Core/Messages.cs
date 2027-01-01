namespace PqcReady.Core;

/// <summary>Builds finding text. Kept apart from classification so wording changes do not touch the logic.</summary>
public static class Messages
{
    /// <summary>The PQC002 text for the key's row; the dates come from the row, as in <see cref="QuantumVulnerable"/>.</summary>
    public static string QuantumVulnerableCertificate(AlgorithmRow row) =>
        $"Certificate request uses a quantum-vulnerable key ({row.Algorithm}; CNSA 2.0 not approved; {Status(row)})";

    /// <summary>The PQC001, PQC003, PQC006, PQC007, PQC008 and PQC015 text. The dates come from the row, so a row without IR 8547 dates never quotes them.</summary>
    public static string QuantumVulnerable(AlgorithmRow row) =>
        $"'{row.Algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; {Status(row)})";

    public static string PqcInventory(string algorithm) => $"'{algorithm}' is a post-quantum algorithm (inventory)";

    public static string CnsaApproved(AlgorithmUse use, ParameterRule rule) =>
        $"'{use.Algorithm}' with {Parameter(use, rule)} is CNSA-approved ({Requirement(rule)}; inventory)";

    public static string ForViolation(AlgorithmUse use, ParameterRule rule) => rule switch
    {
        MinimumTlsVersion tls => $"TLS {use.ProtocolVersion} is below TLS {tls.Version}{Note(tls.Note)}",
        AllowedParameterSets sets => $"'{use.ParameterSet}' is below the CNSA 2.0 parameter set ({string.Join(", ", sets.Sets)}){Note(sets.Note)}",
        AllowedCurves curves => $"'{use.Algorithm}' with curve {use.Curve} is outside {string.Join(" and ", curves.Curves)}{Note(curves.Note)}",
        NeverApproved { WhenViolated: Classification.NotCnsa1 } never => $"'{use.Algorithm}' is not listed in CNSA 1.0 or 2.0 ({never.Listed})",
        NeverApproved never => $"'{use.Algorithm}' is not listed in CNSA 2.0 ({never.Listed})",
        _ when rule.WhenViolated == Classification.NotCnsa1 => $"'{use.Algorithm}' with {Parameter(use, rule)} is below the CNSA 1.0 interim ({Requirement(rule)})",
        _ => $"'{use.Algorithm}' with {Parameter(use, rule)} is not CNSA 2.0 ({Requirement(rule)})",
    };

    private static string Status(AlgorithmRow row) => row is { DeprecatedAfter: { } deprecated, DisallowedAfter: { } disallowed }
        ? $"NIST IR 8547: deprecated after {deprecated}, disallowed after {disallowed}"
        : $"no NIST IR 8547 transition date; {Urgency(row.Citation)}";

    private static string Urgency(Citation citation) => citation.Table == Sources.UsgMitigateImmediately
        ? "mitigate immediately per the USG follow-up joint statement of 2026-12-30"
        : "listed in NSA PP-26-4956 action 1";

    private static string Note(string? note) => note is null ? string.Empty : $" ({note})";

    private static string Parameter(AlgorithmUse use, ParameterRule rule) => rule switch
    {
        MinimumHash => $"{use.HashOutputBits}-bit output",
        _ when use.KeySizeSource == AlgorithmUse.TypeDefault => $"{use.KeySizeBits}-bit key (type default)",
        _ => $"{use.KeySizeBits}-bit key",
    };

    /// <summary>The rule's requirement as a short phrase, for reports that list the catalog.</summary>
    public static string Requirement(ParameterRule rule) => rule switch
    {
        MinimumKeySize key => $"minimum {key.Bits} bits",
        MinimumHash hash => $"minimum {hash.OutputBits} bits",
        AllowedCurves curves => $"one of {string.Join(", ", curves.Curves)}",
        AllowedParameterSets sets => $"one of {string.Join(", ", sets.Sets)}",
        MinimumTlsVersion version => $"minimum TLS {version.Version}",
        NeverApproved never => $"not listed ({never.Listed})",
        // ParameterRule is open for derivation, so exhaustiveness cannot be proven here.
        _ => string.Empty,
    };
}
