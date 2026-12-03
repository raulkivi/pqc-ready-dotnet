namespace PqcReady.Core;

/// <summary>Builds finding text. Kept apart from classification so wording changes do not touch the logic.</summary>
public static class Messages
{
    /// <summary>The PQC001 text with the algorithm as <c>{0}</c>, for Roslyn descriptors that format arguments themselves.</summary>
    public const string QuantumVulnerableFormat =
        "'{0}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)";

    /// <summary>The PQC002 text with the key algorithm as <c>{0}</c>.</summary>
    public const string QuantumVulnerableCertificateFormat =
        "Certificate request uses a quantum-vulnerable key ({0}; CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)";

    public static string QuantumVulnerable(string algorithm) => string.Format(QuantumVulnerableFormat, algorithm);

    public static string PqcInventory(string algorithm) => $"'{algorithm}' is a post-quantum algorithm (inventory)";

    public static string ForViolation(AlgorithmUse use, ParameterRule rule) => rule switch
    {
        MinimumTlsVersion => $"TLS {use.ProtocolVersion} is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)",
        AllowedParameterSets sets => $"'{use.ParameterSet}' is below the CNSA 2.0 parameter set ({string.Join(", ", sets.Sets)})",
        _ when rule.WhenViolated == Classification.NotCnsa1 => $"'{use.Algorithm}' with {Parameter(use, rule)} is below the CNSA 1.0 interim ({Requirement(rule)})",
        _ => $"'{use.Algorithm}' with {Parameter(use, rule)} is not CNSA 2.0 ({Requirement(rule)})",
    };

    private static string Parameter(AlgorithmUse use, ParameterRule rule) => rule switch
    {
        AllowedCurves => $"curve {use.Curve}",
        MinimumHash => $"{use.HashOutputBits}-bit output",
        _ => $"{use.KeySizeBits}-bit key",
    };

    private static string Requirement(ParameterRule rule) => rule switch
    {
        MinimumKeySize key => $"minimum {key.Bits} bits",
        MinimumHash hash => $"minimum {hash.OutputBits} bits",
        AllowedCurves curves => $"allowed curves: {string.Join(", ", curves.Curves)}",
        _ => string.Empty,
    };
}
