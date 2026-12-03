namespace PqcReady.Core;

public static class RuleIds
{
    public const string PQC001 = "PQC001";
    // Certificates: assigned by the analyzer and the tool, not by the classifier.
    public const string PQC002 = "PQC002";
    public const string PQC003 = "PQC003";
    public const string PQC004 = "PQC004";
    public const string PQC010 = "PQC010";
    public const string PQC011 = "PQC011";
    public const string PQC012 = "PQC012";
    public const string PQC013 = "PQC013";
    public const string PQC020 = "PQC020";
    public const string PQC021 = "PQC021";

    /// <summary>
    /// Maps a finding to its rule. The primitive picks the hash (PQC011), block-cipher (PQC013) and post-quantum
    /// signature (PQC021) rules; <paramref name="rule"/> separates the key-size and curve rules of the other
    /// <see cref="Classification.NotCnsa1"/> findings.
    /// </summary>
    /// <exception cref="ArgumentException">The combination has no rule.</exception>
    public static string For(Classification classification, Primitive primitive, string algorithm, ParameterRule? rule = null) =>
        (classification, primitive, rule) switch
        {
            (Classification.QuantumVulnerable, _, _) when algorithm == "EdDSA" => PQC003,
            (Classification.QuantumVulnerable, _, _) => PQC001,
            (Classification.LegacyTls, _, _) => PQC004,
            (Classification.NotCnsa1 or Classification.NotCnsa2, Primitive.Hash, _) => PQC011,
            (Classification.NotCnsa1 or Classification.NotCnsa2, Primitive.BlockCipher, _) => PQC013,
            (Classification.NotCnsa1, _, MinimumKeySize) => PQC010,
            (Classification.NotCnsa1, _, AllowedCurves) => PQC012,
            (Classification.NotCnsa2, Primitive.Signature, _) => PQC021,
            (Classification.PqcInventory, _, _) => PQC020,
            (Classification.PqcBelowCnsa2, _, _) => PQC021,
            _ => throw new ArgumentException($"No rule for {classification} on {primitive} '{algorithm}'."),
        };
}
