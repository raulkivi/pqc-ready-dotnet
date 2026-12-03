namespace PqcReady.Core;

public enum Classification
{
    QuantumVulnerable,
    NotCnsa1,
    NotCnsa2,
    LegacyTls,
    PqcBelowCnsa2,
    PqcInventory,

    /// <summary>A diagnostic without structured properties; the tool records it but classifies nothing.</summary>
    Unknown,
}
