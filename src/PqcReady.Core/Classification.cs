namespace PqcReady.Core;

public enum Classification
{
    QuantumVulnerable,
    NotCnsa1,
    NotCnsa2,
    LegacyTls,
    PqcBelowCnsa2,
    PqcInventory,

    /// <summary>Meets the CNSA requirement for an algorithm that is not quantum-vulnerable, such as AES-256.</summary>
    CnsaApproved,

    /// <summary>A diagnostic without structured properties; the tool records it but classifies nothing.</summary>
    Unknown,
}
