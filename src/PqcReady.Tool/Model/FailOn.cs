namespace PqcReady.Tool.Model;

/// <summary>The lowest classification that fails the scan. Declared from most to least severe.</summary>
public enum FailOn
{
    QuantumVulnerable,
    LegacyTls,
    NotCnsa1,
    NotCnsa2,
    None,
}
