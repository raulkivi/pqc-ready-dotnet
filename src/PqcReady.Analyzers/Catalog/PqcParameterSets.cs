using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Maps the BCL's static parameter-set properties (<c>MLDsaAlgorithm.MLDsa87</c>) to catalog names, shared by PQC020 and PQC021.</summary>
internal static class PqcParameterSets
{
    private const string Bcl = "System.Security.Cryptography.";

    // Property-name prefix and the FIPS 203/204/205 name prefix that replaces it: "MLDsa44" becomes "ML-DSA-44",
    // "SlhDsaSha2_128s" becomes "SLH-DSA-SHA2-128s" and "SlhDsaShake256f" becomes "SLH-DSA-SHAKE-256f".
    private static readonly (string Type, string Algorithm, string Prefix, string Name)[] Sets =
    {
        (Bcl + "MLDsaAlgorithm", "ML-DSA", "MLDsa", "ML-DSA-"),
        (Bcl + "MLKemAlgorithm", "ML-KEM", "MLKem", "ML-KEM-"),
        (Bcl + "SlhDsaAlgorithm", "SLH-DSA", "SlhDsaSha2_", "SLH-DSA-SHA2-"),
        (Bcl + "SlhDsaAlgorithm", "SLH-DSA", "SlhDsaShake", "SLH-DSA-SHAKE-"),
    };

    internal static (string Algorithm, string Set)? Of(IPropertySymbol property)
    {
        if (!property.IsStatic || !SymbolEqualityComparer.Default.Equals(property.Type, property.ContainingType))
        {
            return null;
        }

        var typeName = property.ContainingType.ToDisplayString();
        foreach (var (type, algorithm, prefix, name) in Sets)
        {
            if (typeName == type && property.Name.StartsWith(prefix, System.StringComparison.Ordinal))
            {
                return (algorithm, name + property.Name.Substring(prefix.Length));
            }
        }

        return null;
    }
}
