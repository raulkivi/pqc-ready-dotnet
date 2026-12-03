using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Maps the BCL's static parameter-set properties (<c>MLDsaAlgorithm.MLDsa87</c>) to catalog names, shared by PQC020 and PQC021.</summary>
internal static class PqcParameterSets
{
    private const string Bcl = "System.Security.Cryptography.";

    // Property-name prefix to strip, and the catalog algorithm. "MLDsa44" becomes "ML-DSA-44".
    private static readonly (string Type, string Prefix, string Algorithm)[] Sets =
    {
        (Bcl + "MLDsaAlgorithm", "MLDsa", "ML-DSA"),
        (Bcl + "MLKemAlgorithm", "MLKem", "ML-KEM"),
        (Bcl + "SlhDsaAlgorithm", "", "SLH-DSA"),
    };

    internal static (string Algorithm, string Set)? Of(IPropertySymbol property)
    {
        if (!property.IsStatic || !SymbolEqualityComparer.Default.Equals(property.Type, property.ContainingType))
        {
            return null;
        }

        foreach (var (type, prefix, algorithm) in Sets)
        {
            if (property.ContainingType.ToDisplayString() == type)
            {
                var suffix = property.Name.StartsWith(prefix, System.StringComparison.Ordinal) ? property.Name.Substring(prefix.Length) : property.Name;
                return (algorithm, algorithm + "-" + suffix);
            }
        }

        return null;
    }
}
