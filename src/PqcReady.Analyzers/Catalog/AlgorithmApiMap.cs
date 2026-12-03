using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Maps .NET APIs to the algorithm they instantiate. Data only, so later rules reuse it
/// and a new API is a new row, not new analyzer logic.
/// </summary>
internal static class AlgorithmApiMap
{
    private const string Namespace = "System.Security.Cryptography";

    internal enum Access
    {
        StaticCreate,
        Constructor,
    }

    internal readonly struct Entry
    {
        public Entry(string metadataName, Access access, string algorithm)
        {
            MetadataName = metadataName;
            Access = access;
            Algorithm = algorithm;
        }

        public string MetadataName { get; }
        public Access Access { get; }
        public string Algorithm { get; }
    }

    internal static readonly Entry[] QuantumVulnerable =
    {
        new(Namespace + ".RSA", Access.StaticCreate, "RSA"),
        new(Namespace + ".RSACryptoServiceProvider", Access.Constructor, "RSA"),
    };

    /// <summary>Returns the algorithm name when <paramref name="method"/> is a mapped API; otherwise null.</summary>
    internal static string? Match(Compilation compilation, IMethodSymbol method)
    {
        foreach (var entry in QuantumVulnerable)
        {
            var type = compilation.GetTypeByMetadataName(entry.MetadataName);
            if (type is null || !SymbolEqualityComparer.Default.Equals(method.ContainingType, type))
            {
                continue;
            }

            var isMatch = entry.Access == Access.StaticCreate
                ? method.IsStatic && method.Name == "Create"
                : method.MethodKind == MethodKind.Constructor;
            if (isMatch)
            {
                return entry.Algorithm;
            }
        }

        return null;
    }
}
