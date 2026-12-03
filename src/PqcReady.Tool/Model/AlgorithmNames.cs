using System.Globalization;
using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>Names an algorithm with its deciding parameter; the name is the identity of a CBOM component.</summary>
public static class AlgorithmNames
{
    public static string Name(AlgorithmUse use)
    {
        if (use.ParameterSet is { } set)
        {
            return set.StartsWith(use.Algorithm, StringComparison.OrdinalIgnoreCase) ? set : $"{use.Algorithm}-{set}";
        }

        if (use.Curve is { } curve)
        {
            return $"{use.Algorithm}-{curve}";
        }

        if (use.KeySizeBits is { } bits)
        {
            return $"{use.Algorithm}-{Invariant(bits)}";
        }

        if (use.HashOutputBits is { } output)
        {
            return use.Algorithm switch
            {
                "SHA-2" => $"SHA-{Invariant(output)}",
                "SHA-3" => $"SHA3-{Invariant(output)}",
                "SHA-1" => "SHA-1",
                _ => $"{use.Algorithm}-SHA-{Invariant(output)}",
            };
        }

        if (use.ProtocolVersion is { } version)
        {
            // SSL labels carry their own protocol name.
            return char.IsLetter(version[0]) ? version.Replace(' ', '-') : $"{use.Algorithm}-{version}";
        }

        return use.Algorithm;
    }

    /// <summary>The parameter that decides a classification, for report columns; empty when unknown.</summary>
    public static string Parameter(AlgorithmUse use) =>
        use.ParameterSet
        ?? use.Curve
        ?? (use.KeySizeBits is { } bits ? $"{Invariant(bits)}-bit key" : null)
        ?? (use.HashOutputBits is { } output ? $"{Invariant(output)}-bit output" : null)
        ?? use.ProtocolVersion
        ?? string.Empty;

    private static string Invariant(int value) => value.ToString(CultureInfo.InvariantCulture);
}
