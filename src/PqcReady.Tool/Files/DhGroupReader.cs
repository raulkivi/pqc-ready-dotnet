using System.Formats.Asn1;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// Names the deprecated Diffie-Hellman group in DH parameters or a DH key by its prime. .NET has no importer for either.
/// Only the prime is read, never the key value.
/// </summary>
public static class DhGroupReader
{
    private static readonly HashSet<string> ParameterLabels = new(["DH PARAMETERS", "X9.42 DH PARAMETERS"], StringComparer.Ordinal);

    public static bool IsParameters(PemBlocks.Block block) => ParameterLabels.Contains(block.Label);

    /// <summary>The group of a PKCS#3 or X9.42 parameter block; null for another prime or a malformed block.</summary>
    public static AlgorithmUse? OfParameters(PemBlocks.Block block) => Read(block, reader => reader);

    /// <summary>The group of a PKCS#8 private key or SubjectPublicKeyInfo; null for another prime, algorithm or structure.</summary>
    public static AlgorithmUse? OfKey(PemBlocks.Block block) => Read(block, KeyParameters);

    private static AlgorithmUse? Read(PemBlocks.Block block, Func<AsnReader, AsnReader?> parametersOf)
    {
        try
        {
            // Both parameter structures start with the prime.
            var prime = parametersOf(new AsnReader(block.Data, AsnEncodingRules.BER))?.ReadSequence().ReadIntegerBytes();
            return prime is { } bytes && DhGroups.FindByPrime(Convert.ToHexString(bytes.Span)) is { } group
                ? new AlgorithmUse(group.Algorithm)
                : null;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    private static AsnReader? KeyParameters(AsnReader reader)
    {
        var key = reader.ReadSequence();
        if (key.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
        {
            // PKCS#8 puts its version before the algorithm.
            key.ReadInteger();
        }

        var algorithm = key.ReadSequence();
        return algorithm.ReadObjectIdentifier() is AlgorithmOids.DhKeyAgreement or AlgorithmOids.DhPublicNumber ? algorithm : null;
    }
}
