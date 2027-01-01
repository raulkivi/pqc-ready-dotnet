using System.Security.Cryptography;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>
/// Identifies PEM keys by importing them into a throwaway key object and reading only the algorithm and size.
/// Key bytes are never kept, printed or written.
/// </summary>
public static class KeyFileScanner
{
    // Named for the state, not the secret: code scanning treats a "password" identifier written to a file as a stored credential.
    public const string Encrypted = "password-protected";
    public const string UnsupportedFormat = "unsupported format";
    public const string UnsupportedAlgorithm = "unsupported key algorithm";

    private static readonly HashSet<string> KeyOnlyExtensions = new([".key", ".pub"], StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, KeyKind> KeyLabels = new(StringComparer.Ordinal)
    {
        ["PRIVATE KEY"] = KeyKind.PrivateKey,
        ["RSA PRIVATE KEY"] = KeyKind.PrivateKey,
        ["EC PRIVATE KEY"] = KeyKind.PrivateKey,
        ["ENCRYPTED PRIVATE KEY"] = KeyKind.PrivateKey,
        ["OPENSSH PRIVATE KEY"] = KeyKind.PrivateKey,
        ["PUBLIC KEY"] = KeyKind.PublicKey,
        ["RSA PUBLIC KEY"] = KeyKind.PublicKey,
    };

    private static readonly Func<PemBlocks.Block, AlgorithmUse?>[] Importers = [Rsa, Ecc, MlDsa, MlKem, DhGroupReader.OfKey];

    public static IReadOnlyList<KeyRecord> Scan(string fullPath, FindingLocation location)
    {
        var bytes = CandidateFile.ReadAllBytes(fullPath);
        var keyOnly = KeyOnlyExtensions.Contains(Path.GetExtension(fullPath));
        if (!PemBlocks.LooksLikePem(bytes))
        {
            return keyOnly ? [new KeyRecord(location, KindFromExtension(fullPath), "unknown", null, UnsupportedFormat)] : [];
        }

        var blocks = PemBlocks.Read(bytes);
        var records = blocks
            .Where(block => KeyLabels.ContainsKey(block.Label))
            .Select(block => Describe(block, location))
            .Concat(DeprecatedParameters(blocks, location))
            .ToList();
        if (records.Count == 0 && keyOnly)
        {
            records.Add(new KeyRecord(location, KindFromExtension(fullPath), "PEM", null, UnsupportedFormat));
        }

        return records;
    }

    private static KeyRecord Describe(PemBlocks.Block block, FindingLocation location)
    {
        var kind = KeyLabels[block.Label];
        switch (block.Label)
        {
            case "ENCRYPTED PRIVATE KEY":
                return new KeyRecord(location, kind, "PEM", null, Encrypted);
            case "OPENSSH PRIVATE KEY":
                return new KeyRecord(location, kind, "PEM", null, UnsupportedFormat);
        }

        var use = Importers.Select(import => TryImport(import, block)).FirstOrDefault(found => found is not null);
        return new KeyRecord(location, kind, "PEM", use, use is null ? UnsupportedAlgorithm : null);
    }

    // Parameters are not a key, so they are listed only for a group that has a finding.
    private static IEnumerable<KeyRecord> DeprecatedParameters(IEnumerable<PemBlocks.Block> blocks, FindingLocation location) =>
        blocks.Where(DhGroupReader.IsParameters)
            .Select(DhGroupReader.OfParameters)
            .OfType<AlgorithmUse>()
            .Select(use => new KeyRecord(location, KeyKind.Parameters, "PEM", use));

    private static KeyKind KindFromExtension(string path) =>
        string.Equals(Path.GetExtension(path), ".pub", StringComparison.OrdinalIgnoreCase) ? KeyKind.PublicKey : KeyKind.PrivateKey;

    private static AlgorithmUse? TryImport(Func<PemBlocks.Block, AlgorithmUse?> import, PemBlocks.Block block)
    {
        try
        {
            return import(block);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            // Not this algorithm; the next importer tries.
            return null;
        }
    }

    private static AlgorithmUse? Rsa(PemBlocks.Block block)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(block.Text);
        return new AlgorithmUse("RSA", KeySizeBits: rsa.KeySize);
    }

    // An EC key does not say whether it signs or agrees keys; ECDSA is the common use in key files.
    private static AlgorithmUse? Ecc(PemBlocks.Block block)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(block.Text);
        return new AlgorithmUse("ECDSA", Curve: CurveNames.Of(ecdsa.ExportParameters(false).Curve));
    }

    // .NET 10 marks the ML-DSA and ML-KEM key-format importers experimental (SYSLIB5006) because the IETF
    // key formats were not final; reading the algorithm name does not depend on those details.
#pragma warning disable SYSLIB5006
    private static AlgorithmUse? MlDsa(PemBlocks.Block block)
    {
        if (!MLDsa.IsSupported)
        {
            return null;
        }

        using var key = MLDsa.ImportFromPem(block.Text);
        return new AlgorithmUse("ML-DSA", ParameterSet: key.Algorithm.Name);
    }

    private static AlgorithmUse? MlKem(PemBlocks.Block block)
    {
        if (!MLKem.IsSupported)
        {
            return null;
        }

        using var key = MLKem.ImportFromPem(block.Text);
        return new AlgorithmUse("ML-KEM", ParameterSet: key.Algorithm.Name);
    }
#pragma warning restore SYSLIB5006
}
