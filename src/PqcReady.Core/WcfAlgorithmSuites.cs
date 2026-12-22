namespace PqcReady.Core;

/// <summary>
/// The WCF algorithm suites as data, shared by the analyzers (<c>SecurityAlgorithmSuite.Basic128</c>) and the config scanner
/// (<c>algorithmSuite="Basic128"</c>). The RSA key size is a negotiated minimum, so no size is stated.
/// </summary>
public static class WcfAlgorithmSuites
{
    // The catalog's "RSA" row is the PKCS#1 one; "RSA-KeyTransport" is RSAES-OAEP.
    private static readonly AlgorithmUse Oaep = new("RSA-KeyTransport");
    private static readonly AlgorithmUse Rsa15 = new("RSA");
    private static readonly AlgorithmUse Sha1 = new("SHA-1", HashOutputBits: 160);
    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);
    private static readonly AlgorithmUse Aes128 = new("AES", KeySizeBits: 128);
    private static readonly AlgorithmUse Aes192 = new("AES", KeySizeBits: 192);
    private static readonly AlgorithmUse Aes256 = new("AES", KeySizeBits: 256);
    private static readonly AlgorithmUse TripleDes = new("3DES");

    // Source: System/ServiceModel/Security/SecurityAlgorithmSuite.cs in github.com/microsoft/referencesource (.NET Framework).
    private static readonly WcfAlgorithmSuite[] Rows =
    {
        // The Default property returns Basic256.
        new("Default", Oaep, Sha1, Aes256),
        new("Basic128", Oaep, Sha1, Aes128),
        new("Basic128Rsa15", Rsa15, Sha1, Aes128),
        new("Basic128Sha256", Oaep, Sha256, Aes128),
        new("Basic128Sha256Rsa15", Rsa15, Sha256, Aes128),
        new("Basic192", Oaep, Sha1, Aes192),
        new("Basic192Rsa15", Rsa15, Sha1, Aes192),
        new("Basic192Sha256", Oaep, Sha256, Aes192),
        new("Basic192Sha256Rsa15", Rsa15, Sha256, Aes192),
        new("Basic256", Oaep, Sha1, Aes256),
        new("Basic256Rsa15", Rsa15, Sha1, Aes256),
        new("Basic256Sha256", Oaep, Sha256, Aes256),
        new("Basic256Sha256Rsa15", Rsa15, Sha256, Aes256),
        new("TripleDes", Oaep, Sha1, TripleDes),
        new("TripleDesRsa15", Rsa15, Sha1, TripleDes),
        new("TripleDesSha256", Oaep, Sha256, TripleDes),
        new("TripleDesSha256Rsa15", Rsa15, Sha256, TripleDes),
    };

    private static readonly Dictionary<string, WcfAlgorithmSuite> ByName = Rows.ToDictionary(row => row.Name, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<WcfAlgorithmSuite> All { get; } = Rows;

    /// <summary>The suite with this name, in any case; null when WCF has no such suite.</summary>
    public static WcfAlgorithmSuite? Find(string name) => ByName.TryGetValue(name, out var row) ? row : null;
}
