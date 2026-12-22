namespace PqcReady.Core;

/// <summary>A WCF algorithm suite: the key-transport algorithm, the digest and the symmetric cipher its name fixes.</summary>
public sealed record WcfAlgorithmSuite(string Name, AlgorithmUse KeyTransport, AlgorithmUse Digest, AlgorithmUse Cipher)
{
    public IReadOnlyList<AlgorithmUse> Uses { get; } = new[] { KeyTransport, Digest, Cipher };
}
