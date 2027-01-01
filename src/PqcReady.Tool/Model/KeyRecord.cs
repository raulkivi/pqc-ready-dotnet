using PqcReady.Core;

namespace PqcReady.Tool.Model;

public enum KeyKind
{
    PrivateKey,
    PublicKey,

    /// <summary>Diffie-Hellman parameters: a group without a key.</summary>
    Parameters,
}

/// <summary>A key, or Diffie-Hellman parameters, found in a key file. Holds no key material; <see cref="Use"/> is null when <see cref="Problem"/> is set.</summary>
public sealed record KeyRecord(FindingLocation Location, KeyKind Kind, string Format, AlgorithmUse? Use, string? Problem = null);
