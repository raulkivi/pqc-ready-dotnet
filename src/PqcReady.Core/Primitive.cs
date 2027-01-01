namespace PqcReady.Core;

public enum Primitive
{
    Signature,
    KeyEstablishment,
    Hash,
    BlockCipher,
    Kem,
    Protocol,

    /// <summary>No single primitive: pairings serve signatures, commitments, proof verification and identity-based encryption.</summary>
    Other,
}
