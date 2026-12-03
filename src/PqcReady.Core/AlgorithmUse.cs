namespace PqcReady.Core;

/// <summary>
/// An algorithm as found in code or key material. Null parameters are unknown and never produce a parameter finding.
/// <paramref name="KeySizeSource"/> is <see cref="TypeDefault"/> when the size is the API's documented default, not a value in the code.
/// </summary>
public sealed record AlgorithmUse(
    string Algorithm,
    int? KeySizeBits = null,
    string? Curve = null,
    int? HashOutputBits = null,
    string? ParameterSet = null,
    string? ProtocolVersion = null,
    string? KeySizeSource = null)
{
    public const string TypeDefault = "default";
}
