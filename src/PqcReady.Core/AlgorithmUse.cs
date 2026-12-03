namespace PqcReady.Core;

/// <summary>An algorithm as found in code or key material. Null parameters are unknown and never produce a parameter finding.</summary>
public sealed record AlgorithmUse(
    string Algorithm,
    int? KeySizeBits = null,
    string? Curve = null,
    int? HashOutputBits = null,
    string? ParameterSet = null,
    string? ProtocolVersion = null);
