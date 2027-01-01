namespace PqcReady.Core;

/// <summary>
/// A named finite-field Diffie-Hellman group. <paramref name="Algorithm"/> is its row in <see cref="Catalog"/>;
/// <paramref name="Prime"/> is the modulus p in hexadecimal.
/// </summary>
public sealed record DhGroupRow(string Algorithm, string Prime);
