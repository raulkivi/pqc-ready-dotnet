using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>
/// What a certificate file reveals. <see cref="Problem"/> is set when the file could not be read (for example
/// "password-protected"); the other fields are then null.
/// </summary>
public sealed record CertificateRecord(
    FindingLocation Location,
    string Format,
    string? Subject = null,
    string? Issuer = null,
    DateTimeOffset? NotBefore = null,
    DateTimeOffset? NotAfter = null,
    string? Sha256Fingerprint = null,
    AlgorithmUse? PublicKey = null,
    SignatureAlgorithm? Signature = null,
    bool HasPrivateKey = false,
    string? Problem = null);
