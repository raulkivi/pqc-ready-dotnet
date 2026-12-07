using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>One signature in an artifact. Digest is the signer's digest algorithm; Problem is set when the signature could not be read.</summary>
public sealed record SignatureRecord(FindingLocation Location, string Format, AlgorithmUse? Digest = null, string? Problem = null);
