using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>A certificate signature algorithm. <see cref="Family"/> overrides the catalog family (RSASSA-PSS).</summary>
public sealed record SignatureAlgorithm(string Name, AlgorithmUse Use, string? Family = null);
