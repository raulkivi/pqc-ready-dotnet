namespace PqcReady.Core;

/// <summary>
/// A constraint on one parameter of an algorithm. Each subtype owns its own violation test (open for new kinds).
/// <paramref name="RuleId"/> is the rule a violation reports, so the rule mapping is catalog data.
/// </summary>
public abstract record ParameterRule(string RuleId, Classification WhenViolated, Citation Citation)
{
    /// <summary>True only when the relevant parameter is known and breaks the rule.</summary>
    public abstract bool IsViolatedBy(AlgorithmUse use);

    /// <summary>
    /// True only when the relevant parameter is known and is enough for approval. False by default: an unknown parameter approves
    /// nothing, and a TLS version alone does not, because the approved profile also fixes the cipher suite.
    /// </summary>
    public virtual bool IsMetBy(AlgorithmUse use) => false;
}

public sealed record MinimumKeySize(string RuleId, int Bits, Classification WhenViolated, Citation Citation) : ParameterRule(RuleId, WhenViolated, Citation)
{
    public override bool IsViolatedBy(AlgorithmUse use) => use.KeySizeBits is { } size && size < Bits;

    public override bool IsMetBy(AlgorithmUse use) => use.KeySizeBits >= Bits;
}

/// <summary><paramref name="Note"/> names where the allowed list comes from, for the message.</summary>
public sealed record AllowedCurves(string RuleId, IReadOnlyCollection<string> Curves, Classification WhenViolated, Citation Citation, string? Note = null) : ParameterRule(RuleId, WhenViolated, Citation)
{
    public override bool IsViolatedBy(AlgorithmUse use) =>
        use.Curve is { } curve && !Curves.Contains(curve, StringComparer.OrdinalIgnoreCase);
}

public sealed record MinimumHash(string RuleId, int OutputBits, Classification WhenViolated, Citation Citation) : ParameterRule(RuleId, WhenViolated, Citation)
{
    public override bool IsViolatedBy(AlgorithmUse use) => use.HashOutputBits is { } bits && bits < OutputBits;

    public override bool IsMetBy(AlgorithmUse use) => use.HashOutputBits >= OutputBits;
}

/// <summary><paramref name="Note"/> is extra context for the message, such as a different recommendation from another source.</summary>
public sealed record AllowedParameterSets(string RuleId, IReadOnlyCollection<string> Sets, Classification WhenViolated, Citation Citation, string? Note = null) : ParameterRule(RuleId, WhenViolated, Citation)
{
    public override bool IsViolatedBy(AlgorithmUse use) =>
        use.ParameterSet is { } set && !Sets.Contains(set, StringComparer.OrdinalIgnoreCase);
}

/// <summary><paramref name="Note"/> carries the sources and deadlines the message quotes.</summary>
public sealed record MinimumTlsVersion(string RuleId, string Version, Classification WhenViolated, Citation Citation, string? Note = null) : ParameterRule(RuleId, WhenViolated, Citation)
{
    // An unparsable version is treated as unknown, not as a violation.
    public override bool IsViolatedBy(AlgorithmUse use) =>
        Version.Length > 0
        && System.Version.TryParse(use.ProtocolVersion, out var actual)
        && System.Version.TryParse(Version, out var minimum)
        && actual < minimum;
}

/// <summary>
/// An algorithm the cited list does not name at any parameter, so every use violates it.
/// <paramref name="Listed"/> says what the list names instead, for the message.
/// </summary>
public sealed record NeverApproved(string RuleId, string Listed, Classification WhenViolated, Citation Citation) : ParameterRule(RuleId, WhenViolated, Citation)
{
    public override bool IsViolatedBy(AlgorithmUse use) => true;
}
