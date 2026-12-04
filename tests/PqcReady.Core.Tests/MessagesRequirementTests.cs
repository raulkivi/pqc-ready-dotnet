namespace PqcReady.Core.Tests;

public sealed class MessagesRequirementTests
{
    private static readonly Citation Any = new("doc", "table", "row");

    [Fact] public void MinimumKeySize() =>
        Assert.Equal("minimum 3072 bits", Messages.Requirement(new MinimumKeySize(3072, Classification.NotCnsa1, Any)));

    [Fact] public void MinimumHash() =>
        Assert.Equal("minimum 384 bits", Messages.Requirement(new MinimumHash(384, Classification.NotCnsa1, Any)));

    [Fact] public void AllowedCurves() =>
        Assert.Equal("one of P-384, P-521", Messages.Requirement(new AllowedCurves(["P-384", "P-521"], Classification.NotCnsa1, Any)));

    [Fact] public void AllowedParameterSets() =>
        Assert.Equal("one of ML-KEM-1024", Messages.Requirement(new AllowedParameterSets(["ML-KEM-1024"], Classification.PqcBelowCnsa2, Any)));

    [Fact] public void MinimumTlsVersion() =>
        Assert.Equal("minimum TLS 1.3", Messages.Requirement(new MinimumTlsVersion("1.3", Classification.LegacyTls, Any)));

    [Fact] public void NeverApproved() =>
        Assert.Equal("not listed (ML-DSA-87 is the CNSA 2.0 signature)",
            Messages.Requirement(new NeverApproved("ML-DSA-87 is the CNSA 2.0 signature", Classification.NotCnsa2, Any)));
}
