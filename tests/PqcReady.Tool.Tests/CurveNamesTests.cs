using System.Security.Cryptography;
using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public class CurveNamesTests
{
    [Theory]
    [InlineData("1.2.840.10045.3.1.7", "P-256")]
    [InlineData("1.3.36.3.3.2.8.1.1.1", "brainpoolP160r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.9", "brainpoolP320r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1")]
    public void NamedCurve_ByOid_MapsToCatalogName(string oid, string expected) =>
        Assert.Equal(expected, CurveNames.Of(ECCurve.CreateFromValue(oid)));

    [Fact]
    public void UnknownNamedCurve_KeepsItsOid() =>
        Assert.Equal("1.2.3.4.5", CurveNames.Of(ECCurve.CreateFromValue("1.2.3.4.5")));
}
