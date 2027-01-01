using System.Globalization;
using System.Numerics;

namespace PqcReady.Core.Tests;

public class DhGroupsTests
{
    [Fact]
    public void All_ListsTheThreeRfc5114GroupsWithTheirPrimeLengths() =>
        Assert.Equal(
            new[] { ("DH-Group-22", 1024L), ("DH-Group-23", 2048L), ("DH-Group-24", 2048L) },
            DhGroups.All.Select(group => (group.Algorithm, Number(group.Prime).GetBitLength())));

    [Fact]
    public void EveryGroup_HasItsOwnCatalogRowUnderPqc015() =>
        Assert.All(DhGroups.All, group => Assert.Equal("PQC015", Catalog.Find(group.Algorithm)!.RuleId));

    [Fact]
    public void FindByPrime_IgnoresCaseWhiteSpaceAndLeadingZeros() =>
        Assert.All(DhGroups.All, group =>
        {
            var hex = group.Prime.Replace(" ", string.Empty);
            Assert.Same(group, DhGroups.FindByPrime(group.Prime));
            Assert.Same(group, DhGroups.FindByPrime("00" + hex.ToLowerInvariant()));
            Assert.Same(group, DhGroups.FindByPrime("\r\n\t" + hex.Insert(64, "\n   ") + "\n"));
        });

    [Fact]
    public void FindByPrime_OneDifferentDigit_IsNotTheGroup() =>
        Assert.All(DhGroups.All, group =>
        {
            Assert.Null(DhGroups.FindByPrime(group.Prime[..^1] + (group.Prime[^1] == '1' ? '3' : '1')));
            Assert.Null(DhGroups.FindByPrime(group.Prime + "0"));
            Assert.Null(DhGroups.FindByPrime(group.Prime[..^1]));
        });

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("not hex")]
    public void FindByPrime_NoPrime_IsNull(string hex) => Assert.Null(DhGroups.FindByPrime(hex));

    private static BigInteger Number(string hex) =>
        BigInteger.Parse("0" + hex.Replace(" ", string.Empty), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
}
