using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>The password hashes web.config names: the membership hash and the format of forms credentials.</summary>
public sealed class PasswordHashConfigTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    // The machineKey keeps the ASP.NET default hash of forms authentication out of these results.
    private IReadOnlyList<LocatedFinding> Scan(string element) =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <system.web>
                <machineKey validation="HMACSHA384" />
                {element}
              </system.web>
            </configuration>
            """);

    private static string Credentials(string attribute) =>
        $"<authentication mode=\"Forms\"><forms><credentials {attribute}><user name=\"a\" password=\"b\" /></credentials></forms></authentication>";

    private static void AssertHash(LocatedFinding finding, string algorithm, int bits, string source)
    {
        Assert.Equal(("PQC011", algorithm, (int?)bits, (int?)4), (finding.RuleId, finding.Use.Algorithm, finding.Use.HashOutputBits, finding.Location.Line));
        Assert.Contains(source, finding.Finding.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("sha1", "SHA-1", 160)]
    [InlineData("MD5", "MD5", 128)]
    [InlineData("SHA256", "SHA-2", 256)]
    [InlineData("HMACSHA256", "SHA-2", 256)]
    public void The_membership_hash_below_384_bits_is_PQC011(string value, string algorithm, int bits) =>
        AssertHash(Assert.Single(Scan($"<membership hashAlgorithmType=\"{value}\" />")), algorithm, bits, $"membership hashAlgorithmType=\"{value}\"");

    [Theory]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("MD5", "MD5", 128)]
    public void The_credentials_format_is_PQC011(string value, string algorithm, int bits) =>
        AssertHash(Assert.Single(Scan(Credentials($"passwordFormat=\"{value}\""))), algorithm, bits, $"credentials passwordFormat=\"{value}\"");

    [Fact]
    public void Credentials_without_a_format_use_the_SHA_1_default() =>
        AssertHash(Assert.Single(Scan(Credentials(string.Empty))), "SHA-1", 160, "default");

    [Theory]
    [InlineData("<membership />")]
    [InlineData("<membership hashAlgorithmType=\"SHA512\" />")]
    [InlineData("<membership hashAlgorithmType=\"MyHash\" />")]
    [InlineData("<authentication mode=\"Forms\"><forms><credentials /></forms></authentication>")]
    public void No_hash_a_strong_one_or_an_unknown_one_gives_nothing(string element) => Assert.Empty(Scan(element));

    [Fact]
    public void Clear_credentials_give_nothing() => Assert.Empty(Scan(Credentials("passwordFormat=\"Clear\"")));

    [Fact]
    public void Elements_of_the_same_name_elsewhere_give_nothing() =>
        Assert.Empty(ConfigFixture.Findings(temp, "<configuration><custom><membership hashAlgorithmType=\"MD5\" /><credentials passwordFormat=\"MD5\" /></custom></configuration>"));
}
