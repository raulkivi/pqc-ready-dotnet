using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class MachineKeyConfigTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private IReadOnlyList<LocatedFinding> Scan(string validation, string decryption = "AES") =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <system.web>
                <machineKey validation="{validation}" decryption="{decryption}" />
              </system.web>
            </configuration>
            """);

    [Theory]
    [InlineData("3DES", "AES", "validation")]
    [InlineData("HMACSHA384", "3DES", "decryption")]
    [InlineData("HMACSHA384", "3des", "decryption")]
    public void Triple_DES_is_PQC014_and_names_its_attribute(string validation, string decryption, string attribute)
    {
        var finding = Assert.Single(Scan(validation, decryption));

        Assert.Equal(("PQC014", "3DES", (int?)3), (finding.RuleId, finding.Use.Algorithm, finding.Location.Line));
        Assert.Contains($"machineKey {attribute}=\"", finding.Finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DES_decryption_is_PQC014() =>
        Assert.Equal(("PQC014", "DES"), Assert.Single(Scan("HMACSHA384", "DES")) is var finding ? (finding.RuleId, finding.Use.Algorithm) : default);

    [Fact]
    public void Validation_and_decryption_are_reported_separately() =>
        Assert.Equal(["PQC011", "PQC014"], Scan("SHA1", "3DES").Select(f => f.RuleId).Order());

    [Theory]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("MD5", "MD5", 128)]
    [InlineData("HMACSHA256", "SHA-2", 256)]
    public void A_hash_below_384_bits_is_PQC011_at_the_element_line(string validation, string algorithm, int bits)
    {
        var finding = Assert.Single(Scan(validation));

        Assert.Equal("PQC011", finding.RuleId);
        Assert.Equal(3, finding.Location.Line);
        Assert.Equal("web.config", finding.Location.Path);
        Assert.Equal(algorithm, finding.Use.Algorithm);
        Assert.Equal(bits, finding.Use.HashOutputBits);
        Assert.Equal(FindingOrigin.Config, finding.Origin);
        Assert.Contains("machineKey validation=\"" + validation + "\"", finding.Finding.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("HMACSHA384")]
    [InlineData("HMACSHA512")]
    [InlineData("AES")]
    public void A_hash_at_384_bits_or_a_validation_without_a_stated_hash_gives_nothing(string validation) =>
        Assert.Empty(Scan(validation));

    [Theory]
    [InlineData("AES")]
    [InlineData("Auto")]
    public void A_decryption_other_than_DES_or_3DES_gives_nothing(string decryption) =>
        Assert.Empty(Scan("HMACSHA384", decryption));
}
