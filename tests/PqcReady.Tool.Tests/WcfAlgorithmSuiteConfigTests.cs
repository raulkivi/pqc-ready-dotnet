using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class WcfAlgorithmSuiteConfigTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private IReadOnlyList<LocatedFinding> Scan(string suite) =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <system.serviceModel>
                <bindings>
                  <wsHttpBinding>
                    <binding name="b">
                      <security mode="Message">
                        <message algorithmSuite="{suite}" />
                      </security>
                    </binding>
                  </wsHttpBinding>
                </bindings>
              </system.serviceModel>
            </configuration>
            """);

    [Fact]
    public void Basic128_gives_RSA_key_transport_SHA1_and_AES_128()
    {
        var findings = Scan("Basic128");

        Assert.Equal(
            [("PQC001", (int?)7), ("PQC011", 7), ("PQC013", 7)],
            ConfigFixture.RulesAndLines(findings).Order());
        Assert.Contains(findings, f => f.Use.Algorithm == "RSA-KeyTransport");
        Assert.Contains(findings, f => f.Use is { Algorithm: "SHA-1", HashOutputBits: 160 });
        Assert.Contains(findings, f => f.Use is { Algorithm: "AES", KeySizeBits: 128 });
        Assert.All(findings, f => Assert.Contains("message algorithmSuite=\"Basic128\"", f.Finding.Message, StringComparison.Ordinal));
    }

    [Fact]
    public void Basic192_is_AES_192_which_is_below_256() =>
        Assert.Contains(Scan("Basic192"), f => f.RuleId == "PQC013" && f.Use.KeySizeBits == 192);

    [Fact]
    public void Basic256Sha256_is_RSA_and_a_256_bit_digest_but_no_AES_finding()
    {
        var findings = Scan("Basic256Sha256");

        Assert.Equal(["PQC001", "PQC011"], findings.Select(f => f.RuleId).Order());
        Assert.Contains(findings, f => f.Use is { Algorithm: "SHA-2", HashOutputBits: 256 });
    }

    [Fact]
    public void Basic256_has_only_the_RSA_and_SHA1_findings() =>
        Assert.Equal(["PQC001", "PQC011"], Scan("Basic256").Select(f => f.RuleId).Order());

    [Theory]
    [InlineData("Basic128Rsa15")]
    [InlineData("Basic256Sha256Rsa15")]
    public void Rsa15_suites_use_PKCS1_key_transport(string suite) =>
        Assert.Contains(Scan(suite), f => f is { RuleId: "PQC001", Use.Algorithm: "RSA" });

    [Theory]
    [InlineData("TripleDes", "SHA-1", 160)]
    [InlineData("TripleDesRsa15", "SHA-1", 160)]
    [InlineData("TripleDesSha256", "SHA-2", 256)]
    [InlineData("TripleDesSha256Rsa15", "SHA-2", 256)]
    public void TripleDes_suites_give_the_RSA_digest_and_3DES_uses(string suite, string digest, int bits)
    {
        var findings = Scan(suite);

        Assert.Equal(["PQC001", "PQC011", "PQC014"], findings.Select(f => f.RuleId).Order());
        Assert.Contains(findings, f => f.Use.Algorithm == digest && f.Use.HashOutputBits == bits);
        Assert.DoesNotContain(findings, f => f.Use.Algorithm == "AES");
    }

    [Fact]
    public void Default_is_Basic256() =>
        Assert.Equal(["PQC001", "PQC011"], Scan("Default").Select(f => f.RuleId).Order());

    [Fact]
    public void An_unknown_suite_gives_nothing() => Assert.Empty(Scan("Custom"));

    [Fact]
    public void A_message_element_outside_security_is_ignored() =>
        Assert.Empty(ConfigFixture.Findings(temp, "<configuration><x><message algorithmSuite=\"Basic128\" /></x></configuration>"));
}
