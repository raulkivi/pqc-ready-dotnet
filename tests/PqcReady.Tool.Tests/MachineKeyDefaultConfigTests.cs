using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>An application that never states its machineKey hash still has one: the ASP.NET default.</summary>
public sealed class MachineKeyDefaultConfigTests : IDisposable
{
    private const string Forms = "<authentication mode=\"Forms\"><forms loginUrl=\"~/Login.aspx\" /></authentication>";

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private IReadOnlyList<LocatedFinding> Scan(string systemWeb) =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <system.web>
                {systemWeb}
              </system.web>
            </configuration>
            """);

    [Theory]
    [InlineData(Forms, "SHA-1", 160)]
    [InlineData(Forms + "<compilation debug=\"true\" />", "SHA-1", 160)]
    [InlineData(Forms + "<compilation targetFramework=\"4.0\" />", "SHA-2", 256)]
    [InlineData(Forms + "<compilation targetFramework=\"4.8\" /><httpRuntime targetFramework=\"4.8\" />", "SHA-2", 256)]
    [InlineData("<machineKey validationKey=\"AutoGenerate\" decryption=\"AES\" />", "SHA-1", 160)]
    [InlineData("<compilation targetFramework=\"4.5\" /><machineKey decryption=\"AES\" />", "SHA-2", 256)]
    public void An_unstated_validation_reports_the_ASP_NET_default(string systemWeb, string algorithm, int bits)
    {
        var finding = Assert.Single(Scan(systemWeb));

        Assert.Equal(("PQC011", algorithm, (int?)bits, (int?)3), (finding.RuleId, finding.Use.Algorithm, finding.Use.HashOutputBits, finding.Location.Line));
        Assert.Contains("default", finding.Finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Forms_authentication_and_a_machineKey_without_validation_are_one_finding() =>
        Assert.Contains("machineKey", Assert.Single(Scan(Forms + "<machineKey decryption=\"AES\" />")).Finding.Message, StringComparison.Ordinal);

    [Theory]
    [InlineData(Forms + "<machineKey validation=\"HMACSHA384\" />")]
    [InlineData(Forms + "<machineKey configSource=\"machineKey.config\" />")]
    [InlineData("<authentication mode=\"Windows\" />")]
    [InlineData("<authentication />")]
    [InlineData("<authorization><deny users=\"?\" /></authorization>")]
    public void A_stated_validation_an_external_one_or_no_forms_authentication_gives_nothing(string systemWeb) =>
        Assert.Empty(Scan(systemWeb));

    [Fact]
    public void An_authentication_element_outside_system_web_gives_nothing() =>
        Assert.Empty(ConfigFixture.Findings(temp, "<configuration><custom><authentication mode=\"Forms\" /></custom></configuration>"));
}
