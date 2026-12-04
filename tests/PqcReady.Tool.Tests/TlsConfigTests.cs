using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class TlsConfigTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private IReadOnlyList<LocatedFinding> Runtime(string value) =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <runtime>
                <AppContextSwitchOverrides value="{value}" />
              </runtime>
            </configuration>
            """, "app.config");

    private IReadOnlyList<LocatedFinding> HttpRuntime(string framework) =>
        ConfigFixture.Findings(temp, $"""
            <configuration>
              <system.web>
                <httpRuntime targetFramework="{framework}" />
              </system.web>
            </configuration>
            """);

    [Theory]
    [InlineData("Switch.System.Net.DontEnableSchUseStrongCrypto=true")]
    [InlineData("Switch.System.Net.DontEnableSystemDefaultTlsVersions=true")]
    [InlineData("Switch.System.Net.DontEnableSchUseStrongCrypto=True")]
    public void A_re_enabled_pre_4_6_default_is_TLS_1_0(string value)
    {
        var finding = Assert.Single(Runtime(value));

        Assert.Equal("PQC004", finding.RuleId);
        Assert.Equal(3, finding.Location.Line);
        Assert.Equal("1.0", finding.Use.ProtocolVersion);
        Assert.Contains("AppContextSwitchOverrides", finding.Finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Both_switches_give_one_finding_each() =>
        Assert.Equal(2, Runtime("Switch.System.Net.DontEnableSchUseStrongCrypto=true;Switch.System.Net.DontEnableSystemDefaultTlsVersions=true").Count);

    [Theory]
    [InlineData("Switch.System.Net.DontEnableSchUseStrongCrypto=false")]
    [InlineData("Switch.System.Net.DontEnableSystemDefaultTlsVersions=false")]
    [InlineData("Switch.Other.Thing=true")]
    [InlineData("garbage")]
    public void A_false_or_unrelated_switch_gives_nothing(string value) => Assert.Empty(Runtime(value));

    [Theory]
    [InlineData("4.5")]
    [InlineData("4.5.2")]
    [InlineData("4.6.1")]
    public void A_target_framework_below_4_7_is_TLS_1_0(string framework)
    {
        var finding = Assert.Single(HttpRuntime(framework));

        Assert.Equal("PQC004", finding.RuleId);
        Assert.Equal(3, finding.Location.Line);
    }

    [Theory]
    [InlineData("4.7")]
    [InlineData("4.7.2")]
    [InlineData("4.8")]
    [InlineData("not-a-version")]
    public void A_target_framework_at_4_7_or_above_gives_nothing(string framework) => Assert.Empty(HttpRuntime(framework));
}
