using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class LegacyTlsProtocolAnalyzerTests
{
    private const string Tls12Text = "TLS 1.2 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)";

    private static Task VerifyAsync(string source, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<LegacyTlsProtocolAnalyzer>(source, expected);

    [Fact]
    public Task HttpClientHandlerTls12_Reports() => VerifyAsync(
        """
        using System.Net.Http;
        using System.Security.Authentication;
        class C { void M() { var h = new HttpClientHandler { SslProtocols = {|#0:SslProtocols.Tls12|} }; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task Tls13_ReportsNothing() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { void M() { var p = SslProtocols.Tls13; } }
        """);

    [Fact]
    public Task None_ReportsNothing() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { void M() { var p = SslProtocols.None; } }
        """);

    [Fact]
    public Task Tls12OrTls13_ReportsOnceOnTls12() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { void M() { var p = {|#0:SslProtocols.Tls12|} | SslProtocols.Tls13; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Theory]
    [InlineData("Tls11", "TLS 1.1 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)")]
    [InlineData("Tls", "TLS 1.0 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)")]
    [InlineData("Ssl3", "SSL 3.0 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)")]
    [InlineData("Ssl2", "SSL 2.0 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)")]
    public Task LegacyProtocolField_Reports(string field, string text) => VerifyAsync(
        $$"""
        using System.Security.Authentication;
        class C { void M() { var p = {|#0:SslProtocols.{{field}}|}; } }
        """,
        Warning(DiagnosticIds.PQC004, text).WithLocation(0));

    [Fact]
    public Task Default_ReportsWithDefaultNoted() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { void M() { var p = {|#0:SslProtocols.Default|}; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text + " [SslProtocols.Default: the OS picks the version, which can include TLS 1.2]").WithLocation(0));

    [Fact]
    public Task ServicePointManagerTls12_Reports() => VerifyAsync(
        """
        using System.Net;
        class C { void M() { ServicePointManager.SecurityProtocol = {|#0:SecurityProtocolType.Tls12|}; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task SecurityProtocolTls13_ReportsNothing() => VerifyAsync(
        """
        using System.Net;
        class C { void M() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls13; } }
        """);

    [Fact]
    public Task UserEnumNamedTls12_ReportsNothing() => VerifyAsync(
        """
        enum SslProtocols { Tls12 }
        class C { void M() { var p = SslProtocols.Tls12; } }
        """);
}
