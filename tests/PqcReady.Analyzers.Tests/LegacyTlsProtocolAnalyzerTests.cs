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

    // SslProtocols.Default is Ssl3 | Tls (240); SslProtocols.None is the one that lets the OS choose.
    [Fact]
    public Task Default_ReportsAsSsl3AndTls10() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { void M() { var p = {|#0:SslProtocols.Default|}; } }
        """,
        Warning(DiagnosticIds.PQC004, "SSL 3.0 | TLS 1.0 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)").WithLocation(0));

    [Theory]
    [InlineData("if (s.SslProtocol == SslProtocols.Tls12) { }")]
    [InlineData("if (s.SslProtocol != SslProtocols.Tls12) { }")]
    [InlineData("if (SslProtocols.Tls11 == s.SslProtocol) { }")]
    [InlineData("if (s.SslProtocol < SslProtocols.Tls13) { }")]
    [InlineData("if (s.SslProtocol == (SslProtocols.Tls11 | SslProtocols.Tls12)) { }")]
    [InlineData("var old = s.SslProtocol is SslProtocols.Tls12;")]
    [InlineData("var old = s.SslProtocol is SslProtocols.Tls11 or SslProtocols.Tls12;")]
    [InlineData("var old = s.SslProtocol is < SslProtocols.Tls13;")]
    [InlineData("switch (s.SslProtocol) { case SslProtocols.Tls12: break; }")]
    [InlineData("var name = s.SslProtocol switch { SslProtocols.Tls12 => \"1.2\", _ => \"other\" };")]
    public Task ComparisonOrPatternOnNegotiatedProtocol_ReportsNothing(string statement) => VerifyAsync(
        $$"""
        using System.Net.Security;
        using System.Security.Authentication;
        class C { void M(SslStream s) { {{statement}} } }
        """);

    [Theory]
    [InlineData("if ((s.SslProtocol & SslProtocols.Tls) != 0) { }")]
    [InlineData("if ((s.SslProtocol & (SslProtocols.Tls | SslProtocols.Tls11)) == 0) { }")]
    [InlineData("if (s.SslProtocol.HasFlag(SslProtocols.Tls11)) { }")]
    [InlineData("if (s.SslProtocol.HasFlag(SslProtocols.Tls | SslProtocols.Tls11)) { }")]
    public Task FlagTestOnNegotiatedProtocol_ReportsNothing(string statement) => VerifyAsync(
        $$"""
        using System.Net.Security;
        using System.Security.Authentication;
        class C { void M(SslStream s) { {{statement}} } }
        """);

    [Theory]
    [InlineData("ServicePointManager.SecurityProtocol &= ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls | SecurityProtocolType.Tls11);")]
    [InlineData("ServicePointManager.SecurityProtocol &= ~SecurityProtocolType.Tls11;")]
    [InlineData("ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol & ~(SecurityProtocolType.Tls | SecurityProtocolType.Tls11);")]
    public Task RemovingLegacyProtocol_ReportsNothing(string statement) => VerifyAsync(
        $$"""
        using System.Net;
        class C { void M() { {{statement}} } }
        """);

    [Fact]
    public Task CompoundOr_Reports() => VerifyAsync(
        """
        using System.Net;
        class C { void M() { ServicePointManager.SecurityProtocol |= {|#0:SecurityProtocolType.Tls12|}; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task CombinationArgument_Reports() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { static void Use(SslProtocols p) { } void M() { Use({|#0:SslProtocols.Tls12|} | SslProtocols.Tls13); } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task HandlerCombination_ReportsOnceOnTls12() => VerifyAsync(
        """
        using System.Net.Http;
        using System.Security.Authentication;
        class C { void M(HttpClientHandler handler) { handler.SslProtocols = {|#0:SslProtocols.Tls12|} | SslProtocols.Tls13; } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task Argument_Reports() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { static void Use(SslProtocols p) { } void M() { Use({|#0:SslProtocols.Tls12|}); } }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task ReturnValue_Reports() => VerifyAsync(
        """
        using System.Security.Authentication;
        class C { static SslProtocols Get() => {|#0:SslProtocols.Tls12|}; }
        """,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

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
