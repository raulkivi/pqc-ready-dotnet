using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using Microsoft.CodeAnalysis.VisualBasic.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>Wrappers that a user names in <c>pqc-ready.catalog.xml</c> are reported like a built-in API.</summary>
public class UserCatalogRuleTests
{
    // The bodies hide the algorithm, as a wrapper that ships as a DLL does.
    private const string Library =
        """
        namespace Acme
        {
            public class Keys
            {
                public static object NewRsa(string name) => null;
                public static object NewRsa(string name, int bits) => null;
                public object Open(int bits = 1024) => null;
                public static object Shared { get; set; }
                public class Inner { public static object New() => null; }
            }
            public class DerivedKeys : Keys { }
            public class Cipher { public Cipher() { } public Cipher(int mode) { } }
            public class Box<T> { public static void Seal(byte[] key, T value) { } }
            public static class Extensions { public static byte[] Digest(this byte[] data) => null; }
        }
        """;

    private const string Rsa = "<api type=\"Acme.Keys\" method=\"NewRsa\" algorithm=\"RSA\" keyBits=\"bits\" defaultKeyBits=\"2048\" />";

    private static string Catalog(string entries) => $"<pqcReadyCatalog version=\"1\">{entries}</pqcReadyCatalog>";

    private static Task Verify<TAnalyzer>(string entries, string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyFiles<TAnalyzer>([(UserCatalog.FileName, Catalog(entries))], statement, expected);

    private static Task VerifyFiles<TAnalyzer>((string Name, string Text)[] files, string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        var test = new CSharpAnalyzerTest<TAnalyzer, DefaultVerifier> { ReferenceAssemblies = Net80 };
        test.TestState.Sources.Add(Library);
        test.TestState.Sources.Add($$"""class C { object M(Acme.Keys keys, Acme.DerivedKeys derived, int unknown) { {{statement}} return null; } }""");
        foreach (var (name, text) in files)
        {
            test.TestState.AdditionalFiles.Add((name, text));
        }

        test.ExpectedDiagnostics.AddRange(expected);
        return test.RunAsync(TestContext.Current.CancellationToken);
    }

    private static DiagnosticResult Pqc001(int location = 0) => new DiagnosticResult(DiagnosticIds.PQC001, DiagnosticSeverity.Warning).WithLocation(location);

    [Fact]
    public Task PairingWrapper_ReportsPqc008() => Verify<PairingAnalyzer>(
        "<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"Pairing\" />",
        "var c = {|#0:new Acme.Cipher()|};",
        Error(DiagnosticIds.PQC008, PairingAnalyzerTests.Text).WithLocation(0));

    [Fact]
    public Task DhGroupWrapper_ReportsPqc015() => Verify<DeprecatedDhGroupAnalyzer>(
        "<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"DH-Group-24\" />",
        "var c = {|#0:new Acme.Cipher()|};",
        Error(DiagnosticIds.PQC015, DeprecatedDhGroupAnalyzerTests.Text("DH-Group-24")).WithLocation(0));

    private static DiagnosticResult Pqc010(string text) => Info(DiagnosticIds.PQC010, text).WithLocation(0);

    [Theory]
    [InlineData(Rsa, "{|#0:Acme.Keys.NewRsa(\"a\")|};")]
    [InlineData(Rsa, "{|#0:Acme.Keys.NewRsa(\"a\", 4096)|};")]
    [InlineData(Rsa, "System.Func<string, object> f = {|#0:Acme.Keys.NewRsa|};")]
    [InlineData("<api type=\"Acme.Keys\" method=\"Open\" algorithm=\"RSA\" />", "{|#0:keys.Open()|};")]
    [InlineData("<api type=\"Acme.Keys\" method=\"Open\" algorithm=\"RSA\" />", "{|#0:derived.Open()|};")]
    [InlineData("<api type=\"Acme.DerivedKeys\" method=\"Open\" algorithm=\"RSA\" />", "{|#0:derived.Open()|}; keys.Open();")]
    [InlineData("<api type=\"Acme.Keys\" property=\"Shared\" algorithm=\"ECDSA\" />", "var k = {|#0:Acme.Keys.Shared|};")]
    [InlineData("<api type=\"Acme.Keys+Inner\" method=\"New\" algorithm=\"RSA\" />", "{|#0:Acme.Keys.Inner.New()|};")]
    [InlineData("<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"RSA-KeyTransport\" />", "{|#0:new Acme.Cipher(1)|};")]
    public Task A_quantum_vulnerable_wrapper_is_Pqc001(string entry, string statement) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(entry, statement, Pqc001());

    [Theory]
    [InlineData("Acme.Keys.NewRsa(\"a\", unknown);")]
    [InlineData("Acme.Keys.NewRsa(\"a\", 3072);")]
    [InlineData("System.Func<string, int, object> f = Acme.Keys.NewRsa;")]
    public Task An_unknown_or_sufficient_size_gives_no_Pqc010(string statement) => Verify<RsaKeySizeAnalyzer>(Rsa, statement);

    [Theory]
    [InlineData("{|#0:Acme.Keys.NewRsa(\"a\", 1024)|};")]
    [InlineData("{|#0:Acme.Keys.NewRsa(bits: 1024, name: \"a\")|};")]
    public Task A_weak_size_argument_is_Pqc010(string statement) =>
        Verify<RsaKeySizeAnalyzer>(Rsa, statement, Pqc010("'RSA' with 1024-bit key is below the CNSA 1.0 interim (minimum 3072 bits)"));

    [Fact]
    public Task The_default_applies_to_an_overload_without_the_parameter() =>
        Verify<RsaKeySizeAnalyzer>(Rsa, "{|#0:Acme.Keys.NewRsa(\"a\")|};", new DiagnosticResult(DiagnosticIds.PQC010, DiagnosticSeverity.Info).WithLocation(0));

    [Fact]
    public Task An_omitted_optional_size_is_read() =>
        Verify<RsaKeySizeAnalyzer>(
            "<api type=\"Acme.Keys\" method=\"Open\" algorithm=\"RSA\" keyBits=\"bits\" />",
            "{|#0:keys.Open()|};",
            Pqc010("'RSA' with 1024-bit key is below the CNSA 1.0 interim (minimum 3072 bits)"));

    [Theory]
    [InlineData("SHA-1", "")]
    [InlineData("SHA-2", "hashBits=\"256\"")]
    [InlineData("MD5", "")]
    public Task A_hash_wrapper_is_Pqc011(string algorithm, string bits) =>
        Verify<HashStrengthAnalyzer>(
            $"<api type=\"Acme.Extensions\" method=\"Digest\" algorithm=\"{algorithm}\" {bits} />",
            "{|#0:Acme.Extensions.Digest(null)|};",
            new DiagnosticResult(DiagnosticIds.PQC011, DiagnosticSeverity.Hidden).WithLocation(0));

    [Theory]
    [InlineData("{|#0:Acme.Box<string>.Seal(new byte[16], null)|};", true)]
    [InlineData("var key = new byte[24]; {|#0:Acme.Box<int>.Seal(key, 1)|};", true)]
    [InlineData("Acme.Box<string>.Seal(new byte[32], null);", false)]
    [InlineData("Acme.Box<string>.Seal(new byte[5], null);", false)]
    public Task Aes_key_bytes_are_Pqc013(string statement, bool weak) =>
        Verify<AesKeySizeAnalyzer>(
            "<api type=\"Acme.Box`1\" method=\"Seal\" algorithm=\"AES\" keyBytes=\"key\" />",
            statement,
            weak ? [new DiagnosticResult(DiagnosticIds.PQC013, DiagnosticSeverity.Hidden).WithLocation(0)] : []);

    [Fact]
    public Task A_legacy_cipher_is_Pqc014() =>
        Verify<LegacyBlockCipherAnalyzer>(
            "<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"3DES\" />",
            "{|#0:new Acme.Cipher()|};",
            new DiagnosticResult(DiagnosticIds.PQC014, DiagnosticSeverity.Hidden).WithLocation(0));

    [Theory]
    [InlineData("<api type=\"Acme.Keys\" property=\"Shared\" algorithm=\"RSA\" />", "Acme.Keys.Shared = null; var n = nameof(Acme.Keys.Shared);")]
    [InlineData("<api type=\"Acme.Keys\" property=\"Shared\" algorithm=\"RSA\" />", "Acme.Keys.NewRsa(\"a\");")]
    [InlineData("<api type=\"Acme.Missing\" method=\"New\" algorithm=\"RSA\" />", "Acme.Keys.NewRsa(\"a\");")]
    [InlineData("<api type=\"Acme.Keys\" method=\"NewRsa\" algorithm=\"RSA2\" />", "Acme.Keys.NewRsa(\"a\");")]
    public Task Another_member_a_write_or_a_wrong_entry_reports_nothing(string entry, string statement) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(entry, statement);

    // The file adds APIs; a built-in one keeps its own finding and gets no second.
    [Fact]
    public Task A_built_in_api_is_not_changed() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            "<api type=\"System.Security.Cryptography.RSA\" method=\"Create\" algorithm=\"ML-KEM\" />"
            + "<api type=\"System.Security.Cryptography.RSA\" method=\"Create\" algorithm=\"DSA\" />",
            "{|#0:System.Security.Cryptography.RSA.Create()|};",
            Pqc001());

    [Fact]
    public Task Files_are_read_by_name_and_the_same_entry_counts_once() =>
        VerifyFiles<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            [
                ("a/pqc-ready.catalog.xml", Catalog(Rsa)),
                ("b/acme.pqc-ready.catalog.xml", Catalog("\n" + Rsa + "<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"DH\" />")),
                ("other.xml", Catalog("<api type=\"Acme.Keys\" method=\"Open\" algorithm=\"RSA\" />")),
            ],
            "{|#0:Acme.Keys.NewRsa(\"a\")|}; {|#1:new Acme.Cipher()|}; keys.Open();",
            Pqc001(0), Pqc001(1));

    [Fact]
    public Task Without_a_file_nothing_is_reported() =>
        VerifyFiles<QuantumVulnerableAsymmetricAlgorithmAnalyzer>([], "Acme.Keys.NewRsa(\"a\");");

    [Fact]
    public Task Visual_Basic_calls_and_extension_calls_are_reported()
    {
        var test = new VisualBasicAnalyzerTest<HashStrengthAnalyzer, DefaultVerifier>
        {
            ReferenceAssemblies = Net80,
            TestCode = """
                Imports System.Runtime.CompilerServices
                Namespace Acme
                    Public Module Hashing
                        <Extension> Public Function Digest(data As Byte()) As Byte()
                            Return Nothing
                        End Function
                    End Module
                End Namespace
                Class C
                    Sub M(data As Byte())
                        Dim a = {|#0:Acme.Hashing.Digest(data)|}
                    End Sub
                End Class
                Namespace Acme
                    Class D
                        Sub M(data As Byte())
                            Dim b = {|#1:data.Digest()|}
                        End Sub
                    End Class
                End Namespace
                """,
        };
        test.TestState.AdditionalFiles.Add((UserCatalog.FileName, Catalog("<api type=\"Acme.Hashing\" method=\"Digest\" algorithm=\"SHA-1\" />")));
        test.ExpectedDiagnostics.Add(new DiagnosticResult(DiagnosticIds.PQC011, DiagnosticSeverity.Hidden).WithLocation(0));
        test.ExpectedDiagnostics.Add(new DiagnosticResult(DiagnosticIds.PQC011, DiagnosticSeverity.Hidden).WithLocation(1));
        return test.RunAsync(TestContext.Current.CancellationToken);
    }
}
