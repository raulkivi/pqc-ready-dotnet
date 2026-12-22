using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>A wrong user catalog is a warning, so that it never passes for a clean result (PQC900).</summary>
public class UserCatalogFileAnalyzerTests
{
    private const string Library =
        """
        public class Base { public object Inherited(int bits) => null; public static object Static() => null; }
        public class Keys : Base { public static object New(int bits) => null; public static object New(string name) => null; public static void Seal(byte[] key, long bits) { } public object Shared { get; } }
        public static class NoConstructor { }
        """;

    private static Task Verify(string text, params (int Line, string Message)[] expected) => Verify(UserCatalog.FileName, text, expected);

    private static Task Verify(string file, string text, params (int Line, string Message)[] expected)
    {
        var test = new CSharpAnalyzerTest<UserCatalogFileAnalyzer, DefaultVerifier> { ReferenceAssemblies = Net80, TestCode = Library };
        test.TestState.AdditionalFiles.Add((file, text));
        foreach (var (line, message) in expected)
        {
            test.ExpectedDiagnostics.Add(new DiagnosticResult(DiagnosticIds.PQC900, DiagnosticSeverity.Warning)
                .WithLocation(file, line, 1)
                .WithArguments(message)
                .WithOptions(DiagnosticOptions.IgnoreAdditionalLocations));
        }

        return test.RunAsync(TestContext.Current.CancellationToken);
    }

    private static string Catalog(string entry) => $"<pqcReadyCatalog version=\"1\">\n{entry}\n</pqcReadyCatalog>";

    [Theory]
    [InlineData("<api type=\"Keys\" method=\"New\" algorithm=\"RSA\" keyBits=\"bits\" />")]
    [InlineData("<api type=\"Keys\" method=\"Seal\" algorithm=\"AES\" keyBytes=\"key\" />")]
    [InlineData("<api type=\"Keys\" method=\"Inherited\" algorithm=\"RSA\" keyBits=\"bits\" />")]
    [InlineData("<api type=\"Keys\" property=\"Shared\" algorithm=\"RSA\" />")]
    [InlineData("<api type=\"Keys\" constructor=\"true\" algorithm=\"RSA\" />")]
    // One file serves a whole solution, so a type that this project does not reference is normal.
    [InlineData("<api type=\"Elsewhere.Keys\" method=\"New\" algorithm=\"RSA\" />")]
    public Task A_right_entry_reports_nothing(string entry) => Verify(Catalog(entry));

    [Theory]
    [InlineData("<api type=\"Keys\" method=\"New\" algorithm=\"SHA-2\" />", "SHA-2 needs hashBits")]
    [InlineData("<api type=\"Keys\" method=\"new\" algorithm=\"RSA\" />", "Keys has no method \"new\"")]
    [InlineData("<api type=\"Keys\" property=\"New\" algorithm=\"RSA\" />", "Keys has no property \"New\"")]
    [InlineData("<api type=\"NoConstructor\" constructor=\"true\" algorithm=\"RSA\" />", "NoConstructor has no constructor")]
    [InlineData("<api type=\"Keys\" method=\"Static\" algorithm=\"RSA\" />", "Keys has no method \"Static\"")]
    [InlineData("<api type=\"Keys\" method=\"New\" algorithm=\"RSA\" keyBits=\"size\" />", "no overload has an int parameter \"size\"")]
    [InlineData("<api type=\"Keys\" method=\"Seal\" algorithm=\"RSA\" keyBits=\"bits\" />", "no overload has an int parameter \"bits\"")]
    [InlineData("<api type=\"Keys\" method=\"New\" algorithm=\"AES\" keyBytes=\"bits\" />", "no overload has a byte parameter \"bits\"")]
    public Task A_wrong_entry_is_reported_on_its_line(string entry, string message) => Verify(Catalog(entry), (2, message));

    [Fact]
    public Task Every_wrong_entry_is_reported() =>
        Verify(
            Catalog("<api type=\"Keys\" method=\"A\" algorithm=\"RSA\" />\n<api />"),
            (2, "Keys has no method \"A\""), (3, "type is missing"));

    [Fact]
    public Task A_wrong_version_is_reported() =>
        Verify("<pqcReadyCatalog version=\"2\" />", (1, "<pqcReadyCatalog> needs version=\"1\", the only version this release reads"));

    [Fact]
    public Task Another_additional_file_is_not_read() => Verify("notes.xml", "<notes");
}
