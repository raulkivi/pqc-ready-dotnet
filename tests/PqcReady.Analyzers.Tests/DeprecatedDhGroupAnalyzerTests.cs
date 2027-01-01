using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class DeprecatedDhGroupAnalyzerTests
{
    internal static string Text(string algorithm) =>
        $"'{algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)";

    private static DiagnosticResult Pqc015(string algorithm, int location = 0) =>
        Error(DiagnosticIds.PQC015, Text(algorithm)).WithLocation(location);

    private static string Prime(string algorithm) =>
        DhGroups.All.Single(group => group.Algorithm == algorithm).Prime.Replace(" ", string.Empty);

    private static string Source(string members) => $$"""
        using Org.BouncyCastle.Crypto.Agreement;
        using Org.BouncyCastle.Crypto.Generators;
        using Org.BouncyCastle.Crypto.Parameters;
        using Org.BouncyCastle.Math;
        using Org.BouncyCastle.Security;
        class C
        {
            {{members}}
        }
        """;

    private static string Body(string statements) => Source($"void M(BigInteger g, BigInteger q, DHParameters other) {{ {statements} }}");

    public static TheoryData<string, string> Groups() => new()
    {
        { "rfc5114_1024_160", "DH-Group-22" },
        { "rfc5114_2048_224", "DH-Group-23" },
        { "rfc5114_2048_256", "DH-Group-24" },
    };

    public static TheoryData<string, bool> Algorithms()
    {
        var data = new TheoryData<string, bool>();
        foreach (var group in DhGroups.All)
        {
            data.Add(group.Algorithm, true);
            data.Add(group.Algorithm, false);
        }

        return data;
    }

    // The data comes from the RFC text; Bouncy Castle carries its own copy, so a typing error in one shows up here.
    [Theory, MemberData(nameof(Groups))]
    public async Task Prime_EqualsTheBouncyCastleField(string field, string algorithm)
    {
        var references = await BouncyCastle18.ResolveAsync(LanguageNames.CSharp, TestContext.Current.CancellationToken);
        var path = references.OfType<PortableExecutableReference>().Single(r => Path.GetFileName(r.FilePath) == "BouncyCastle.Crypto.dll").FilePath!;
        var parameters = Assembly.LoadFrom(path).GetType("Org.BouncyCastle.Crypto.Agreement.DHStandardGroups")!.GetField(field)!.GetValue(null)!;
        var prime = parameters.GetType().GetProperty("P")!.GetValue(parameters)!;
        var hex = (string)prime.GetType().GetMethod("ToString", [typeof(int)])!.Invoke(prime, [16])!;

        Assert.Equal(hex, Prime(algorithm), ignoreCase: true);
    }

    [Theory, MemberData(nameof(Groups))]
    public Task NamedGroup_Assigned_Reports(string field, string algorithm) => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var group = {{|#0:DHStandardGroups.{field}|}};"), BouncyCastle18, Pqc015(algorithm));

    [Fact]
    public Task NamedGroup_Passed_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body("var p = new DHKeyGenerationParameters(new SecureRandom(), {|#0:DHStandardGroups.rfc5114_2048_256|});"), BouncyCastle18, Pqc015("DH-Group-24"));

    [Fact]
    public Task NamedGroup_Returned_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Source("DHParameters Group() => {|#0:DHStandardGroups.rfc5114_1024_160|};"), BouncyCastle18, Pqc015("DH-Group-22"));

    [Fact]
    public Task NamedGroup_InField_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Source("static readonly DHParameters Group = {|#0:DHStandardGroups.rfc5114_2048_224|};"), BouncyCastle18, Pqc015("DH-Group-23"));

    // One finding for the group, at its prime; G and Q come from the same group.
    [Fact]
    public Task NamedGroup_TakenApart_ReportsOnce() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body("var p = new DHParameters({|#0:DHStandardGroups.rfc5114_2048_256|}.P, DHStandardGroups.rfc5114_2048_256.G, DHStandardGroups.rfc5114_2048_256.Q);"),
        BouncyCastle18,
        Pqc015("DH-Group-24"));

    [Theory]
    [InlineData("var s = nameof(DHStandardGroups.rfc5114_2048_256);")]
    [InlineData("var b = other == DHStandardGroups.rfc5114_2048_256;")]
    [InlineData("var b = other.Equals(DHStandardGroups.rfc5114_2048_256);")]
    [InlineData("var b = DHStandardGroups.rfc5114_2048_256.Equals(other);")]
    [InlineData("var b = other.P.Equals(DHStandardGroups.rfc5114_2048_256.P);")]
    [InlineData("var b = DHStandardGroups.rfc5114_2048_256.P.BitLength;")]
    public Task NamedGroup_Inspected_ReportsNothing(string statement) =>
        VerifyAsync<DeprecatedDhGroupAnalyzer>(Body(statement), BouncyCastle18);

    [Theory]
    [InlineData("rfc2409_1024")]
    [InlineData("rfc3526_2048")]
    [InlineData("rfc3526_3072")]
    [InlineData("rfc7919_ffdhe2048")]
    [InlineData("rfc7919_ffdhe3072")]
    public Task OtherNamedGroup_ReportsNothing(string field) => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var group = DHStandardGroups.{field};"), BouncyCastle18);

    // Bouncy Castle 2.x and 1.8.8 or later have no rfc5114 fields, so code there carries the prime itself.
    [Theory, MemberData(nameof(Algorithms))]
    public Task ConstantPrime_Reports(string algorithm, bool version2) => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters({{|#0:new BigInteger(\"{Prime(algorithm)}\", 16)|}}, g);"),
        version2 ? BouncyCastle : BouncyCastle1,
        Pqc015(algorithm));

    [Fact]
    public Task ConstantPrime_LowerCase_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters({{|#0:new BigInteger(\"{Prime("DH-Group-22").ToLowerInvariant()}\", 16)|}}, g, q);"),
        BouncyCastle,
        Pqc015("DH-Group-22"));

    [Fact]
    public Task ConstantPrime_WithWhiteSpace_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters({{|#0:new BigInteger(\"{DhGroups.All[0].Prime}\", 16)|}}, g);"),
        BouncyCastle,
        Pqc015("DH-Group-22"));

    [Fact]
    public Task ConstantPrime_ConcatenatedConstField_Reports()
    {
        var prime = Prime("DH-Group-24");
        return VerifyAsync<DeprecatedDhGroupAnalyzer>(
            Source($$"""
                const string P = "{{prime[..100]}}" + "{{prime[100..]}}";
                static readonly DHParameters Group = new DHParameters({|#0:new BigInteger(P, 16)|}, BigInteger.Two);
                """),
            BouncyCastle,
            Pqc015("DH-Group-24"));
    }

    [Fact]
    public Task ConstantPrime_ThroughLocals_Reports() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var prime = new BigInteger(\"{Prime("DH-Group-23")}\", 16); var copy = prime; var p = new DHParameters(g: g, p: {{|#0:copy|}});"),
        BouncyCastle,
        Pqc015("DH-Group-23"));

    [Fact]
    public Task ConstantPrime_ReassignedLocal_ReportsNothing() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var prime = new BigInteger(\"{Prime("DH-Group-23")}\", 16); prime = q; var p = new DHParameters(prime, g);"), BouncyCastle);

    [Fact]
    public Task PrimeWithOneDifferentDigit_ReportsNothing() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters(new BigInteger(\"{Prime("DH-Group-24")[..^1]}9\", 16), g);"), BouncyCastle);

    [Fact]
    public Task GroupPrimeAsAnotherArgument_ReportsNothing() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters(q, new BigInteger(\"{Prime("DH-Group-24")}\", 16));"), BouncyCastle);

    [Fact]
    public Task HexDigitsInAnotherRadix_ReportsNothing() => VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body($"var p = new DHParameters(new BigInteger(\"{Prime("DH-Group-24")}\", 10), g);"), BouncyCastle);

    // PQC001 stays at the generator or agreement; the group itself belongs to PQC015 alone.
    [Fact]
    public async Task Pqc001_ReportsTheGeneratorAndNotTheGroup()
    {
        const string Statements = "var k = {|#0:new DHKeyPairGenerator()|}; k.Init(new DHKeyGenerationParameters(new SecureRandom(), {|#1:DHStandardGroups.rfc5114_2048_256|}));";

        await VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            Body(Statements), BouncyCastle18, Warning(DiagnosticIds.PQC001, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text("DH")).WithLocation(0));
        await VerifyAsync<DeprecatedDhGroupAnalyzer>(Body(Statements), BouncyCastle18, Pqc015("DH-Group-24", 1));
    }
}
