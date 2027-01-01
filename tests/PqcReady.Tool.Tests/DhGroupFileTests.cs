using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>Diffie-Hellman parameters and keys whose prime is a deprecated RFC 5114 group. The structures are written here; no key is committed.</summary>
public sealed class DhGroupFileTests : IDisposable
{
    private const string Pkcs3 = "1.2.840.113549.1.3.1";
    private const string X942 = "1.2.840.10046.2.1";

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    public static TheoryData<string> Groups() => [.. DhGroups.All.Select(group => group.Algorithm)];

    private static byte[] PrimeOf(string algorithm) =>
        Convert.FromHexString(DhGroups.All.Single(group => group.Algorithm == algorithm).Prime.Replace(" ", string.Empty, StringComparison.Ordinal));

    private static byte[] WithOneDifferentDigit(byte[] prime)
    {
        prime[^1] ^= 0x02;
        return prime;
    }

    private static void WriteParameters(AsnWriter writer, byte[] prime)
    {
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(prime);
            writer.WriteInteger(2);
        }
    }

    private static void WriteAlgorithm(AsnWriter writer, string oid, byte[] prime)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            WriteParameters(writer, prime);
        }
    }

    private static string Parameters(string label, byte[] prime)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        WriteParameters(writer, prime);
        return PemEncoding.WriteString(label, writer.Encode());
    }

    private static string PublicKey(string oid, byte[] prime)
    {
        var value = new AsnWriter(AsnEncodingRules.DER);
        value.WriteInteger(4);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            WriteAlgorithm(writer, oid, prime);
            writer.WriteBitString(value.Encode());
        }

        return PemEncoding.WriteString("PUBLIC KEY", writer.Encode());
    }

    private static string PrivateKey(string oid, byte[] prime)
    {
        var value = new AsnWriter(AsnEncodingRules.DER);
        value.WriteInteger(new BigInteger(2));
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            WriteAlgorithm(writer, oid, prime);
            writer.WriteOctetString(value.Encode());
        }

        return PemEncoding.WriteString("PRIVATE KEY", writer.Encode());
    }

    private IReadOnlyList<KeyRecord> Scan(string name, string content)
    {
        var path = temp.File(name);
        File.WriteAllText(path, content);
        return KeyFileScanner.Scan(path, new FindingLocation(name));
    }

    [Theory, MemberData(nameof(Groups))]
    public void Names_the_group_of_dh_parameters(string algorithm)
    {
        foreach (var label in new[] { "DH PARAMETERS", "X9.42 DH PARAMETERS" })
        {
            var record = Assert.Single(Scan("dh.pem", Parameters(label, PrimeOf(algorithm))));

            Assert.Equal((KeyKind.Parameters, "PEM", null), (record.Kind, record.Format, record.Problem));
            Assert.Equal(new AlgorithmUse(algorithm), record.Use);
        }
    }

    [Theory, MemberData(nameof(Groups))]
    public void Names_the_group_of_a_dh_key(string algorithm)
    {
        foreach (var oid in new[] { Pkcs3, X942 })
        {
            var records = Scan("dh.key", PrivateKey(oid, PrimeOf(algorithm)) + "\n" + PublicKey(oid, PrimeOf(algorithm)));

            Assert.Equal([KeyKind.PrivateKey, KeyKind.PublicKey], records.Select(r => r.Kind));
            Assert.All(records, r => Assert.Equal(new AlgorithmUse(algorithm), r.Use));
        }
    }

    [Fact]
    public void Other_dh_parameters_are_not_listed() =>
        Assert.Empty(Scan("dh.pem", Parameters("DH PARAMETERS", WithOneDifferentDigit(PrimeOf("DH-Group-24")))));

    [Fact]
    public void Another_dh_key_stays_an_unsupported_algorithm()
    {
        var record = Assert.Single(Scan("dh.key", PrivateKey(Pkcs3, WithOneDifferentDigit(PrimeOf("DH-Group-24")))));

        Assert.Equal((null, KeyFileScanner.UnsupportedAlgorithm), (record.Use, record.Problem));
    }

    [Fact]
    public void The_prime_under_another_key_algorithm_is_not_a_dh_group()
    {
        var record = Assert.Single(Scan("dsa.pub", PublicKey("1.2.840.10040.4.1", PrimeOf("DH-Group-24"))));

        Assert.Null(record.Use);
    }

    [Theory]
    [InlineData("DH PARAMETERS", "AAAA")]
    [InlineData("DH PARAMETERS", "MAA=")]
    [InlineData("DH PARAMETERS", "")]
    public void Malformed_dh_parameters_are_not_listed(string label, string base64) =>
        Assert.Empty(Scan("dh.pem", $"-----BEGIN {label}-----\n{base64}\n-----END {label}-----\n"));

    [Theory]
    [InlineData("AAAA")]
    [InlineData("MAA=")]
    [InlineData("MA0wCwYJKoZIhvcNAQMB")]
    public void A_malformed_key_is_an_unsupported_algorithm(string base64)
    {
        var record = Assert.Single(Scan("dh.pub", $"-----BEGIN PUBLIC KEY-----\n{base64}\n-----END PUBLIC KEY-----\n"));

        Assert.Equal(KeyFileScanner.UnsupportedAlgorithm, record.Problem);
    }

    // The stub stands for the library: the analyzer finds the type by its name.
    private const string Library =
        """
        namespace Org.BouncyCastle.Crypto.Agreement
        {
            public static class DHStandardGroups { public static readonly object rfc5114_2048_256 = new object(); }
        }
        """;

    [Theory]
    [InlineData(FailOn.QuantumVulnerable, ExitCodes.FindingsAtOrAboveThreshold)]
    [InlineData(FailOn.None, ExitCodes.Success)]
    public async Task A_scan_reports_code_and_files_as_errors(FailOn failOn, int expected)
    {
        File.WriteAllText(temp.File("app/Library.cs"), Library);
        File.WriteAllText(temp.File("app/App.cs"), "class App { object Group() { return Org.BouncyCastle.Crypto.Agreement.DHStandardGroups.rfc5114_2048_256; } }");
        File.WriteAllText(temp.File("app/dh.pem"), Parameters("DH PARAMETERS", PrimeOf("DH-Group-22")));
        var output = temp.File("out/x");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await new ScanRunner(stdout, stderr, TimeProvider.System).RunAsync(
            new ScanOptions(
                Path.Combine(temp.Path, "app"), output, CbomVersion.V1_7, Sarif: true, failOn,
                Sources: new SourcesOptions(NetFrameworkTarget.Default, [])),
            TestContext.Current.CancellationToken);

        Assert.True(expected == exitCode, stderr.ToString());
        var results = SarifWriter.Deserialize(File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile))).Runs[0].Results;
        Assert.Equal(
            [("PQC015", "error", "App.cs"), ("PQC015", "error", "dh.pem")],
            results.Select(r => (r.RuleId, r.Level, Path.GetFileName(r.Locations[0].PhysicalLocation.ArtifactLocation.Uri))).Order());

        var cbom = File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile));
        var valid = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(valid.IsValid, SchemaValidator.Errors(valid));
        var components = JsonNode.Parse(cbom)!["components"]!.AsArray();
        Assert.Contains(components, c => (string?)c!["bom-ref"] == "algorithm:DH-Group-24");
        var material = Assert.Single(components, c => (string?)c!["name"] == "dh.pem");
        Assert.Equal("other", (string?)material!["cryptoProperties"]!["relatedCryptoMaterialProperties"]!["type"]);
        Assert.Contains("| parameters | DH-Group-22 | PQC015 |", File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
    }
}
