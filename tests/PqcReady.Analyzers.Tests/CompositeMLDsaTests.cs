using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>
/// A composite ML-DSA key (.NET 10 <c>CompositeMLDsa</c>) is reported per component: PQC020 for the composite,
/// PQC021 for an ML-DSA part below ML-DSA-87, and the classical rules for the RSA, ECDSA or EdDSA part.
/// </summary>
public class CompositeMLDsaTests
{
    private static Task Verify<TAnalyzer>(string algorithm, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB5006
            using System.Security.Cryptography;
            class C { void M() { var k = CompositeMLDsa.GenerateKey({|#0:CompositeMLDsaAlgorithm.{{algorithm}}|}); } }
            """,
            Net100,
            expected);

    [Theory]
    [InlineData("MLDsa65WithRSA4096Pss", "ML-DSA-65+RSA4096-PSS")]
    [InlineData("MLDsa44WithRSA2048Pkcs15", "ML-DSA-44+RSA2048-PKCS15")]
    [InlineData("MLDsa65WithECDsaBrainpoolP256r1", "ML-DSA-65+ECDSA-brainpoolP256r1")]
    [InlineData("MLDsa87WithEd448", "ML-DSA-87+Ed448")]
    [InlineData("MLDsa87WithECDsaP521", "ML-DSA-87+ECDSA-P521")]
    public async Task Inventory_NamesTheComposite(string algorithm, string expected)
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<PqcAlgorithmInventoryAnalyzer>(
            $"#pragma warning disable SYSLIB5006\nusing System.Security.Cryptography;\nclass C {{ void M() {{ var k = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.{algorithm}); }} }}",
            Net100);

        var diagnostic = Assert.Single(diagnostics);
        Assert.Equal("ML-DSA", diagnostic.Properties[PqcReady.Core.DiagnosticProperties.Algorithm]);
        Assert.Equal(expected, diagnostic.Properties[PqcReady.Core.DiagnosticProperties.ParameterSet]);
    }

    [Theory]
    [InlineData("MLDsa65WithRSA4096Pss", "ML-DSA-65")]
    [InlineData("MLDsa44WithECDsaP256", "ML-DSA-44")]
    public Task MlDsaComponentBelow87_ReportsPqc021(string algorithm, string set) =>
        Verify<PqcParameterSetAnalyzer>(
            algorithm,
            Info(DiagnosticIds.PQC021, $"'{set}' is below the CNSA 2.0 parameter set (ML-DSA-87)").WithLocation(0));

    [Fact]
    public Task MlDsa87Component_ReportsNoPqc021() => Verify<PqcParameterSetAnalyzer>("MLDsa87WithECDsaP384");

    [Theory]
    [InlineData("MLDsa65WithRSA4096Pss", "RSA")]
    [InlineData("MLDsa87WithRSA3072Pss", "RSA")]
    [InlineData("MLDsa44WithECDsaP256", "ECDSA")]
    [InlineData("MLDsa87WithECDsaP384", "ECDSA")]
    public Task ClassicalComponent_ReportsPqc001(string algorithm, string component) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            algorithm,
            Warning(DiagnosticIds.PQC001, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text(component)).WithLocation(0));

    [Theory]
    [InlineData("MLDsa44WithEd25519")]
    [InlineData("MLDsa87WithEd448")]
    public Task EdDsaComponent_ReportsPqc003NotPqc001(string algorithm) =>
        Task.WhenAll(
            Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(algorithm),
            Verify<EdDsaAnalyzer>(
                algorithm,
                Warning(DiagnosticIds.PQC003, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text("EdDSA")).WithLocation(0)));

    [Fact]
    public Task Rsa2048Component_ReportsPqc010() =>
        Verify<RsaKeySizeAnalyzer>(
            "MLDsa44WithRSA2048Pss",
            Info(DiagnosticIds.PQC010, "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Fact]
    public Task P256Component_ReportsPqc012() =>
        Verify<EccCurveAnalyzer>(
            "MLDsa65WithECDsaP256",
            Warning(DiagnosticIds.PQC012, "'ECDSA' with curve P-256 is outside P-384 and P-521 (NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384)").WithLocation(0));

    [Fact]
    public async Task ClassicalComponent_CarriesItsKeySize()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            "#pragma warning disable SYSLIB5006\nusing System.Security.Cryptography;\nclass C { void M() { var k = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss); } }",
            Net100);

        Assert.Equal("4096", Assert.Single(diagnostics).Properties[PqcReady.Core.DiagnosticProperties.KeySizeBits]);
    }

    // A capability query creates no key, so neither the call nor its parameter-set argument is a use.
    private const string CapabilityQueries =
        """
        #pragma warning disable SYSLIB5006
        using System.Security.Cryptography;
        class C
        {
            bool M() =>
                CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256)
                && CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss)
                && CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithEd25519)
                && CompositeMLDsa.IsSupported && MLDsa.IsSupported && MLKem.IsSupported && SlhDsa.IsSupported;
        }
        """;

    [Fact]
    public Task CapabilityQuery_ReportsNoInventory() => VerifyAsync<PqcAlgorithmInventoryAnalyzer>(CapabilityQueries, Net100);

    [Fact]
    public Task CapabilityQuery_ReportsNoParameterSet() => VerifyAsync<PqcParameterSetAnalyzer>(CapabilityQueries, Net100);

    [Fact]
    public Task CapabilityQuery_ReportsNoClassicalComponent() =>
        Task.WhenAll(
            VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(CapabilityQueries, Net100),
            VerifyAsync<EdDsaAnalyzer>(CapabilityQueries, Net100),
            VerifyAsync<RsaKeySizeAnalyzer>(CapabilityQueries, Net100),
            VerifyAsync<EccCurveAnalyzer>(CapabilityQueries, Net100));

    [Fact]
    public Task BareCompositeReference_ReportsNothing() =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            """
            #pragma warning disable SYSLIB5006
            using System.Security.Cryptography;
            class C { void M() { var a = CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss; } }
            """,
            Net100);
}
