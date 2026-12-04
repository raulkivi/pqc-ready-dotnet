using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class QuantumVulnerableCertificateKeyAnalyzerTests
{
    private static Task VerifyAsync(string source, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<QuantumVulnerableCertificateKeyAnalyzer>(source, expected);

    private static Microsoft.CodeAnalysis.Testing.DiagnosticResult Certificate(string algorithm) =>
        Warning(
            DiagnosticIds.PQC002,
            $"Certificate request uses a quantum-vulnerable key ({algorithm}; CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)");

    [Fact]
    public Task RsaKey_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(RSA key) { var r = {|#0:new CertificateRequest("CN=x", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|}; }
        }
        """,
        Certificate("RSA").WithLocation(0));

    [Fact]
    public Task DerivedRsaKey_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(RSACng key) { var r = {|#0:new CertificateRequest("CN=x", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|}; }
        }
        """,
        Certificate("RSA").WithLocation(0));

    [Fact]
    public Task EcdsaKey_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(ECDsa key) { var r = {|#0:new CertificateRequest("CN=x", key, HashAlgorithmName.SHA384)|}; }
        }
        """,
        Certificate("ECDSA").WithLocation(0));

    [Fact]
    public Task CreateSelfSigned_OnRequestWithRsaKey_ReportsOnlyTheConstructor() => VerifyAsync(
        """
        using System;
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(RSA key)
            {
                var request = {|#0:new CertificateRequest("CN=x", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|};
                var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
            }
        }
        """,
        Certificate("RSA").WithLocation(0));

    [Fact]
    public Task CreateSelfSigned_OnInlineRequest_ReportsOnlyTheConstructor() => VerifyAsync(
        """
        using System;
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(RSA key) { var cert = {|#0:new CertificateRequest("CN=x", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|}.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1)); }
        }
        """,
        Certificate("RSA").WithLocation(0));

    [Fact]
    public Task CreateSelfSigned_OnFieldRequest_ReportsOnlyTheFieldInitializer() => VerifyAsync(
        """
        using System;
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            static readonly RSA Key = RSA.Create(3072);
            readonly CertificateRequest request = {|#0:new CertificateRequest("CN=x", Key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|};
            void M() { var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1)); }
        }
        """,
        Certificate("RSA").WithLocation(0));

    [Fact]
    public Task CreateSelfSigned_OnRequestFromUnknownSource_ReportsNothing() => VerifyAsync(
        """
        using System;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(CertificateRequest request) { var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1)); }
        }
        """);

    [Fact]
    public Task PublicKeyOverload_ReportsNothing() => VerifyAsync(
        """
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(PublicKey key) { var r = new CertificateRequest(new X500DistinguishedName("CN=x"), key, HashAlgorithmName.SHA384); }
        }
        """);

    [Fact]
    public Task MlDsaKey_ReportsNothing() => VerifyAsync<QuantumVulnerableCertificateKeyAnalyzer>(
        """
        #pragma warning disable SYSLIB5006
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;
        class C
        {
            void M(MLDsa key) { var r = new CertificateRequest("CN=x", key); }
        }
        """,
        Net100);
}
