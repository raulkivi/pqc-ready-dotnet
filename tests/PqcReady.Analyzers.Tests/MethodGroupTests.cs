using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>A factory passed as a delegate, as dispatch tables and dependency injection do, is a use like the call.</summary>
public class MethodGroupTests
{
    private static string Source(string member) =>
        $$"""
        #pragma warning disable SYSLIB0045
        using System;
        using System.Collections.Generic;
        using System.Security.Cryptography;
        class C { {{member}} }
        """;

    private static DiagnosticResult At(string id, DiagnosticSeverity severity) => new DiagnosticResult(id, severity).WithLocation(0);

    [Theory]
    [InlineData("static readonly Dictionary<string, Func<HashAlgorithm>> D = new() { [\"legacy\"] = {|#0:MD5.Create|}, [\"modern\"] = SHA512.Create };")]
    [InlineData("Func<byte[], byte[]> F = {|#0:SHA1.HashData|};")]
    [InlineData("Func<HMAC> F = {|#0:HMAC.Create|};")]
    public Task AHashFactory_IsPqc011(string member) =>
        VerifyAsync<HashStrengthAnalyzer>(Source(member), At(DiagnosticIds.PQC011, DiagnosticSeverity.Hidden));

    [Fact]
    public Task ADesFactory_IsPqc014() =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source("Func<SymmetricAlgorithm> F = {|#0:TripleDES.Create|};"), At(DiagnosticIds.PQC014, DiagnosticSeverity.Hidden));

    [Theory]
    [InlineData("Func<RSA> F = {|#0:RSA.Create|};")]
    [InlineData("Func<int, RSA> F = {|#0:RSA.Create|};")]
    public Task AnRsaFactory_IsPqc001(string member) =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(Source(member), At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Theory]
    [InlineData("string N = nameof(MD5.Create);")]
    [InlineData("Func<HashAlgorithm> F = SHA384.Create;")]
    [InlineData("Func<string, HMAC> F = HMAC.Create;")]
    public Task ANameOrAStrongOrUnnamedFactory_ReportsNothing(string member) => VerifyAsync<HashStrengthAnalyzer>(Source(member));
}
