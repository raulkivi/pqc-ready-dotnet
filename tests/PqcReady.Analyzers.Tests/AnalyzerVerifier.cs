using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;

namespace PqcReady.Analyzers.Tests;

/// <summary>One place for reference assemblies and package sets, so rule tests stay about the rule.</summary>
internal static class AnalyzerVerifier
{
    internal static readonly ReferenceAssemblies Net80 = ReferenceAssemblies.Net.Net80;

    /// <summary>.NET Framework 4.8: <c>RSA</c> and <c>RSACryptoServiceProvider</c> live in <c>mscorlib</c> there, and the default key is 1024 bits.</summary>
    internal static readonly ReferenceAssemblies Net48 = ReferenceAssemblies.NetFramework.Net48.Default;

    /// <summary>.NET Framework 4.8 with <c>System.Web</c>, which is not among the default references.</summary>
    internal static readonly ReferenceAssemblies Net48Web = Net48.AddAssemblies(ImmutableArray.Create("System.Web"));

    /// <summary>.NET Framework 4.8 with <c>System.Security</c>, which holds XML signatures and XML encryption there.</summary>
    internal static readonly ReferenceAssemblies Net48Xml = Net48.AddAssemblies(ImmutableArray.Create("System.Security"));

    /// <summary>.NET Framework 4.8 with <c>System.IdentityModel</c>, the Windows Identity Foundation types.</summary>
    internal static readonly ReferenceAssemblies Net48IdentityModel = Net48.AddAssemblies(ImmutableArray.Create("System.IdentityModel"));

    /// <summary>.NET Framework 4.8 with <c>System.ServiceModel</c>, which holds WCF.</summary>
    internal static readonly ReferenceAssemblies Net48ServiceModel = Net48.AddAssemblies(ImmutableArray.Create("System.ServiceModel"));

    internal static readonly ReferenceAssemblies IdentityModelTokens = Net80.AddPackages(
        ImmutableArray.Create(new PackageIdentity("Microsoft.IdentityModel.Tokens", "8.0.1")));

    internal static readonly ReferenceAssemblies IdentityModelTokens5 = Net48.AddPackages(
        ImmutableArray.Create(new PackageIdentity("Microsoft.IdentityModel.Tokens", "5.2.1")));

    /// <summary>Real .NET 10 reference pack: <c>MLDsa</c> overloads of <c>CertificateRequest</c> exist only there.</summary>
    internal static readonly ReferenceAssemblies Net100 = new(
        "net10.0",
        new PackageIdentity("Microsoft.NETCore.App.Ref", "10.0.0"),
        System.IO.Path.Combine("ref", "net10.0"));

    internal static readonly ReferenceAssemblies BouncyCastle = Net80.AddPackages(
        ImmutableArray.Create(new PackageIdentity("BouncyCastle.Cryptography", "2.4.0")));

    /// <summary>The 1.x line that .NET Framework applications still reference; it has <c>AesFastEngine</c>, which 2.x removed.</summary>
    internal static readonly ReferenceAssemblies BouncyCastle1 = Net48.AddPackages(
        ImmutableArray.Create(new PackageIdentity("Portable.BouncyCastle", "1.9.0")));

    /// <summary>A 1.x release with the <c>rfc5114</c> fields of <c>DHStandardGroups</c>; 1.8.8 and later, 1.9.0 and 2.x have none.</summary>
    internal static readonly ReferenceAssemblies BouncyCastle18 = Net80.AddPackages(
        ImmutableArray.Create(new PackageIdentity("Portable.BouncyCastle", "1.8.5")));

    internal static readonly ReferenceAssemblies EdDsaPackages = Net80.AddPackages(
        ImmutableArray.Create(
            new PackageIdentity("BouncyCastle.Cryptography", "2.4.0"),
            new PackageIdentity("NSec.Cryptography", "24.4.0"),
            new PackageIdentity("Chaos.NaCl.Standard", "1.0.0")));

    internal static Task VerifyAsync<TAnalyzer>(string source, ReferenceAssemblies references, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        var test = new CSharpAnalyzerTest<TAnalyzer, DefaultVerifier>
        {
            TestCode = source,
            ReferenceAssemblies = references,
        };
        test.ExpectedDiagnostics.AddRange(expected);
        return test.RunAsync();
    }

    internal static Task VerifyAsync<TAnalyzer>(string source, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(source, Net80, expected);

    internal static DiagnosticResult Error(string id, params string[] arguments) =>
        new DiagnosticResult(id, DiagnosticSeverity.Error).WithArguments(arguments);

    internal static DiagnosticResult Warning(string id, params string[] arguments) =>
        new DiagnosticResult(id, DiagnosticSeverity.Warning).WithArguments(arguments);

    internal static DiagnosticResult Info(string id, params string[] arguments) =>
        new DiagnosticResult(id, DiagnosticSeverity.Info).WithArguments(arguments);

    internal static DiagnosticResult Hidden(string id, params string[] arguments) =>
        new DiagnosticResult(id, DiagnosticSeverity.Hidden).WithArguments(arguments);
}
