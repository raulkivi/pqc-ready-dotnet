using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class PairingAnalyzerTests
{
    // The full text is pinned here because the descriptor formats only "{0}". It names no curve: several libraries can be configured for more than one.
    internal const string Text =
        "'Pairing' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)";

    private static DiagnosticResult At(int location = 0) => Error(DiagnosticIds.PQC008, Text).WithLocation(location);

    /// <summary>The real packages, so a wrong type name in the map fails here. They ship assemblies for .NET 10 or older.</summary>
    internal static readonly ReferenceAssemblies Packages = Net100.AddPackages(
        [
            new PackageIdentity("Ckzg.Bindings", "2.1.8.1680"),
            new PackageIdentity("Nethermind.Crypto.Bls", "1.1.0"),
            new PackageIdentity("Nethermind.MclBindings", "4.30.0.124"),
            new PackageIdentity("Nethermind.Crypto.Pairings", "2.0.0"),
            new PackageIdentity("Neo.Cryptography.BLS12_381", "3.9.0"),
        ]);

    [Theory]
    [InlineData("CkzgLib.Ckzg.BlobToKzgCommitment(default, default, default)")]
    [InlineData("CkzgLib.Ckzg.ComputeKzgProof(default, default, default, default, default)")]
    [InlineData("CkzgLib.Ckzg.VerifyKzgProof(default, default, default, default, default)")]
    [InlineData("CkzgLib.Ckzg.VerifyBlobKzgProof(default, default, default, default)")]
    [InlineData("CkzgLib.Ckzg.VerifyBlobKzgProofBatch(default, default, default, default, default)")]
    [InlineData("new Nethermind.Crypto.Bls.SecretKey()")]
    [InlineData("new Nethermind.Crypto.Bls.P1()")]
    [InlineData("new Nethermind.Crypto.Bls.P2()")]
    [InlineData("new Nethermind.Crypto.Bls.P1Affine()")]
    [InlineData("new Nethermind.Crypto.Bls.P2Affine()")]
    [InlineData("new Nethermind.Crypto.Bls.PT()")]
    [InlineData("new Nethermind.Crypto.Bls.Pairing()")]
    [InlineData("Nethermind.Crypto.Bls.P1.Generator()")]
    [InlineData("Nethermind.MclBindings.Mcl.mclBn_init(0, 0)")]
    [InlineData("new Nethermind.MclBindings.mclBnG1()")]
    [InlineData("Nethermind.Crypto.Pairings.Bn254Pairing(default, default)")]
    [InlineData("Nethermind.Crypto.Pairings.BlsPairing(default, default)")]
    [InlineData("Neo.Cryptography.BLS12_381.Bls12.Pairing(default, default)")]
    public Task Package_ConstructionOrCall_Reports(string expression) => VerifyAsync<PairingAnalyzer>(
        $$"""
        class C { void M() { {|#0:{{expression}}|}; } }
        """.Replace("{ {|#0:new ", "{ _ = {|#0:new ", StringComparison.Ordinal),
        Packages,
        At());

    // Every library the map names, as a stub: the analyzer matches by name.
    private const string Libraries =
        """
        namespace Neo.Cryptography.BLS12_381 { public struct G1Affine { } public struct Scalar { public static Scalar FromRaw() => default; } }
        namespace MCL.BLS12_381.Net { public struct G1 { public static G1 GetGenerator() => default; } }
        namespace Nethereum.Signer.Bls
        {
            public interface IBls { bool Verify(); }
            public class NativeBls { }
        }
        namespace Nethereum.Signer.Bls.Herumi { public class Bls12381Operations { } }
        namespace mcl { public static class BLS { public struct SecretKey { public void SetByCSPRNG() { } } public static void blsInit() { } } }
        namespace Nethereum.EVM.Precompiles.Kzg { public class CkzgOperations { } }
        namespace Nethereum.ZkProofsVerifier.Groth16 { public class Groth16Verifier { public bool Verify() => true; } }
        namespace Nethereum.ZkProofsVerifier.Circom { public static class CircomGroth16Adapter { public static bool Verify() => true; } }
        namespace Nethereum.EVM.Precompiles.Backends
        {
            public class DefaultBn128Backend { public byte[] Pairing() => null; }
            public class ManagedBn254Backend { }
            public class DefaultSha256Backend { }
        }
        namespace NetCrypto { public class DefaultBbsCryptoProvider { } }
        namespace Lumoin.Veridical.Bbs
        {
            public class BbsSecretKey { }
            public static class BbsSigningExtensions { public static void Sign(this BbsSecretKey key) { } }
        }
        namespace BbsSignatures
        {
            public class BbsSignatureService { }
            public interface IBbsSignatureService { void Sign(); }
            public class BlsKeyPair { public static BlsKeyPair GenerateG1() => null; }
            public class BlindedBlsKeyPair { public static BlindedBlsKeyPair GenerateG2() => null; }
        }
        namespace E4A.PostGuard { public class PostGuard { public object Encrypt() => null; public void Dispose() { } } }
        namespace Cortex.Cryptography
        {
            public class BLS { public static BLS Create() => null; public bool VerifyData() => true; public override string ToString() => ""; }
            public class BLSHerumi : BLS { }
            public class BLSApi { }
            public class Bls384Interop { public static void Init() { } }
        }
        namespace chia.dotnet.bls
        {
            public class PrivateKey { public static PrivateKey FromSeed() => null; }
            public class JacobianPoint { public static JacobianPoint GenerateG1() => null; }
            public class AffinePoint { }
            public static class AugSchemeMPL { public static void Sign() { } }
            public static class BasicSchemeMPL { public static void Sign() { } }
            public static class PopSchemeMPL { public static void Sign() { } }
            public static class Pairing { public static void AtePairing() { } }
        }
        namespace Planetarium.Cryptography.BLS12_381 { public struct SecretKey { public void SetByCSPRNG() { } } }
        namespace Groth16.Net { public static class Verifier { public static bool VerifyBn254() => true; } }
        namespace Bn254.Net { public static class Bn254 { public static void Pairing() { } } public struct UInt256 { public static UInt256 FromDec() => default; } }
        namespace EthKZG { public class EthKZG { public void VerifyKzgProof() { } } }
        namespace SolSharp.Wallet
        {
            public class BlsKeypair { public static BlsKeypair Generate() => null; }
            public class BlsPublicKey { public static BlsPublicKey Parse() => null; }
            public class BlsSignature { public static BlsSignature Parse() => null; }
            public class BlsProofOfPossession { public static BlsProofOfPossession Parse() => null; }
            public class BlsPopVerifiedPublicKey { public bool Verify() => true; }
            public class BlsAggregatePublicKey { public static BlsAggregatePublicKey Aggregate() => null; }
            public class Keypair { public static Keypair Generate() => null; }
        }
        """;

    private static Task VerifyStubAsync(string body, params DiagnosticResult[] expected)
    {
        var test = new Microsoft.CodeAnalysis.CSharp.Testing.CSharpAnalyzerTest<PairingAnalyzer, DefaultVerifier> { ReferenceAssemblies = Net80 };
        test.TestState.Sources.Add(Libraries);
        test.TestState.Sources.Add(body);
        test.ExpectedDiagnostics.AddRange(expected.Select(result => result.WithDefaultPath("/0/Test1.cs")));
        return test.RunAsync(TestContext.Current.CancellationToken);
    }

    private static string Statement(string statement) =>
        $"class C {{ void M(Nethereum.Signer.Bls.IBls ibls, BbsSignatures.IBbsSignatureService bbs) {{ {statement} }} }}";

    [Theory]
    [InlineData("_ = {|#0:Neo.Cryptography.BLS12_381.Scalar.FromRaw()|};")]
    [InlineData("_ = {|#0:new Neo.Cryptography.BLS12_381.G1Affine()|};")]
    [InlineData("_ = {|#0:MCL.BLS12_381.Net.G1.GetGenerator()|};")]
    [InlineData("_ = {|#0:new Nethereum.Signer.Bls.NativeBls()|};")]
    [InlineData("{|#0:ibls.Verify()|};")]
    [InlineData("_ = {|#0:new Nethereum.Signer.Bls.Herumi.Bls12381Operations()|};")]
    [InlineData("{|#0:mcl.BLS.blsInit()|};")]
    [InlineData("_ = {|#0:new mcl.BLS.SecretKey()|};")]
    [InlineData("_ = {|#0:new Nethereum.EVM.Precompiles.Kzg.CkzgOperations()|};")]
    [InlineData("_ = {|#0:new Nethereum.ZkProofsVerifier.Groth16.Groth16Verifier()|};")]
    [InlineData("_ = {|#0:Nethereum.ZkProofsVerifier.Circom.CircomGroth16Adapter.Verify()|};")]
    [InlineData("_ = {|#0:new Nethereum.EVM.Precompiles.Backends.DefaultBn128Backend()|};")]
    [InlineData("_ = {|#0:new Nethereum.EVM.Precompiles.Backends.ManagedBn254Backend()|};")]
    [InlineData("_ = {|#0:new NetCrypto.DefaultBbsCryptoProvider()|};")]
    [InlineData("Lumoin.Veridical.Bbs.BbsSecretKey key = null; {|#0:Lumoin.Veridical.Bbs.BbsSigningExtensions.Sign(key)|};")]
    [InlineData("_ = {|#0:new BbsSignatures.BbsSignatureService()|};")]
    [InlineData("{|#0:bbs.Sign()|};")]
    [InlineData("_ = {|#0:BbsSignatures.BlsKeyPair.GenerateG1()|};")]
    [InlineData("_ = {|#0:BbsSignatures.BlindedBlsKeyPair.GenerateG2()|};")]
    [InlineData("_ = {|#0:new E4A.PostGuard.PostGuard()|};")]
    [InlineData("_ = {|#0:Cortex.Cryptography.BLS.Create()|};")]
    [InlineData("_ = {|#0:new Cortex.Cryptography.BLSHerumi()|};")]
    [InlineData("_ = {|#0:new Cortex.Cryptography.BLSApi()|};")]
    [InlineData("{|#0:Cortex.Cryptography.Bls384Interop.Init()|};")]
    [InlineData("_ = {|#0:chia.dotnet.bls.PrivateKey.FromSeed()|};")]
    [InlineData("_ = {|#0:chia.dotnet.bls.JacobianPoint.GenerateG1()|};")]
    [InlineData("_ = {|#0:new chia.dotnet.bls.AffinePoint()|};")]
    [InlineData("{|#0:chia.dotnet.bls.AugSchemeMPL.Sign()|};")]
    [InlineData("{|#0:chia.dotnet.bls.BasicSchemeMPL.Sign()|};")]
    [InlineData("{|#0:chia.dotnet.bls.PopSchemeMPL.Sign()|};")]
    [InlineData("{|#0:chia.dotnet.bls.Pairing.AtePairing()|};")]
    [InlineData("_ = {|#0:new Planetarium.Cryptography.BLS12_381.SecretKey()|};")]
    [InlineData("_ = {|#0:Groth16.Net.Verifier.VerifyBn254()|};")]
    [InlineData("{|#0:Bn254.Net.Bn254.Pairing()|};")]
    [InlineData("_ = {|#0:new EthKZG.EthKZG()|};")]
    [InlineData("_ = {|#0:SolSharp.Wallet.BlsKeypair.Generate()|};")]
    [InlineData("_ = {|#0:SolSharp.Wallet.BlsPublicKey.Parse()|};")]
    [InlineData("_ = {|#0:SolSharp.Wallet.BlsSignature.Parse()|};")]
    [InlineData("_ = {|#0:SolSharp.Wallet.BlsProofOfPossession.Parse()|};")]
    [InlineData("_ = {|#0:new SolSharp.Wallet.BlsPopVerifiedPublicKey()|};")]
    [InlineData("_ = {|#0:SolSharp.Wallet.BlsAggregatePublicKey.Aggregate()|};")]
    [InlineData("System.Func<Cortex.Cryptography.BLS> factory = {|#0:Cortex.Cryptography.BLS.Create|};")]
    public Task Library_ConstructionOrCall_Reports(string statement) => VerifyStubAsync(Statement(statement), At());

    [Fact]
    public Task EachSite_ReportsOnce() => VerifyStubAsync(
        Statement("var verifier = {|#0:new Nethereum.ZkProofsVerifier.Groth16.Groth16Verifier()|}; _ = {|#1:verifier.Verify()|}; _ = {|#2:verifier.Verify()|};"),
        At(0),
        At(1),
        At(2));

    [Theory]
    // A mention is not a use.
    [InlineData("_ = typeof(Cortex.Cryptography.BLS);")]
    [InlineData("_ = nameof(Cortex.Cryptography.BLS.Create);")]
    [InlineData("_ = nameof(Neo.Cryptography.BLS12_381);")]
    [InlineData("Cortex.Cryptography.BLS bls = null; _ = bls;")]
    // Object members say nothing about a pairing.
    [InlineData("Cortex.Cryptography.BLS bls = null; _ = bls.ToString(); _ = bls.GetHashCode();")]
    [InlineData("E4A.PostGuard.PostGuard guard = null; guard.Dispose();")]
    // Types of a mapped package that do no pairing work.
    [InlineData("_ = Bn254.Net.UInt256.FromDec();")]
    [InlineData("_ = SolSharp.Wallet.Keypair.Generate();")]
    [InlineData("_ = new Nethereum.EVM.Precompiles.Backends.DefaultSha256Backend();")]
    public Task NotAUse_ReportsNothing(string statement) => VerifyStubAsync(Statement(statement));

    [Theory]
    [InlineData("new Ckzg()", "namespace Acme { public class Ckzg { } }")]
    [InlineData("new Pairing()", "namespace Acme { public class Pairing { } }")]
    [InlineData("new Neo.Cryptography.BLS12_381Tools.Helper()", "namespace Neo.Cryptography.BLS12_381Tools { public class Helper { } }")]
    [InlineData("new Acme.CkzgLib.Ckzg()", "namespace Acme.CkzgLib { public class Ckzg { } }")]
    [InlineData("new Groth16.Net.ProvingFailedException()", "namespace Groth16.Net { public class ProvingFailedException : System.Exception { } }")]
    // Fido2NetLib names an attestation trust anchor after ECDAA and computes no pairing.
    [InlineData("new Fido2NetLib.EcdaaTrustAnchor()", "namespace Fido2NetLib { public class EcdaaTrustAnchor { } }")]
    public Task SimilarOrExcludedType_ReportsNothing(string expression, string library) => VerifyAsync<PairingAnalyzer>(
        $$"""
        using Acme;
        class C { void M() { var r = {{expression}}; } }
        {{library}}
        namespace Acme { }
        """);

    [Theory]
    [InlineData("ECDsa.Create()")]
    [InlineData("new Org.BouncyCastle.Crypto.Signers.ECDsaSigner()")]
    public Task OtherEllipticCurveAlgorithms_ReportNothing(string expression) => VerifyAsync<PairingAnalyzer>(
        $$"""
        using System.Security.Cryptography;
        class C { void M() { var r = {{expression}}; } }
        """,
        BouncyCastle);

    [Fact]
    public async Task BouncyCastleEcdsa_StaysPqc001()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync(
            "class C { object M() => new Org.BouncyCastle.Crypto.Signers.ECDsaSigner(); }",
            BouncyCastle,
            new QuantumVulnerableAsymmetricAlgorithmAnalyzer(),
            new PairingAnalyzer());

        Assert.Equal([RuleIds.PQC001], diagnostics.Select(d => d.Id));
    }
}
