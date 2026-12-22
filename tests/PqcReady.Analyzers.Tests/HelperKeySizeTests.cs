using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Testing;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>A constant key size that reaches the key through a parameter of a helper method (PQC010 and PQC013).</summary>
public class HelperKeySizeTests
{
    private const string Rsa1024 = "'RSA' with 1024-bit key is below the CNSA 1.0 interim (minimum 3072 bits)";
    private const string Aes128 = "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)";

    private static DiagnosticResult WeakRsa(int location = 0) => Info(DiagnosticIds.PQC010, Rsa1024).WithLocation(location);

    private static DiagnosticResult WeakAes(int location = 0) => Hidden(DiagnosticIds.PQC013, Aes128).WithLocation(location);

    private static Task VerifyRsa(string members, string statement, params DiagnosticResult[] expected) =>
        VerifyAsync<RsaKeySizeAnalyzer>(Program(members, statement), Net80, expected);

    private static string Program(string members, string statement) =>
        $$"""
        #pragma warning disable SYSLIB0022
        using System;
        using System.Security.Cryptography;
        class Caller { void M(int unknown) { {{statement}} } }
        class Keys
        {
            public static void Check(int bits) { if (bits < 3072) throw new ArgumentException(); }
            {{members}}
        }
        """;

    public static TheoryData<string> FollowedHelpers() => new()
    {
        "public static RSA New(int bits) => RSA.Create(bits);",
        "public static RSA New(int bits) { return RSA.Create(bits); }",
        "public static RSA New(int bits) => RSA.Create((int)(bits));",
        "public static RSA New(int bits) => new RSACng(bits);",
        "public static RSA New(int bits) => new RSACryptoServiceProvider(bits, new CspParameters());",
        "public static RSA New(int bits) { var rsa = RSA.Create(); rsa.KeySize = bits; return rsa; }",
        "public static RSA New(int bits) => new RSACng { KeySize = bits };",
        "public static RSA New(int bits) { int size = bits; int same = size; return RSA.Create(same); }",
        "public static RSA New(int bits) { Console.WriteLine($\"{nameof(bits)} {bits}\"); return RSA.Create(bits); }",
        "public static RSA New(int bits) { try { return RSA.Create(bits); } finally { Console.WriteLine(); } }",
        "public static RSA New(int bits, string name = null) { if (name == \"\") throw new ArgumentException(name); return RSA.Create(bits); }",
        "public static RSA New(int bits) { Func<int> f = () => { return 1; }; f(); return RSA.Create(bits); }",
        "public static RSA New(int bits) { while (true) { switch (DateTime.Now.Day) { case 1: break; } break; } return RSA.Create(bits); }",
        "public static T New<T>(int bits) where T : class => RSA.Create(bits) as T; public static RSA New(int bits) => null;",
    };

    [Theory, MemberData(nameof(FollowedHelpers))]
    public Task Constant_passed_to_a_helper_is_reported_at_the_argument(string helper) =>
        VerifyRsa(helper, helper.Contains("<T>", StringComparison.Ordinal) ? "Keys.New<RSA>({|#0:1024|});" : "Keys.New({|#0:1024|});", WeakRsa());

    [Theory]
    [InlineData("Keys.New(bits: {|#0:1024|}, label: \"a\");")]
    [InlineData("Keys.New(label: \"a\", bits: {|#0:1024|});")]
    [InlineData("Keys.New(\"a\", {|#0:Keys.Weak|});")]
    [InlineData("Keys.New(\"a\", {|#0:512 * 2|});")]
    [InlineData("const int Bits = 1024; Keys.New(\"a\", {|#0:Bits|});")]
    public Task Named_and_constant_arguments_are_read(string statement) =>
        VerifyRsa("public const int Weak = 1024; public static RSA New(string label, int bits) => RSA.Create(bits);", statement, WeakRsa());

    [Theory]
    [InlineData("Keys.New(3072);")]
    [InlineData("Keys.New(unknown);")]
    [InlineData("int bits = 1024; Keys.New(bits);")]
    [InlineData("Func<int, RSA> f = Keys.New; f(1024);")]
    public Task Sufficient_or_unknown_size_is_not_reported(string statement) =>
        VerifyRsa("public static RSA New(int bits) => RSA.Create(bits);", statement);

    public static TheoryData<string> UnfollowedHelpers() => new()
    {
        // The value is altered on the way.
        "public static RSA New(int bits) => RSA.Create(bits * 2);",
        "public static RSA New(int bits) => RSA.Create(Math.Max(bits, 3072));",
        "public static RSA New(int bits) => RSA.Create((byte)bits + 3072);",
        "public static RSA New(int bits) => RSA.Create((byte)bits);",
        "public static RSA New(int bits) { byte small = (byte)bits; return RSA.Create(small); }",
        "public static RSA New(int bits) { bits = 3072; return RSA.Create(bits); }",
        "public static RSA New(int bits) { bits += 2048; return RSA.Create(bits); }",
        "public static RSA New(int bits) { bits++; return RSA.Create(bits); }",
        "public static RSA New(int bits) { (bits, _) = (3072, 0); return RSA.Create(bits); }",
        "public static RSA New(int bits) { int size = bits; size = 3072; return RSA.Create(size); }",
        "public static RSA New(int bits) { Raise(ref bits); return RSA.Create(bits); } static void Raise(ref int bits) => bits = 3072;",
        "public static RSA New(int bits) { Raise(out bits); return RSA.Create(bits); } static void Raise(out int bits) => bits = 3072;",
        "public static RSA New(int bits) { ref int alias = ref bits; alias = 3072; return RSA.Create(bits); }",
        "public static RSA New(int bits) { Action raise = () => bits = 3072; raise(); return RSA.Create(bits); }",

        // The value is tested, here or in a method that may throw.
        "public static RSA New(int bits) { if (bits < 3072) throw new ArgumentException(); return RSA.Create(bits); }",
        "public static RSA New(int bits) { bits = bits < 3072 ? 3072 : bits; return RSA.Create(bits); }",
        "public static RSA New(int bits) => RSA.Create(bits < 3072 ? 3072 : bits);",
        "public static RSA New(int bits) { switch (bits) { case 1024: throw new ArgumentException(); } return RSA.Create(bits); }",
        "public static RSA New(int bits) { if (bits is 1024) throw new ArgumentException(); return RSA.Create(bits); }",
        "public static RSA New(int bits) { ArgumentOutOfRangeException.ThrowIfLessThan(bits, 3072); return RSA.Create(bits); }",
        "public static RSA New(int bits) { Check(bits); return RSA.Create(bits); }",
        "public static RSA New(int bits) { int size = bits; if (size < 3072) throw new ArgumentException(); return RSA.Create(bits); }",
        "static int field; public static RSA New(int bits) { field = bits; return RSA.Create(bits); }",
        "public static RSA New(int bits) { var rsa = RSA.Create(bits); if (rsa.KeySize < 3072) throw new ArgumentException(); return rsa; }",
        "public static RSA New(int bits) { var rsa = RSA.Create(); rsa.KeySize = bits; rsa.KeySize = 3072; return rsa; }",
        "public static RSA New(int bits, int other = 3072) { var rsa = RSA.Create(); rsa.KeySize = bits; rsa.KeySize = other; return rsa; }",

        // The key may never be created.
        "public static RSA New(int bits, bool other = true) { if (other) return null; return RSA.Create(bits); }",
        "public static RSA New(int bits, bool other = true) { if (other) { } else { return RSA.Create(bits); } return null; }",
        "public static RSA New(int bits, bool other = true) => other ? null : RSA.Create(bits);",
        "public static RSA New(int bits, string kind = \"EC\") => kind switch { \"RSA\" => RSA.Create(bits), _ => null };",
        "public static RSA New(int bits, string kind = \"EC\") { switch (kind) { case \"RSA\": return RSA.Create(bits); } return null; }",
        "public static RSA New(int bits, RSA key = null) => key ?? RSA.Create(bits);",
        "public static RSA New(int bits, RSA key = null) { key ??= RSA.Create(bits); return key; }",
        "public static bool New(int bits, bool rsa = false) => rsa && RSA.Create(bits) != null;",
        "public static RSA New(int bits, bool other = true) { if (other) goto end; return RSA.Create(bits); end: return null; }",
        "public static void New(int bits, int count = 0) { for (int i = 0; i < count; i++) RSA.Create(bits); }",
        "public static void New(int bits) { try { } catch { RSA.Create(bits); } }",
        "public static Func<RSA> New(int bits) => () => RSA.Create(bits);",
        "public static void New(int bits) { RSA Make() => RSA.Create(bits); }",

        // Another algorithm or no key at all.
        "public static ECDsa New(int bits) { var ec = ECDsa.Create(); ec.KeySize = bits; return ec; }",
        "public static Aes New(int bits) { var aes = Aes.Create(); aes.KeySize = bits; return aes; }",
        "public static byte[] New(int bits) => new byte[bits];",
        "public static RSA New(int unused) => RSA.Create(4096);",
        "public static RSA New(params int[] bits) => RSA.Create(bits[0]);",
        "public static RSA New(int? bits) => RSA.Create(bits ?? 3072);",
        "public static RSA New(long bits) => RSA.Create((int)bits);",
    };

    [Theory, MemberData(nameof(UnfollowedHelpers))]
    public Task Helper_whose_parameter_does_not_plainly_become_the_size_is_not_followed(string helper) =>
        VerifyRsa(helper, "Keys.New(1024);");

    [Fact]
    public Task Parameter_passed_by_reference_is_not_followed() =>
        VerifyRsa("public static RSA New(ref int bits) => RSA.Create(bits);", "int bits = 1024; Keys.New(ref bits);");

    [Theory]
    [InlineData("abstract class Base { public abstract RSA New(int bits); } class Impl : Base { public override RSA New(int bits) => RSA.Create(bits); }", "Base")]
    [InlineData("class Base { public virtual RSA New(int bits) => RSA.Create(bits); }", "Base")]
    [InlineData("class Base { public virtual RSA New(int bits) => null; } class Impl : Base { public override RSA New(int bits) => RSA.Create(bits); }", "Impl")]
    [InlineData("interface Base { RSA New(int bits); } class Impl : Base { public RSA New(int bits) => RSA.Create(bits); }", "Base")]
    [InlineData("interface Base { RSA New(int bits) => RSA.Create(bits); }", "Base")]
    public Task Dispatched_call_is_not_followed(string types, string receiver) =>
        VerifyAsync<RsaKeySizeAnalyzer>($$"""
            using System.Security.Cryptography;
            class C { void M({{receiver}} keys) { keys.New(1024); } }
            {{types}}
            """);

    [Fact]
    public Task Instance_method_of_a_known_class_is_followed_even_when_it_implements_an_interface() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            class C { void M(Impl keys) { keys.New({|#0:1024|}); } }
            interface IKeys { RSA New(int bits); }
            class Impl : IKeys { public RSA New(int bits) => RSA.Create(bits); }
            """,
            WeakRsa());

    [Fact]
    public Task Constructor_arguments_are_followed_including_this_and_base_calls() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            class Keys
            {
                private readonly RSA rsa;
                public Keys(int bits) { rsa = RSA.Create(bits); }
                public Keys() : this({|#0:1024|}) { }
            }
            class Derived : Keys
            {
                public Derived() : base({|#1:1024|}) { }
                public Derived(int bits) : base(bits) { }
            }
            class C { void M() { new Keys({|#2:1024|}); Keys k = new({|#3:1024|}); new Derived({|#4:1024|}); } }
            """,
            WeakRsa(0), WeakRsa(1), WeakRsa(2), WeakRsa(3), WeakRsa(4));

    // Other members can test or rewrite a captured primary constructor parameter.
    [Fact]
    public Task Primary_constructor_parameter_is_not_followed() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            class Keys { public Keys(int bits) { RSA.Create(bits); } }
            class Field(int bits) { RSA rsa = RSA.Create(bits); }
            class Derived(int bits) : Keys(bits) { int size = bits < 3072 ? throw new System.ArgumentException() : bits; }
            class C { void M() { new Field(1024); new Derived(1024); } }
            """);

    [Fact]
    public Task Local_function_is_followed() =>
        VerifyRsa(
            string.Empty,
            """
            New({|#0:1024|}); Guarded(1024);
            RSA New(int bits) => RSA.Create(bits);
            RSA Guarded(int bits) { if (bits < 3072) throw new ArgumentException(); return RSA.Create(bits); }
            """,
            WeakRsa());

    [Fact]
    public Task Extension_method_is_followed() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            static class Keys { public static RSA New(this string name, int bits) => RSA.Create(bits); }
            class C { void M() { "a".New({|#0:1024|}); } }
            """,
            WeakRsa());

    [Fact]
    public Task Partial_method_and_generic_type_are_followed() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            static partial class Keys { public static partial RSA New(int bits); }
            static partial class Keys { public static partial RSA New(int size) => RSA.Create(size); }
            static class Keys<T> { public static RSA New(int bits) => RSA.Create(bits); }
            class C { void M() { Keys.New({|#0:1024|}); Keys<string>.New({|#1:1024|}); } }
            """,
            WeakRsa(0), WeakRsa(1));

    // The compiler passes the default, so the call alone fixes the size.
    [Fact]
    public Task Omitted_optional_argument_is_reported_at_the_call() =>
        VerifyRsa(
            "public static RSA New(int bits = 1024) => RSA.Create(bits);",
            "{|#0:Keys.New()|}; Keys.New(3072);",
            WeakRsa());

    [Fact]
    public Task Helper_that_calls_a_helper_is_followed_and_reported_once() =>
        VerifyRsa(
            """
            public static RSA New(int bits) => Middle("a", bits);
            static RSA Middle(string label, int size) => Inner(size);
            static RSA Inner(int bits) => RSA.Create(bits);
            """,
            "Keys.New({|#0:1024|});",
            WeakRsa());

    [Theory]
    [InlineData("public static RSA New(int bits) => Inner(bits); static RSA Inner(int bits) { Check(bits); return RSA.Create(bits); }")]
    [InlineData("public static RSA New(int bits) => Inner(bits); static RSA Inner(int bits) => New(bits);")]
    [InlineData("public static RSA New(int bits) { New(bits); return RSA.Create(bits); }")]
    [InlineData("public static RSA New(int bits, bool other = true) => other ? null : Inner(bits); static RSA Inner(int bits) => RSA.Create(bits);")]
    public Task Chain_with_a_test_a_cycle_or_a_branch_is_not_followed(string helpers) =>
        VerifyRsa(helpers, "Keys.New(1024);");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Helper_in_another_file_is_followed_in_either_order(bool helperFirst)
    {
        const string Helper = "namespace A { public static class Keys { public static System.Security.Cryptography.RSA New(int bits) => System.Security.Cryptography.RSA.Create(bits); } }";
        const string Caller = "class C { void M() { A.Keys.New({|#0:Settings.Bits|}); } }";
        const string Constant = "static class Settings { public const int Bits = 1024; }";
        return VerifyFiles(helperFirst ? [Helper, Constant, Caller] : [Caller, Constant, Helper], WeakRsa());
    }

    [Fact]
    public Task Many_callers_and_helpers_are_each_reported_once()
    {
        var files = Enumerable.Range(0, 40).Select(i =>
            $$"""
            class C{{i}}
            {
                public static System.Security.Cryptography.RSA New(int bits) => System.Security.Cryptography.RSA.Create(bits);
                void M() { C{{39 - i}}.New({|#{{i}}:1024|}); }
            }
            """);
        return VerifyFiles(files, Enumerable.Range(0, 40).Select(WeakRsa).ToArray());
    }

    [Theory]
    [InlineData("// <auto-generated/>\n", "")]
    [InlineData("", "// <auto-generated/>\n")]
    public Task Generated_caller_or_helper_is_not_analyzed(string helperHeader, string callerHeader) =>
        VerifyFiles(
        [
            helperHeader + "class Keys { public static System.Security.Cryptography.RSA New(int bits) => System.Security.Cryptography.RSA.Create(bits); }",
            callerHeader + "class C { void M() { Keys.New(1024); } }",
        ]);

    [Fact]
    public Task Pragma_at_the_call_suppresses_the_finding() =>
        VerifyRsa(
            "public static RSA New(int bits) => RSA.Create(bits);",
            "\n#pragma warning disable PQC010\nKeys.New(1024);\n#pragma warning restore PQC010\n");

    [Fact]
    public Task Bouncy_Castle_strength_is_followed() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using Org.BouncyCastle.Crypto.Parameters;
            using Org.BouncyCastle.Math;
            using Org.BouncyCastle.Security;
            class C
            {
                RsaKeyGenerationParameters Strength(int bits) => new(BigInteger.One, new SecureRandom(), bits, 80);
                RsaKeyGenerationParameters Certainty(int certainty) => new(BigInteger.One, new SecureRandom(), 4096, certainty);
                void M() { Strength({|#0:1024|}); Certainty(80); }
            }
            """,
            BouncyCastle,
            WeakRsa());

    [Fact]
    public Task Aes_key_size_is_followed() =>
        VerifyAsync<AesKeySizeAnalyzer>(
            """
            using System.Security.Cryptography;
            static class Keys
            {
                public static Aes New(int bits) { var aes = Aes.Create(); aes.KeySize = bits; return aes; }
                public static void Resize(this Aes aes, int bits) => aes.KeySize = bits;
                public static Aes Guarded(int bits) { if (bits < 256) throw new CryptographicException(); return New(bits); }
                public static void Any(SymmetricAlgorithm algorithm, int bits) => algorithm.KeySize = bits;
                public static RSA Rsa(int bits) => RSA.Create(bits);
            }
            class C
            {
                void M(Aes aes)
                {
                    Keys.New({|#0:128|}); aes.Resize({|#1:128|});
                    Keys.New(256); Keys.Guarded(128); Keys.Any(aes, 128); Keys.Rsa(128);
                }
            }
            """,
            WeakAes(0), WeakAes(1));

    [Fact]
    public Task Visual_Basic_helpers_are_followed() =>
        VisualBasicAnalyzerVerifier.VerifyAsync<RsaKeySizeAnalyzer>(
            """
            Imports System
            Imports System.Runtime.CompilerServices
            Imports System.Security.Cryptography
            Module Keys
                Function Create(bits As Integer) As RSA
                    Return RSA.Create(bits)
                End Function
                Function ByName(bits As Integer) As RSA
                    Dim size As Integer = bits
                    ByName = RSA.Create(size)
                End Function
                Function OptionalSize(Optional bits As Integer = 1024) As RSA
                    Return Create(bits)
                End Function
                <Extension> Function Extended(name As String, bits As Integer) As RSA
                    Return RSA.Create(bits)
                End Function
                Function Guarded(bits As Integer) As RSA
                    If bits < 3072 Then Throw New ArgumentException()
                    Return RSA.Create(bits)
                End Function
                Function Referenced(ByRef bits As Integer) As RSA
                    Return RSA.Create(bits)
                End Function
                Function Raised(bits As Integer) As RSA
                    Raise(bits)
                    Return RSA.Create(bits)
                End Function
                Sub Raise(ByRef bits As Integer)
                    bits = 3072
                End Sub
                Function Exited(bits As Integer, other As Boolean) As RSA
                    Do While True
                        If other Then Exit Function
                        Exit Do
                    Loop
                    Return RSA.Create(bits)
                End Function
            End Module
            Class C
                Sub M()
                    Keys.Create({|#0:1024|})
                    Keys.ByName(bits:={|#1:1024|})
                    {|#2:Keys.OptionalSize()|}
                    Call "a".Extended({|#3:1024|})
                    Keys.Guarded(1024)
                    Keys.Referenced(1024)
                    Keys.Raised(1024)
                    Keys.Exited(1024, True)
                End Sub
            End Class
            """,
            Net80,
            WeakRsa(0), WeakRsa(1), WeakRsa(2), WeakRsa(3));

    // The IDE runs compilation-end actions only on request, so the findings a single call proves must keep their own live descriptor.
    [Theory]
    [InlineData(typeof(RsaKeySizeAnalyzer))]
    [InlineData(typeof(AesKeySizeAnalyzer))]
    public void Only_the_helper_descriptor_is_marked_as_compilation_end(Type analyzer)
    {
        var descriptors = ((Microsoft.CodeAnalysis.Diagnostics.DiagnosticAnalyzer)Activator.CreateInstance(analyzer)!).SupportedDiagnostics;

        Assert.Equal([false, true], descriptors.Select(d => d.CustomTags.Contains(WellKnownDiagnosticTags.CompilationEnd)));
    }

    private static Task VerifyFiles(IEnumerable<string> files, params DiagnosticResult[] expected)
    {
        var test = new CSharpAnalyzerTest<RsaKeySizeAnalyzer, DefaultVerifier> { ReferenceAssemblies = Net80 };
        foreach (var file in files)
        {
            test.TestState.Sources.Add(file);
        }

        test.ExpectedDiagnostics.AddRange(expected);
        return test.RunAsync();
    }
}
