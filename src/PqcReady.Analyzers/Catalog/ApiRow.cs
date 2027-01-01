using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>How code reaches the member a row describes.</summary>
internal enum ApiAccess
{
    /// <summary>Any constructor of the type.</summary>
    Constructor,

    /// <summary>A static method named <see cref="ApiRow.Member"/>.</summary>
    StaticMethod,

    /// <summary>Any constructor or static method of the type.</summary>
    Factory,

    /// <summary>A static property named <see cref="ApiRow.Member"/>; any static property when the member is null.</summary>
    StaticProperty,

    /// <summary>An instance method named <see cref="ApiRow.Member"/>, called on the type or a derived type.</summary>
    InstanceMethod,

    /// <summary>An instance property named <see cref="ApiRow.Member"/>, read or set on the type or a derived type.</summary>
    InstanceProperty,

    /// <summary>A field named <see cref="ApiRow.Member"/>, including an enum member.</summary>
    Field,

    /// <summary>A value whose type is the type or derives from it.</summary>
    Type,

    /// <summary>
    /// Any constructor or method of a type the row names, of a type nested in it, or of a type in the namespace it names.
    /// The name is matched as text, so one row covers a whole library. Exception types are not matched.
    /// </summary>
    Library,
}

/// <summary>What a matched API means to the rules.</summary>
internal enum ApiRole
{
    /// <summary>Creates a key or an algorithm instance; PQC001, PQC003, PQC006, PQC007, PQC014 and PQC020 report it.</summary>
    KeyFactory,

    /// <summary>
    /// A library member whose use is the algorithm itself, with no key size or parameter to read; PQC008 reports it.
    /// </summary>
    LibraryUse,

    /// <summary>A field that holds a named Diffie-Hellman group; PQC015 reports it.</summary>
    DhGroup,

    /// <summary>Builds Diffie-Hellman parameters from a prime, the <see cref="ApiRow.Parameter"/> argument.</summary>
    DhPrime,

    /// <summary>Parses a number from the string in the <see cref="ApiRow.Parameter"/> argument and an <c>int</c> radix.</summary>
    BigInteger,

    /// <summary>Carries a key size in bits without creating a key: the <see cref="ApiRow.Parameter"/> argument or the assigned value.</summary>
    KeyBits,

    /// <summary>Carries key material whose length in bytes is the key size: the <see cref="ApiRow.Parameter"/> argument or the assigned value.</summary>
    KeyBytes,

    /// <summary>A cipher that states no key size; the key reaches it through <c>Init</c>.</summary>
    CipherEngine,

    /// <summary>
    /// Wraps key bytes, the <see cref="ApiRow.Parameter"/> argument, for a cipher's <c>Init</c>. A row with
    /// <see cref="ApiRow.Names"/> also takes the cipher's name, so the key is a use by itself.
    /// </summary>
    KeyMaterial,

    /// <summary>Carries the key size in bits, the <see cref="ApiRow.Parameter"/> argument, for a key generator's <c>Init</c>.</summary>
    KeyStrength,

    /// <summary>A string constant of a library that may hold an algorithm name or URI; <see cref="ApiRow.Names"/> resolves its value.</summary>
    AlgorithmConstant,

    /// <summary>A static property that stands for a fixed set of algorithms; <see cref="ApiRow.Names"/> resolves the property's name.</summary>
    AlgorithmSuite,

    /// <summary>Selects an algorithm by a name or URI that <see cref="ApiRow.Names"/> resolves: the <see cref="ApiRow.Parameter"/> argument or the assigned value.</summary>
    AlgorithmSelector,

    /// <summary>
    /// Uses the algorithms in <see cref="ApiRow.Uses"/> when the bound constructor has no <see cref="ApiRow.Parameter"/> to name others.
    /// </summary>
    DefaultAlgorithm,

    /// <summary>Returns a new byte array as long as its <see cref="ApiRow.Parameter"/> argument.</summary>
    SizedBytes,

    /// <summary>Takes a curve: an <c>ECCurve</c> argument, or the curve name in the <see cref="ApiRow.Parameter"/> argument.</summary>
    CurveConsumer,

    /// <summary>
    /// Takes a key size in bits that names the NIST curve of that field size: the <see cref="ApiRow.Parameter"/> argument or
    /// the assigned value, such as <c>new ECDsaCng(256)</c> or <c>ecdsa.KeySize = 256</c> for P-256.
    /// </summary>
    CurveKeySize,

    /// <summary>A value that holds a curve in its <see cref="ApiRow.Member"/>, such as <c>ECParameters.Curve</c>.</summary>
    CurveCarrier,

    /// <summary>Names a curve: by the member's own name, or by the <see cref="ApiRow.Parameter"/> argument (name or OID).</summary>
    CurveName,

    /// <summary>A static method or constructor of a hash type; <see cref="ApiRow.Uses"/> holds the hash.</summary>
    HashFactory,

    /// <summary>A <c>HashAlgorithmName</c> property; <see cref="ApiRow.Uses"/> holds the hash.</summary>
    HashName,

    /// <summary>Signs, verifies, requests a certificate or derives a key with a <c>HashAlgorithmName</c> argument.</summary>
    HashConsumer,

    /// <summary>
    /// Hashes with the hash in <see cref="ApiRow.Uses"/> when the bound overload has no <see cref="ApiRow.Parameter"/> to name another.
    /// </summary>
    DefaultHash,

    /// <summary>A protocol enum member; <see cref="ApiRow.Uses"/> holds the version the classifier compares, <see cref="ApiRow.Label"/> the name shown.</summary>
    ProtocolVersion,

    /// <summary>A post-quantum parameter set; <see cref="ApiRow.Uses"/> holds one use per component, <see cref="ApiRow.Label"/> the set's name.</summary>
    ParameterSet,

    /// <summary>
    /// Creates an algorithm instance from the name in the <see cref="ApiRow.Parameter"/> argument, such as
    /// <c>CryptoConfig.CreateFromName</c>; the row's <see cref="ApiRow.Names"/> resolves a constant name to its uses.
    /// </summary>
    AlgorithmNameFactory,

    /// <summary>
    /// Wraps the hash name in the <see cref="ApiRow.Parameter"/> argument: <c>new HashAlgorithmName(string)</c> or
    /// <c>CryptoConfig.MapNameToOID(string)</c>. It counts only where a <see cref="HashConsumer"/> takes it, like the
    /// <see cref="HashName"/> properties.
    /// </summary>
    HashNameWrapper,

    /// <summary>
    /// Hashes, signs or verifies with the hash named by the string in the <see cref="ApiRow.Parameter"/> argument: the
    /// <c>object halg</c> and <c>string str</c> parameters of the CSP types, a password format, or the hash of <c>PasswordDeriveBytes</c>. <see cref="AlgorithmNameTable"/> resolves a
    /// constant name or OID; an argument that is not a string (a hash instance, a <c>Type</c>) is not read.
    /// </summary>
    HashNameParameter,

    /// <summary>Builds a certificate request from a key argument.</summary>
    CertificateRequest,

    /// <summary>A key type that stays quantum-vulnerable in a certificate.</summary>
    CertificateKey,
}

/// <summary>A key size default that applies when the bound type is defined in the named assembly (for example <c>mscorlib</c> on .NET Framework).</summary>
internal readonly struct FrameworkDefault
{
    internal FrameworkDefault(string assembly, int bits)
    {
        Assembly = assembly;
        Bits = bits;
    }

    internal string Assembly { get; }

    internal int Bits { get; }
}

/// <summary>
/// One API the analyzers know: the type (metadata name), how the member is reached, what it means, and where its
/// parameter comes from. Data only: a new API is a new row in <see cref="ApiCatalog"/>.
/// </summary>
internal sealed class ApiRow
{
    internal ApiRow(
        string type,
        ApiAccess access,
        string? member,
        ApiRole role,
        string? algorithm = null,
        string? parameter = null,
        int? defaultKeySizeBits = null,
        FrameworkDefault? frameworkDefault = null,
        string? label = null,
        string[]? except = null,
        IAlgorithmNameTable? names = null,
        params AlgorithmUse[] uses)
    {
        Type = type;
        Access = access;
        Member = member;
        Role = role;
        Algorithm = algorithm;
        Parameter = parameter;
        DefaultKeySizeBits = defaultKeySizeBits;
        FrameworkDefault = frameworkDefault;
        Label = label;
        Except = except ?? Array.Empty<string>();
        Names = names;
        Uses = uses;
    }

    internal string Type { get; }

    internal ApiAccess Access { get; }

    internal string? Member { get; }

    internal ApiRole Role { get; }

    /// <summary>The catalog algorithm; null when the value decides it (hash consumers, curve names).</summary>
    internal string? Algorithm { get; }

    /// <summary>The parameter whose argument carries the value; null when the role reads its value elsewhere.</summary>
    internal string? Parameter { get; }

    /// <summary>The key size a parameterless creation gets when the code never sets one.</summary>
    internal int? DefaultKeySizeBits { get; }

    /// <summary>Replaces <see cref="DefaultKeySizeBits"/> when the creation binds to a type from this assembly.</summary>
    internal FrameworkDefault? FrameworkDefault { get; }

    /// <summary>The default for a creation whose bound member lives in <paramref name="definingAssembly"/>.</summary>
    internal int? DefaultKeySizeIn(string? definingAssembly) =>
        FrameworkDefault is { } framework && framework.Assembly == definingAssembly ? framework.Bits : DefaultKeySizeBits;

    internal string? Label { get; }

    /// <summary>Members of the type that the row does not cover although its <see cref="Access"/> would match them.</summary>
    internal IReadOnlyList<string> Except { get; }

    /// <summary>
    /// The names an <see cref="ApiRole.AlgorithmNameFactory"/> row accepts; null for the .NET factories, which read
    /// <see cref="AlgorithmNameTable"/>. Each library has its own names, so one library's factory never resolves the other's.
    /// </summary>
    internal IAlgorithmNameTable? Names { get; }

    /// <summary>The fixed uses the API implies: a hash, a protocol version, the components of a parameter set.</summary>
    internal IReadOnlyList<AlgorithmUse> Uses { get; }
}
