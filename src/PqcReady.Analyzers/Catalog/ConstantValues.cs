using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reads values the analyzer can prove from the code. Roslyn already folds <c>const</c> fields, locals and
/// expressions into <see cref="IOperation.ConstantValue"/>, so a null result means "unknown" and never reports.
/// </summary>
internal static class ConstantValues
{
    private const string Bcl = "System.Security.Cryptography.";

    private static readonly Dictionary<string, string> CurveByName = new(StringComparer.OrdinalIgnoreCase)
    {
        ["nistP256"] = "P-256", ["P-256"] = "P-256", ["secp256r1"] = "P-256", ["prime256v1"] = "P-256", ["ECDSA_P256"] = "P-256",
        ["nistP384"] = "P-384", ["P-384"] = "P-384", ["secp384r1"] = "P-384", ["ECDSA_P384"] = "P-384",
        ["nistP521"] = "P-521", ["P-521"] = "P-521", ["secp521r1"] = "P-521", ["ECDSA_P521"] = "P-521",
        ["secp256k1"] = "secp256k1",
    };

    private static readonly Dictionary<string, string> CurveByOid = new()
    {
        ["1.2.840.10045.3.1.7"] = "P-256",
        ["1.3.132.0.34"] = "P-384",
        ["1.3.132.0.35"] = "P-521",
        ["1.3.132.0.10"] = "secp256k1",
    };

    // RFC 5639 brainpool OIDs end in 1.1.N; N is odd for the "r1" (random) curves.
    private static readonly Dictionary<string, int> BrainpoolR1Sizes = new()
    {
        ["1.3.36.3.3.2.8.1.1.1"] = 160, ["1.3.36.3.3.2.8.1.1.3"] = 192, ["1.3.36.3.3.2.8.1.1.5"] = 224,
        ["1.3.36.3.3.2.8.1.1.7"] = 256, ["1.3.36.3.3.2.8.1.1.9"] = 320, ["1.3.36.3.3.2.8.1.1.11"] = 384,
        ["1.3.36.3.3.2.8.1.1.13"] = 512,
    };

    private static readonly Dictionary<string, (string Algorithm, int Bits)> Hashes = new()
    {
        ["MD5"] = ("MD5", 128),
        ["SHA1"] = ("SHA-1", 160),
        ["SHA256"] = ("SHA-2", 256),
        ["SHA384"] = ("SHA-2", 384),
        ["SHA512"] = ("SHA-2", 512),
        ["SHA3_256"] = ("SHA-3", 256),
        ["SHA3_384"] = ("SHA-3", 384),
        ["SHA3_512"] = ("SHA-3", 512),
    };

    internal static IOperation? Unwrap(IOperation? operation)
    {
        while (operation is IConversionOperation conversion)
        {
            operation = conversion.Operand;
        }

        return operation;
    }

    internal static int? IntOf(IOperation? operation) =>
        Unwrap(operation) is { ConstantValue: { HasValue: true, Value: int value } } ? value : null;

    /// <summary>Catalog curve name for an <c>ECCurve</c> expression; null when the curve is not a readable constant.</summary>
    internal static string? CurveNameOf(IOperation? operation)
    {
        switch (Unwrap(operation))
        {
            case IPropertyReferenceOperation { Property: { IsStatic: true, ContainingType: { Name: "NamedCurves", ContainingType: { Name: "ECCurve" } } } property }:
                return CurveByName.TryGetValue(property.Name, out var named)
                    ? named
                    : property.Name.StartsWith("brainpoolP", StringComparison.Ordinal) ? property.Name : null;

            case IInvocationOperation { TargetMethod: { ContainingType.Name: "ECCurve", Name: var method }, Arguments.Length: 1 } call
                when IsBcl(call.TargetMethod.ContainingType):
                var text = StringOf(call.Arguments[0].Value);
                return method switch
                {
                    "CreateFromFriendlyName" when text is not null => CurveNameOfString(text),
                    "CreateFromValue" when text is not null => CurveNameOfOid(text),
                    _ => null,
                };

            default:
                return null;
        }
    }

    /// <summary>Maps a curve name as Bouncy Castle and the BCL spell it to the catalog name; null for unknown names.</summary>
    internal static string? CurveNameOfString(string name)
    {
        if (CurveByName.TryGetValue(name, out var curve))
        {
            return curve;
        }

        return name.StartsWith("brainpoolP", StringComparison.OrdinalIgnoreCase) && name.Length > 10
            ? "brainpoolP" + name.Substring(10).ToLowerInvariant()
            : null;
    }

    private static string? CurveNameOfOid(string oid)
    {
        if (CurveByOid.TryGetValue(oid, out var curve))
        {
            return curve;
        }

        return BrainpoolR1Sizes.TryGetValue(oid, out var size) ? $"brainpoolP{size}r1" : null;
    }

    internal static string? StringOf(IOperation? operation) =>
        Unwrap(operation) is { ConstantValue: { HasValue: true, Value: string value } } ? value : null;

    /// <summary>Output bits of a <c>HashAlgorithmName.X</c> reference; null for anything else.</summary>
    internal static int? HashBitsOf(IOperation? operation) => HashOf(operation)?.Bits;

    /// <summary>Catalog algorithm and output bits of a <c>HashAlgorithmName.X</c> reference.</summary>
    internal static (string Algorithm, int Bits)? HashOf(IOperation? operation) =>
        Unwrap(operation) is IPropertyReferenceOperation { Property: { IsStatic: true, ContainingType: var type } property }
            && type.ToDisplayString() == Bcl + "HashAlgorithmName"
            && Hashes.TryGetValue(property.Name, out var hash)
                ? hash
                : null;

    /// <summary>Catalog algorithm and output bits for a hash class such as <c>SHA256</c>, <c>SHA256Managed</c> or <c>SHA3_256</c>.</summary>
    internal static (string Algorithm, int Bits)? HashOfType(INamedTypeSymbol type)
    {
        if (!IsBcl(type))
        {
            return null;
        }

        // Longest name first: "SHA256Managed" must not be read as a prefix of another entry.
        foreach (var name in Hashes.Keys.OrderByDescending(k => k.Length))
        {
            if (type.Name == name || (type.Name.StartsWith(name, StringComparison.Ordinal) && IsProviderSuffix(type.Name.Substring(name.Length))))
            {
                return Hashes[name];
            }
        }

        return null;
    }

    private static bool IsProviderSuffix(string suffix) => suffix is "Managed" or "CryptoServiceProvider" or "Cng";

    /// <summary>Length in bytes of an array expression of constant length: <c>new byte[16]</c>, a literal, <c>GetBytes(16)</c> or a never-reassigned local holding one.</summary>
    internal static int? ByteLengthOf(IOperation? operation)
    {
        switch (Unwrap(operation))
        {
            case IArrayCreationOperation { Initializer: { } initializer }:
                return initializer.ElementValues.Length;

            case IArrayCreationOperation { DimensionSizes.Length: 1 } array:
                return IntOf(array.DimensionSizes[0]);

            case IInvocationOperation { TargetMethod: { Name: "GetBytes", IsStatic: true, ContainingType.Name: "RandomNumberGenerator" }, Arguments.Length: 1 } call:
                return IntOf(call.Arguments[0].Value);

            case ILocalReferenceOperation reference:
                return ByteLengthOfLocal(reference);

            default:
                return null;
        }
    }

    private static int? ByteLengthOfLocal(ILocalReferenceOperation reference)
    {
        IOperation top = reference;
        while (top.Parent is not null)
        {
            top = top.Parent;
        }

        // Any later write makes the initializer's length unreliable.
        var reassigned = top.DescendantsAndSelf().OfType<IAssignmentOperation>()
            .Any(a => a.Target is ILocalReferenceOperation target && SymbolEqualityComparer.Default.Equals(target.Local, reference.Local));
        if (reassigned)
        {
            return null;
        }

        var initializer = top.DescendantsAndSelf().OfType<IVariableDeclaratorOperation>()
            .FirstOrDefault(d => SymbolEqualityComparer.Default.Equals(d.Symbol, reference.Local))?.Initializer?.Value;
        return initializer is null ? null : ByteLengthOf(initializer);
    }

    private static bool IsBcl(INamedTypeSymbol type) =>
        type.ContainingNamespace?.ToDisplayString() == "System.Security.Cryptography";
}
