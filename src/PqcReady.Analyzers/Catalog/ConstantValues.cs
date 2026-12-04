using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Reads values the analyzer can prove from the code. Roslyn already folds <c>const</c> fields, locals and
/// expressions into <see cref="IOperation.ConstantValue"/>, so a null result means "unknown" and never reports.
/// </summary>
internal static class ConstantValues
{
    private const string Bcl = "System.Security.Cryptography.";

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
                return CurveNameOfString(property.Name);

            case IInvocationOperation { TargetMethod: { ContainingType.Name: "ECCurve", Name: var method }, Arguments.Length: 1 } call
                when IsBcl(call.TargetMethod.ContainingType):
                var text = StringOf(call.Arguments[0].Value);
                return method switch
                {
                    "CreateFromFriendlyName" when text is not null => CurveNameOfString(text),
                    "CreateFromValue" when text is not null => CurveNameOfString(text),
                    _ => null,
                };

            default:
                return null;
        }
    }

    /// <summary>Maps a curve name or OID as Bouncy Castle and the BCL spell it to the catalog name; null for unknown names.</summary>
    internal static string? CurveNameOfString(string nameOrOid) => Curves.Find(nameOrOid)?.Name;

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
