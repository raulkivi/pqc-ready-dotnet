using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Key sizes of Bouncy Castle ciphers. A key parameter does not name its cipher and an engine does not know its key, so the
/// size is a use only at the call that brings both together: <c>cipher.Init(true, new KeyParameter(key))</c>. Cipher and key
/// may be wrapped in modes, buffers and parameter objects, which are followed through their constructor arguments.
/// </summary>
internal static class BouncyCastleKeys
{
    // Deeper than any real nesting of buffer, mode and engine; it stops code that binds with an error and refers to itself.
    private const int MaxNesting = 8;

    /// <summary>The use whose key size a call fixes, and where to report it; null when the cipher or the size is unknown.</summary>
    internal static (AlgorithmUse Use, SyntaxNode Location)? Of(IInvocationOperation call, AlgorithmApiMap map) => call.TargetMethod.Name switch
    {
        "Init" => OfInit(call, map),
        "GenerateKey" or "GenerateKeyParameter" => OfUnsizedGenerator(call, map),
        _ => OfNamedKey(call, map),
    };

    private static (AlgorithmUse, SyntaxNode)? OfInit(IInvocationOperation call, AlgorithmApiMap map)
    {
        if (UnsizedCipher(call.Instance, map, MaxNesting) is not { } cipher)
        {
            return null;
        }

        foreach (var argument in call.Arguments)
        {
            if (KeyBits(argument.Value, map, MaxNesting) is { } bits)
            {
                return (cipher with { KeySizeBits = bits }, argument.Value.Syntax);
            }
        }

        return null;
    }

    // A generator whose name states no size uses the library's default unless Init sizes it.
    private static (AlgorithmUse, SyntaxNode)? OfUnsizedGenerator(IInvocationOperation call, AlgorithmApiMap map)
    {
        var factory = LocalValues.ValueOf(call.Instance);
        if (map.Find(factory, ApiRole.AlgorithmNameFactory) is not { DefaultKeySizeBits: { } bits }
            || UnsizedCipher(factory, map, MaxNesting) is not { } cipher
            || (OperationMethods.Unwrap(call.Instance) is ILocalReferenceOperation reference && IsInitialized(reference)))
        {
            return null;
        }

        return (cipher with { KeySizeBits = bits, KeySizeSource = AlgorithmUse.TypeDefault }, call.Syntax);
    }

    // ParameterUtilities.CreateKeyParameter("AES", key) names the cipher next to the key.
    private static (AlgorithmUse, SyntaxNode)? OfNamedKey(IInvocationOperation call, AlgorithmApiMap map)
    {
        if (map.Find(call, ApiRole.KeyMaterial) is not { Names: { } names, Parameter: { } parameter }
            || OperationMethods.StringOf(OperationMethods.ArgumentNamed(call, "algorithm")?.Value) is not { } name
            || names.Find(name).FirstOrDefault() is not { } cipher
            || MaterialBits(call, parameter, map) is not { } bits)
        {
            return null;
        }

        return (cipher with { KeySizeBits = bits }, OperationMethods.ArgumentNamed(call, parameter)!.Value.Syntax);
    }

    /// <summary>
    /// The cipher an expression builds, without a size: an engine, a name such as "AES/CBC/PKCS7Padding", or a mode or buffer
    /// around one. A name that states its size is null here because it is reported where the name is.
    /// </summary>
    private static AlgorithmUse? UnsizedCipher(IOperation? operation, AlgorithmApiMap map, int depth)
    {
        var value = LocalValues.ValueOf(operation);
        if (value is null || depth == 0)
        {
            return null;
        }

        if (map.Find(value, ApiRole.CipherEngine) is { Algorithm: { } algorithm })
        {
            return new AlgorithmUse(algorithm);
        }

        if (map.Find(value, ApiRole.AlgorithmNameFactory) is not null)
        {
            return NamedAlgorithm.Find(value, map)?.Uses.FirstOrDefault(use => use.KeySizeBits is null);
        }

        return value is IObjectCreationOperation wrapper
            ? wrapper.Arguments.Select(argument => UnsizedCipher(argument.Value, map, depth - 1)).FirstOrDefault(use => use is not null)
            : null;
    }

    private static int? KeyBits(IOperation? operation, AlgorithmApiMap map, int depth)
    {
        if (depth == 0 || LocalValues.ValueOf(operation) is not IObjectCreationOperation creation)
        {
            return null;
        }

        if (map.Find(creation, ApiRole.KeyMaterial) is { Parameter: { } key })
        {
            return MaterialBits(creation, key, map);
        }

        if (map.Find(creation, ApiRole.KeyStrength) is { Parameter: { } strength })
        {
            return OperationMethods.IntOf(OperationMethods.ArgumentNamed(creation, strength)?.Value);
        }

        return creation.Arguments.Select(argument => KeyBits(argument.Value, map, depth - 1)).FirstOrDefault(bits => bits is not null);
    }

    // The overloads that take a slice of the array end with its offset and length.
    private static int? MaterialBits(IOperation creation, string parameter, AlgorithmApiMap map)
    {
        var length = OperationMethods.ArgumentsOf(creation)
            .Where(argument => argument.Parameter?.Type.SpecialType == SpecialType.System_Int32)
            .OrderByDescending(argument => argument.Parameter!.Ordinal)
            .FirstOrDefault();
        var bytes = length is null
            ? ConstantValues.ByteLengthOf(OperationMethods.ArgumentNamed(creation, parameter)?.Value, map)
            : OperationMethods.IntOf(length.Value);
        return bytes * 8;
    }

    private static bool IsInitialized(ILocalReferenceOperation generator) =>
        LocalValues.ScopeOf(generator.Local, generator).DescendantsAndSelf().Any(operation =>
            operation is IInvocationOperation { TargetMethod.Name: "Init" } init && LocalValues.IsLocal(init.Instance, generator.Local));
}
