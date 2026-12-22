using System.Globalization;
using System.Xml.Linq;

namespace PqcReady.Core;

/// <summary>Reads and checks one <c>&lt;api&gt;</c> element of a <see cref="UserCatalog"/>.</summary>
internal static class UserApiReader
{
    private static readonly HashSet<string> Attributes = new(StringComparer.Ordinal)
    {
        "type", "method", "property", "constructor", "algorithm", "keyBits", "keyBytes", "defaultKeyBits", "hashBits",
    };

    // The output sizes of each hash; one size means the name fixes it.
    private static readonly Dictionary<string, int[]> HashSizes = new(StringComparer.Ordinal)
    {
        ["MD5"] = new[] { 128 },
        ["SHA-1"] = new[] { 160 },
        ["SHA-2"] = new[] { 224, 256, 384, 512 },
        ["SHA-3"] = new[] { 224, 256, 384, 512 },
    };

    /// <summary>The entry, or null with the first <paramref name="problem"/> found.</summary>
    internal static UserApi? Read(XElement element, out string problem)
    {
        try
        {
            problem = string.Empty;
            return Read(element);
        }
        catch (FormatException exception)
        {
            problem = exception.Message;
            return null;
        }
    }

    private static UserApi Read(XElement element)
    {
        Require(element.Name == "api", $"unknown element \"{element.Name.LocalName}\"; expected <api>");
        foreach (var attribute in element.Attributes())
        {
            Require(Attributes.Contains(attribute.Name.ToString()), $"unknown attribute \"{attribute.Name.LocalName}\"");
        }

        var type = Text(element, "type") ?? throw new FormatException("type is missing");
        var (kind, member) = MemberOf(element);
        var name = Text(element, "algorithm") ?? throw new FormatException("algorithm is missing");
        var row = Catalog.Find(name) ?? throw new FormatException($"unknown algorithm \"{name}\"; \"pqc-ready catalog\" lists the names");
        Require(row.Primitive != Primitive.Protocol, $"{row.Algorithm} is a protocol, not an algorithm an API creates");

        var api = new UserApi(
            type, kind, member, row.Algorithm, Text(element, "keyBits"), Text(element, "keyBytes"), Bits(element, "defaultKeyBits"), Bits(element, "hashBits"));
        CheckKeySize(api, row.Primitive);
        return api with { HashBits = HashBitsOf(api) };
    }

    private static (UserApiMember Kind, string? Member) MemberOf(XElement element)
    {
        var method = Text(element, "method");
        var property = Text(element, "property");
        var constructor = Text(element, "constructor");
        Require(
            new[] { method, property, constructor }.Count(value => value is not null) == 1,
            "exactly one of method, property or constructor is needed");
        Require(constructor is null or "true", "constructor must be \"true\"");
        return method is not null ? (UserApiMember.Method, method)
            : property is not null ? (UserApiMember.Property, property)
            : (UserApiMember.Constructor, null);
    }

    private static void CheckKeySize(UserApi api, Primitive primitive)
    {
        var hasSize = api.KeyBits is not null || api.KeyBytes is not null || api.DefaultKeyBits is not null;
        Require(primitive != Primitive.Hash || !hasSize, "a hash has no key size");
        Require(api.KeyBits is null || api.KeyBytes is null, "keyBits and keyBytes exclude each other");
        Require(api.KeyBytes is null || primitive == Primitive.BlockCipher, "keyBytes is for block ciphers; the length of an encoded key says nothing about its size");
        Require(api.Kind != UserApiMember.Property || (api.KeyBits is null && api.KeyBytes is null), "a property has no parameters; use defaultKeyBits");

        // AES is approved at 256 bits, so an entry without a size could never give a finding.
        Require(api.Algorithm != "AES" || hasSize, "AES needs keyBits, keyBytes or defaultKeyBits");
        Require(api.Algorithm != "AES" || api.DefaultKeyBits is null or 128 or 192 or 256, "defaultKeyBits of AES must be 128, 192, 256");
    }

    private static int? HashBitsOf(UserApi api)
    {
        if (!HashSizes.TryGetValue(api.Algorithm, out var sizes))
        {
            Require(api.HashBits is null, "hashBits is for hashes");
            return null;
        }

        var bits = api.HashBits ?? (sizes.Length == 1 ? sizes[0] : throw new FormatException($"{api.Algorithm} needs hashBits"));
        Require(sizes.Contains(bits), $"hashBits of {api.Algorithm} must be {string.Join(", ", sizes)}");
        return bits;
    }

    private static string? Text(XElement element, string attribute) =>
        element.Attribute(attribute)?.Value.Trim() is { Length: > 0 } value ? value : null;

    private static int? Bits(XElement element, string attribute) =>
        Text(element, attribute) is not { } text ? null
            : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var bits) && bits > 0 ? bits
            : throw new FormatException($"{attribute} must be a positive number of bits");

    private static void Require(bool condition, string problem)
    {
        if (!condition)
        {
            throw new FormatException(problem);
        }
    }
}
