using System.Security.Cryptography;

namespace PqcReady.Tool.Files;

/// <summary>Maps the OID or platform-specific friendly name of a named curve to the NIST name the catalog uses.</summary>
public static class CurveNames
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["1.2.840.10045.3.1.7"] = "P-256",
        ["nistP256"] = "P-256",
        ["ECDSA_P256"] = "P-256",
        ["secp256r1"] = "P-256",
        ["prime256v1"] = "P-256",
        ["1.3.132.0.34"] = "P-384",
        ["nistP384"] = "P-384",
        ["ECDSA_P384"] = "P-384",
        ["secp384r1"] = "P-384",
        ["1.3.132.0.35"] = "P-521",
        ["nistP521"] = "P-521",
        ["ECDSA_P521"] = "P-521",
        ["secp521r1"] = "P-521",
        ["1.3.132.0.10"] = "secp256k1",
        ["secp256k1"] = "secp256k1",
        ["1.3.36.3.3.2.8.1.1.7"] = "brainpoolP256r1",
        ["brainpoolP256r1"] = "brainpoolP256r1",
        ["1.3.36.3.3.2.8.1.1.11"] = "brainpoolP384r1",
        ["brainpoolP384r1"] = "brainpoolP384r1",
    };

    /// <summary>The NIST or registry name; the friendly name as given when unknown; null for an explicit curve.</summary>
    public static string? Of(ECCurve curve)
    {
        if (!curve.IsNamed || curve.Oid is null)
        {
            return null;
        }

        foreach (var key in new[] { curve.Oid.Value, curve.Oid.FriendlyName })
        {
            if (key is not null && Names.TryGetValue(key, out var name))
            {
                return name;
            }
        }

        return curve.Oid.FriendlyName ?? curve.Oid.Value;
    }
}
