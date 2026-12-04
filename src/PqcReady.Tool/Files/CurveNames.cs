using System.Security.Cryptography;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>Maps the OID or platform-specific friendly name of a named curve to the catalog name in <see cref="Curves"/>.</summary>
public static class CurveNames
{
    /// <summary>The catalog name; the friendly name or OID as given when unknown; null for an explicit curve.</summary>
    public static string? Of(ECCurve curve)
    {
        if (!curve.IsNamed || curve.Oid is null)
        {
            return null;
        }

        foreach (var key in new[] { curve.Oid.Value, curve.Oid.FriendlyName })
        {
            if (key is not null && Curves.Find(key) is { } row)
            {
                return row.Name;
            }
        }

        return curve.Oid.FriendlyName ?? curve.Oid.Value;
    }
}
