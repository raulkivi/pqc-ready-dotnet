using System.Security.Cryptography;
using System.Text;

namespace PqcReady.Tool.Files;

/// <summary>Splits PEM text into labeled blocks with <see cref="PemEncoding"/>.</summary>
public static class PemBlocks
{
    public const string Certificate = "CERTIFICATE";

    public sealed record Block(string Label, string Text, byte[] Data);

    public static bool LooksLikePem(byte[] bytes) =>
        bytes.AsSpan().IndexOf("-----BEGIN "u8) >= 0;

    public static IReadOnlyList<Block> Read(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes);
        var blocks = new List<Block>();
        var remaining = text.AsSpan();
        while (PemEncoding.TryFind(remaining, out var fields))
        {
            var label = remaining[fields.Label].ToString();
            var data = Convert.FromBase64String(remaining[fields.Base64Data].ToString());
            blocks.Add(new Block(label, remaining[fields.Location].ToString(), data));
            remaining = remaining[fields.Location.End..];
        }

        return blocks;
    }
}
