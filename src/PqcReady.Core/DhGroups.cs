namespace PqcReady.Core;

/// <summary>
/// The deprecated Diffie-Hellman groups as data, shared by the analyzers and the key file scanner. The primes are those of
/// RFC 5114 sections 2.1 to 2.3 (https://www.rfc-editor.org/rfc/rfc5114.txt); the numbers are the IKE group numbers.
/// </summary>
public static class DhGroups
{
    private static readonly DhGroupRow[] Rows =
    {
        // Section 2.1: 1024-bit prime, 160-bit prime-order subgroup.
        new(
            "DH-Group-22",
            "B10B8F96 A080E01D DE92DE5E AE5D54EC 52C99FBC FB06A3C6 9A6A9DCA 52D23B61 "
            + "6073E286 75A23D18 9838EF1E 2EE652C0 13ECB4AE A9061123 24975C3C D49B83BF "
            + "ACCBDD7D 90C4BD70 98488E9C 219A7372 4EFFD6FA E5644738 FAA31A4F F55BCCC0 "
            + "A151AF5F 0DC8B4BD 45BF37DF 365C1A65 E68CFDA7 6D4DA708 DF1FB2BC 2E4A4371"),
        // Section 2.2: 2048-bit prime, 224-bit prime-order subgroup.
        new(
            "DH-Group-23",
            "AD107E1E 9123A9D0 D660FAA7 9559C51F A20D64E5 683B9FD1 B54B1597 B61D0A75 "
            + "E6FA141D F95A56DB AF9A3C40 7BA1DF15 EB3D688A 309C180E 1DE6B85A 1274A0A6 "
            + "6D3F8152 AD6AC212 9037C9ED EFDA4DF8 D91E8FEF 55B7394B 7AD5B7D0 B6C12207 "
            + "C9F98D11 ED34DBF6 C6BA0B2C 8BBC27BE 6A00E0A0 B9C49708 B3BF8A31 70918836 "
            + "81286130 BC8985DB 1602E714 415D9330 278273C7 DE31EFDC 7310F712 1FD5A074 "
            + "15987D9A DC0A486D CDF93ACC 44328387 315D75E1 98C641A4 80CD86A1 B9E587E8 "
            + "BE60E69C C928B2B9 C52172E4 13042E9B 23F10B0E 16E79763 C9B53DCF 4BA80A29 "
            + "E3FB73C1 6B8E75B9 7EF363E2 FFA31F71 CF9DE538 4E71B81C 0AC4DFFE 0C10E64F"),
        // Section 2.3: 2048-bit prime, 256-bit prime-order subgroup.
        new(
            "DH-Group-24",
            "87A8E61D B4B6663C FFBBD19C 65195999 8CEEF608 660DD0F2 5D2CEED4 435E3B00 "
            + "E00DF8F1 D61957D4 FAF7DF45 61B2AA30 16C3D911 34096FAA 3BF4296D 830E9A7C "
            + "209E0C64 97517ABD 5A8A9D30 6BCF67ED 91F9E672 5B4758C0 22E0B1EF 4275BF7B "
            + "6C5BFC11 D45F9088 B941F54E B1E59BB8 BC39A0BF 12307F5C 4FDB70C5 81B23F76 "
            + "B63ACAE1 CAA6B790 2D525267 35488A0E F13C6D9A 51BFA4AB 3AD83477 96524D8E "
            + "F6A167B5 A41825D9 67E144E5 14056425 1CCACB83 E6B486F6 B3CA3F79 71506026 "
            + "C0B857F6 89962856 DED4010A BD0BE621 C3A3960A 54E710C3 75F26375 D7014103 "
            + "A4B54330 C198AF12 6116D227 6E11715F 693877FA D7EF09CA DB094AE9 1E1A1597"),
    };

    private static readonly Dictionary<string, DhGroupRow> ByPrime =
        Rows.ToDictionary(row => Normalize(row.Prime), StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<DhGroupRow> All { get; } = Rows;

    /// <summary>The group with this hexadecimal prime; case, white space and leading zeros do not count. Null for any other prime.</summary>
    public static DhGroupRow? FindByPrime(string hex) => ByPrime.TryGetValue(Normalize(hex), out var row) ? row : null;

    // DER puts a zero byte before a prime whose top bit is set.
    private static string Normalize(string hex) => string.Concat(hex.Where(c => !char.IsWhiteSpace(c))).TrimStart('0');
}
