namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Key sizes that a parameterless key creation gets when the code never sets one.
/// Sources: learn.microsoft.com for <c>RSACng()</c> and <c>RSAOpenSsl()</c> ("a random 2048-bit key pair") and
/// <c>RSACryptoServiceProvider()</c> ("a 1024-bit ephemeral key"); <c>RSA.Create()</c> returns <c>RSABCrypt</c> on
/// Windows and <c>RSAOpenSsl</c> on Linux, both 2048 (dotnet/runtime <c>RSA.Create.*.cs</c>).
/// <c>DSA.Create()</c> has no documented default, so DSA has no row.
/// </summary>
internal static class KeySizeDefaults
{
    private static readonly Dictionary<string, int> BitsByType = new()
    {
        ["System.Security.Cryptography.RSA"] = 2048,
        ["System.Security.Cryptography.RSACng"] = 2048,
        ["System.Security.Cryptography.RSAOpenSsl"] = 2048,
        ["System.Security.Cryptography.RSACryptoServiceProvider"] = 1024,
    };

    internal static int? Of(string typeMetadataName) => BitsByType.TryGetValue(typeMetadataName, out var bits) ? bits : null;
}
