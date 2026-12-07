using System.Security.Cryptography;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Downloads a reference-assembly package from nuget.org and returns its bytes only when they match the pinned SHA-512.
/// The body is read up to <paramref name="maxBytes"/>, so a hostile or broken server cannot exhaust memory.
/// </summary>
public sealed class VerifiedPackageDownload(HttpClient http, IReadOnlyDictionary<string, string> sha512ByMoniker, long maxBytes)
{
    public const string FeedUrl = "https://api.nuget.org/v3-flatcontainer/";

    /// <summary>The packages are about 20 MB; three times that leaves room without letting a download run unbounded.</summary>
    public const long DefaultMaxBytes = 64L * 1024 * 1024;

    public static VerifiedPackageDownload CreateDefault(HttpClient http) => new(http, ReferenceAssemblyPackageHashes.Sha512, DefaultMaxBytes);

    public async Task<byte[]> FetchAsync(NetFrameworkTarget target, CancellationToken cancellationToken)
    {
        var id = target.PackageId.ToLowerInvariant();
        var version = NetFrameworkTarget.PackageVersion;
        if (!sha512ByMoniker.TryGetValue(target.Moniker, out var pinned))
        {
            throw new InvalidDataException($"{target.PackageId} {version} has no pinned SHA-512.");
        }

        using var response = await http.GetAsync(new Uri($"{FeedUrl}{id}/{version}/{id}.{version}.nupkg"), HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > maxBytes)
        {
            throw TooLarge(target);
        }

        var package = await ReadAtMostAsync(response.Content, target, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(SHA512.HashData(package), Convert.FromBase64String(pinned)))
        {
            throw new InvalidDataException($"{target.PackageId} {version} does not match its pinned SHA-512.");
        }

        return package;
    }

    // The declared length can be absent or wrong, so the cap holds while reading too.
    private async Task<byte[]> ReadAtMostAsync(HttpContent content, NetFrameworkTarget target, CancellationToken cancellationToken)
    {
        await using var body = await content.ReadAsStreamAsync(cancellationToken);
        using var package = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(buffer, cancellationToken)) > 0)
        {
            if (package.Length + read > maxBytes)
            {
                throw TooLarge(target);
            }

            package.Write(buffer, 0, read);
        }

        return package.ToArray();
    }

    private InvalidDataException TooLarge(NetFrameworkTarget target) =>
        new($"{target.PackageId} {NetFrameworkTarget.PackageVersion} is larger than {maxBytes} bytes.");
}
