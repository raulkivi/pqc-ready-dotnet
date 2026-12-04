using System.IO.Compression;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Takes the <c>Microsoft.NETFramework.ReferenceAssemblies.&lt;tfm&gt;</c> package from the NuGet global packages folder,
/// else from the tool's cache, else downloads it from nuget.org into that cache. Both folders use NuGet's
/// <c>&lt;id-lowercase&gt;/&lt;version&gt;/</c> layout.
/// </summary>
public sealed class NuGetReferenceAssemblyResolver(string globalPackagesFolder, string cacheFolder, HttpClient http) : IReferenceAssemblyResolver
{
    public const string FeedUrl = "https://api.nuget.org/v3-flatcontainer/";

    private static readonly HttpClient SharedHttp = new();

    public static NuGetReferenceAssemblyResolver CreateDefault() => new(DefaultGlobalPackagesFolder(), DefaultCacheFolder(), SharedHttp);

    public static string DefaultGlobalPackagesFolder() =>
        Environment.GetEnvironmentVariable("NUGET_PACKAGES") is { Length: > 0 } folder
            ? folder
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify), ".nuget", "packages");

    // GetFolderPath returns "" for a folder that does not exist yet, which would put the cache in the working directory.
    public static string DefaultCacheFolder() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create) is { Length: > 0 } data
                ? data
                : Path.GetTempPath(),
            "pqc-ready",
            "reference-assemblies");

    public async Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken)
    {
        foreach (var root in new[] { globalPackagesFolder, cacheFolder })
        {
            var folder = AssemblyFolder(PackageFolder(root, target), target);
            if (Directory.Exists(folder))
            {
                return folder;
            }
        }

        var destination = PackageFolder(cacheFolder, target);
        await DownloadAsync(target, destination, cancellationToken);
        return AssemblyFolder(destination, target);
    }

    private static string PackageFolder(string root, NetFrameworkTarget target) =>
        Path.Combine(root, target.PackageId.ToLowerInvariant(), NetFrameworkTarget.PackageVersion);

    private static string AssemblyFolder(string packageFolder, NetFrameworkTarget target) =>
        Path.Combine(packageFolder, "build", ".NETFramework", target.FolderName);

    private async Task DownloadAsync(NetFrameworkTarget target, string destination, CancellationToken cancellationToken)
    {
        var id = target.PackageId.ToLowerInvariant();
        var version = NetFrameworkTarget.PackageVersion;
        using var response = await http.GetAsync(new Uri($"{FeedUrl}{id}/{version}/{id}.{version}.nupkg"), cancellationToken);
        response.EnsureSuccessStatusCode();
        using var package = new MemoryStream();
        await response.Content.CopyToAsync(package, cancellationToken);
        package.Position = 0;

        // Extracted beside the destination and moved in one step, so an interrupted download never looks like a cached package.
        var staging = $"{destination}.download-{Guid.NewGuid():N}";
        try
        {
            ZipFile.ExtractToDirectory(package, staging);
            if (!Directory.Exists(AssemblyFolder(staging, target)))
            {
                throw new InvalidDataException($"{target.PackageId} {version} has no build/.NETFramework/{target.FolderName} folder.");
            }

            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            try
            {
                Directory.Move(staging, destination);
            }
            catch (IOException) when (Directory.Exists(AssemblyFolder(destination, target)))
            {
                // Another scan cached the same package first.
            }
        }
        finally
        {
            if (Directory.Exists(staging))
            {
                Directory.Delete(staging, recursive: true);
            }
        }
    }
}
