using System.IO.Compression;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Takes the <c>Microsoft.NETFramework.ReferenceAssemblies.&lt;tfm&gt;</c> package from the NuGet global packages folder,
/// else the installed .NET Framework targeting pack (Windows only), else the tool's cache, else downloads the package
/// from nuget.org into that cache. The two package folders use NuGet's <c>&lt;id-lowercase&gt;/&lt;version&gt;/</c> layout.
/// The targeting pack comes second because on Windows the SDK uses it instead of restoring the package, so the global
/// packages folder is often empty there.
/// </summary>
public sealed class NuGetReferenceAssemblyResolver(string globalPackagesFolder, string programFilesX86Folder, string cacheFolder, HttpClient http) : IReferenceAssemblyResolver
{
    public const string FeedUrl = "https://api.nuget.org/v3-flatcontainer/";

    private static readonly HttpClient SharedHttp = new();

    public static NuGetReferenceAssemblyResolver CreateDefault() => new(DefaultGlobalPackagesFolder(), DefaultProgramFilesX86Folder(), DefaultCacheFolder(), SharedHttp);

    public static string DefaultGlobalPackagesFolder() =>
        Environment.GetEnvironmentVariable("NUGET_PACKAGES") is { Length: > 0 } folder
            ? folder
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify), ".nuget", "packages");

    // Empty on Linux and macOS, which skips the targeting-pack step there.
    public static string DefaultProgramFilesX86Folder() =>
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

    // GetFolderPath returns "" for a folder that does not exist yet, which would put the cache in the working directory.
    public static string DefaultCacheFolder() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create) is { Length: > 0 } data
                ? data
                : Path.GetTempPath(),
            "pqc-ready",
            "reference-assemblies");

    /// <summary>The reference assemblies already on this machine, or null when a download is needed.</summary>
    public string? FindInstalled(NetFrameworkTarget target)
    {
        string[] candidates =
        [
            AssemblyFolder(PackageFolder(globalPackagesFolder, target), target),
            TargetingPackFolder(target),
            AssemblyFolder(PackageFolder(cacheFolder, target), target),
        ];
        return candidates.FirstOrDefault(folder => folder.Length > 0 && Directory.Exists(folder));
    }

    public async Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken)
    {
        if (FindInstalled(target) is { } installed)
        {
            return installed;
        }

        var destination = PackageFolder(cacheFolder, target);
        await DownloadAsync(target, destination, cancellationToken);
        return AssemblyFolder(destination, target);
    }

    private string TargetingPackFolder(NetFrameworkTarget target) =>
        programFilesX86Folder.Length == 0
            ? string.Empty
            : Path.Combine(programFilesX86Folder, "Reference Assemblies", "Microsoft", "Framework", ".NETFramework", target.FolderName);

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
