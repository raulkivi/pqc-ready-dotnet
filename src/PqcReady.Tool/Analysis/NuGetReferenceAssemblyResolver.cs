using System.IO.Compression;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Takes the <c>Microsoft.NETFramework.ReferenceAssemblies.&lt;tfm&gt;</c> package from the NuGet global packages folder,
/// else the installed .NET Framework targeting pack (Windows only), else the tool's cache, else downloads the package
/// from nuget.org into that cache after checking it against a pinned hash. The two package folders use NuGet's <c>&lt;id-lowercase&gt;/&lt;version&gt;/</c> layout.
/// The targeting pack comes second because on Windows the SDK uses it instead of restoring the package, so the global
/// packages folder is often empty there.
/// </summary>
/// <remarks>A null <paramref name="cacheFolder"/> means there is no per-user folder to cache in, so nothing is downloaded.</remarks>
public sealed class NuGetReferenceAssemblyResolver(string globalPackagesFolder, string programFilesX86Folder, string? cacheFolder, VerifiedPackageDownload download) : IReferenceAssemblyResolver
{
    private static readonly HttpClient SharedHttp = new();

    public static NuGetReferenceAssemblyResolver CreateDefault() =>
        new(DefaultGlobalPackagesFolder(), DefaultProgramFilesX86Folder(), DefaultCacheFolder(), VerifiedPackageDownload.CreateDefault(SharedHttp));

    public static string DefaultGlobalPackagesFolder() =>
        Environment.GetEnvironmentVariable("NUGET_PACKAGES") is { Length: > 0 } folder
            ? folder
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify), ".nuget", "packages");

    // Empty on Linux and macOS, which skips the targeting-pack step there.
    public static string DefaultProgramFilesX86Folder() =>
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

    public static string? DefaultCacheFolder() =>
        CacheFolderUnder(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create));

    // GetFolderPath returns "" when there is no per-user data folder. The shared temp directory is no substitute:
    // another user could plant reference assemblies there, so there is no cache at all.
    public static string? CacheFolderUnder(string localApplicationData) =>
        localApplicationData.Length == 0 ? null : Path.Combine(localApplicationData, "pqc-ready", "reference-assemblies");

    /// <summary>The reference assemblies already on this machine, or null when a download is needed.</summary>
    public string? FindInstalled(NetFrameworkTarget target)
    {
        string[] candidates =
        [
            AssemblyFolder(PackageFolder(globalPackagesFolder, target), target),
            TargetingPackFolder(target),
            cacheFolder is null ? string.Empty : AssemblyFolder(PackageFolder(cacheFolder, target), target),
        ];
        return candidates.FirstOrDefault(folder => folder.Length > 0 && Directory.Exists(folder));
    }

    public async Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken)
    {
        if (FindInstalled(target) is { } installed)
        {
            return installed;
        }

        if (cacheFolder is null)
        {
            throw new IOException("no per-user data folder to cache a download in");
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
        using var package = new MemoryStream(await download.FetchAsync(target, cancellationToken), writable: false);

        // Extracted beside the destination and moved in one step, so an interrupted download never looks like a cached package.
        var staging = $"{destination}.download-{Guid.NewGuid():N}";
        try
        {
            ZipFile.ExtractToDirectory(package, staging);
            if (!Directory.Exists(AssemblyFolder(staging, target)))
            {
                throw new InvalidDataException($"{target.PackageId} {NetFrameworkTarget.PackageVersion} has no build/.NETFramework/{target.FolderName} folder.");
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
