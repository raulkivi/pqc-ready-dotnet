using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>
/// The net48 reference assemblies that <c>dotnet restore</c> of samples/NetFramework put in the global packages folder,
/// so no test downloads anything.
/// </summary>
internal sealed class ReferencePack : IReferenceAssemblyResolver
{
    public static ReferencePack Net48 { get; } = new();

    public static string Folder => Path.Combine(
        NuGetReferenceAssemblyResolver.DefaultGlobalPackagesFolder(),
        NetFrameworkTarget.Default.PackageId.ToLowerInvariant(),
        NetFrameworkTarget.PackageVersion,
        "build",
        ".NETFramework",
        NetFrameworkTarget.Default.FolderName);

    public Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken) =>
        Directory.Exists(Folder)
            ? Task.FromResult(Folder)
            : throw new InvalidOperationException($"Run dotnet restore PqcReady.sln first: {Folder} is missing.");
}
