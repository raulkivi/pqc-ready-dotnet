using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>
/// The net48 reference assemblies already on the machine: the global packages folder after <c>dotnet restore</c>,
/// the installed targeting pack on Windows, or the tool cache.
/// </summary>
internal sealed class ReferencePack : IReferenceAssemblyResolver
{
    public static ReferencePack Net48 { get; } = new();

    public static string Folder => Find()
        ?? throw new InvalidOperationException(
            "Run dotnet restore PqcReady.sln first: the net48 reference assemblies are in neither the NuGet global packages folder, the installed targeting pack nor the tool cache.");

    public Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken) => Task.FromResult(Folder);

    // The real resolver's lookup chain without its download step, so no test needs the network.
    private static string? Find() => NuGetReferenceAssemblyResolver.CreateDefault().FindInstalled(NetFrameworkTarget.Default);
}
