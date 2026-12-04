using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>Finds the folder that holds a .NET Framework version's reference assemblies, with a <c>Facades</c> subfolder.</summary>
public interface IReferenceAssemblyResolver
{
    Task<string> ResolveAsync(NetFrameworkTarget target, CancellationToken cancellationToken);
}
