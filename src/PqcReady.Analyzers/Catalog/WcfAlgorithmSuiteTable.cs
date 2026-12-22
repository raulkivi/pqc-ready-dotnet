using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>The static properties of <c>SecurityAlgorithmSuite</c> by name. The suites live in Core because the config scanner reads them too.</summary>
internal sealed class WcfAlgorithmSuiteTable : IAlgorithmNameTable
{
    internal static readonly WcfAlgorithmSuiteTable Instance = new();

    private WcfAlgorithmSuiteTable()
    {
    }

    public IReadOnlyList<AlgorithmUse> Find(string name) => WcfAlgorithmSuites.Find(name)?.Uses ?? Array.Empty<AlgorithmUse>();
}
