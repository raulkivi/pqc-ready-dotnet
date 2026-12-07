using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>The names one library's name factories accept, each resolved to the classified algorithms it selects.</summary>
internal interface IAlgorithmNameTable
{
    /// <summary>
    /// The uses a constant name selects: one for most names, two for a signer name that also names its digest. Empty when the
    /// name is unknown or selects no classified algorithm.
    /// </summary>
    IReadOnlyList<AlgorithmUse> Find(string name);
}
