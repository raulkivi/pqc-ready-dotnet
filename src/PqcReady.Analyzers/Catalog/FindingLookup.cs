using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

internal static class FindingLookup
{
    /// <summary>The classifier's finding for <paramref name="ruleId"/>, or null when the use does not violate it.</summary>
    internal static Finding? For(AlgorithmUse use, string ruleId) =>
        Classifier.Classify(use).FirstOrDefault(f => f.RuleId == ruleId);
}
