namespace PqcReady.Core;

public static class Classifier
{
    /// <summary>
    /// Unknown algorithms yield nothing. A row classification yields one finding; a violated parameter rule yields one more.
    /// </summary>
    public static IReadOnlyList<Finding> Classify(AlgorithmUse use)
    {
        var findings = new List<Finding>();
        var row = Catalog.Find(use.Algorithm);
        if (row is null)
        {
            return findings;
        }

        if (row.Classification is { } classification)
        {
            findings.Add(new Finding(
                RuleIds.For(classification, row.Primitive, row.Algorithm),
                classification,
                row.Algorithm,
                classification == Classification.QuantumVulnerable
                    ? Messages.QuantumVulnerable(row.Algorithm)
                    : Messages.PqcInventory(row.Algorithm),
                row.Citation));
        }

        if (Catalog.ParameterRules.TryGetValue(row.Algorithm, out var rule) && rule.IsViolatedBy(use))
        {
            findings.Add(new Finding(
                RuleIds.For(rule.WhenViolated, row.Primitive, row.Algorithm, rule),
                rule.WhenViolated,
                row.Algorithm,
                Messages.ForViolation(use, rule),
                rule.Citation));
        }

        return findings;
    }
}
