namespace PqcReady.Core;

public static class Classifier
{
    /// <summary>
    /// Unknown algorithms yield nothing. A row classification yields one finding; a violated parameter rule yields one more.
    /// An algorithm without a row classification that meets its parameter rule is approved. A quantum-vulnerable one never is, whatever its size.
    /// </summary>
    public static IReadOnlyList<Finding> Classify(AlgorithmUse use)
    {
        var findings = new List<Finding>();
        var row = Catalog.Find(use.Algorithm);
        if (row is null)
        {
            return findings;
        }

        if (row is { Classification: { } classification, RuleId: { } ruleId })
        {
            findings.Add(new Finding(
                ruleId,
                classification,
                row.Algorithm,
                classification == Classification.QuantumVulnerable
                    ? Messages.QuantumVulnerable(row)
                    : Messages.PqcInventory(row.Algorithm),
                row.Citation));
        }

        if (!Catalog.ParameterRules.TryGetValue(row.Algorithm, out var rule))
        {
            return findings;
        }

        if (rule.IsViolatedBy(use))
        {
            findings.Add(new Finding(
                rule.RuleId,
                rule.WhenViolated,
                row.Algorithm,
                Messages.ForViolation(use, rule),
                rule.Citation));
        }
        else if (row.Classification is null && rule.IsMetBy(use))
        {
            findings.Add(new Finding(
                RuleIds.PQC022,
                Classification.CnsaApproved,
                row.Algorithm,
                Messages.CnsaApproved(use, rule),
                rule.Citation));
        }

        return findings;
    }
}
