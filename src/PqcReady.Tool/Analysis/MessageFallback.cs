using System.Text.RegularExpressions;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Reads a finding from diagnostic text for analyzers that do not yet set <see cref="DiagnosticProperties"/>.
/// Delete this class once every analyzer sets them.
/// </summary>
public static partial class MessageFallback
{
    private static readonly Dictionary<string, Classification> ClassificationByRule = new(StringComparer.Ordinal)
    {
        [RuleIds.PQC001] = Classification.QuantumVulnerable,
        [RuleIds.PQC002] = Classification.QuantumVulnerable,
        [RuleIds.PQC003] = Classification.QuantumVulnerable,
        [RuleIds.PQC004] = Classification.LegacyTls,
        [RuleIds.PQC010] = Classification.NotCnsa1,
        [RuleIds.PQC011] = Classification.NotCnsa2,
        [RuleIds.PQC012] = Classification.NotCnsa1,
        [RuleIds.PQC013] = Classification.NotCnsa2,
        [RuleIds.PQC020] = Classification.PqcInventory,
        [RuleIds.PQC021] = Classification.PqcBelowCnsa2,
    };

    /// <summary>Null for an unknown rule id or text without an algorithm.</summary>
    public static (Finding Finding, AlgorithmUse Use)? Parse(string ruleId, string message)
    {
        if (!ClassificationByRule.TryGetValue(ruleId, out var classification))
        {
            return null;
        }

        var use = UseFrom(ruleId, message);
        if (use is null)
        {
            return null;
        }

        var citation = CatalogLookup.CitationFor(use.Algorithm, classification);
        return (new Finding(ruleId, classification, use.Algorithm, message, citation), use);
    }

    private static AlgorithmUse? UseFrom(string ruleId, string message)
    {
        if (LeadingQuoted().Match(message) is { Success: true } quoted)
        {
            return FromToken(quoted.Groups[1].Value);
        }

        // PQC002 names the key inside parentheses: "... key (RSA; ...".
        if (ruleId == RuleIds.PQC002 && Parenthesized().Match(message) is { Success: true } key)
        {
            return FromToken(key.Groups[1].Value);
        }

        // PQC004 starts with the protocol label: "TLS 1.2 is below TLS 1.3".
        if (ruleId == RuleIds.PQC004 && LeadingProtocol().Match(message) is { Success: true } protocol)
        {
            var version = protocol.Groups[1].Value == "TLS" ? protocol.Groups[2].Value : protocol.Value;
            return new AlgorithmUse("TLS", ProtocolVersion: version);
        }

        return null;
    }

    // PQC021 quotes the parameter set ("ML-KEM-512"), not the catalog name.
    private static AlgorithmUse FromToken(string token)
    {
        if (Catalog.Find(token) is { } row)
        {
            return new AlgorithmUse(row.Algorithm);
        }

        var prefix = Catalog.Algorithms
            .Where(r => token.StartsWith(r.Algorithm + "-", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(r => r.Algorithm.Length)
            .FirstOrDefault();
        return prefix is null ? new AlgorithmUse(token) : new AlgorithmUse(prefix.Algorithm, ParameterSet: token);
    }

    [GeneratedRegex("^'([^']+)'")]
    private static partial Regex LeadingQuoted();

    [GeneratedRegex(@"\(([^;()]+);")]
    private static partial Regex Parenthesized();

    [GeneratedRegex(@"^(TLS|SSL) (\d+\.\d+)")]
    private static partial Regex LeadingProtocol();
}
