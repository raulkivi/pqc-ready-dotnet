using System.Globalization;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

public sealed record Table(string Title, IReadOnlyList<string> Headers, IReadOnlyList<IReadOnlyList<string>> Rows);

/// <summary>The summary content shared by the Markdown and console reports, so both always agree.</summary>
public static class SummaryTables
{
    public const string Limits =
        "Static analysis sees the algorithms the code constructs and the certificate and key files in the repository. " +
        "It does not see runtime configuration, protocol negotiation, native libraries, or certificates deployed outside the repository.";

    public static IReadOnlyList<Table> Classifications(IReadOnlyList<LocatedFinding> findings) =>
        ClassificationNames.InReportOrder
            .Select(classification => (classification, rows: Rows(findings.Where(f => f.Classification == classification && !IsRuntimeName(f)))))
            .Where(table => table.rows.Count > 0)
            .Select(table => new Table(
                ClassificationNames.Title(table.classification),
                ["Rule", "Algorithm", "Parameter", "Count", "First location"],
                table.rows))
            .ToList();

    public static Table Coverage(ScanCoverage coverage)
    {
        // A directory scanned from sources has one entry per language under the same path.
        var shared = coverage.Projects.GroupBy(p => p.Path, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        return new(
            "Coverage",
            ["Project", "Status", "Source files", "Unresolved references", "Note"],
            coverage.Projects
                .Select(p => (IReadOnlyList<string>)
                [
                    shared.Contains(p.Path) ? $"{p.Path} ({p.Language})" : p.Path,
                    p.Status.ToString().ToLowerInvariant(),
                    p.SourceFiles.ToString(CultureInfo.InvariantCulture),
                    p.UnresolvedReferences.ToString(CultureInfo.InvariantCulture),
                    p.Note ?? string.Empty,
                ])
                .ToList());
    }

    /// <summary>The one-line console form of <see cref="Coverage"/>.</summary>
    public static string CoverageLine(ScanCoverage coverage) =>
        $"Coverage: {Plural.Count(coverage.Analyzed, "project")} analyzed, {coverage.Failed} failed, {coverage.Skipped} skipped, " +
        $"{Plural.Count(coverage.UnresolvedReferences, "unresolved reference")}";

    /// <summary>PQC005 names no algorithm, so it is listed by place instead of grouped by algorithm.</summary>
    public static bool IsRuntimeName(LocatedFinding finding) => finding.RuleId == RuleIds.PQC005;

    public static Table RuntimeNames(IReadOnlyList<LocatedFinding> findings) =>
        new(
            "Algorithms chosen at run time",
            ["File", "Line"],
            findings
                .Where(IsRuntimeName)
                .OrderBy(f => f.Location.Path, StringComparer.Ordinal)
                .ThenBy(f => f.Location.Line)
                .Select(f => (IReadOnlyList<string>)
                [
                    f.Location.Path,
                    f.Location.Line?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                ])
                .ToList());

    /// <summary>Listed by place, because the algorithm comes from the user's entry and not from the called library.</summary>
    public static Table UserCatalog(IReadOnlyList<LocatedFinding> findings) =>
        new(
            "Found through your catalog",
            ["Rule", "Algorithm", "File", "Line"],
            findings
                .Where(f => f.IsFromUserCatalog)
                .OrderBy(f => f.Location.Path, StringComparer.Ordinal)
                .ThenBy(f => f.Location.Line)
                .ThenBy(f => f.RuleId, StringComparer.Ordinal)
                .Select(f => (IReadOnlyList<string>)
                [
                    f.RuleId,
                    AlgorithmNames.Name(f.Use),
                    f.Location.Path,
                    f.Location.Line?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                ])
                .ToList());

    public static Table Certificates(IReadOnlyList<CertificateRecord> certificates, IReadOnlyList<LocatedFinding> findings) =>
        new(
            "Certificates",
            ["File", "Subject", "Key", "Signature", "Not after", "Rules"],
            certificates
                .OrderBy(c => c.Location.Path, StringComparer.Ordinal)
                .Select(c => (IReadOnlyList<string>)
                [
                    c.Location.Path,
                    c.Subject ?? string.Empty,
                    c.PublicKey is { } key ? AlgorithmNames.Name(key) : string.Empty,
                    c.Signature?.Name ?? string.Empty,
                    c.NotAfter?.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? string.Empty,
                    c.Problem ?? RulesOf(findings, c),
                ])
                .ToList());

    public static Table Keys(IReadOnlyList<KeyRecord> keys, IReadOnlyList<LocatedFinding> findings) =>
        new(
            "Key files",
            ["File", "Kind", "Algorithm", "Rules"],
            keys
                .OrderBy(k => k.Location.Path, StringComparer.Ordinal)
                .Select(k => (IReadOnlyList<string>)
                [
                    k.Location.Path,
                    KindName(k.Kind),
                    k.Use is { } use ? AlgorithmNames.Name(use) : string.Empty,
                    k.Problem ?? RulesAt(findings, k.Location, FindingOrigin.Key),
                ])
                .ToList());

    private static string KindName(KeyKind kind) => kind switch
    {
        KeyKind.PrivateKey => "private",
        KeyKind.PublicKey => "public",
        _ => "parameters",
    };

    private static List<IReadOnlyList<string>> Rows(IEnumerable<LocatedFinding> findings) =>
        findings
            .GroupBy(f => (f.RuleId, f.Use.Algorithm, Parameter: AlgorithmNames.Parameter(f.Use)))
            .OrderBy(g => g.Key.RuleId, StringComparer.Ordinal)
            .ThenBy(g => g.Key.Algorithm, StringComparer.Ordinal)
            .ThenBy(g => g.Key.Parameter, StringComparer.Ordinal)
            .Select(g => (IReadOnlyList<string>)
            [
                g.Key.RuleId,
                g.Key.Algorithm,
                g.Key.Parameter,
                g.Count().ToString(CultureInfo.InvariantCulture),
                g.Select(f => f.Location)
                    .OrderBy(l => l.Path, StringComparer.Ordinal)
                    .ThenBy(l => l.Line)
                    .First()
                    .ToString(),
            ])
            .ToList();

    /// <summary>A bundle or signed file holds several certificates at one location, so a row takes only the findings of its own key and signature hash.</summary>
    private static string RulesOf(IReadOnlyList<LocatedFinding> findings, CertificateRecord certificate) =>
        string.Join(", ", findings
            .Where(f => f.Origin == FindingOrigin.Certificate
                && f.Location == certificate.Location
                && (f.Use == certificate.PublicKey || f.Use == certificate.Signature?.HashUse))
            .Select(f => f.RuleId)
            .Distinct()
            .Order(StringComparer.Ordinal));

    private static string RulesAt(IReadOnlyList<LocatedFinding> findings, FindingLocation location, FindingOrigin origin) =>
        string.Join(", ", findings
            .Where(f => f.Origin == origin && f.Location == location)
            .Select(f => f.RuleId)
            .Distinct()
            .Order(StringComparer.Ordinal));
}
