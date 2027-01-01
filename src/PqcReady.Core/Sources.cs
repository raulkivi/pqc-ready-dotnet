namespace PqcReady.Core;

public static class Sources
{
    public const string NistIr8547 = "NIST IR 8547 final (October 2026)";
    public const string NsaCsaPp264956 = "NSA CSA PP-26-4956, Immediate Actions to Push Toward Post-Quantum (2026-12-01)";
    public const string CnsaFaq22 = "NSA CNSA 2.0 FAQ v2.2 (October 2026)";
    public const string UsgFollowUpStatement = "USG Follow-Up Joint Statement on Post-Quantum Cryptography (2026-12-30)";

    /// <summary>The statement's urgency tier that a citation into it names; messages read it from there.</summary>
    public const string UsgMitigateImmediately = "Most vulnerable, mitigate immediately";
    public const string CnssPolicy15 = "CNSS Policy 15 (CNSA 1.0 and 2.0 tables)";

    /// <summary>Classical security strengths only (Table 2); never a classification.</summary>
    public const string Sp80057Part1 = "NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management";
}
