namespace PqcReady.Core;

/// <summary>Rule ids. Which rule reports what is catalog data: <see cref="AlgorithmRow.RuleId"/> and <see cref="ParameterRule.RuleId"/>.</summary>
public static class RuleIds
{
    public const string PQC001 = "PQC001";
    // Certificates: assigned by the analyzer and the tool, not by the classifier.
    public const string PQC002 = "PQC002";
    public const string PQC003 = "PQC003";
    public const string PQC004 = "PQC004";
    // Informational: no classification, so the classifier never assigns it; the analyzer reports it.
    public const string PQC005 = "PQC005";
    public const string PQC006 = "PQC006";
    public const string PQC007 = "PQC007";
    public const string PQC008 = "PQC008";
    public const string PQC010 = "PQC010";
    public const string PQC011 = "PQC011";
    public const string PQC012 = "PQC012";
    public const string PQC013 = "PQC013";
    public const string PQC014 = "PQC014";
    public const string PQC015 = "PQC015";
    public const string PQC020 = "PQC020";
    public const string PQC021 = "PQC021";
    public const string PQC022 = "PQC022";
    // Configuration: a user catalog file that is wrong. It says nothing about an algorithm.
    public const string PQC900 = "PQC900";
}
