namespace PqcReady.Core;

public sealed record Finding(string RuleId, Classification Classification, string Algorithm, string Message, Citation Citation);
