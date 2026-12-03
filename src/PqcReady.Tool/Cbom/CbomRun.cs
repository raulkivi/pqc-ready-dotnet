namespace PqcReady.Tool.Cbom;

/// <summary>Per-run values, passed in so the document is deterministic under test.</summary>
public sealed record CbomRun(DateTimeOffset Timestamp, Guid SerialNumber, string ToolName, string ToolVersion);
