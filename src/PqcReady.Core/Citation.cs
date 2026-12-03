namespace PqcReady.Core;

/// <summary>Points at the source table row a classification comes from. Document is one of <see cref="Sources"/>.</summary>
public sealed record Citation(string Document, string Table, string Row);
