namespace PqcReady.Tool.Model;

public sealed record CatalogOptions(
    string? Algorithm = null,
    int? KeySizeBits = null,
    string? Curve = null,
    int? HashOutputBits = null,
    string? ParameterSet = null,
    string? ProtocolVersion = null,
    CatalogFormat Format = CatalogFormat.Text);
