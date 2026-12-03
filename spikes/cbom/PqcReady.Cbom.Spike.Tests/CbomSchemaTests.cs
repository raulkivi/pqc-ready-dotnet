using Xunit;

namespace PqcReady.Cbom.Spike.Tests;

public class CbomSchemaTests
{
    [Fact]
    public void Cbom17_validates_against_17_schema()
    {
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.7.schema.json"),
            SchemaFixture.ReadFixture("legacy.cbom-1.7.json"));
        Assert.True(result.IsValid, SchemaFixture.Errors(result));
    }

    [Fact]
    public void Cbom16_validates_against_16_schema()
    {
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.6.schema.json"),
            SchemaFixture.ReadFixture("legacy.cbom-1.6.json"));
        Assert.True(result.IsValid, SchemaFixture.Errors(result));
    }

    [Fact]
    public void Cbom17_fails_against_16_schema()
    {
        // 1.6 sets additionalProperties:false on algorithmProperties, so algorithmFamily must be rejected.
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.6.schema.json"),
            SchemaFixture.ReadFixture("legacy.cbom-1.7.json"));
        Assert.False(result.IsValid);
    }

    [Fact]
    public void Cbom17_with_bogus_algorithm_family_fails()
    {
        var node = SchemaFixture.Mutate(SchemaFixture.ReadFixture("legacy.cbom-1.7.json"), n =>
            n["components"]![0]!["cryptoProperties"]!["algorithmProperties"]!["algorithmFamily"] = "NOT-A-FAMILY");
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.7.schema.json"), node.ToJsonString());
        Assert.False(result.IsValid);
    }

    [Fact]
    public void Cbom17_with_bogus_elliptic_curve_fails()
    {
        var node = SchemaFixture.Mutate(SchemaFixture.ReadFixture("legacy.cbom-1.7.json"), n =>
            n["components"]![1]!["cryptoProperties"]!["algorithmProperties"]!["ellipticCurve"] = "P-256");
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.7.schema.json"), node.ToJsonString());
        Assert.False(result.IsValid);
    }
}
