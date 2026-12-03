using System.Reflection;
using CycloneDX;
using CycloneDX.Core.Models;
using CycloneDX.Models;
using Xunit;

namespace PqcReady.Cbom.Spike.Tests;

public class CycloneDxCoreTests
{
    private static string BuildAndSerialize()
    {
        var bom = new Bom
        {
            SpecVersion = SpecificationVersion.v1_7,
            Components =
            [
                new Component
                {
                    Type = Component.Classification.Cryptographic_Asset,
                    BomRef = "alg-rsa-2048",
                    Name = "RSA-2048",
                    CryptoProperties = new CryptoProperties
                    {
                        AssetType = AssetType.Algorithm,
                        AlgorithmProperties = new AlgorithmProperties
                        {
                            Primitive = Primitive.Signature,
                            ParameterSetIdentifier = "2048",
                            ClassicalSecurityLevel = 112,
                            NistQuantumSecurityLevel = 0,
                        },
                    },
                },
            ],
        };
        return CycloneDX.Json.Serializer.Serialize(bom);
    }

    [Fact]
    public void Serialized_17_bom_validates_against_17_schema()
    {
        var json = BuildAndSerialize();
        Assert.Contains("\"specVersion\": \"1.7\"", json);
        Assert.Contains("algorithmProperties", json);
        var result = SchemaFixture.Validate(SchemaFixture.Load("bom-1.7.schema.json"), json);
        Assert.True(result.IsValid, SchemaFixture.Errors(result) + "\n" + json);
    }

    [Fact]
    public void Library_lacks_algorithm_family_and_elliptic_curve()
    {
        // Documents the gap: no AlgorithmFamily / EllipticCurve member in CycloneDX.Core 12.1.2.
        var names = typeof(AlgorithmProperties).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name).ToList();
        Assert.DoesNotContain("AlgorithmFamily", names);
        Assert.DoesNotContain("EllipticCurve", names);
        Assert.Contains("Curve", names); // deprecated in 1.7
        var json = BuildAndSerialize();
        Assert.DoesNotContain("algorithmFamily", json);
        Assert.DoesNotContain("ellipticCurve", json);
    }
}
