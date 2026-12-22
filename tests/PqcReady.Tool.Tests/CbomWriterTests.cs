using PqcReady.Core;
using System.Text.Json.Nodes;
using PqcReady.Tool.Cbom;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class CbomWriterTests
{
    private static string Json(CbomVersion version) =>
        CbomWriter.Serialize(CbomWriter.Build(SampleScan.Create(), SampleScan.Run, version));

    private static JsonNode Component(string json, string bomRef) =>
        JsonNode.Parse(json)!["components"]!.AsArray().Single(c => (string?)c!["bom-ref"] == bomRef)!;

    [Fact]
    public void Cbom17_is_valid_against_the_17_schema()
    {
        var result = SchemaValidator.Validate("bom-1.7.schema.json", Json(CbomVersion.V1_7));
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Fact]
    public void Cbom16_is_valid_against_the_16_schema()
    {
        var result = SchemaValidator.Validate("bom-1.6.schema.json", Json(CbomVersion.V1_6));
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Fact]
    public void Cbom17_is_rejected_by_the_16_schema_so_the_filter_is_needed()
    {
        Assert.False(SchemaValidator.Validate("bom-1.6.schema.json", Json(CbomVersion.V1_7)).IsValid);
    }

    [Fact]
    public void Header_carries_spec_serial_tool_and_application()
    {
        var root = JsonNode.Parse(Json(CbomVersion.V1_7))!;
        Assert.Equal("CycloneDX", (string?)root["bomFormat"]);
        Assert.Equal("1.7", (string?)root["specVersion"]);
        Assert.Equal("urn:uuid:3f2c8a6e-0000-4000-8000-000000000001", (string?)root["serialNumber"]);
        Assert.Equal(1, (int?)root["version"]);
        Assert.Equal("2026-12-03T12:00:00Z", (string?)root["metadata"]!["timestamp"]);
        Assert.Equal("pqc-ready", (string?)root["metadata"]!["tools"]!["components"]![0]!["name"]);
        Assert.Equal("0.1.0-test", (string?)root["metadata"]!["tools"]!["components"]![0]!["version"]);
        Assert.Equal("application", (string?)root["metadata"]!["component"]!["type"]);
        Assert.Equal("App", (string?)root["metadata"]!["component"]!["name"]);
    }

    [Fact]
    public void One_component_per_distinct_algorithm_and_parameter_with_deterministic_refs()
    {
        var refs = JsonNode.Parse(Json(CbomVersion.V1_7))!["components"]!.AsArray().Select(c => (string)c!["bom-ref"]!).ToList();
        Assert.Equal(refs.Distinct().Count(), refs.Count);
        Assert.Equal(
            [
                "algorithm:AES-128", "algorithm:ECDSA-P-256", "algorithm:ECDSA-P-384", "algorithm:ML-DSA-87", "algorithm:ML-KEM-512",
                "algorithm:RSA-2048", "algorithm:SHA-256", "algorithm:SHA-384", "algorithm:SHA256withRSA", "algorithm:SHA384withECDSA",
                "certificate:certs/locked.pfx", "certificate:sha256:" + new string('a', 64), "certificate:sha256:" + new string('b', 64),
                "key:certs/client.pfx", "key:keys/encrypted.pem", "key:keys/legacy.key", "key:keys/signer.pub",
                "protocol:TLS-1.2",
            ],
            refs);
    }

    [Fact]
    public void Rsa_component_has_no_family_but_has_levels_and_occurrences()
    {
        var rsa = Component(Json(CbomVersion.V1_7), "algorithm:RSA-2048");
        var algorithm = rsa["cryptoProperties"]!["algorithmProperties"]!;
        Assert.Equal("algorithm", (string?)rsa["cryptoProperties"]!["assetType"]);
        Assert.Equal("signature", (string?)algorithm["primitive"]);
        Assert.Null(algorithm["algorithmFamily"]);
        Assert.Equal("2048", (string?)algorithm["parameterSetIdentifier"]);
        Assert.Equal(112, (int?)algorithm["classicalSecurityLevel"]);
        Assert.Equal(0, (int?)algorithm["nistQuantumSecurityLevel"]);

        var occurrences = rsa["evidence"]!["occurrences"]!.AsArray().Select(o => $"{o!["location"]}:{o["line"]}").ToList();
        Assert.Equal(["certs/server.pem:", "keys/legacy.key:", "src/App/Other.cs:4", "src/App/Program.cs:12"], occurrences);

    }

    [Fact]
    public void Each_finding_is_one_indexed_property_group_in_rule_order()
    {
        var rsa = Component(Json(CbomVersion.V1_7), "algorithm:RSA-2048");
        var properties = rsa["properties"]!.AsArray().Select(p => $"{p!["name"]}={p["value"]}").ToList();
        Assert.Equal(
            [
                "pqc:finding.1.ruleId=PQC001",
                "pqc:finding.1.classification=quantum-vulnerable",
                "pqc:finding.1.citation=NIST IR 8547 final (October 2026), Table 2, RSA",
                "pqc:finding.1.deprecatedAfter=2030",
                "pqc:finding.1.disallowedAfter=2035",
                "pqc:finding.2.ruleId=PQC002",
                "pqc:finding.2.classification=quantum-vulnerable",
                "pqc:finding.2.citation=NIST IR 8547 final (October 2026), Table 2, RSA",
                "pqc:finding.2.deprecatedAfter=2030",
                "pqc:finding.2.disallowedAfter=2035",
                "pqc:finding.3.ruleId=PQC010",
                "pqc:finding.3.classification=not-cnsa1",
                "pqc:finding.3.citation=CNSS Policy 15 (CNSA 1.0 and 2.0 tables), CNSA 1.0, RSA 3072",
                "pqc:finding.3.deprecatedAfter=2030",
                "pqc:finding.3.disallowedAfter=2035",
            ],
            properties);
    }

    [Fact]
    public void A_single_finding_is_still_indexed_and_has_no_dates_when_the_row_has_none()
    {
        var sha = Component(Json(CbomVersion.V1_7), "algorithm:SHA-256");
        var properties = sha["properties"]!.AsArray().Select(p => $"{p!["name"]}={p["value"]}").ToList();
        Assert.Equal(
            [
                "pqc:finding.1.ruleId=PQC011",
                "pqc:finding.1.classification=not-cnsa1",
                "pqc:finding.1.citation=CNSS Policy 15 (CNSA 1.0 and 2.0 tables), CNSA 1.0, SHA-384",
            ],
            properties);
    }

    [Fact]
    public void Rsa_certificate_signature_keeps_the_family_its_oid_names()
    {
        var signature = Component(Json(CbomVersion.V1_7), "algorithm:SHA256withRSA")["cryptoProperties"]!["algorithmProperties"]!;
        Assert.Equal("RSASSA-PKCS1", (string?)signature["algorithmFamily"]);
    }

    [Theory]
    [InlineData("algorithm:ECDSA-P-256", "nist/P-256", 128)]
    [InlineData("algorithm:ECDSA-P-384", "nist/P-384", 192)]
    public void Curves_use_the_17_registry_values(string bomRef, string registryValue, int classicalLevel)
    {
        var algorithm = Component(Json(CbomVersion.V1_7), bomRef)["cryptoProperties"]!["algorithmProperties"]!;
        Assert.Equal(registryValue, (string?)algorithm["ellipticCurve"]);
        Assert.Equal("ECDSA", (string?)algorithm["algorithmFamily"]);
        Assert.Null(algorithm["curve"]);
        Assert.Equal(classicalLevel, (int?)algorithm["classicalSecurityLevel"]);
    }

    [Fact]
    public void Primitives_map_to_valid_17_enum_values()
    {
        var json = Json(CbomVersion.V1_7);
        string Primitive(string bomRef) => (string)Component(json, bomRef)["cryptoProperties"]!["algorithmProperties"]!["primitive"]!;
        Assert.Equal("kem", Primitive("algorithm:ML-KEM-512"));
        Assert.Equal("hash", Primitive("algorithm:SHA-256"));
        Assert.Equal("block-cipher", Primitive("algorithm:AES-128"));
        Assert.Equal("signature", Primitive("algorithm:ML-DSA-87"));
    }

    [Fact]
    public void Pqc_parameter_sets_carry_their_fips_category()
    {
        var json = Json(CbomVersion.V1_7);
        Assert.Equal(1, (int?)Component(json, "algorithm:ML-KEM-512")["cryptoProperties"]!["algorithmProperties"]!["nistQuantumSecurityLevel"]);
        Assert.Equal(5, (int?)Component(json, "algorithm:ML-DSA-87")["cryptoProperties"]!["algorithmProperties"]!["nistQuantumSecurityLevel"]);
    }

    [Fact]
    public void Tls_is_a_protocol_component()
    {
        var tls = Component(Json(CbomVersion.V1_7), "protocol:TLS-1.2")["cryptoProperties"]!;
        Assert.Equal("protocol", (string?)tls["assetType"]);
        Assert.Equal("tls", (string?)tls["protocolProperties"]!["type"]);
        Assert.Equal("1.2", (string?)tls["protocolProperties"]!["version"]);
    }

    [Fact]
    public void Certificate_points_at_its_algorithms_and_has_a_fingerprint()
    {
        var certificate = Component(Json(CbomVersion.V1_7), "certificate:sha256:" + new string('a', 64));
        var properties = certificate["cryptoProperties"]!["certificateProperties"]!;
        Assert.Equal("server.test", (string?)certificate["name"]);
        Assert.Equal("CN=server.test", (string?)properties["subjectName"]);
        Assert.Equal("2027-01-01T00:00:00Z", (string?)properties["notValidAfter"]);
        Assert.Equal("X.509", (string?)properties["certificateFormat"]);
        Assert.Equal(
            ["algorithm:RSA-2048", "algorithm:SHA256withRSA"],
            properties["relatedCryptographicAssets"]!.AsArray().Select(a => (string)a!["ref"]!));
        Assert.Equal("SHA-256", (string?)properties["fingerprint"]!["alg"]);
        Assert.Contains(certificate["properties"]!.AsArray(), p => (string?)p!["name"] == "pqc:finding.1.ruleId" && (string?)p["value"] == "PQC002");
        Assert.Contains(certificate["properties"]!.AsArray(), p => (string?)p!["value"] == "PQC011");
    }

    [Fact]
    public void A_component_carries_only_findings_of_its_own_origin_at_a_shared_location()
    {
        var rsa = SampleScan.Rsa2048;
        var location = new FindingLocation("bundle/server.pem");
        LocatedFinding Finding(string ruleId, FindingOrigin origin) =>
            new(Classifier.Classify(rsa)[0] with { RuleId = ruleId }, rsa, FindingSeverity.Warning, location, origin);
        var certificate = new CertificateRecord(
            location, "PEM", "CN=server.test", "CN=server.test", null, null, new string('b', 64), rsa,
            new SignatureAlgorithm("SHA256withRSA", new AlgorithmUse("RSA", HashOutputBits: 256)));
        var result = new ScanResult(
            "App",
            [Finding(RuleIds.PQC002, FindingOrigin.Certificate), Finding(RuleIds.PQC001, FindingOrigin.Key), Finding(RuleIds.PQC001, FindingOrigin.Config)],
            [certificate],
            [new KeyRecord(location, KeyKind.PrivateKey, "PEM", rsa)],
            [],
            ScanCoverage.Empty);

        var json = CbomWriter.Serialize(CbomWriter.Build(result, SampleScan.Run, CbomVersion.V1_7));

        string[] RuleIdsOf(string bomRef) => Component(json, bomRef)["properties"]!.AsArray()
            .Where(p => ((string)p!["name"]!).EndsWith(".ruleId", StringComparison.Ordinal))
            .Select(p => (string)p!["value"]!)
            .ToArray();
        Assert.Equal(["PQC002"], RuleIdsOf("certificate:sha256:" + new string('b', 64)));
        Assert.Equal(["PQC001"], RuleIdsOf("key:bundle/server.pem"));
    }

    [Fact]
    public void Key_files_never_carry_a_value()
    {
        var json = Json(CbomVersion.V1_7);
        var key = Component(json, "key:keys/legacy.key")["cryptoProperties"]!;
        Assert.Equal("related-crypto-material", (string?)key["assetType"]);
        Assert.Equal("private-key", (string?)key["relatedCryptoMaterialProperties"]!["type"]);
        Assert.Equal("algorithm:RSA-2048", (string?)key["relatedCryptoMaterialProperties"]!["relatedCryptographicAssets"]![0]!["ref"]);
        Assert.Equal("PEM", (string?)key["relatedCryptoMaterialProperties"]!["format"]);
        Assert.All(
            JsonNode.Parse(json)!["components"]!.AsArray().Where(c => ((string)c!["bom-ref"]!).StartsWith("key:", StringComparison.Ordinal)),
            c => Assert.Null(c!["cryptoProperties"]!["relatedCryptoMaterialProperties"]!["value"]));
        Assert.Equal("PKCS12", (string?)Component(json, "key:certs/client.pfx")["cryptoProperties"]!["relatedCryptoMaterialProperties"]!["format"]);
    }

    [Fact]
    public void Unreadable_material_is_listed_with_its_status()
    {
        var locked = Component(Json(CbomVersion.V1_7), "key:keys/encrypted.pem");
        Assert.Contains(locked["properties"]!.AsArray(), p => (string?)p!["name"] == "pqc:status" && (string?)p["value"] == "password-protected");
    }

    [Fact]
    public void Cbom16_has_no_17_only_fields_and_keeps_the_curve_name()
    {
        var json = Json(CbomVersion.V1_6);
        Assert.Equal("1.6", (string?)JsonNode.Parse(json)!["specVersion"]);
        Assert.DoesNotContain("algorithmFamily", json, StringComparison.Ordinal);
        Assert.DoesNotContain("ellipticCurve", json, StringComparison.Ordinal);
        Assert.DoesNotContain("fingerprint", json, StringComparison.Ordinal);
        Assert.DoesNotContain("relatedCryptographicAssets", json, StringComparison.Ordinal);
        Assert.Equal("P-256", (string?)Component(json, "algorithm:ECDSA-P-256")["cryptoProperties"]!["algorithmProperties"]!["curve"]);
    }

    [Fact]
    public void Cbom17_has_none_of_the_deprecated_refs()
    {
        var json = Json(CbomVersion.V1_7);
        Assert.DoesNotContain("signatureAlgorithmRef", json, StringComparison.Ordinal);
        Assert.DoesNotContain("subjectPublicKeyRef", json, StringComparison.Ordinal);
        Assert.DoesNotContain("algorithmRef", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Cbom16_keeps_the_refs_it_has_no_replacement_for()
    {
        var json = Json(CbomVersion.V1_6);
        var certificate = Component(json, "certificate:sha256:" + new string('a', 64))["cryptoProperties"]!["certificateProperties"]!;
        Assert.Equal("algorithm:SHA256withRSA", (string?)certificate["signatureAlgorithmRef"]);
        Assert.Equal("algorithm:RSA-2048", (string?)certificate["subjectPublicKeyRef"]);
        var key = Component(json, "key:keys/legacy.key")["cryptoProperties"]!["relatedCryptoMaterialProperties"]!;
        Assert.Equal("algorithm:RSA-2048", (string?)key["algorithmRef"]);
    }

    [Fact]
    public void Empty_scan_is_still_a_valid_cbom()
    {
        var empty = new ScanResult("Empty", [], [], [], [], ScanCoverage.Empty);
        var json = CbomWriter.Serialize(CbomWriter.Build(empty, SampleScan.Run, CbomVersion.V1_7));
        var result = SchemaValidator.Validate("bom-1.7.schema.json", json);
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Theory]
    [InlineData(CbomVersion.V1_7, "bom-1.7.schema.json")]
    [InlineData(CbomVersion.V1_6, "bom-1.6.schema.json")]
    public void Coverage_is_written_as_metadata_properties_and_stays_schema_valid(CbomVersion version, string schema)
    {
        var scan = SampleScan.Create() with { Coverage = MarkdownSummaryTests.PartialCoverage() };
        var json = CbomWriter.Serialize(CbomWriter.Build(scan, SampleScan.Run, version));

        var properties = JsonNode.Parse(json)!["metadata"]!["properties"]!.AsArray()
            .ToDictionary(p => (string)p!["name"]!, p => (string)p!["value"]!);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["pqc-ready:coverage:projectsAnalyzed"] = "1",
                ["pqc-ready:coverage:projectsFailed"] = "0",
                ["pqc-ready:coverage:projectsSkipped"] = "1",
                ["pqc-ready:coverage:sourceFiles"] = "4",
                ["pqc-ready:coverage:unresolvedReferences"] = "2",
                ["pqc-ready:coverage:partial"] = "true",
            },
            properties);
        var result = SchemaValidator.Validate(schema, json);
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Fact]
    public void A_complete_scan_writes_partial_false()
    {
        var json = CbomWriter.Serialize(CbomWriter.Build(SampleScan.Create(), SampleScan.Run, CbomVersion.V1_7));
        var partial = JsonNode.Parse(json)!["metadata"]!["properties"]!.AsArray().Single(p => (string?)p!["name"] == "pqc-ready:coverage:partial");
        Assert.Equal("false", (string?)partial!["value"]);
    }

    [Fact]
    public void A_run_time_algorithm_name_is_not_a_component()
    {
        var scan = SampleScan.Create();
        var withRuntime = scan with { Findings = [.. scan.Findings, SampleScan.RuntimeName("src/App/Program.cs", 30)] };

        var json = CbomWriter.Serialize(CbomWriter.Build(withRuntime, SampleScan.Run, CbomVersion.V1_7));

        Assert.Equal(Json(CbomVersion.V1_7), json);
        Assert.DoesNotContain("unknown", json, StringComparison.Ordinal);
    }
}
