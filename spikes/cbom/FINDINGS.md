Last changed: 2026-12-03 · Source: https://github.com/raulkivi/pqc-ready-dotnet

# T0b: CycloneDX 1.7 CBOM spike

## Schema source
- `CycloneDX/specification` `master` at `5fee6af48d43c751dc6a5b31138f06af2b10bac5` (2026-11-19). Details in `schema/SOURCE.md`.
- `$ref` closure of `bom-1.7.schema.json`: `spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json`. `bom-1.6.schema.json` references only the first two.

## Fields in 1.7 and not in 1.6 (under `cryptoProperties`)
- `algorithmProperties`: `algorithmFamily`, `ellipticCurve`. `curve` is deprecated in 1.7.
- `certificateProperties`: `activationDate`, `certificateExtensions`, `certificateFileExtension`, `certificateState`, `creationDate`, `deactivationDate`, `destructionDate`, `fingerprint`, `relatedCryptographicAssets`. `signatureAlgorithmRef`, `subjectPublicKeyRef`, `certificateExtension` are deprecated.
- `relatedCryptoMaterialProperties`: `fingerprint`, `relatedCryptographicAssets`. `algorithmRef` is deprecated.
- `protocolProperties`: `relatedCryptographicAssets`; `type` enum gains `dtls`, `quic`, `eap-aka`, `eap-aka-prime`, `prins`, `5g-aka`.
- `algorithmProperties`, `certificateProperties`, `relatedCryptoMaterialProperties` all set `additionalProperties: false` in 1.6, so 1.7-only fields are rejected there.
- The task asked for `fingerprint` on the certificate; it is 1.7-only, so it is stripped from the 1.6 fixture.

## Enum values used (from `cryptography-defs.schema.json` and the 1.7 schema)
- RSA signature: `primitive: signature`, `algorithmFamily: RSASSA-PKCS1` (alternative `RSASSA-PSS`). The enum has no bare `RSA`.
- ECDSA: `algorithmFamily: ECDSA`, `ellipticCurve: nist/P-256`. Registry values are `<registry>/<name>`; `P-256` alone is rejected (tested). Other P-256 spellings: `secg/secp256r1`.
- ML-DSA-87: `algorithmFamily: ML-DSA`, `parameterSetIdentifier: ML-DSA-87`, `nistQuantumSecurityLevel: 5`.
- Certificate: `assetType: certificate`, `certificateFormat: X.509` (free text), `fingerprint.alg: SHA-256`.
- Key material: `assetType: related-crypto-material`, `type: private-key`.
- Both `signatureAlgorithmRef`/`subjectPublicKeyRef` (deprecated) and `relatedCryptographicAssets` (`{type, ref}`, `type` is free text) are in the 1.7 fixture.

## Validation results (JsonSchema.Net 9.7.1, offline `SchemaRegistry`)
- 1.7 fixture vs 1.7 schema: valid.
- 1.6 fixture vs 1.6 schema: valid.
- 1.7 fixture vs 1.6 schema: invalid (as required).
- 1.7 fixture with `algorithmFamily: NOT-A-FAMILY`: invalid. With `ellipticCurve: P-256`: invalid.
- `dotnet test spikes/cbom/PqcReady.Cbom.Spike.Tests`: 7 passed, 0 failed; builds clean with `-warnaserror`.

## CycloneDX.Core 12.1.2
- `CycloneDX.SpecificationVersion.v1_7` exists. `Bom.SpecVersion = SpecificationVersion.v1_7` is honored by `CycloneDX.Json.Serializer.Serialize(bom)`; output has `"specVersion": "1.7"` and validates against the 1.7 schema.
- Crypto model is in `CycloneDX.Core.Models`: `CryptoProperties`, `AlgorithmProperties`, `CertificateProperties`, `RelatedCryptoMaterialProperties`, `Primitive`, `AssetType`.
- `AlgorithmProperties` has `Primitive`, `ParameterSetIdentifier`, `Curve`, `ClassicalSecurityLevel`, `NistQuantumSecurityLevel`, and others. It has no `AlgorithmFamily` and no `EllipticCurve` member; serialized output never contains `algorithmFamily` or `ellipticCurve` (test `Library_lacks_algorithm_family_and_elliptic_curve`).
- `CertificateProperties.Fingerprint` and `RelatedCryptographicAssets` exist.
- `AlgorithmProperties.ClassicalSecurityLevel` and `NistQuantumSecurityLevel` are non-nullable `int`; they cannot be omitted.

## Recommendation
- Use `System.Text.Json` records for the writer. CycloneDX.Core cannot emit the two 1.7 registry fields, which carry the algorithm identity in a CBOM; the deprecated `curve` is the only curve field it has.
- Validate writer output in tests against the vendored 1.7 schema, as this spike does.
