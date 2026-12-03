# T8 CBOM import check

Last changed: 2026-12-03 · Source: https://github.com/raulkivi/pqc-ready-dotnet

Imports the Legacy sample CBOM into Dependency-Track 4.14.4 (1.7 output) and cbomkit (1.6 output).

Both checks: **not run on 2026-12-03: requires a container and credentials; run by hand.**

## Prepare the CBOMs

```sh
dotnet run --project src/PqcReady.Tool -- scan samples/Legacy/Legacy.csproj \
  --fail-on none --output out/cbom17
dotnet run --project src/PqcReady.Tool -- scan samples/Legacy/Legacy.csproj \
  --fail-on none --cbom-version 1.6 --output out/cbom16
```

The CBOM always includes hidden findings. Expect seven components in each file: `algorithm:AES-128`, `algorithm:ECDSA-P-256`, `algorithm:ML-DSA-87`, `algorithm:ML-KEM-512`, `algorithm:RSA-2048`, `algorithm:SHA-256`, `protocol:TLS-1.2`.

## Dependency-Track 4.14.4 (CBOM 1.7)

```sh
docker run -d --name dtrack -p 8081:8080 dependencytrack/apiserver:4.14.4

# Wait until the API answers (first start takes a few minutes).
until curl -fs http://localhost:8081/api/version; do sleep 5; done
```

First login is `admin` / `admin` and forces a password change. Change it in the UI, or:

```sh
curl -s -X POST http://localhost:8081/api/v1/user/forceChangePassword \
  --data-urlencode username=admin --data-urlencode password=admin \
  --data-urlencode newPassword='<new password>' --data-urlencode confirmPassword='<new password>'
```

Log in, create the project, upload the BOM:

```sh
JWT=$(curl -s -X POST http://localhost:8081/api/v1/user/login \
  --data-urlencode username=admin --data-urlencode password='<new password>')

PROJECT=$(curl -s -X PUT http://localhost:8081/api/v1/project \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"name":"pqc-ready-legacy","version":"1.0.0","active":true}' | jq -r .uuid)

TOKEN=$(jq -n --arg project "$PROJECT" --arg bom "$(base64 -w0 out/cbom17/pqc-ready.cbom.json)" \
    '{project: $project, bom: $bom}' \
  | curl -s -X PUT http://localhost:8081/api/v1/bom \
      -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' -d @- \
  | jq -r .token)

# Poll until {"processing": false}.
until [ "$(curl -s -H "Authorization: Bearer $JWT" http://localhost:8081/api/v1/bom/token/$TOKEN | jq -r .processing)" = false ]; do sleep 2; done

curl -s -H "Authorization: Bearer $JWT" http://localhost:8081/api/v1/component/project/$PROJECT \
  | jq '[.[] | {name, classifier, cryptoAssetProperties}]'
```

Clean up: `docker rm -f dtrack`.

### Result

| Check | Expected | Observed |
|---|---|---|
| `/api/version` reports | 4.14.4 | |
| `PUT /api/v1/bom` | 200 with a token | |
| `GET /api/v1/bom/token/<token>` | `processing: false`, no error | |
| Component count | 7 | |
| `algorithm:RSA-2048` crypto properties kept (`algorithmFamily`, `parameterSetIdentifier`) | present | |
| `pqc:` properties kept | present (repeated `pqc:ruleId`) | |
| Run date and person | | |

## cbomkit (CBOM 1.6)

cbomkit reads CycloneDX 1.6. Start it from its repository (https://github.com/PQCA/cbomkit), following the README of the release you use. Steps below are the UI path; the REST endpoint for uploads differs by release and was not looked up.

```sh
git clone https://github.com/PQCA/cbomkit.git
cd cbomkit
# Start with the README's compose or make target, then open the printed URL.
```

1. Open the CBOMkit viewer.
2. Upload `out/cbom16/pqc-ready.cbom.json`.
3. Check that the viewer lists the seven components and groups them by asset type.

### Result

| Check | Expected | Observed |
|---|---|---|
| cbomkit release and start command | | |
| Upload accepted | no schema error | |
| Component count | 7 | |
| Algorithm names and parameter sets shown | `RSA-2048`, `ECDSA-P-256`, `ML-KEM-512`, ... | |
| Run date and person | | |
