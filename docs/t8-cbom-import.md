# T8 CBOM import check

Last changed: 2026-12-04 · Source: https://github.com/raulkivi/pqc-ready-dotnet

Imports the Legacy sample CBOM into Dependency-Track 4.14.4 (1.7 and 1.6 output) and cbomkit 2.3.0 (1.6 and 1.7 output).

Run on 2026-12-04 by the maintainer, on Linux with Docker 29, from the tool at the commit this file was changed in.

## Result

| Consumer | 1.7 | 1.6 | Note |
|---|---|---|---|
| Dependency-Track 4.14.4 | rejected | rejected | Parses the document, then fails on the first `cryptographic-asset` component: `No enum constant org.dependencytrack.model.Classifier.CRYPTOGRAPHIC_ASSET`. The upload returns 200 and a token, `processing` turns `false`, and the project has no components and no `lastBomImport`. The error is the same for both spec versions. CBOM import is tracked for the 5.x milestone (dependency-track issues 3145 and 6191). |
| cbomkit 2.3.0 | stored | stored | `POST /api/v1/cbom/{projectIdentifier}` returns 200; `GET` returns the document unchanged (7 components, `cryptoProperties` intact, including `algorithmFamily` in the 1.7 copy). The viewer at port 8001 lists both projects under "Explore previously scanned CBOMs". |

The seven components in each file: `AES-128`, `ECDSA-P-256`, `ML-DSA-87`, `ML-KEM-512`, `RSA-2048`, `SHA-256`, `TLS-1.2`.

## Prepare the CBOMs

```sh
dotnet run --project src/PqcReady.Tool -- scan samples/Legacy/Legacy.csproj \
  --fail-on none --output out/cbom17
dotnet run --project src/PqcReady.Tool -- scan samples/Legacy/Legacy.csproj \
  --fail-on none --cbom-version 1.6 --output out/cbom16
```

The CBOM always includes hidden findings.

## Dependency-Track 4.14.4

```sh
docker run -d --name dtrack -p 8085:8080 dependencytrack/apiserver:4.14.4

# First start takes a few minutes.
until curl -fs http://localhost:8085/api/version; do sleep 5; done
```

First login is `admin` / `admin` and forces a password change:

```sh
curl -s -X POST http://localhost:8085/api/v1/user/forceChangePassword \
  --data-urlencode username=admin --data-urlencode password=admin \
  --data-urlencode newPassword='<new password>' --data-urlencode confirmPassword='<new password>'

JWT=$(curl -s -X POST http://localhost:8085/api/v1/user/login \
  --data-urlencode username=admin --data-urlencode password='<new password>')

PROJECT=$(curl -s -X PUT http://localhost:8085/api/v1/project \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"name":"pqc-ready-legacy","version":"1.0.0","active":true}' | jq -r .uuid)

TOKEN=$(jq -n --arg project "$PROJECT" --arg bom "$(base64 -w0 out/cbom17/pqc-ready.cbom.json)" \
    '{project: $project, bom: $bom}' \
  | curl -s -X PUT http://localhost:8085/api/v1/bom \
      -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' -d @- \
  | jq -r .token)

until [ "$(curl -s -H "Authorization: Bearer $JWT" http://localhost:8085/api/v1/bom/token/$TOKEN | jq -r .processing)" = false ]; do sleep 2; done

curl -s -H "Authorization: Bearer $JWT" http://localhost:8085/api/v1/component/project/$PROJECT
docker logs dtrack 2>&1 | grep -A2 "bomUploadToken=$TOKEN"
```

Observed:

| Check | Expected | Observed |
|---|---|---|
| `/api/version` | 4.14.4 | `4.14.4` (built 2026-09-14) |
| `PUT /api/v1/bom` | 200 with a token | 200, token returned |
| `GET /api/v1/bom/token/<token>` | `processing: false`, no error | `processing: false`; the log has `ERROR [BomUploadProcessingTask] Failed to process BOM ... IllegalArgumentException: No enum constant org.dependencytrack.model.Classifier.CRYPTOGRAPHIC_ASSET` |
| Component count | 7 | 0; `lastBomImport` stays `null` |
| Crypto and `pqc:` properties kept | present | not applicable |

Same result with `out/cbom16/pqc-ready.cbom.json` (`bomSpecVersion=1.6` in the log).

Clean up: `docker rm -f dtrack`.

## cbomkit 2.3.0

cbomkit reads CycloneDX 1.6 and stored the 1.7 document as well. Start it from its repository with Docker Compose. The host had Postgres on 5432, so the `db` port mapping is removed and the backend memory reservation lowered:

```sh
git clone --depth 1 https://github.com/PQCA/cbomkit.git
cd cbomkit
printf 'CLUSTER_DOMAIN=localhost\nDB_USERNAME=cbomkit\nDB_PASSWORD=%s\n' "$(openssl rand -hex 12)" > .env.production
cat > override.yaml <<'YAML'
services:
  db:
    ports: !override []
  backend:
    deploy:
      resources:
        reservations:
          memory: 1g
        limits:
          memory: 4g
YAML
CBOMKIT_VERSION=2.3.0 docker compose --env-file .env.production \
  -f docker-compose.yaml -f override.yaml --profile prod up -d

curl -s -X POST http://localhost:8081/api/v1/cbom/pqc-ready-legacy-16 \
  -H 'Content-Type: application/json' --data-binary @out/cbom16/pqc-ready.cbom.json
curl -s http://localhost:8081/api/v1/cbom/pqc-ready-legacy-16 | jq '.bom.components | length'
```

The viewer is at http://localhost:8001; uploaded projects appear under "Explore previously scanned CBOMs", and the drop zone accepts a file upload.

Observed:

| Check | Expected | Observed |
|---|---|---|
| Release and start command | | 2.3.0, `docker compose --profile prod up -d` with the override above |
| Upload accepted | no schema error | `POST` 200 for 1.6 and 1.7 |
| Component count | 7 | 7 in both; `GET /api/v1/cbom/last/5` lists both projects |
| Algorithm names and parameter sets | `RSA-2048`, `ECDSA-P-256`, `ML-KEM-512`, ... | all seven names; `RSA-2048` keeps `primitive`, `algorithmFamily`, `parameterSetIdentifier`, `classicalSecurityLevel`, `nistQuantumSecurityLevel` |
| Viewer | lists the project | both projects listed |

Clean up: `docker compose --env-file .env.production -f docker-compose.yaml -f override.yaml --profile prod down -v`.
