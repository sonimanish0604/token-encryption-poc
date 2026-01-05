# Tokenization + Encryption PoC

This PoC demonstrates why tokenization is primarily a data-governance control (allowing safe correlation and strict detokenization paths) while encryption is a data-protection control (limiting exposure when data is at rest or in transit). The flow mirrors a credit-card application intake and downstream processing.

## Architecture + Flows
- `diagrams/ARCHITECTURE.puml` — overall architecture
- `diagrams/sequence_NewCreditCardApplication.puml` — intake flow
- `diagrams/sequene_backoffice.puml` — backoffice flow
- `diagrams/sequence_applicationretrieve.puml` — retrieval flow
- `diagrams/sequence_etl.puml` — ETL flow

## What This PoC Shows
- Tokenization keeps raw SSNs out of the application database and data lake.
- Detokenization is a privileged, auditable operation (KYC/compliance roles only).
- Encryption protects other PII fields at rest using per-record DEKs wrapped by a KEK.
- Analytics uses tokens for joins without exposing raw identifiers.

## Services
- `app-api` — intake + retrieval APIs
- `tokenization-service` — tokenize/detokenize with audit logs
- `vault-transit` — mock KMS transit encrypt/decrypt
- `workflow-orchestrator` — backoffice automation
- `kyc-mock`, `bureau-mock`, `decision-engine` — external system mocks
- `etl-job` — export tokenized + encrypted records
- `mysql` — application DB
- `postgres` — token vault DB
- `data/` — local export target for ETL (JSON)

## Run
Prereq: Docker + Docker Compose v2.

```bash
docker compose up --build
```

## Example Flows (once services are scaffolded)
```bash
# Submit an application
curl -sX POST http://localhost:8080/apply \
  -H 'Content-Type: application/json' \
  -d '{
    "ssn":"111-22-3333",
    "name":"Ava Patel",
    "dob":"1989-05-12",
    "address":"12 Cedar St, Austin, TX",
    "email":"ava@example.com",
    "phone":"555-0101",
    "income":120000
  }'

# Retrieve as CSR (masked)
curl -s http://localhost:8080/applications/1 -H 'X-Role: CSR'

# Retrieve as KYC (detokenized)
curl -s http://localhost:8080/applications/1 -H 'X-Role: KYC'

# Run backoffice workflow
curl -sX POST http://localhost:8090/workflow/1

# Run ETL export (writes to ./data/etl_export.json)
docker compose run --rm etl-job
```

## Ports
- `8080` app-api
- `8090` workflow-orchestrator
- `8200` vault-transit
- `8201` tokenization-service
- `8202` kyc-mock
- `8203` bureau-mock
- `8204` decision-engine
- `3306` mysql

## Notes
- Crypto is for demonstration and does not claim production hardening.
- All services are containerized to highlight microservice composition.
- Vault transit is mocked but uses a KEK to wrap per-record DEKs and to encrypt SSN values.
- If you ran an earlier version, remove volumes to apply the new `wrapped_dek` schema: `docker compose down -v`.
