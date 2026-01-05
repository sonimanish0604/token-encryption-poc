import json
import os
from datetime import datetime, timezone

import requests
from sqlalchemy import MetaData, Table, create_engine, select
from cryptography.fernet import Fernet

APP_DB_URL = os.environ.get(
    "APP_DB_URL",
    "mysql+pymysql://app:app@mysql:3306/appdb",
)
VAULT_URL = os.environ.get("VAULT_URL", "http://vault-transit:8200")
ETL_POLICY = os.environ.get("ETL_POLICY", "ENCRYPTED_ONLY")
OUTPUT_PATH = os.environ.get("OUTPUT_PATH", "/data/etl_export.json")

engine = create_engine(APP_DB_URL, pool_pre_ping=True)
metadata = MetaData()
applications = Table("applications", metadata, autoload_with=engine)


def _vault_unwrap(ciphertext: str) -> str:
    resp = requests.post(
        f"{VAULT_URL}/unwrap",
        json={"ciphertext": ciphertext},
        timeout=5,
    )
    resp.raise_for_status()
    return resp.json()["plaintext"]


def _decrypt_with_dek(dek: str, ciphertext: str) -> str:
    return Fernet(dek.encode("utf-8")).decrypt(ciphertext.encode("utf-8")).decode("utf-8")


with engine.begin() as conn:
    rows = conn.execute(select(applications)).fetchall()

exported = []
for row in rows:
    record = {
        "application_id": row.id,
        "ssn_token": row.ssn_token,
        "status": row.status,
        "name_cipher": row.name_cipher,
        "dob_cipher": row.dob_cipher,
        "address_cipher": row.address_cipher,
        "email_cipher": row.email_cipher,
        "phone_cipher": row.phone_cipher,
        "income_cipher": row.income_cipher,
    }

    if ETL_POLICY == "DECRYPT_NON_SSN":
        dek = _vault_unwrap(row.wrapped_dek)
        record.update(
            {
                "name": _decrypt_with_dek(dek, row.name_cipher),
                "address": _decrypt_with_dek(dek, row.address_cipher),
                "income": _decrypt_with_dek(dek, row.income_cipher),
            }
        )

    exported.append(record)

payload = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "policy": ETL_POLICY,
    "records": exported,
}

os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
with open(OUTPUT_PATH, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2)

print(f"Exported {len(exported)} records to {OUTPUT_PATH}")
