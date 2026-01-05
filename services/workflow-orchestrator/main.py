import os

import requests
from fastapi import FastAPI, HTTPException
from sqlalchemy import MetaData, Table, create_engine, select, update
from cryptography.fernet import Fernet

app = FastAPI(title="Workflow Orchestrator")

APP_DB_URL = os.environ.get(
    "APP_DB_URL",
    "mysql+pymysql://app:app@mysql:3306/appdb",
)
VAULT_URL = os.environ.get("VAULT_URL", "http://vault-transit:8200")
TOK_URL = os.environ.get("TOK_URL", "http://tokenization-service:8201")
KYC_URL = os.environ.get("KYC_URL", "http://kyc-mock:8202")
BUREAU_URL = os.environ.get("BUREAU_URL", "http://bureau-mock:8203")
DECISION_URL = os.environ.get("DECISION_URL", "http://decision-engine:8204")

engine = create_engine(APP_DB_URL, pool_pre_ping=True)
metadata = MetaData()
applications = Table("applications", metadata, autoload_with=engine)


def _vault_unwrap(ciphertext: str) -> str:
    resp = requests.post(
        f"{VAULT_URL}/unwrap",
        json={"ciphertext": ciphertext},
        timeout=5,
    )
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Vault unwrap failed")
    return resp.json()["plaintext"]


def _decrypt_with_dek(dek: str, ciphertext: str) -> str:
    return Fernet(dek.encode("utf-8")).decrypt(ciphertext.encode("utf-8")).decode("utf-8")


@app.post("/workflow/{application_id}")
def run_workflow(application_id: int) -> dict:
    with engine.begin() as conn:
        row = conn.execute(
            select(applications).where(applications.c.id == application_id)
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Application not found")

    dek = _vault_unwrap(row.wrapped_dek)
    name = _decrypt_with_dek(dek, row.name_cipher)
    dob = _decrypt_with_dek(dek, row.dob_cipher)
    address = _decrypt_with_dek(dek, row.address_cipher)
    income = float(_decrypt_with_dek(dek, row.income_cipher))

    detok_resp = requests.post(
        f"{TOK_URL}/detokenize",
        json={"token": row.ssn_token, "purpose": "kyc", "role": "KYC"},
        timeout=5,
    )
    if detok_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Detokenization failed")
    ssn = detok_resp.json()["ssn"]

    kyc_resp = requests.post(
        f"{KYC_URL}/check",
        json={"name": name, "dob": dob, "address": address, "ssn": ssn},
        timeout=5,
    )
    bureau_resp = requests.post(
        f"{BUREAU_URL}/score",
        json={"name": name, "dob": dob, "address": address, "ssn": ssn},
        timeout=5,
    )
    if kyc_resp.status_code != 200 or bureau_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="KYC/Bureau call failed")

    decision_resp = requests.post(
        f"{DECISION_URL}/decide",
        json={
            "risk_score": kyc_resp.json()["risk_score"],
            "credit_score": bureau_resp.json()["credit_score"],
            "income": income,
        },
        timeout=5,
    )
    if decision_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Decision engine failed")

    decision = decision_resp.json()["decision"]
    with engine.begin() as conn:
        conn.execute(
            update(applications)
            .where(applications.c.id == application_id)
            .values(status=decision)
        )

    return {
        "application_id": application_id,
        "decision": decision,
        "kyc": kyc_resp.json(),
        "bureau": bureau_resp.json(),
        "audit_id": detok_resp.json()["audit_id"],
    }
