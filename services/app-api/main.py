import os
from datetime import datetime, timezone

import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, DateTime, Integer, MetaData, String, Table, create_engine, insert, select, update
from cryptography.fernet import Fernet

app = FastAPI(title="Application API")

APP_DB_URL = os.environ.get(
    "APP_DB_URL",
    "mysql+pymysql://app:app@mysql:3306/appdb",
)
VAULT_URL = os.environ.get("VAULT_URL", "http://vault-transit:8200")
TOK_URL = os.environ.get("TOK_URL", "http://tokenization-service:8201")

engine = create_engine(APP_DB_URL, pool_pre_ping=True)
metadata = MetaData()

applications = Table(
    "applications",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("ssn_token", String(64), nullable=False),
    Column("ssn_last4", String(4), nullable=True),
    Column("wrapped_dek", String, nullable=False),
    Column("name_cipher", String, nullable=False),
    Column("dob_cipher", String, nullable=False),
    Column("address_cipher", String, nullable=False),
    Column("email_cipher", String, nullable=False),
    Column("phone_cipher", String, nullable=False),
    Column("income_cipher", String, nullable=False),
    Column("status", String(32), nullable=False, default="PENDING"),
    Column("created_at", DateTime, nullable=False),
)


class ApplyRequest(BaseModel):
    ssn: str
    name: str
    dob: str
    address: str
    email: str
    phone: str
    income: float


class ApplyResponse(BaseModel):
    application_id: int
    ssn_token: str


class ApplicationResponse(BaseModel):
    application_id: int
    status: str
    ssn: str
    ssn_token: str
    name: str
    dob: str
    address: str
    email: str
    phone: str
    income: str


@app.on_event("startup")
def startup() -> None:
    metadata.create_all(engine)


def _vault_wrap(plaintext: str) -> str:
    resp = requests.post(
        f"{VAULT_URL}/wrap",
        json={"plaintext": plaintext},
        timeout=5,
    )
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Vault wrap failed")
    return resp.json()["ciphertext"]


def _vault_unwrap(ciphertext: str) -> str:
    resp = requests.post(
        f"{VAULT_URL}/unwrap",
        json={"ciphertext": ciphertext},
        timeout=5,
    )
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Vault unwrap failed")
    return resp.json()["plaintext"]


def _generate_dek() -> str:
    return Fernet.generate_key().decode("utf-8")


def _encrypt_with_dek(dek: str, value: str) -> str:
    return Fernet(dek.encode("utf-8")).encrypt(value.encode("utf-8")).decode("utf-8")


def _decrypt_with_dek(dek: str, ciphertext: str) -> str:
    return Fernet(dek.encode("utf-8")).decrypt(ciphertext.encode("utf-8")).decode("utf-8")


@app.post("/apply", response_model=ApplyResponse)
def apply(req: ApplyRequest) -> ApplyResponse:
    tokenize_resp = requests.post(
        f"{TOK_URL}/tokenize",
        json={"ssn": req.ssn, "purpose": "credit_app"},
        timeout=5,
    )
    if tokenize_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Tokenization failed")

    ssn_token = tokenize_resp.json()["token"]
    ssn_last4 = req.ssn[-4:] if len(req.ssn) >= 4 else None

    dek = _generate_dek()
    wrapped_dek = _vault_wrap(dek)

    encrypted = {
        "name_cipher": _encrypt_with_dek(dek, req.name),
        "dob_cipher": _encrypt_with_dek(dek, req.dob),
        "address_cipher": _encrypt_with_dek(dek, req.address),
        "email_cipher": _encrypt_with_dek(dek, req.email),
        "phone_cipher": _encrypt_with_dek(dek, req.phone),
        "income_cipher": _encrypt_with_dek(dek, str(req.income)),
    }

    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        result = conn.execute(
            insert(applications).values(
                ssn_token=ssn_token,
                ssn_last4=ssn_last4,
                wrapped_dek=wrapped_dek,
                status="PENDING",
                created_at=now,
                **encrypted,
            )
        )
        application_id = result.inserted_primary_key[0]

    return ApplyResponse(application_id=application_id, ssn_token=ssn_token)


@app.get("/applications/{application_id}", response_model=ApplicationResponse)
def get_application(application_id: int, x_role: str = Header(default="CSR")) -> ApplicationResponse:
    with engine.begin() as conn:
        row = conn.execute(
            select(applications).where(applications.c.id == application_id)
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Application not found")

    role = x_role.upper()
    decrypt_fields = ["name_cipher", "dob_cipher", "address_cipher", "email_cipher", "phone_cipher", "income_cipher"]

    dek = _vault_unwrap(row.wrapped_dek)
    decrypted = {field: _decrypt_with_dek(dek, getattr(row, field)) for field in decrypt_fields}

    if role == "KYC":
        detok_resp = requests.post(
            f"{TOK_URL}/detokenize",
            json={"token": row.ssn_token, "purpose": "kyc", "role": role},
            timeout=5,
        )
        if detok_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Detokenization failed")
        ssn_value = detok_resp.json()["ssn"]
    else:
        last4 = row.ssn_last4 or "XXXX"
        ssn_value = f"XXX-XX-{last4}"

    return ApplicationResponse(
        application_id=row.id,
        status=row.status,
        ssn=ssn_value,
        ssn_token=row.ssn_token,
        name=decrypted["name_cipher"],
        dob=decrypted["dob_cipher"],
        address=decrypted["address_cipher"],
        email=decrypted["email_cipher"],
        phone=decrypted["phone_cipher"],
        income=decrypted["income_cipher"],
    )


@app.post("/applications/{application_id}/status")
def update_status(application_id: int, status: str) -> dict:
    with engine.begin() as conn:
        result = conn.execute(
            update(applications)
            .where(applications.c.id == application_id)
            .values(status=status)
        )

    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Application not found")

    return {"application_id": application_id, "status": status}
