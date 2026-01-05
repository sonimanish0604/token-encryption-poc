import os
import uuid
from datetime import datetime, timezone

import requests
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, DateTime, MetaData, String, Table, create_engine, insert, select

app = FastAPI(title="Tokenization Service")

TOKEN_DB_URL = os.environ.get(
    "TOKEN_DB_URL",
    "postgresql+psycopg2://token:token@token-db:5432/tokendb",
)
VAULT_URL = os.environ.get("VAULT_URL", "http://vault-transit:8200")

engine = create_engine(TOKEN_DB_URL, pool_pre_ping=True)
metadata = MetaData()

token_map = Table(
    "token_map",
    metadata,
    Column("token", String(64), primary_key=True),
    Column("ssn_ciphertext", String, nullable=False),
    Column("purpose", String(64), nullable=False),
    Column("created_at", DateTime, nullable=False),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("token", String(64), nullable=False),
    Column("action", String(32), nullable=False),
    Column("role", String(32), nullable=False),
    Column("purpose", String(64), nullable=False),
    Column("created_at", DateTime, nullable=False),
)

ALLOWED_ROLES = {"KYC", "COMPLIANCE"}


class TokenizeRequest(BaseModel):
    ssn: str
    purpose: str


class TokenizeResponse(BaseModel):
    token: str


class DetokenizeRequest(BaseModel):
    token: str
    purpose: str
    role: str


class DetokenizeResponse(BaseModel):
    ssn: str
    audit_id: str


@app.on_event("startup")
def startup() -> None:
    metadata.create_all(engine)


@app.post("/tokenize", response_model=TokenizeResponse)
def tokenize(req: TokenizeRequest) -> TokenizeResponse:
    vault_resp = requests.post(
        f"{VAULT_URL}/encrypt",
        json={"plaintext": req.ssn},
        timeout=5,
    )
    if vault_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Vault encryption failed")

    token = uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            insert(token_map).values(
                token=token,
                ssn_ciphertext=vault_resp.json()["ciphertext"],
                purpose=req.purpose,
                created_at=now,
            )
        )

    return TokenizeResponse(token=token)


@app.post("/detokenize", response_model=DetokenizeResponse)
def detokenize(req: DetokenizeRequest) -> DetokenizeResponse:
    role = req.role.upper()
    if role not in ALLOWED_ROLES:
        raise HTTPException(status_code=403, detail="Role not authorized for detokenize")

    with engine.begin() as conn:
        row = conn.execute(
            select(token_map.c.ssn_ciphertext).where(token_map.c.token == req.token)
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="Token not found")

        vault_resp = requests.post(
            f"{VAULT_URL}/decrypt",
            json={"ciphertext": row.ssn_ciphertext},
            timeout=5,
        )
        if vault_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Vault decryption failed")

        audit_id = str(uuid.uuid4())
        conn.execute(
            insert(audit_log).values(
                id=audit_id,
                token=req.token,
                action="detokenize",
                role=role,
                purpose=req.purpose,
                created_at=datetime.now(timezone.utc),
            )
        )

    return DetokenizeResponse(ssn=vault_resp.json()["plaintext"], audit_id=audit_id)
