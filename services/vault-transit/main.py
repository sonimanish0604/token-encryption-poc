import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.fernet import Fernet

app = FastAPI(title="Vault Transit Mock")

class EncryptRequest(BaseModel):
    plaintext: str

class EncryptResponse(BaseModel):
    ciphertext: str

class DecryptRequest(BaseModel):
    ciphertext: str

class DecryptResponse(BaseModel):
    plaintext: str

class WrapRequest(BaseModel):
    plaintext: str

class WrapResponse(BaseModel):
    ciphertext: str

class UnwrapRequest(BaseModel):
    ciphertext: str

class UnwrapResponse(BaseModel):
    plaintext: str


def _load_key() -> bytes:
    key = os.environ.get("TRANSIT_KEY")
    if key:
        return key.encode("utf-8")
    generated = Fernet.generate_key()
    # Dev-only fallback for local runs when no key is provided.
    return generated


FERNET = Fernet(_load_key())


@app.post("/encrypt", response_model=EncryptResponse)
def encrypt(req: EncryptRequest) -> EncryptResponse:
    try:
        token = FERNET.encrypt(req.plaintext.encode("utf-8"))
        return EncryptResponse(ciphertext=token.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/decrypt", response_model=DecryptResponse)
def decrypt(req: DecryptRequest) -> DecryptResponse:
    try:
        plaintext = FERNET.decrypt(req.ciphertext.encode("utf-8")).decode("utf-8")
        return DecryptResponse(plaintext=plaintext)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/wrap", response_model=WrapResponse)
def wrap(req: WrapRequest) -> WrapResponse:
    try:
        token = FERNET.encrypt(req.plaintext.encode("utf-8"))
        return WrapResponse(ciphertext=token.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/unwrap", response_model=UnwrapResponse)
def unwrap(req: UnwrapRequest) -> UnwrapResponse:
    try:
        plaintext = FERNET.decrypt(req.ciphertext.encode("utf-8")).decode("utf-8")
        return UnwrapResponse(plaintext=plaintext)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
