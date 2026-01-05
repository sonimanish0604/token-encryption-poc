from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="KYC Mock")

class KycRequest(BaseModel):
    name: str
    dob: str
    address: str
    ssn: str

class KycResponse(BaseModel):
    risk_score: int
    flags: list[str]


def _score_from_ssn(ssn: str) -> int:
    digits = [int(ch) for ch in ssn if ch.isdigit()]
    return min(100, sum(digits) % 101)


@app.post("/check", response_model=KycResponse)
def check(req: KycRequest) -> KycResponse:
    score = _score_from_ssn(req.ssn)
    flags = []
    if score > 70:
        flags.append("HIGH_RISK")
    return KycResponse(risk_score=score, flags=flags)
