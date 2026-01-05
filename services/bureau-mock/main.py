from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Credit Bureau Mock")

class BureauRequest(BaseModel):
    name: str
    dob: str
    address: str
    ssn: str

class BureauResponse(BaseModel):
    credit_score: int
    bureau: str


def _score_from_ssn(ssn: str) -> int:
    digits = [int(ch) for ch in ssn if ch.isdigit()]
    base = 500 + (sum(digits) % 251)
    return max(300, min(850, base))


@app.post("/score", response_model=BureauResponse)
def score(req: BureauRequest) -> BureauResponse:
    return BureauResponse(credit_score=_score_from_ssn(req.ssn), bureau="MockBureau")
